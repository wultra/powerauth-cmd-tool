/*
 * PowerAuth Desktop Authenticator
 * Copyright 2026 Wultra s.r.o.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.wultra.authenticator.storage;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Small, bounded pipe protocol shared by the Linux credential providers.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
class LinuxCommand {
    private static final Path BIN = Path.of("/usr/bin");

    /**
     * Captures exit status, whether standard error was nonempty, and up to 65 bytes of output.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    record Result(int status, boolean diagnostic, byte[] output) implements AutoCloseable {
        /** Overwrites the captured output, which may contain key material. */
        @Override
        public void close() {
            Arrays.fill(output, (byte) 0);
        }
    }

    /**
     * Allows links to a shared TPM executable within {@code /usr/bin}. Requires root ownership and
     * checks write permissions on the resolved executable and its parent directories.
     */
    static void verifyTool(String name) throws IOException {
        Path tool = BIN.resolve(name);
        Path target = tool.toRealPath();
        if (!BIN.equals(tool.getParent())
                || !BIN.equals(target.getParent())
                || !Files.isRegularFile(target)
                || !Files.isExecutable(target)) {
            throw new IOException("Missing or unsupported Linux credential utility.");
        }
        for (Path path = target; path != null; path = path.getParent()) {
            var attrs = Files.readAttributes(path, "unix:uid,mode");
            if ((int) attrs.get("uid") != 0 || ((int) attrs.get("mode") & 0022) != 0) {
                throw new IOException("Unsafe Linux credential utility permissions.");
            }
        }
    }

    /**
     * Checks for an accessible TPM 2.0 resource manager, a nonvirtual device path and the required
     * utilities.
     */
    boolean hasTpm() throws IOException {
        Path device = Path.of("/dev/tpmrm0");
        Path chip = Path.of("/sys/class/tpm/tpm0");
        if (!Files.isReadable(device)
                || !Files.isWritable(device)
                || Files.isSymbolicLink(device)
                || ((int) Files.getAttribute(device, "unix:mode") & 0170000) != 0020000
                || chip.toRealPath().startsWith("/sys/devices/virtual")
                || !Files.readString(chip.resolve("tpm_version_major")).strip().equals("2"))
            return false;
        for (String tool :
                List.of("tpm2_createprimary", "tpm2_create", "tpm2_load", "tpm2_unseal")) {
            verifyTool(tool);
        }
        return true;
    }

    /**
     * Runs a verified utility with a restricted environment and bounded wait. The caller must close
     * the result.
     */
    Result run(Path directory, byte[] input, String... command) throws IOException {
        verifyTool(command[0]);
        boolean service = command[0].equals("secret-tool");
        boolean capture =
                command[0].equals("tpm2_unseal") || service && command[1].equals("lookup");
        command[0] = BIN.resolve(command[0]).toString();
        ProcessBuilder builder = new ProcessBuilder(command).directory(directory.toFile());
        if (!capture) builder.redirectOutput(ProcessBuilder.Redirect.DISCARD);
        var env = builder.environment();
        env.clear(); // No loader, tracing, TCTI or libsecret overrides from the launcher.
        if (service) {
            if (Files.exists(Path.of("/.flatpak-info"))) {
                throw new IOException("A desktop Secret Service is required.");
            }
            for (String key : List.of("HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")) {
                String value = System.getenv(key);
                if (value != null) env.put(key, value);
            }
            env.put("SECRET_BACKEND", "service");
            env.put(
                    "LC_CTYPE",
                    "C.UTF-8"); // Preserve the customer name in new Secret Service labels.
        }
        Process process = builder.start();
        try (var stdout = process.getInputStream();
                var stderr = process.getErrorStream()) {
            try (var stdin = process.getOutputStream()) {
                if (input != null) stdin.write(input);
            }
            // Expected replies are at most 64 bytes. A stalled or flooding child is killed.
            if (!process.waitFor(service ? 60 : 20, TimeUnit.SECONDS)) {
                throw new IOException("Linux credential utility timed out.");
            }
            boolean diagnostic = stderr.read() != -1;
            byte[] buffer = new byte[65];
            try {
                int n = stdout.readNBytes(buffer, 0, buffer.length);
                return new Result(process.exitValue(), diagnostic, Arrays.copyOf(buffer, n));
            } finally {
                Arrays.fill(buffer, (byte) 0);
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IOException("Linux credential operation interrupted.", interrupted);
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
    }
}
