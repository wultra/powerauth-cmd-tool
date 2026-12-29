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

import static java.nio.file.StandardOpenOption.CREATE_NEW;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

/**
 * Recreate the same transient storage primary from the local TPM's owner seed on each access.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class LinuxTpm implements HardwareWrapping {
    private static final String TCTI = "device:/dev/tpmrm0";
    private static final int PART_LIMIT = 4096;
    private static final byte VERSION = 1;
    private final byte[] profile;
    private final LinuxCommand commands;

    /** Selects the profile binding for this device's TPM. */
    LinuxTpm(VaultIdentity identity) {
        this(identity, new LinuxCommand());
    }

    /** Pairs the fixed-size profile binding with a command runner for TPM operations. */
    LinuxTpm(VaultIdentity identity, LinuxCommand commands) {
        this.profile = identity.linuxTpmBinding();
        this.commands = commands;
    }

    /**
     * Seals the profile binding and key together, returning a versioned envelope containing both
     * TPM object parts.
     */
    @Override
    public Optional<byte[]> wrap(byte[] key) throws IOException {
        if (key.length != 32) throw new IOException("Invalid activation key size.");
        try {
            if (!commands.hasTpm()) return Optional.empty();
            try (var work = new Context()) {
                primary(work.path);
                byte[] input = ByteBuffer.allocate(64).put(profile).put(key).array();
                try {
                    run(
                            work.path,
                            input,
                            "tpm2_create",
                            "-T",
                            TCTI,
                            "-C",
                            "parent.ctx",
                            "-g",
                            "sha256",
                            "-a",
                            "fixedtpm|fixedparent|userwithauth|noda",
                            "-i",
                            "-",
                            "-u",
                            "public",
                            "-r",
                            "sealed");
                } finally {
                    Arrays.fill(input, (byte) 0);
                }
                byte[] pub = part(work.path.resolve("public"));
                byte[] sealed = part(work.path.resolve("sealed"));
                return Optional.of(
                        ByteBuffer.allocate(3 + pub.length + sealed.length)
                                .put(VERSION)
                                .putShort((short) pub.length)
                                .put(pub)
                                .put(sealed)
                                .array());
            }
        } catch (IOException unavailable) {
            // Only a new activation may use the desktop keyring when provisioning fails.
            if (Thread.currentThread().isInterrupted()) throw unavailable;
            return Optional.empty();
        }
    }

    /**
     * Opens an existing sealed object and checks its profile binding before returning a fresh copy
     * of the key.
     */
    @Override
    public byte[] unwrap(byte[] blob) throws IOException {
        if (blob.length < 5 || blob[0] != VERSION) throw invalid();
        int size = Short.toUnsignedInt(ByteBuffer.wrap(blob).getShort(1));
        int remaining = blob.length - 3 - size;
        if (size == 0 || size > PART_LIMIT || remaining < 1 || remaining > PART_LIMIT)
            throw invalid();
        if (!commands.hasTpm()) throw new IOException("The activation's TPM 2.0 is unavailable.");
        try (var work = new Context()) {
            Files.write(
                    work.path.resolve("public"), Arrays.copyOfRange(blob, 3, 3 + size), CREATE_NEW);
            Files.write(
                    work.path.resolve("sealed"),
                    Arrays.copyOfRange(blob, 3 + size, blob.length),
                    CREATE_NEW);
            primary(work.path);
            run(
                    work.path,
                    null,
                    "tpm2_load",
                    "-T",
                    TCTI,
                    "-C",
                    "parent.ctx",
                    "-u",
                    "public",
                    "-r",
                    "sealed",
                    "-c",
                    "child.ctx");
            try (var reply =
                    commands.run(work.path, null, "tpm2_unseal", "-T", TCTI, "-c", "child.ctx")) {
                byte[] bytes = reply.output();
                if (reply.status() != 0
                        || bytes.length != 64
                        || !Arrays.equals(profile, 0, 32, bytes, 0, 32)) {
                    throw invalid();
                }
                return Arrays.copyOfRange(bytes, 32, 64);
            }
        }
    }

    /**
     * Recreates the transient parent under the TPM owner hierarchy in the private working
     * directory.
     */
    private void primary(Path directory) throws IOException {
        // TODO(review): Verify owner hierarchy access under each supported Linux fleet's TPM
        // policy.
        run(
                directory,
                null,
                "tpm2_createprimary",
                "-T",
                TCTI,
                "-C",
                "o",
                "-g",
                "sha256",
                "-G",
                "ecc256:null:aes128cfb",
                "-a",
                "restricted|decrypt|fixedtpm|fixedparent|sensitivedataorigin|userwithauth",
                "-c",
                "parent.ctx");
    }

    /** Requires a successful TPM command and discards any captured output. */
    private void run(Path directory, byte[] input, String... command) throws IOException {
        try (var reply = commands.run(directory, input, command)) {
            if (reply.status() != 0)
                throw new IOException("The TPM could not access the activation key.");
        }
    }

    /** Reads one nonempty object part, rejecting more than 4096 bytes. */
    private static byte[] part(Path path) throws IOException {
        try (var input = Files.newInputStream(path)) {
            byte[] data = input.readNBytes(PART_LIMIT + 1);
            if (data.length == 0 || data.length > PART_LIMIT) throw invalid();
            return data;
        }
    }

    /** Reports a malformed object or profile mismatch without exposing TPM output. */
    private static IOException invalid() {
        return new IOException("Invalid TPM activation key for this profile.");
    }

    /**
     * Requires no device cleanup because the vault stores the only persistent copy of the sealed
     * object.
     */
    @Override
    public void destroy() {
        // No persistent handles. The vault owns the only saved copy of the sealed object.
    }

    /**
     * Only TPM-protected contexts, the public portion and the sealed object enter this directory.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class Context implements AutoCloseable {
        private final Path path;

        /** Creates an owner-only temporary directory for one wrapping or unwrapping operation. */
        Context() throws IOException {
            path =
                    Files.createTempDirectory(
                            "wultra-tpm-",
                            PosixFilePermissions.asFileAttribute(
                                    PosixFilePermissions.fromString("rwx------")));
        }

        /** Removes the known TPM files before deleting the private directory. */
        @Override
        public void close() throws IOException {
            for (String file : List.of("child.ctx", "parent.ctx", "public", "sealed")) {
                Files.deleteIfExists(path.resolve(file));
            }
            Files.delete(path);
        }
    }
}
