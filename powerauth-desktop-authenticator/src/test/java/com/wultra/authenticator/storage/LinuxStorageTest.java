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

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

/**
 * Never invokes a real utility or opens a device or credential store.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
class LinuxStorageTest {
    private static final String PROFILE = "ab".repeat(32);
    private static final VaultIdentity IDENTITY =
            new VaultIdentity("com.wultra.authenticator", PROFILE);
    private static final byte[] KEY = HexFormat.of().parseHex("01ff00fe".repeat(8));

    /**
     * Checks profile isolation, private scratch space and erasure of buffers passed through TPM
     * pipes.
     */
    @Test
    @EnabledOnOs({OS.LINUX, OS.MAC})
    void sealsThroughPipesWithPrivateScratchSpaceAndChecksProfile() throws Exception {
        var commands = new MockTpm();
        var tpm = new LinuxTpm(IDENTITY, commands);
        byte[] blob = tpm.wrap(KEY).orElseThrow();
        assertArrayEquals(new byte[64], commands.input);
        assertArrayEquals(KEY, Arrays.copyOfRange(commands.secret, 32, 64));
        assertArrayEquals(HexFormat.of().parseHex(PROFILE), Arrays.copyOf(commands.secret, 32));
        assertTrue(blob.length < KEY.length); // Only our two small opaque test parts and framing.
        assertArrayEquals(KEY, tpm.unwrap(blob));
        assertArrayEquals(new byte[64], commands.output);
        assertEquals(
                List.of(
                        "tpm2_createprimary",
                        "tpm2_create",
                        "tpm2_createprimary",
                        "tpm2_load",
                        "tpm2_unseal"),
                commands.calls);
        var other =
                new LinuxTpm(new VaultIdentity(IDENTITY.namespace(), "cd".repeat(32)), commands);
        assertThrows(IOException.class, () -> other.unwrap(blob));
        assertArrayEquals(new byte[64], commands.output);
        var customer = new LinuxTpm(new VaultIdentity("com.example.bank", PROFILE), commands);
        assertThrows(IOException.class, () -> customer.unwrap(blob));
        byte[] customerBlob = customer.wrap(KEY).orElseThrow();
        assertArrayEquals(KEY, customer.unwrap(customerBlob));
        assertThrows(IOException.class, () -> tpm.unwrap(customerBlob));
        commands.secret = new byte[63];
        assertThrows(IOException.class, () -> tpm.unwrap(blob));
        commands.fail = true;
        assertThrows(IOException.class, () -> tpm.unwrap(blob));
        assertTrue(tpm.wrap(KEY).isEmpty());
        tpm.destroy();
        for (var dir : commands.scratch) assertFalse(Files.exists(dir));
    }

    /** Verifies that an absent device or malformed envelope prevents the unseal command. */
    @Test
    void noDeviceOrMalformedObjectNeverUnseals() throws Exception {
        var commands = new MockTpm();
        var tpm = new LinuxTpm(IDENTITY, commands);
        for (byte[] bad :
                List.of(
                        new byte[1],
                        new byte[] {1, 0, 0, 1, 1},
                        new byte[] {1, -1, -1, 1, 1},
                        new byte[] {1, 0, 2, 1, 1},
                        new byte[] {2, 0, 1, 1, 1})) {
            assertThrows(IOException.class, () -> tpm.unwrap(bad));
        }
        commands.available = false;
        assertTrue(tpm.wrap(KEY).isEmpty());
        assertThrows(IOException.class, () -> tpm.unwrap(new byte[] {1, 0, 1, 1, 1}));
        assertThrows(IOException.class, () -> tpm.wrap(new byte[31]));
        assertTrue(commands.calls.isEmpty());
    }

    /** Checks a profile-scoped Secret Service round trip and refuses to replace an existing key. */
    @Test
    void secretServiceRoundTripIsProfileScopedAndRefusesReplacement() throws Exception {
        var commands = new MockService();
        var service = new LinuxSecretService(IDENTITY, "Klíč banky", commands);
        assertTrue(service.load().isEmpty());
        service.add(KEY);
        assertEquals("--label=Klíč banky (abababab)", commands.label);
        assertArrayEquals(new byte[44], commands.input);
        assertArrayEquals(KEY, service.load().orElseThrow());
        assertArrayEquals(new byte[44], commands.output);
        assertThrows(IOException.class, () -> service.add(new byte[32]));
        var renamed = new LinuxSecretService(IDENTITY, "New name", commands);
        assertArrayEquals(KEY, renamed.load().orElseThrow());
        renamed.remove();
        service.remove();
        assertTrue(service.load().isEmpty());
        assertEquals(1, commands.clears);
    }

    /**
     * Checks that a customer namespace selects its own service while preserving the deployment
     * fingerprint.
     */
    @Test
    void customerSecretServiceUsesItsOwnServiceAndStableProfile() throws Exception {
        var commands = new MockService();
        commands.expectedService = "com.example.bank.activation";
        var service =
                new LinuxSecretService(
                        new VaultIdentity("com.example.bank", PROFILE), "My Bank", commands);
        service.add(KEY);
        assertArrayEquals(KEY, service.load().orElseThrow());
        service.remove();
        assertTrue(service.load().isEmpty());
    }

    /** Distinguishes a missing entry from command failures and malformed key data. */
    @Test
    void errorsAndMalformedSecretsAreNeverReportedAsMissing() {
        var commands = new MockService();
        var service = new LinuxSecretService(IDENTITY, "Test", commands);
        commands.diagnostic = true;
        assertThrows(IOException.class, service::load);
        assertThrows(IOException.class, () -> service.add(KEY));
        assertThrows(IOException.class, service::remove);
        assertNull(commands.input);
        commands.diagnostic = false;
        for (byte[] bad :
                List.of(new byte[44], new byte[0], Base64.getEncoder().encode(new byte[33]))) {
            commands.stored = bad;
            assertThrows(IOException.class, service::load);
            assertArrayEquals(new byte[bad.length], commands.output);
        }
    }

    /**
     * Simulates TPM command files and pipes while retaining references for cleanup assertions.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class MockTpm extends LinuxCommand {
        final List<String> calls = new ArrayList<>();
        final List<Path> scratch = new ArrayList<>();
        boolean available = true;
        boolean fail;
        byte[] input, output, secret;

        /** Reports the configured device availability without probing the host. */
        @Override
        boolean hasTpm() {
            return available;
        }

        /**
         * Checks device selection and directory permissions while emulating each TPM tool's inputs
         * and outputs.
         */
        @Override
        Result run(Path directory, byte[] data, String... args) throws IOException {
            assertEquals(
                    "rwx------",
                    PosixFilePermissions.toString(Files.getPosixFilePermissions(directory)));
            assertEquals("-T", args[1]);
            assertEquals("device:/dev/tpmrm0", args[2]);
            calls.add(args[0]);
            scratch.add(directory);
            if (fail) return new Result(1, true, new byte[0]);
            switch (args[0]) {
                case "tpm2_createprimary" -> Files.createFile(directory.resolve("parent.ctx"));
                case "tpm2_create" -> {
                    assertEquals("-", args[List.of(args).indexOf("-i") + 1]);
                    input = data;
                    secret = input.clone();
                    Files.write(directory.resolve("public"), new byte[] {1, 2});
                    Files.write(directory.resolve("sealed"), new byte[] {3, 4, 5});
                }
                case "tpm2_load" -> {
                    assertArrayEquals(
                            new byte[] {1, 2}, Files.readAllBytes(directory.resolve("public")));
                    assertArrayEquals(
                            new byte[] {3, 4, 5}, Files.readAllBytes(directory.resolve("sealed")));
                    Files.createFile(directory.resolve("child.ctx"));
                }
                case "tpm2_unseal" -> {
                    assertFalse(List.of(args).contains("-o"));
                    output = secret.clone();
                    return new Result(0, false, output);
                }
                default -> fail("Unexpected TPM operation");
            }
            return new Result(0, false, new byte[0]);
        }
    }

    /**
     * Simulates one Secret Service entry and tracks the buffers used for storage and retrieval.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class MockService extends LinuxCommand {
        byte[] stored, input, output;
        boolean diagnostic;
        String label;
        String expectedService = "com.wultra.authenticator.activation";
        int clears;

        /** Checks profile attributes and ensures key material stays out of command arguments. */
        @Override
        Result run(Path directory, byte[] data, String... args) {
            assertEquals("secret-tool", args[0]);
            assertEquals(args[1].equals("store") ? 7 : 6, args.length);
            assertEquals(
                    List.of("application", expectedService, "profile", PROFILE),
                    List.of(args).subList(args.length - 4, args.length));
            assertFalse(String.join(" ", args).contains(Base64.getEncoder().encodeToString(KEY)));
            switch (args[1]) {
                case "lookup" -> {
                    output = stored == null ? new byte[0] : stored.clone();
                    return new Result(stored == null ? 1 : 0, diagnostic, output);
                }
                case "store" -> {
                    label = args[2];
                    input = data;
                    stored = data.clone();
                }
                case "clear" -> {
                    clears++;
                    stored = null;
                }
                default -> fail("Unexpected Secret Service operation");
            }
            return new Result(0, false, new byte[0]);
        }
    }
}
