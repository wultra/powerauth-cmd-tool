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

import static java.nio.charset.StandardCharsets.UTF_8;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.Optional;

/**
 * Checks record confidentiality, profile isolation, exclusive access and storage failure handling.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
class VaultTest {
    private static final String PROFILE = "ab".repeat(32);
    private static final String SECOND = "cd".repeat(32);
    private static final byte[] STATE = "sensitive test activation, not for disk".getBytes(UTF_8);

    @TempDir Path home;
    private final FakeKeys keys = new FakeKeys();

    /** Opens the test profile with an isolated directory and in-memory key store. */
    private Vault open() throws IOException {
        return Vault.open(home, PROFILE, keys);
    }

    /** Locates the encrypted activation file for direct inspection and corruption tests. */
    private Path record() {
        return home.resolve(PROFILE).resolve("activation.bin");
    }

    /** Checks that repeated writes use fresh nonces and keep the saved state private. */
    @Test
    void roundTripUsesFreshNoncesAndPrivateFiles() throws Exception {
        try (Vault v = open()) {
            assertTrue(v.read().isEmpty());
            assertNull(keys.stored);
            v.prepare();
            assertEquals(32, keys.stored.length);
            assertFalse(Files.exists(record()));
            v.write(STATE);
            byte[] first = Files.readAllBytes(record());
            assertFalse(new String(first, UTF_8).contains(new String(STATE, UTF_8)));
            v.write(STATE);
            assertFalse(Arrays.equals(first, Files.readAllBytes(record())));
            if (home.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                assertEquals(
                        "rwx------",
                        PosixFilePermissions.toString(
                                Files.getPosixFilePermissions(record().getParent())));
                assertEquals(
                        "rw-------",
                        PosixFilePermissions.toString(Files.getPosixFilePermissions(record())));
            }
            try (var entries = Files.list(record().getParent())) {
                assertEquals(2, entries.count()); // Record and persistent lock file only.
            }
        }
        try (Vault v = open()) {
            assertArrayEquals(STATE, v.read().orElseThrow());
            byte[] firstKey = keys.stored;
            v.clear();
            assertTrue(v.read().isEmpty());
            assertNull(keys.stored);
            v.write(STATE);
            assertFalse(Arrays.equals(firstKey, keys.stored));
        }
    }

    /**
     * Verifies that default storage names remain stable and customer namespaces have separate keys.
     */
    @Test
    void namespacesPreserveExistingNamesAndScopeCustomerKeys() {
        var standard = new VaultIdentity("com.wultra.authenticator", PROFILE);
        assertEquals("Wultra Authenticator", standard.directoryName());
        assertEquals("com.wultra.authenticator.activation", standard.service());
        assertArrayEquals(("Wultra Authenticator/" + PROFILE).getBytes(UTF_8), standard.binding());

        var customer = new VaultIdentity("com.example.bank", PROFILE.toUpperCase());
        assertEquals("com.example.bank", customer.directoryName());
        assertEquals("com.example.bank.activation", customer.service());
        assertEquals("com.example.bank.vault.v1." + PROFILE, customer.wrappingKeyName());
        assertEquals("com.example.bank.vault.v1." + PROFILE, customer.windowsKeyName());
        assertArrayEquals(("com.example.bank/" + PROFILE).getBytes(UTF_8), customer.binding());
        assertThrows(IllegalArgumentException.class, () -> new VaultIdentity("../other", PROFILE));
    }

    /** Rejects copying between distributions even when the profile and record key are identical. */
    @Test
    void sameProfileInDifferentNamespacesCannotReadCopiedRecordsEvenWithTheSameKey()
            throws Exception {
        var a = new VaultIdentity("com.example.bank", PROFILE);
        var b = new VaultIdentity("com.example.other", PROFILE);
        Path pathA = home.resolve(a.directoryName());
        Path pathB = home.resolve(b.directoryName());
        try (var writer = Vault.open(pathA, a, keys, null, "Bank");
                var reader = Vault.open(pathB, b, keys, null, "Bank")) {
            writer.write(STATE);
            assertTrue(reader.read().isEmpty());
            Files.copy(
                    pathA.resolve(PROFILE).resolve("activation.bin"),
                    pathB.resolve(PROFILE).resolve("activation.bin"));
            assertThrows(IOException.class, reader::read);
            assertThrows(IOException.class, reader::clear);
        }
        try (var reopened = Vault.open(pathA, a, keys, null, "Renamed Bank")) {
            assertArrayEquals(STATE, reopened.read().orElseThrow());
        }
    }

    /** Prevents a missing key from triggering replacement of a previously saved activation. */
    @Test
    void missingKeyCannotReplaceAnExistingActivation() throws Exception {
        try (Vault v = open()) {
            v.write(STATE);
        }
        byte[] before = Files.readAllBytes(record());
        keys.stored = null;
        try (Vault v = open()) {
            assertThrows(IOException.class, v::read);
            assertThrows(IOException.class, v::prepare);
            assertThrows(IOException.class, () -> v.write(STATE));
            assertNull(keys.stored);
            assertArrayEquals(before, Files.readAllBytes(record()));
        }
    }

    /** Checks that modified records and records copied from another profile fail authentication. */
    @Test
    void detectsCorruptionAndCrossProfileCopies() throws Exception {
        try (Vault v = open();
                Vault other = Vault.open(home, SECOND, keys)) {
            v.write(STATE);
            byte[] original = Files.readAllBytes(record());
            Files.copy(record(), home.resolve(SECOND).resolve("activation.bin"));
            assertThrows(IOException.class, other::read);
            for (int position : new int[] {0, 1, 13, original.length - 1}) {
                byte[] altered = original.clone();
                altered[position] ^= 1;
                Files.write(record(), altered);
                assertThrows(IOException.class, v::read);
                assertArrayEquals(altered, Files.readAllBytes(record()));
            }
            Files.write(record(), new byte[] {1});
            assertThrows(IOException.class, v::read);
        }
    }

    /** Rejects unsafe profile paths and a second writer for an already open vault. */
    @Test
    void deniesInvalidPathsAndConcurrentWriters() throws Exception {
        assertThrows(IOException.class, () -> Vault.open(home, "../outside", keys));
        Vault first = open();
        try (first) {
            assertThrows(IOException.class, () -> Vault.open(home, PROFILE.toUpperCase(), keys));
        }
        assertThrows(IOException.class, first::read);
        assertThrows(IOException.class, first::clear);
        assertThrows(IOException.class, () -> first.write(STATE));
        try (Vault second = open()) {
            assertTrue(second.read().isEmpty());
        }
    }

    /** Verifies that a credential store error leaves no plaintext activation on disk. */
    @Test
    void secureStorageFailureLeavesNoUnprotectedRecord() throws Exception {
        keys.unavailable = true;
        try (Vault v = open()) {
            assertThrows(IOException.class, v::prepare);
            assertThrows(IOException.class, () -> v.write(STATE));
            assertFalse(Files.exists(record()));
            keys.unavailable = false;
            v.write(STATE);
            assertArrayEquals(STATE, v.read().orElseThrow());
        }
    }

    /**
     * Simulates a profile credential store that can deny writes and detect accidental replacement.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class FakeKeys implements Vault.Keys {
        private byte[] stored;
        private boolean unavailable;

        /** Supplies an independent key copy so the caller can erase its working buffer. */
        @Override
        public Optional<byte[]> load() {
            return Optional.ofNullable(stored).map(byte[]::clone);
        }

        /** Simulates denied access or stores a key copy only when the slot is empty. */
        @Override
        public void add(byte[] key) throws IOException {
            if (unavailable) throw new IOException("Access denied");
            assertNull(stored);
            stored = key.clone();
        }

        /** Clears the simulated key independently of the on-disk record. */
        @Override
        public void remove() {
            stored = null;
        }
    }
}
