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

import com.wultra.authenticator.core.Failure;
import com.wultra.authenticator.core.KeyProtection;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Optional;

/**
 * Tests vault provider selection and recovery with controllable hardware and OS stores.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class HardwareVaultTest {
    private static final String PROFILE = "ab".repeat(32);
    private static final byte[] STATE = {7, 9, 21};
    @TempDir Path home;
    private final OsStore os = new OsStore();
    private final Device device = new Device();

    /** Opens the same temporary profile using the two simulated key providers. */
    private Vault open() throws IOException {
        return Vault.open(home, PROFILE, os, device);
    }

    /** Locates the encrypted record for direct envelope and integrity assertions. */
    private Path file() {
        return home.resolve(PROFILE).resolve("activation.bin");
    }

    /**
     * Checks that hardware wrapping persists one envelope and leaves the OS credential store
     * untouched.
     */
    @Test
    void hardwareRoundTripUsesOneEnvelopeAndNeverStoresTheKeyWithTheOs() throws Exception {
        try (var vault = open()) {
            assertEquals(KeyProtection.NONE, vault.protection());
            assertTrue(vault.read().isEmpty());
            vault.prepare();
            assertEquals(KeyProtection.HARDWARE, vault.protection());
            assertEquals(1, device.unwraps);
            assertFalse(Files.exists(file()));
            vault.write(STATE);
            byte[] first = Files.readAllBytes(file());
            vault.write(STATE);
            byte[] second = Files.readAllBytes(file());
            assertFalse(Arrays.equals(first, second));
            assertEquals(1, device.wraps);
            assertEquals(1, device.unwraps);
            assertEquals(0, os.calls);
        }
        try (var vault = open()) {
            assertArrayEquals(STATE, vault.read().orElseThrow());
            assertEquals(2, device.unwraps);
            assertEquals(KeyProtection.HARDWARE, vault.protection());
            vault.clear();
            assertEquals(KeyProtection.NONE, vault.protection());
            assertNull(device.secret);
            assertFalse(Files.exists(file()));
            assertEquals(0, os.calls);
        }
    }

    /** Preserves an existing hardware-bound record when its device becomes unavailable. */
    @Test
    void missingHardwareCannotDowngradeOrOverwriteAnExistingRecord() throws Exception {
        try (var vault = open()) {
            vault.write(STATE);
        }
        byte[] before = Files.readAllBytes(file());
        device.available = false;
        try (var vault = open()) {
            assertThrows(Failure.class, vault::read);
            assertThrows(IOException.class, vault::prepare);
            assertThrows(IOException.class, () -> vault.write(new byte[] {1}));
            assertEquals(KeyProtection.NONE, vault.protection());
            assertArrayEquals(before, Files.readAllBytes(file()));
            assertEquals(0, os.calls);
            device.available = true;
            assertArrayEquals(STATE, vault.read().orElseThrow());
        }
    }

    /**
     * Verifies that changing the header fails authentication even when the device returns the
     * original key.
     */
    @Test
    void authenticatedHeaderCannotBeChangedEvenIfTheProviderReturnsTheSameKey() throws Exception {
        try (var vault = open()) {
            vault.write(STATE);
        }
        byte[] changed = Files.readAllBytes(file());
        changed[5] ^= 0x40;
        Files.write(file(), changed);
        try (var vault = open()) {
            assertThrows(IOException.class, vault::read);
            assertEquals(KeyProtection.NONE, vault.protection());
            for (int length : new int[] {-1, 65537, Integer.MAX_VALUE}) {
                ByteBuffer.wrap(changed).putInt(1, length);
                Files.write(file(), changed);
                assertThrows(IOException.class, vault::read);
            }
            assertEquals(0, os.calls);
        }
    }

    /**
     * Checks that failed hardware setup uses an independent OS key and subsequent reads skip
     * hardware.
     */
    @Test
    void failedProvisioningUsesAnIndependentOsKeyAndReopensWithoutProbingHardware()
            throws Exception {
        device.mismatch = true;
        try (var vault = open()) {
            vault.write(STATE);
            assertEquals(KeyProtection.OPERATING_SYSTEM, vault.protection());
            assertEquals(32, os.key.length);
            assertFalse(Arrays.equals(device.secret, os.key));
        }
        device.mismatch = false;
        try (var vault = open()) {
            assertArrayEquals(STATE, vault.read().orElseThrow());
            assertEquals(1, device.wraps);
            assertEquals(KeyProtection.OPERATING_SYSTEM, vault.protection());
            vault.clear();
            assertNull(os.key);
            vault.write(STATE);
            assertEquals(KeyProtection.HARDWARE, vault.protection());
        }
    }

    /** Verifies that an interrupted setup stops before trying the fallback provider. */
    @Test
    void interruptedSetupNeverSwitchesToOsStorage() throws Exception {
        device.available = false;
        try (var vault = open()) {
            Thread.currentThread().interrupt();
            try {
                assertThrows(IOException.class, vault::prepare);
                assertTrue(Thread.currentThread().isInterrupted());
                assertEquals(0, os.calls);
            } finally {
                Thread.interrupted();
            }
        }
    }

    /** Prevents an activation record from being written when neither provider can verify a key. */
    @Test
    void noUsableProviderBlocksSetupBeforeWritingAnActivation() throws Exception {
        device.available = false;
        os.readBack = false;
        try (var vault = open()) {
            assertThrows(IOException.class, vault::prepare);
            assertEquals(KeyProtection.NONE, vault.protection());
            assertFalse(Files.exists(file()));
        }
    }

    /**
     * Checks both absolute XDG paths and the default data directory for missing or relative values.
     */
    @Test
    void linuxUsesAbsoluteXdgDataHomeOrPrivateUserDefault() {
        var path = home.resolve("data");
        var identity = new VaultIdentity("com.wultra.authenticator", PROFILE);
        var customer = new VaultIdentity("com.example.bank", PROFILE);
        assertEquals(
                path.resolve("com.example.bank"),
                Vault.linuxDirectory(path.toString(), home.toString(), customer));
        assertEquals(
                path.resolve("wultra-authenticator"),
                Vault.linuxDirectory(path.toString(), home.toString(), identity));
        assertEquals(
                home.resolve(".local/share/wultra-authenticator"),
                Vault.linuxDirectory("relative", home.toString(), identity));
        assertEquals(
                home.resolve(".local/share/wultra-authenticator"),
                Vault.linuxDirectory(null, home.toString(), identity));
    }

    /**
     * Counts every fallback store access and can simulate a failed key verification.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class OsStore implements Vault.Keys {
        private int calls;
        private byte[] key;
        private boolean readBack = true;

        /** Returns a copy of the stored key unless the test suppresses readback. */
        public Optional<byte[]> load() {
            calls++;
            return readBack ? Optional.ofNullable(key).map(byte[]::clone) : Optional.empty();
        }

        /** Counts the write and retains an independent key copy for later verification. */
        public void add(byte[] fresh) {
            calls++;
            key = fresh.clone();
        }

        /** Records deletion and forgets the simulated OS credential. */
        public void remove() {
            calls++;
            key = null;
        }
    }

    /**
     * Simulates a device that can fail provisioning, disappear or return an inconsistent key.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class Device implements HardwareWrapping {
        private byte[] secret;
        private int wraps, unwraps;
        private boolean available = true;
        private boolean mismatch;

        /**
         * Counts provisioning attempts and associates a fixed test envelope with a copy of the key.
         */
        @Override
        public Optional<byte[]> wrap(byte[] key) {
            wraps++;
            if (!available) return Optional.empty();
            secret = key.clone();
            return Optional.of(new byte[] {4, 5, 6});
        }

        /** Returns the saved key or simulates device loss or failed verification. */
        @Override
        public byte[] unwrap(byte[] blob) throws IOException {
            unwraps++;
            if (!available || secret == null) throw new IOException("Device unavailable");
            return mismatch ? new byte[32] : secret.clone();
        }

        /** Clears the simulated hardware secret so future unwrap attempts fail. */
        @Override
        public void destroy() {
            secret = null;
        }
    }
}
