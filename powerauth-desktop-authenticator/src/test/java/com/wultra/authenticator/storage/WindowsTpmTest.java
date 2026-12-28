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

import static com.sun.jna.platform.win32.WinError.NTE_BAD_KEYSET;
import static com.sun.jna.platform.win32.WinError.NTE_EXISTS;

import static org.junit.jupiter.api.Assertions.*;

import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.WString;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.PointerByReference;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Exercise native call sequencing on every host without accessing real Windows credentials.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
class WindowsTpmTest {
    private static final String PROFILE = "a".repeat(64);
    private static final VaultIdentity IDENTITY =
            new VaultIdentity("com.wultra.authenticator", PROFILE);
    private static final Pointer PROVIDER = new Pointer(1);
    private static final Pointer KEY = new Pointer(2);
    private final FakeCng cng = new FakeCng();
    private final WindowsTpm tpm = new WindowsTpm(IDENTITY, cng);

    /**
     * Checks that repeated access reuses one persisted key and repeated removal deletes it once.
     */
    @Test
    void createsOnceReopensAndDeletesOnlyOnce() throws IOException {
        var plain = new byte[32];
        plain[0] = 42;
        var blob = tpm.wrap(plain).orElseThrow();
        assertEquals(256, blob.length);
        assertTrue(tpm.wrap(plain).isPresent());
        assertArrayEquals(plain, new WindowsTpm(IDENTITY, cng).unwrap(blob));
        assertEquals(1, cng.created);
        assertEquals(List.of(KEY, PROVIDER, KEY, PROVIDER, KEY, PROVIDER), cng.freed);
        cng.freed.clear();
        tpm.destroy();
        tpm.destroy();
        assertEquals(1, cng.deleted);
        assertEquals(List.of(PROVIDER, PROVIDER), cng.freed);
    }

    /** Prevents missing or malformed envelope data from triggering key creation. */
    @Test
    void missingOrDamagedEnvelopeCannotCauseCreation() {
        assertThrows(IOException.class, () -> tpm.unwrap(new byte[255]));
        assertThrows(IOException.class, () -> tpm.unwrap(new byte[256]));
        assertEquals(0, cng.created);
        assertEquals(List.of(PROVIDER), cng.freed);
    }

    /** Rejects software providers and exportable keys without replacing existing material. */
    @Test
    void rejectsSoftwareAndExportableKeysWithoutReplacement() throws IOException {
        cng.properties.put("Impl Type", 2);
        assertTrue(tpm.wrap(new byte[32]).isEmpty());
        assertThrows(IOException.class, () -> tpm.unwrap(new byte[256]));
        cng.properties.put("Impl Type", 1);
        cng.exists = true;
        cng.properties.put("Export Policy", 1);
        assertTrue(tpm.wrap(new byte[32]).isEmpty());
        assertThrows(IOException.class, () -> tpm.unwrap(new byte[256]));
        assertThrows(IOException.class, tpm::destroy);
        assertEquals(0, cng.created);
        assertEquals(0, cng.deleted);
    }

    /** Requires encryption-only key usage even when a TPM provider flag accompanies the policy. */
    @Test
    void providerFlagDoesNotChangeTheRequiredKeyUsage() throws IOException {
        byte[] wrapped = tpm.wrap(new byte[32]).orElseThrow();
        cng.properties.put("PCP_KEY_USAGE_POLICY", 0x10002);
        assertArrayEquals(new byte[32], tpm.unwrap(wrapped));
        cng.properties.put("PCP_KEY_USAGE_POLICY", 0x10003);
        assertThrows(IOException.class, () -> tpm.unwrap(wrapped));
    }

    /** Verifies that a competing creation leaves the other process's key intact. */
    @Test
    void concurrentCreationDoesNotOverwriteOrDelete() throws IOException {
        cng.createStatus = NTE_EXISTS;
        assertTrue(tpm.wrap(new byte[32]).isEmpty());
        assertEquals(0, cng.deleted);
        assertEquals(List.of(PROVIDER), cng.freed);
    }

    /** Preserves a key from an unsupported algorithm group while refusing to use it. */
    @Test
    void incompatibleAlgorithmIsLeftAlone() throws IOException {
        assertTrue(tpm.wrap(new byte[32]).isPresent());
        cng.algorithm = "DH";
        assertTrue(tpm.wrap(new byte[32]).isEmpty());
        assertThrows(IOException.class, tpm::destroy);
        assertEquals(1, cng.created);
        assertEquals(0, cng.deleted);
    }

    /** Rejects short plaintext and verifies handle cleanup after failed decryption and deletion. */
    @Test
    void nativeFailureNeverReturnsPartialPlaintextAndReleasesHandles() throws IOException {
        byte[] blob = tpm.wrap(new byte[32]).orElseThrow();
        cng.freed.clear();
        cng.decryptSize = 31;
        assertThrows(IOException.class, () -> tpm.unwrap(blob));
        cng.deleteStatus = -1;
        assertThrows(IOException.class, tpm::destroy);
        assertEquals(List.of(KEY, PROVIDER, KEY, PROVIDER), cng.freed);
    }

    /**
     * Models CNG handles and properties with configurable errors and deterministic test envelopes.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class FakeCng implements WindowsTpm.Cng {
        final Map<String, Integer> properties =
                new HashMap<>(Map.of("Impl Type", 1, "Export Policy", 0));
        final List<Pointer> freed = new ArrayList<>();
        boolean exists;
        String algorithm = "RSA";
        int created, deleted, createStatus, deleteStatus;
        int decryptSize = 32;
        byte[] plain;

        /** Checks the requested platform provider name before returning its simulated handle. */
        @Override
        public int NCryptOpenStorageProvider(PointerByReference output, WString name, int flags) {
            assertEquals("Microsoft Platform Crypto Provider", name.toString());
            output.setValue(PROVIDER);
            return 0;
        }

        /**
         * Verifies silent access to the profile's key and reports a missing key until finalization.
         */
        @Override
        public int NCryptOpenKey(
                Pointer provider, PointerByReference output, WString name, int spec, int flags) {
            assertEquals(PROVIDER, provider);
            assertEquals("Wultra.Authenticator.v1." + PROFILE, name.toString());
            assertEquals(0x40, flags);
            if (!exists) return NTE_BAD_KEYSET;
            output.setValue(KEY);
            return 0;
        }

        /**
         * Checks current-user RSA creation without overwrite and returns the configured creation
         * status.
         */
        @Override
        public int NCryptCreatePersistedKey(
                Pointer provider,
                PointerByReference output,
                WString algorithm,
                WString name,
                int spec,
                int flags) {
            assertEquals(0, flags);
            assertEquals("RSA", algorithm.toString());
            assertEquals("Wultra.Authenticator.v1." + PROFILE, name.toString());
            created++;
            output.setValue(KEY);
            return createStatus;
        }

        /**
         * Encodes an algorithm group or integer property in its native Windows byte representation.
         */
        @Override
        public int NCryptGetProperty(
                Pointer object,
                WString name,
                byte[] value,
                int size,
                IntByReference count,
                int flags) {
            assertEquals(name.toString().equals("Impl Type") ? PROVIDER : KEY, object);
            var buffer = ByteBuffer.wrap(value).order(ByteOrder.LITTLE_ENDIAN);
            if (name.toString().equals("Algorithm Group")) {
                buffer.put(algorithm.getBytes(StandardCharsets.UTF_16LE)).putChar('\0');
            } else {
                buffer.putInt(properties.get(name.toString()));
            }
            count.setValue(buffer.position());
            return 0;
        }

        /** Records properties only while the simulated key is still being configured. */
        @Override
        public int NCryptSetProperty(
                Pointer key, WString name, IntByReference value, int size, int flags) {
            assertFalse(exists);
            properties.put(name.toString(), value.getValue());
            return 0;
        }

        /**
         * Requires a 2048-bit encryption-only policy before making the key available to subsequent
         * opens.
         */
        @Override
        public int NCryptFinalizeKey(Pointer key, int flags) {
            assertEquals(2048, properties.get("Length"));
            assertEquals(2, properties.get("PCP_KEY_USAGE_POLICY"));
            exists = true;
            return 0;
        }

        /** Checks the native SHA-256 padding structure, empty label and silent OAEP flags. */
        private void checkOaep(WindowsTpm.Oaep padding, int flags) {
            assertTrue(exists);
            assertEquals(0x44, flags);
            padding.write();
            assertEquals("SHA256", padding.getPointer().getPointer(0).getWideString(0));
            assertNull(padding.getPointer().getPointer(Native.POINTER_SIZE));
            assertEquals(0, padding.getPointer().getInt(2L * Native.POINTER_SIZE));
        }

        /** Saves the supplied bytes and emits a fixed-size marker in place of real ciphertext. */
        @Override
        public int NCryptEncrypt(
                Pointer key,
                Pointer input,
                int length,
                WindowsTpm.Oaep padding,
                Pointer output,
                int capacity,
                IntByReference count,
                int flags) {
            checkOaep(padding, flags);
            plain = input.getByteArray(0, length);
            output.setMemory(0, capacity, (byte) 7);
            count.setValue(capacity);
            return 0;
        }

        /**
         * Checks the envelope marker and reports a configurable result length to exercise short
         * reads.
         */
        @Override
        public int NCryptDecrypt(
                Pointer key,
                Pointer input,
                int length,
                WindowsTpm.Oaep padding,
                Pointer output,
                int capacity,
                IntByReference count,
                int flags) {
            checkOaep(padding, flags);
            assertEquals(7, input.getByte(0));
            output.write(0, plain, 0, plain.length);
            count.setValue(decryptSize);
            return 0;
        }

        /** Counts deletion attempts and clears the key only on simulated success. */
        @Override
        public int NCryptDeleteKey(Pointer key, int flags) {
            assertEquals(KEY, key);
            deleted++;
            if (deleteStatus == 0) exists = false;
            return deleteStatus;
        }

        /** Records released handles in order for resource cleanup assertions. */
        @Override
        public int NCryptFreeObject(Pointer handle) {
            freed.add(handle);
            return 0;
        }
    }
}
