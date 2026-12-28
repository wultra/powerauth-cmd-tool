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
import static com.sun.jna.platform.win32.WinError.NTE_NOT_FOUND;

import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Platform;
import com.sun.jna.Pointer;
import com.sun.jna.Structure;
import com.sun.jna.WString;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.PointerByReference;
import com.sun.jna.win32.StdCallLibrary;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Current-user TPM key. Only the RSA-OAEP ciphertext is stored in the activation directory.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class WindowsTpm implements HardwareWrapping {
    private static final WString PROVIDER = new WString("Microsoft Platform Crypto Provider");
    private static final int RSA_BITS = 2048;
    private static final int BLOB_BYTES = RSA_BITS / 8;
    private static final int KEY_BYTES = 32;
    private static final int NCRYPT_SILENT_FLAG = 0x40;
    private static final int NCRYPT_PAD_OAEP_FLAG = 0x04;
    private static final int NCRYPT_IMPL_HARDWARE_FLAG = 0x01;
    private static final int NCRYPT_IMPL_SOFTWARE_FLAG = 0x02;
    private static final int NCRYPT_TPM12_PROVIDER = 0x00010000;
    private static final int NCRYPT_PCP_ENCRYPTION_KEY = 0x02;
    private final WString name;
    private final Cng api;

    /** Selects the named TPM key for this Windows user and deployment. */
    WindowsTpm(VaultIdentity identity) {
        this(identity, loadProvider());
    }

    /** Resolves the persisted key name and uses the supplied native provider bindings. */
    WindowsTpm(VaultIdentity identity, Cng api) {
        name = new WString(identity.windowsKeyName());
        this.api = api;
    }

    /** Loads the Windows CNG key storage API when available, otherwise returns {@code null}. */
    private static Cng loadProvider() {
        if (!Platform.isWindows()) return null;
        try {
            return Native.load("ncrypt", Cng.class);
        } catch (LinkageError error) {
            return null;
        }
    }

    /** Opens or creates a hardware key and wraps a 32-byte record key with RSA-OAEP. */
    @Override
    public Optional<byte[]> wrap(byte[] key) throws IOException {
        if (key.length != KEY_BYTES) throw new IOException("Invalid activation key size.");
        try (Session session = new Session()) {
            session.open(true);
            return Optional.of(session.crypt(key, true));
        } catch (IOException | LinkageError unavailable) {
            return Optional.empty();
        }
    }

    /** Unwraps a fixed-size envelope using only an existing, policy-checked TPM key. */
    @Override
    public byte[] unwrap(byte[] blob) throws IOException {
        if (blob.length != BLOB_BYTES) throw new IOException("Invalid Windows TPM envelope.");
        try (Session session = new Session()) {
            if (!session.open(false)) throw new IOException("The Windows TPM key is missing.");
            return session.crypt(blob, false);
        } catch (LinkageError error) {
            throw new IOException("Windows TPM storage is unavailable.", error);
        }
    }

    /** Deletes the profile's persisted key if present and relinquishes its consumed handle. */
    @Override
    public void destroy() throws IOException {
        try (Session session = new Session()) {
            if (!session.open(false)) return;
            check(api.NCryptDeleteKey(session.key, NCRYPT_SILENT_FLAG));
            session.key = null; // NCryptDeleteKey frees the handle on success.
        } catch (LinkageError error) {
            throw new IOException("Cannot remove the Windows TPM key.", error);
        }
    }

    /**
     * Owns the provider and key handles for one operation, including cleanup after partial
     * initialization.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private final class Session implements AutoCloseable {
        private Pointer provider;
        private Pointer key;

        /**
         * Requires a hardware provider and a non-exportable encryption-only RSA key. Only
         * provisioning permits creation.
         */
        boolean open(boolean allowCreate) throws IOException {
            if (api == null) throw new IOException("Windows TPM storage is unavailable.");
            var handle = new PointerByReference();
            check(api.NCryptOpenStorageProvider(handle, PROVIDER, 0));
            provider = handle.getValue();
            int type = property(provider, "Impl Type");
            if ((type & NCRYPT_IMPL_HARDWARE_FLAG) == 0
                    || (type & NCRYPT_IMPL_SOFTWARE_FLAG) != 0) {
                throw new IOException("Windows did not provide a hardware key store.");
            }

            int status = api.NCryptOpenKey(provider, handle, name, 0, NCRYPT_SILENT_FLAG);
            if (status == NTE_BAD_KEYSET || status == NTE_NOT_FOUND) {
                if (!allowCreate) return false;
                // Zero flags select the current user and never overwrite a concurrent creation.
                check(
                        api.NCryptCreatePersistedKey(
                                provider, handle, new WString("RSA"), name, 0, 0));
                key = handle.getValue();
                setProperty("Length", RSA_BITS);
                setProperty("PCP_KEY_USAGE_POLICY", NCRYPT_PCP_ENCRYPTION_KEY);
                check(api.NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG));
            } else {
                check(status);
                key = handle.getValue();
            }

            // PCP may report the provider flag alongside usage. Still require encryption-only usage
            // and a successful OAEP-SHA256 round trip for every new activation.
            if (property(key, "Export Policy") != 0
                    || property(key, "Length") != RSA_BITS
                    || !isRsa()
                    || (property(key, "PCP_KEY_USAGE_POLICY") & ~NCRYPT_TPM12_PROVIDER)
                            != NCRYPT_PCP_ENCRYPTION_KEY) {
                throw new IOException("The Windows TPM key has an incompatible policy.");
            }
            return true;
        }

        /** Reads a native property as an exactly four-byte little-endian integer. */
        private int property(Pointer object, String property) throws IOException {
            byte[] value = new byte[Integer.BYTES];
            var size = new IntByReference();
            check(
                    api.NCryptGetProperty(
                            object, new WString(property), value, value.length, size, 0));
            if (size.getValue() != Integer.BYTES)
                throw new IOException("Invalid Windows TPM property.");
            return ByteBuffer.wrap(value).order(ByteOrder.LITTLE_ENDIAN).getInt();
        }

        /** Checks the UTF-16 algorithm group with or without a terminating null character. */
        private boolean isRsa() throws IOException {
            byte[] group = new byte[8]; // UTF-16 "RSA" with optional terminating NUL.
            var size = new IntByReference();
            check(
                    api.NCryptGetProperty(
                            key, new WString("Algorithm Group"), group, group.length, size, 0));
            return (size.getValue() == 6 || size.getValue() == 8)
                    && "RSA\0".equals(new String(group, StandardCharsets.UTF_16LE));
        }

        /** Sets an integer property on a newly created key before finalization. */
        private void setProperty(String property, int value) throws IOException {
            check(
                    api.NCryptSetProperty(
                            key,
                            new WString(property),
                            new IntByReference(value),
                            Integer.BYTES,
                            0));
        }

        /**
         * Applies RSA-OAEP with SHA-256, checks the output length and clears both native buffers.
         */
        byte[] crypt(byte[] input, boolean wrap) throws IOException {
            var count = new IntByReference();
            int flags = NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG;
            try (Memory source = new Memory(input.length);
                    Memory result = new Memory(BLOB_BYTES)) {
                try {
                    source.write(0, input, 0, input.length);
                    check(
                            wrap
                                    ? api.NCryptEncrypt(
                                            key,
                                            source,
                                            input.length,
                                            new Oaep(),
                                            result,
                                            BLOB_BYTES,
                                            count,
                                            flags)
                                    : api.NCryptDecrypt(
                                            key,
                                            source,
                                            input.length,
                                            new Oaep(),
                                            result,
                                            BLOB_BYTES,
                                            count,
                                            flags));
                    if (count.getValue() != (wrap ? BLOB_BYTES : KEY_BYTES)) {
                        throw new IOException("Unexpected Windows TPM result size.");
                    }
                    return result.getByteArray(0, count.getValue());
                } finally {
                    source.clear();
                    result.clear();
                }
            }
        }

        /** Frees any remaining key handle before releasing the storage provider. */
        @Override
        public void close() {
            if (key != null) api.NCryptFreeObject(key);
            if (provider != null) api.NCryptFreeObject(provider);
        }
    }

    /** Converts a nonzero CNG status into a storage error with its hexadecimal code. */
    private static void check(int status) throws IOException {
        if (status != 0)
            throw new IOException("Windows TPM operation failed (0x%08X).".formatted(status));
    }

    /**
     * BCRYPT_OAEP_PADDING_INFO from bcrypt.h.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    @Structure.FieldOrder({"pszAlgId", "pbLabel", "cbLabel"})
    public static final class Oaep extends Structure {
        public WString pszAlgId = new WString("SHA256");
        public Pointer pbLabel;
        public int cbLabel;
    }

    /**
     * Windows CNG bindings for persisted keys. Each operation reports a native security status.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    interface Cng extends StdCallLibrary {
        /** Opens the named storage provider and returns a handle for subsequent key operations. */
        int NCryptOpenStorageProvider(PointerByReference provider, WString name, int flags);

        /** Acquires a handle to an existing named key in this provider. */
        int NCryptOpenKey(
                Pointer provider, PointerByReference key, WString name, int legacySpec, int flags);

        /** Starts creating a named key whose properties can be set before finalization. */
        int NCryptCreatePersistedKey(
                Pointer provider,
                PointerByReference key,
                WString algorithm,
                WString name,
                int legacySpec,
                int flags);

        /** Reads a provider or key property and reports its size in bytes. */
        int NCryptGetProperty(
                Pointer object,
                WString name,
                byte[] value,
                int size,
                IntByReference count,
                int flags);

        /** Writes a numeric property using the supplied native value and byte count. */
        int NCryptSetProperty(
                Pointer object, WString name, IntByReference value, int size, int flags);

        /** Commits the configured properties and completes persisted key creation. */
        int NCryptFinalizeKey(Pointer key, int flags);

        /** Encrypts into the caller's buffer and reports the number of ciphertext bytes written. */
        int NCryptEncrypt(
                Pointer key,
                Pointer input,
                int length,
                Oaep padding,
                Pointer output,
                int capacity,
                IntByReference count,
                int flags);

        /** Decrypts into the caller's buffer and reports the number of plaintext bytes written. */
        int NCryptDecrypt(
                Pointer key,
                Pointer input,
                int length,
                Oaep padding,
                Pointer output,
                int capacity,
                IntByReference count,
                int flags);

        /** Deletes the persisted key and frees its handle on success. */
        int NCryptDeleteKey(Pointer key, int flags);

        /** Releases a provider or key handle without deleting persistent storage. */
        int NCryptFreeObject(Pointer handle);
    }
}
