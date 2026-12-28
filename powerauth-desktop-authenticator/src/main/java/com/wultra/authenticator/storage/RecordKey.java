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

import com.wultra.authenticator.core.Failure;
import com.wultra.authenticator.core.KeyProtection;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Session copy of the AES key and its authenticated record header. Header = version, 4-byte length,
 * wrapped key. A zero length selects the OS credential. Replacing the record atomically commits the
 * wrapped key and the ciphertext together.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class RecordKey implements AutoCloseable {
    private static final byte VERSION = 2;
    private static final int PREFIX = 1 + Integer.BYTES;
    private static final byte[] OS_HEADER = ByteBuffer.allocate(PREFIX).put(VERSION).array();
    private static final int SIZE = 32;
    private static final int MAX_WRAPPED = 64 * 1024;
    private static final SecureRandom RANDOM = new SecureRandom();

    final byte[] header;
    private final byte[] secret;

    /** Takes ownership of the session key and wipes the supplied buffer if its size is invalid. */
    private RecordKey(byte[] header, byte[] secret) throws IOException {
        if (secret == null || secret.length != SIZE) {
            wipe(secret);
            throw new IOException("Missing or invalid device key.");
        }
        this.header = header;
        this.secret = secret;
    }

    /** Identifies the provider from the presence or absence of a wrapped key in the header. */
    KeyProtection protection() {
        return header.length == PREFIX ? KeyProtection.OPERATING_SYSTEM : KeyProtection.HARDWARE;
    }

    /**
     * Checks version and length bounds before copying the header, reserving at least {@code
     * minimumPayload} trailing bytes.
     */
    static byte[] header(byte[] record, int minimumPayload) throws IOException {
        if (record.length < PREFIX + minimumPayload || record[0] != VERSION) {
            throw new IOException("Damaged or unsupported activation file.");
        }
        int size = ByteBuffer.wrap(record).getInt(1);
        if (size < 0 || size > MAX_WRAPPED || size > record.length - PREFIX - minimumPayload) {
            throw new IOException("Invalid wrapped key size.");
        }
        return Arrays.copyOf(record, PREFIX + size);
    }

    /**
     * Opens only the provider indicated by the existing record. An inaccessible key must never
     * trigger provisioning.
     */
    static RecordKey open(byte[] header, Vault.Keys os, HardwareWrapping hardware)
            throws IOException {
        if (header.length == PREFIX)
            return new RecordKey(
                    header, os.load().orElseThrow(() -> new IOException("Missing device key.")));
        try {
            if (hardware == null) throw new IOException("Missing hardware provider.");
            byte[] wrapped = Arrays.copyOfRange(header, PREFIX, header.length);
            return new RecordKey(header, hardware.unwrap(wrapped));
        } catch (IOException | RuntimeException | LinkageError unavailable) {
            // A committed hardware record must never enter the provisioning or fallback paths.
            throw new Failure("error.storage.hardware");
        }
    }

    /**
     * For a new record, tries verified hardware wrapping first, then loads or creates a separate OS
     * credential.
     */
    static RecordKey provision(Vault.Keys os, HardwareWrapping hardware) throws IOException {
        RecordKey device = tryHardware(hardware);
        if (device != null) return device;
        if (Thread.currentThread().isInterrupted())
            throw new IOException("Device storage setup interrupted.");

        // An earlier attempt may already have provisioned the OS credential.
        var existing = os.load();
        if (existing.isPresent()) return new RecordKey(OS_HEADER, existing.get());
        byte[] fresh = randomKey();
        try {
            os.add(fresh);
            byte[] check = os.load().orElse(null);
            try {
                if (!MessageDigest.isEqual(fresh, check))
                    throw new IOException("Device storage verification failed.");
            } finally {
                wipe(check);
            }
            return new RecordKey(OS_HEADER, fresh);
        } catch (IOException | RuntimeException | LinkageError failed) {
            wipe(fresh);
            throw failed;
        }
    }

    /**
     * Test both directions before accepting a new hardware key. Never reuse a failed candidate for
     * fallback.
     */
    private static RecordKey tryHardware(HardwareWrapping hardware) {
        if (hardware == null) return null;
        byte[] candidate = randomKey();
        byte[] check = null;
        try {
            byte[] wrapped = hardware.wrap(candidate).orElse(null);
            if (wrapped == null
                    || wrapped.length == 0
                    || wrapped.length > MAX_WRAPPED
                    || MessageDigest.isEqual(wrapped, candidate)) return null;
            check = hardware.unwrap(wrapped);
            if (check == candidate || !MessageDigest.isEqual(candidate, check)) return null;
            byte[] header =
                    ByteBuffer.allocate(PREFIX + wrapped.length)
                            .put(VERSION)
                            .putInt(wrapped.length)
                            .put(wrapped)
                            .array();
            return new RecordKey(header, candidate.clone());
        } catch (IOException | RuntimeException | LinkageError unavailable) {
            return null;
        } finally {
            wipe(check);
            wipe(candidate);
        }
    }

    /** Generates an independent 256-bit AES key for a new record. */
    private static byte[] randomKey() {
        byte[] key = new byte[SIZE];
        RANDOM.nextBytes(key);
        return key;
    }

    /**
     * Initializes AES-GCM for one record, authenticating the header and profile binding as
     * additional data.
     */
    Cipher cipher(int mode, GCMParameterSpec parameters, byte[] binding)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, new SecretKeySpec(secret, "AES"), parameters);
        cipher.updateAAD(header);
        cipher.updateAAD(binding);
        return cipher;
    }

    /** Overwrites a temporary key buffer when present. */
    private static void wipe(byte[] bytes) {
        if (bytes != null) Arrays.fill(bytes, (byte) 0);
    }

    /** Erases the session's copy of the record key. */
    @Override
    public void close() {
        wipe(secret);
    }
}
