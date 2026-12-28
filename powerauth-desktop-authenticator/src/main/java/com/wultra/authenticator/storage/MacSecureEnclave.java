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

import com.sun.jna.Library;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.NativeLibrary;
import com.sun.jna.Pointer;
import com.sun.jna.platform.mac.CoreFoundation;
import com.sun.jna.platform.mac.CoreFoundation.*;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.PointerByReference;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Optional;

/**
 * A device-only, non-exportable Secure Enclave P-256 key wraps each profile's vault key.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class MacSecureEnclave implements HardwareWrapping {
    private static final String FRAMEWORKS = "/System/Library/Frameworks/";
    private static final String SECURITY_PATH = FRAMEWORKS + "Security.framework/Security";
    private static final String CF_PATH = FRAMEWORKS + "CoreFoundation.framework/CoreFoundation";
    private static final NativeLibrary SECURITY = NativeLibrary.getInstance(SECURITY_PATH);
    private static final NativeLibrary CF = NativeLibrary.getInstance(CF_PATH);
    private static final Data DATA = Native.load(CF_PATH, Data.class);
    private static final String ECIES =
            "kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM";
    private static final long PRIVATE_KEY_USAGE = 1L << 30;
    private static final long DECRYPT = 3; // kSecKeyOperationTypeDecrypt
    private static final int ITEM_NOT_FOUND = -25300;
    private static final int MISSING_ENTITLEMENT = -34018;
    private static final int NOT_AVAILABLE = -25291;
    private static final int UNIMPLEMENTED = -4;
    private static final int KEY_BYTES = 32;

    /**
     * Native Security framework bindings for keychain lookup, key generation and ECIES operations.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    interface Security extends Library {
        /** Looks up the tagged private key and returns an owned reference on success. */
        int SecItemCopyMatching(CFDictionaryRef query, PointerByReference result);

        /** Deletes the keychain entries selected by the query. */
        int SecItemDelete(CFDictionaryRef query);

        /** Identifies native key objects when validating a lookup result. */
        CFTypeID SecKeyGetTypeID();

        /** Creates access control for the requested protection class and allowed key operations. */
        CFTypeRef SecAccessControlCreateWithFlags(
                Pointer allocator, CFTypeRef protection, long flags, Pointer error);

        /**
         * Generates a private key according to the supplied attributes and returns an owned
         * reference.
         */
        CFTypeRef SecKeyCreateRandomKey(CFDictionaryRef attributes, Pointer error);

        /** Copies the key metadata used to verify the Secure Enclave token identifier. */
        CFDictionaryRef SecKeyCopyAttributes(CFTypeRef key);

        /** Obtains an owned reference to the public key for encryption. */
        CFTypeRef SecKeyCopyPublicKey(CFTypeRef key);

        /** Reports whether the key supports the requested algorithm and operation. */
        byte SecKeyIsAlgorithmSupported(CFTypeRef key, long operation, CFTypeRef algorithm);

        /**
         * Encrypts the data with the public key and returns an owned ciphertext object on success.
         */
        CFDataRef SecKeyCreateEncryptedData(
                CFTypeRef key, CFTypeRef algorithm, CFDataRef data, Pointer error);

        /**
         * Decrypts the envelope with the private key and returns an owned plaintext object on
         * success.
         */
        CFDataRef SecKeyCreateDecryptedData(
                CFTypeRef key, CFTypeRef algorithm, CFDataRef data, Pointer error);
    }

    /**
     * Core Foundation binding for using a native buffer directly as input.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private interface Data extends Library {
        /**
         * Wraps existing memory. With the null allocator as deallocator, the caller must keep the
         * bytes alive until release.
         */
        CFDataRef CFDataCreateWithBytesNoCopy(
                Pointer allocator, Pointer bytes, CFIndex length, Pointer deallocator);
    }

    private final Security api;
    private final byte[] tag;

    /** Loads the system Security framework for this deployment's wrapping key. */
    MacSecureEnclave(VaultIdentity identity) {
        this(identity, Native.load(SECURITY_PATH, Security.class));
    }

    /** Derives the application tag and uses the supplied Security bindings. */
    MacSecureEnclave(VaultIdentity identity, Security api) {
        this.api = api;
        this.tag = identity.wrappingKeyName().getBytes(StandardCharsets.US_ASCII);
    }

    /**
     * Encrypts the record key with the public half of the profile's verified Secure Enclave key.
     */
    @Override
    public Optional<byte[]> wrap(byte[] key) throws IOException {
        if (key.length != KEY_BYTES) throw new IOException("Invalid vault key size.");
        try (Scope scope = new Scope()) {
            CFTypeRef privateKey = privateKey(scope, true);
            if (privateKey == null) return Optional.empty();
            CFTypeRef publicKey = scope.own(api.SecKeyCopyPublicKey(privateKey));
            // The input CFData borrows this buffer, avoiding another native copy of the vault key.
            try (Memory buffer = new Memory(key.length)) {
                try (Scope input = new Scope()) {
                    buffer.write(0, key, 0, key.length);
                    CFDataRef plaintext =
                            input.own(
                                    DATA.CFDataCreateWithBytesNoCopy(
                                            null,
                                            buffer,
                                            new CFIndex(key.length),
                                            CF.getGlobalVariableAddress("kCFAllocatorNull")
                                                    .getPointer(0)));
                    CFDataRef wrapped =
                            input.own(
                                    api.SecKeyCreateEncryptedData(
                                            publicKey, symbol(ECIES), plaintext, null));
                    return Optional.of(wrapped.getBytePtr().getByteArray(0, wrapped.getLength()));
                } finally {
                    buffer.clear();
                }
            }
        } catch (LinkageError unsupported) {
            return Optional.empty();
        }
    }

    /**
     * Decrypts the envelope with the existing private key and requires exactly 32 bytes of
     * plaintext.
     */
    @Override
    public byte[] unwrap(byte[] blob) throws IOException {
        if (blob.length == 0 || blob.length > 4096)
            throw new IOException("Invalid Secure Enclave envelope.");
        try (Scope scope = new Scope()) {
            CFTypeRef privateKey = privateKey(scope, false);
            CFDataRef key =
                    scope.own(
                            api.SecKeyCreateDecryptedData(
                                    privateKey, symbol(ECIES), scope.data(blob), null));
            if (key.getLength() != KEY_BYTES)
                throw new IOException("Invalid Secure Enclave key size.");
            return key.getBytePtr().getByteArray(0, KEY_BYTES);
        } catch (LinkageError unavailable) {
            throw new IOException("Secure Enclave access is unavailable.", unavailable);
        }
    }

    /** Deletes only the tagged Secure Enclave key and tolerates an already missing item. */
    @Override
    public void destroy() throws IOException {
        try (Scope scope = new Scope()) {
            int status = api.SecItemDelete(query(scope));
            if (status != 0 && status != ITEM_NOT_FOUND) throw failure(status);
        } catch (LinkageError unavailable) {
            throw new IOException("Secure Enclave access is unavailable.", unavailable);
        }
    }

    /** Selects this profile's private Secure Enclave key in the data protection keychain. */
    private CFMutableDictionaryRef query(Scope scope) throws IOException {
        CFMutableDictionaryRef query = scope.dictionary();
        query.setValue(symbol("kSecClass"), symbol("kSecClassKey"));
        query.setValue(symbol("kSecAttrKeyClass"), symbol("kSecAttrKeyClassPrivate"));
        query.setValue(symbol("kSecAttrKeyType"), symbol("kSecAttrKeyTypeECSECPrimeRandom"));
        query.setValue(symbol("kSecAttrTokenID"), symbol("kSecAttrTokenIDSecureEnclave"));
        query.setValue(symbol("kSecUseDataProtectionKeychain"), yes());
        query.setValue(symbol("kSecAttrApplicationTag"), scope.data(tag));
        return query;
    }

    /**
     * Verifies the returned key's hardware token and ECIES support. Only provisioning may create a
     * missing key.
     */
    private CFTypeRef privateKey(Scope scope, boolean provision) throws IOException {
        // TODO(review): Verify that a signed upgrade can reopen keys created by the previous
        // release.
        CFMutableDictionaryRef query = query(scope);
        query.setValue(symbol("kSecReturnRef"), yes());
        PointerByReference result = new PointerByReference();
        int status = api.SecItemCopyMatching(query, result);
        CFTypeRef key;
        if (status == 0 && result.getValue() != null) {
            key = scope.own(new CFTypeRef(result.getValue()));
        } else if (provision && status == ITEM_NOT_FOUND) {
            key = generate(scope);
            if (key == null) return null;
        } else if (provision
                && (status == MISSING_ENTITLEMENT
                        || status == NOT_AVAILABLE
                        || status == UNIMPLEMENTED)) {
            return null;
        } else {
            throw failure(status);
        }
        // Check the returned key itself. A matching application tag is insufficient proof of
        // hardware backing.
        if (!key.isTypeID(api.SecKeyGetTypeID()))
            throw new IOException("Expected a Secure Enclave key reference.");
        CFDictionaryRef attributes = scope.own(api.SecKeyCopyAttributes(key));
        Pointer token = attributes.getValue(symbol("kSecAttrTokenID"));
        if (token == null
                || !CoreFoundation.INSTANCE.CFEqual(
                        new CFTypeRef(token), symbol("kSecAttrTokenIDSecureEnclave"))) {
            throw new IOException("The profile key is not backed by Secure Enclave.");
        }
        if (api.SecKeyIsAlgorithmSupported(key, DECRYPT, symbol(ECIES)) == 0) {
            if (provision) return null;
            throw new IOException("Secure Enclave cannot decrypt this envelope.");
        }
        return key;
    }

    /**
     * Requests a persistent, device-only P-256 private key accessible while the device is unlocked.
     */
    private CFTypeRef generate(Scope scope) throws IOException {
        CFTypeRef access =
                scope.own(
                        api.SecAccessControlCreateWithFlags(
                                null,
                                symbol("kSecAttrAccessibleWhenUnlockedThisDeviceOnly"),
                                PRIVATE_KEY_USAGE,
                                null));
        CFMutableDictionaryRef privateAttributes = scope.dictionary();
        privateAttributes.setValue(symbol("kSecAttrIsPermanent"), yes());
        privateAttributes.setValue(symbol("kSecAttrApplicationTag"), scope.data(tag));
        privateAttributes.setValue(symbol("kSecAttrAccessControl"), access);

        CFMutableDictionaryRef parameters = scope.dictionary();
        parameters.setValue(symbol("kSecAttrKeyType"), symbol("kSecAttrKeyTypeECSECPrimeRandom"));
        parameters.setValue(
                symbol("kSecAttrKeySizeInBits"),
                scope.own(
                        CoreFoundation.INSTANCE.CFNumberCreate(
                                null,
                                CFNumberType.kCFNumberIntType.typeIndex(),
                                new IntByReference(256))));
        parameters.setValue(symbol("kSecAttrTokenID"), symbol("kSecAttrTokenIDSecureEnclave"));
        parameters.setValue(symbol("kSecUseDataProtectionKeychain"), yes());
        parameters.setValue(symbol("kSecPrivateKeyAttrs"), privateAttributes);
        CFTypeRef key = api.SecKeyCreateRandomKey(parameters, null);
        return key == null ? null : scope.own(key);
    }

    /** Reports a native failure by OSStatus without including any key attributes. */
    private static IOException failure(int status) {
        return new IOException("Secure Enclave key access failed (OSStatus " + status + ").");
    }

    /** Borrows a named Security framework constant for the lifetime of the library. */
    private static CFTypeRef symbol(String name) {
        return new CFTypeRef(SECURITY.getGlobalVariableAddress(name).getPointer(0));
    }

    /** Borrows the shared Core Foundation true value for dictionary attributes. */
    private static CFTypeRef yes() {
        return new CFTypeRef(CF.getGlobalVariableAddress("kCFBooleanTrue").getPointer(0));
    }

    /**
     * Balances Create/Copy ownership, including on early returns. Global symbols are borrowed.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class Scope implements AutoCloseable {
        private final ArrayDeque<CFTypeRef> owned = new ArrayDeque<>();

        /** Registers a newly created or copied reference for release, failing on a null result. */
        <T extends CFTypeRef> T own(T ref) throws IOException {
            if (ref == null) throw new IOException("The Secure Enclave operation failed.");
            owned.push(ref);
            return ref;
        }

        /** Creates a scoped mutable dictionary that retains its keys and values. */
        CFMutableDictionaryRef dictionary() throws IOException {
            return own(
                    CoreFoundation.INSTANCE.CFDictionaryCreateMutable(
                            null,
                            new CFIndex(0),
                            CF.getGlobalVariableAddress("kCFTypeDictionaryKeyCallBacks"),
                            CF.getGlobalVariableAddress("kCFTypeDictionaryValueCallBacks")));
        }

        /** Copies a tag or envelope into a scoped native data object. */
        CFDataRef data(byte[] bytes) throws IOException {
            try (Memory buffer = new Memory(bytes.length)) {
                buffer.write(0, bytes, 0, bytes.length);
                return own(
                        CoreFoundation.INSTANCE.CFDataCreate(
                                null, buffer, new CFIndex(bytes.length)));
            }
        }

        /** Releases owned Core Foundation references in reverse acquisition order. */
        @Override
        public void close() {
            while (!owned.isEmpty()) owned.pop().release();
        }
    }
}
