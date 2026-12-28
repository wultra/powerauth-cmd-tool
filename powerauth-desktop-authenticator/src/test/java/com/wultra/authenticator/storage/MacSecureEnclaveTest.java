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

import com.sun.jna.Native;
import com.sun.jna.NativeLibrary;
import com.sun.jna.platform.mac.CoreFoundation;
import com.sun.jna.platform.mac.CoreFoundation.*;
import com.sun.jna.ptr.PointerByReference;
import com.wultra.authenticator.storage.MacSecureEnclave.Security;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.io.IOException;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;

/**
 * All Keychain calls are intercepted. The only native test key is temporary and software-only.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
@EnabledOnOs(OS.MAC)
final class MacSecureEnclaveTest {
    private static final String PROFILE = "a".repeat(64);
    private static final VaultIdentity IDENTITY =
            new VaultIdentity("com.wultra.authenticator", PROFILE);
    private static final String PATH = "/System/Library/Frameworks/Security.framework/Security";
    private static final NativeLibrary LIBRARY = NativeLibrary.getInstance(PATH);
    private static final Security API = Native.load(PATH, Security.class);

    /** Allows fallback for a missing entitlement only when provisioning a new record. */
    @Test
    void missingEntitlementPermitsFallbackOnlyForProvisioning() throws Exception {
        var provider =
                provider(
                        (proxy, method, args) -> {
                            assertEquals("SecItemCopyMatching", method.getName());
                            return -34018;
                        });
        assertTrue(provider.wrap(new byte[32]).isEmpty());
        assertThrows(IOException.class, () -> provider.unwrap(new byte[113]));
    }

    /**
     * Verifies that lookup and deletion target the tagged private key without requesting key
     * generation.
     */
    @Test
    void lookupAndDeletionAreProfileScopedAndNeverGenerateKeys() throws Exception {
        var provider =
                provider(
                        (proxy, method, args) -> {
                            var query = (CFDictionaryRef) args[0];
                            assertTrue(
                                    method.getName().equals("SecItemCopyMatching")
                                            || method.getName().equals("SecItemDelete"));
                            assertEquals(
                                    method.getName().equals("SecItemCopyMatching"),
                                    query.getValue(symbol("kSecReturnRef")) != null);
                            assertEquals(
                                    symbol("kSecAttrTokenIDSecureEnclave").getPointer(),
                                    query.getValue(symbol("kSecAttrTokenID")));
                            assertEquals(
                                    symbol("kSecAttrKeyClassPrivate").getPointer(),
                                    query.getValue(symbol("kSecAttrKeyClass")));
                            assertNotNull(query.getValue(symbol("kSecUseDataProtectionKeychain")));
                            var tag =
                                    new CFDataRef(query.getValue(symbol("kSecAttrApplicationTag")));
                            assertEquals(
                                    "com.wultra.authenticator.vault.v1." + PROFILE,
                                    new String(
                                            tag.getBytePtr().getByteArray(0, tag.getLength()),
                                            StandardCharsets.US_ASCII));
                            return -25300;
                        });
        assertThrows(IOException.class, () -> provider.unwrap(new byte[113]));
        provider.destroy();
    }

    /**
     * Checks native function availability and rejects a software key returned for a hardware
     * request.
     */
    @Test
    void requestingHardwareNeverAcceptsASoftwareKey() throws Exception {
        for (var method : Security.class.getDeclaredMethods())
            assertNotNull(LIBRARY.getFunction(method.getName()));
        try (var fixture = new Fixture(false)) {
            var error = assertThrows(IOException.class, () -> fixture.provider.wrap(new byte[32]));
            assertTrue(error.getMessage().contains("not backed by Secure Enclave"));
            assertThrows(IOException.class, () -> fixture.provider.unwrap(new byte[113]));
        }
    }

    /** Runs native ECIES with simulated token metadata and rejects a modified envelope. */
    @Test
    void nativeEciesRoundTripWithSimulatedHardwareMetadata() throws Exception {
        try (var fixture = new Fixture(true)) {
            byte[] vaultKey = new byte[32];
            vaultKey[0] = 45;
            byte[] blob = fixture.provider.wrap(vaultKey).orElseThrow();
            assertArrayEquals(vaultKey, fixture.provider.unwrap(blob));
            blob[blob.length - 1] ^= 1;
            assertThrows(IOException.class, () -> fixture.provider.unwrap(blob));
        }
    }

    /**
     * Exercises native key operations with a temporary software key and controlled keychain
     * responses.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class Fixture implements AutoCloseable {
        private CFTypeRef key;
        private final MacSecureEnclave provider;

        /**
         * Intercepts keychain access, verifies generation attributes and optionally simulates a
         * hardware token.
         */
        Fixture(boolean simulateToken) {
            provider =
                    provider(
                            (proxy, method, args) ->
                                    switch (method.getName()) {
                                        case "SecItemCopyMatching" -> {
                                            if (key == null) yield -25300;
                                            key.retain();
                                            ((PointerByReference) args[1])
                                                    .setValue(key.getPointer());
                                            yield 0;
                                        }
                                        case "SecAccessControlCreateWithFlags" ->
                                                method.invoke(API, args);
                                        case "SecKeyCreateRandomKey" -> {
                                            assertNull(key, "A second key must not be generated");
                                            var parameters = (CFDictionaryRef) args[0];
                                            assertEquals(
                                                    symbol("kSecAttrTokenIDSecureEnclave")
                                                            .getPointer(),
                                                    parameters.getValue(symbol("kSecAttrTokenID")));
                                            var privateAttrs =
                                                    new CFDictionaryRef(
                                                            parameters.getValue(
                                                                    symbol("kSecPrivateKeyAttrs")));
                                            assertNotNull(
                                                    privateAttrs.getValue(
                                                            symbol("kSecAttrIsPermanent")));
                                            assertNotNull(
                                                    privateAttrs.getValue(
                                                            symbol("kSecAttrAccessControl")));
                                            assertNotNull(
                                                    privateAttrs.getValue(
                                                            symbol("kSecAttrApplicationTag")));
                                            key = temporarySoftwareKey(parameters);
                                            key.retain();
                                            yield key;
                                        }
                                        case "SecKeyCopyAttributes" -> {
                                            if (!simulateToken) yield method.invoke(API, args);
                                            var fake =
                                                    CoreFoundation.INSTANCE
                                                            .CFDictionaryCreateMutable(
                                                                    null,
                                                                    new CFIndex(0),
                                                                    null,
                                                                    null);
                                            fake.setValue(
                                                    symbol("kSecAttrTokenID"),
                                                    symbol("kSecAttrTokenIDSecureEnclave"));
                                            yield fake;
                                        }
                                        case "SecKeyGetTypeID",
                                                "SecKeyCopyPublicKey",
                                                "SecKeyIsAlgorithmSupported",
                                                "SecKeyCreateEncryptedData",
                                                "SecKeyCreateDecryptedData" ->
                                                method.invoke(API, args);
                                        default -> throw new AssertionError(method.getName());
                                    });
        }

        /** Releases the temporary key retained for repeated lookups. */
        @Override
        public void close() {
            if (key != null) key.release();
        }
    }

    /** Creates an ephemeral software key from only the requested curve type and bit count. */
    private static CFTypeRef temporarySoftwareKey(CFDictionaryRef parameters) {
        // Copy only the curve type and bit count. Never forward a token, persistent flag or
        // application tag.
        var software =
                CoreFoundation.INSTANCE.CFDictionaryCreateMutable(null, new CFIndex(0), null, null);
        try {
            for (String name : new String[] {"kSecAttrKeyType", "kSecAttrKeySizeInBits"}) {
                software.setValue(symbol(name), new CFTypeRef(parameters.getValue(symbol(name))));
            }
            CFTypeRef key = API.SecKeyCreateRandomKey(software, null);
            assertNotNull(key);
            return key;
        } finally {
            software.release();
        }
    }

    /** Installs the supplied invocation handler in place of the Security framework bindings. */
    private static MacSecureEnclave provider(InvocationHandler handler) {
        return new MacSecureEnclave(
                IDENTITY,
                (Security)
                        Proxy.newProxyInstance(
                                Security.class.getClassLoader(),
                                new Class<?>[] {Security.class},
                                handler));
    }

    /** Resolves a borrowed framework constant for inspecting native query dictionaries. */
    private static CFTypeRef symbol(String name) {
        return new CFTypeRef(LIBRARY.getGlobalVariableAddress(name).getPointer(0));
    }
}
