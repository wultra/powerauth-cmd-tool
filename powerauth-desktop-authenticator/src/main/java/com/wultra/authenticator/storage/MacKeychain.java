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
import com.sun.jna.platform.mac.CoreFoundation;
import com.sun.jna.platform.mac.CoreFoundation.*;
import com.sun.jna.ptr.PointerByReference;

import java.io.IOException;
import java.util.Optional;

/**
 * A non-synchronizing generic password in the user's macOS login Keychain.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class MacKeychain implements Vault.Keys {
    private static final int ITEM_NOT_FOUND = -25300;
    private static final String FRAMEWORKS = "/System/Library/Frameworks/";
    private static final String SECURITY_PATH = FRAMEWORKS + "Security.framework/Security";
    private static final NativeLibrary SECURITY = NativeLibrary.getInstance(SECURITY_PATH);
    private static final NativeLibrary CF =
            NativeLibrary.getInstance(FRAMEWORKS + "CoreFoundation.framework/CoreFoundation");
    private static final SecItem API = Native.load(SECURITY_PATH, SecItem.class);

    /**
     * Security framework calls for generic password items. Each returns an OSStatus code.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private interface SecItem extends Library {
        /**
         * Looks up the item and passes ownership of the requested data to the caller on success.
         */
        int SecItemCopyMatching(CFDictionaryRef query, PointerByReference result);

        /** Inserts a new item with the supplied attributes and optional result pointer. */
        int SecItemAdd(CFDictionaryRef attributes, PointerByReference result);

        /** Removes the items matching the service and account in the query. */
        int SecItemDelete(CFDictionaryRef query);
    }

    private final VaultIdentity identity;
    private final String label;

    /** Scopes lookups to the product and profile and assigns a recognizable Keychain label. */
    MacKeychain(VaultIdentity identity, String displayName) {
        this.identity = identity;
        this.label = displayName + " (" + identity.profileId().substring(0, 8) + ")";
    }

    /** Returns a copy of the 32-byte key after checking the type and size of the Keychain value. */
    @Override
    public Optional<byte[]> load() throws IOException {
        try (Query q = new Query(identity)) {
            q.values.setValue(
                    symbol("kSecReturnData"),
                    new CFTypeRef(CF.getGlobalVariableAddress("kCFBooleanTrue").getPointer(0)));
            PointerByReference out = new PointerByReference();
            int status = API.SecItemCopyMatching(q.values, out);
            if (status == ITEM_NOT_FOUND) return Optional.empty();
            check(status);
            if (out.getValue() == null) throw new IOException("Keychain did not return a key.");
            CFTypeRef value = new CFTypeRef(out.getValue());
            try {
                if (!value.isTypeID(CoreFoundation.DATA_TYPE_ID)) {
                    throw new IOException("Invalid Keychain entry.");
                }
                CFDataRef data = new CFDataRef(value.getPointer());
                if (data.getLength() != 32) throw new IOException("Invalid Keychain key size.");
                return Optional.of(data.getBytePtr().getByteArray(0, data.getLength()));
            } finally {
                value.release();
            }
        }
    }

    /** Adds a generic password item and wipes the native transfer buffer after use. */
    @Override
    public void add(byte[] key) throws IOException {
        try (Query q = new Query(identity);
                Memory buffer = new Memory(key.length)) {
            q.text("kSecAttrLabel", label);
            try {
                buffer.write(0, key, 0, key.length);
                CFDataRef data =
                        CoreFoundation.INSTANCE.CFDataCreate(null, buffer, new CFIndex(key.length));
                if (data == null) throw new IOException("Unable to allocate Keychain data.");
                try {
                    q.values.setValue(symbol("kSecValueData"), data);
                } finally {
                    data.release(); // The dictionary retains its own reference.
                }
                check(API.SecItemAdd(q.values, null));
            } finally {
                buffer.clear();
            }
        }
    }

    /** Removes the profile's item, treating an already absent item as success. */
    @Override
    public void remove() throws IOException {
        try (Query q = new Query(identity)) {
            int status = API.SecItemDelete(q.values);
            if (status != ITEM_NOT_FOUND) check(status);
        }
    }

    /** Converts a nonzero OSStatus to a storage error without exposing item attributes. */
    private static void check(int status) throws IOException {
        if (status != 0) throw new IOException("Keychain access failed (OSStatus " + status + ").");
    }

    /** Borrows a global Security framework constant for use in a query. */
    private static CFTypeRef symbol(String name) {
        return new CFTypeRef(SECURITY.getGlobalVariableAddress(name).getPointer(0));
    }

    /**
     * The CFType callbacks retain values until the dictionary is released.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class Query implements AutoCloseable {
        private final CFMutableDictionaryRef values =
                CoreFoundation.INSTANCE.CFDictionaryCreateMutable(
                        null,
                        new CFIndex(0),
                        CF.getGlobalVariableAddress("kCFTypeDictionaryKeyCallBacks"),
                        CF.getGlobalVariableAddress("kCFTypeDictionaryValueCallBacks"));

        /** Selects the generic password identified by service name and deployment fingerprint. */
        Query(VaultIdentity identity) {
            values.setValue(symbol("kSecClass"), symbol("kSecClassGenericPassword"));
            text("kSecAttrService", identity.service());
            text("kSecAttrAccount", identity.profileId());
        }

        /** Adds a string attribute and leaves the dictionary holding the retained reference. */
        void text(String attribute, String text) {
            CFStringRef value = CFStringRef.createCFString(text);
            try {
                values.setValue(symbol(attribute), value);
            } finally {
                value.release();
            }
        }

        /** Releases the dictionary and its retained values. */
        @Override
        public void close() {
            values.release();
        }
    }
}
