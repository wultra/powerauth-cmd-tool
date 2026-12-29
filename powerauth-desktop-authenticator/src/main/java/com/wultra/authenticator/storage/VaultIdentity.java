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

import com.wultra.authenticator.core.Distribution;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;

/**
 * Stable names for one deployment in one distribution. Branding and user preferences never enter a
 * lookup. Keep the original Wultra names so an upgrade can reopen existing records.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
record VaultIdentity(String namespace, String profileId) {
    /**
     * Validates the distribution namespace and normalizes the hexadecimal deployment fingerprint to
     * lowercase.
     */
    VaultIdentity {
        if (namespace == null
                || namespace.length() > 64
                || !namespace.matches("[a-z0-9-]+(?:\\.[a-z0-9-]+)+")) {
            throw new IllegalArgumentException("Invalid storage namespace.");
        }
        if (profileId == null || !profileId.matches("[0-9a-fA-F]{64}")) {
            throw new IllegalArgumentException("Invalid activation profile ID.");
        }
        profileId = profileId.toLowerCase(Locale.ROOT);
    }

    /** Identifies the original namespace whose existing storage names must remain stable. */
    private boolean original() {
        return Distribution.DEFAULT_PACKAGE_ID.equals(namespace);
    }

    /** Returns the per-distribution directory name used on macOS and Windows. */
    String directoryName() {
        return original() ? "Wultra Authenticator" : namespace;
    }

    /** Returns the distribution's directory name beneath the Linux data home. */
    String linuxDirectoryName() {
        return original() ? "wultra-authenticator" : namespace;
    }

    /** Identifies the application service for keychain and Secret Service entries. */
    String service() {
        return namespace + ".activation";
    }

    /** Derives a versioned hardware key name from the namespace and deployment fingerprint. */
    String wrappingKeyName() {
        return namespace + ".vault.v1." + profileId;
    }

    /** Preserves the original Windows provider name for previously created keys. */
    String windowsKeyName() {
        return original() ? "Wultra.Authenticator.v1." + profileId : wrappingKeyName();
    }

    /** Encodes the distribution and deployment identity authenticated with each record. */
    byte[] binding() {
        return (directoryName() + "/" + profileId).getBytes(StandardCharsets.US_ASCII);
    }

    /** Linux's sealed payload reserves exactly 32 bytes for the storage identity. */
    byte[] linuxTpmBinding() {
        if (original()) return HexFormat.of().parseHex(profileId);
        try {
            return MessageDigest.getInstance("SHA-256").digest(binding());
        } catch (NoSuchAlgorithmException missing) {
            throw new IllegalStateException(missing);
        }
    }
}
