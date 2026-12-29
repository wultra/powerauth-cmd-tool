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

import java.io.IOException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.Optional;

/**
 * Store only in the user's desktop Secret Service, using the default persistent collection.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class LinuxSecretService implements Vault.Keys {
    private final VaultIdentity identity;
    private final String label;
    private final LinuxCommand commands;

    /** Selects the desktop keyring entry for this deployment and product. */
    LinuxSecretService(VaultIdentity identity, String displayName) {
        this(identity, displayName, new LinuxCommand());
    }

    /**
     * Builds a user-visible label and delegates keyring operations to the supplied command runner.
     */
    LinuxSecretService(VaultIdentity identity, String displayName, LinuxCommand commands) {
        this.identity = identity;
        this.label = displayName + " (" + identity.profileId().substring(0, 8) + ")";
        this.commands = commands;
    }

    /** Decodes a 32-byte record key and treats malformed or inaccessible entries as errors. */
    @Override
    public Optional<byte[]> load() throws IOException {
        try (var result = call("lookup", null)) {
            if (missing(result)) return Optional.empty();
            if (result.output().length != 44) throw unavailable();
            byte[] key = Base64.getDecoder().decode(result.output());
            if (key.length == 32) return Optional.of(key);
            Arrays.fill(key, (byte) 0);
            throw unavailable();
        } catch (IllegalArgumentException malformed) {
            throw unavailable();
        }
    }

    /** Checks for an existing entry before piping a new Base64 key to Secret Service. */
    @Override
    public void add(byte[] key) throws IOException {
        if (key.length != 32) throw new IOException("Invalid activation key size.");
        try (var old = call("lookup", null)) {
            if (!missing(old))
                throw new IOException("A Secret Service key already exists for this profile.");
        }
        byte[] encoded = Base64.getEncoder().encode(key);
        try (var result = call("store", encoded)) {
            if (result.status() != 0) throw unavailable();
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
    }

    /** Looks up the entry first so the keyring can unlock it before deletion. */
    @Override
    public void remove() throws IOException {
        // Lookup can unlock an item. The clear command alone skips locked items.
        try (var old = call("lookup", null)) {
            if (missing(old)) return;
        }
        try (var result = call("clear", null)) {
            if (result.status() != 0) throw unavailable();
        }
    }

    /** Treats exit status one as a missing entry only when both output streams are empty. */
    private static boolean missing(LinuxCommand.Result lookup) throws IOException {
        // libsecret reports a miss with status 1 and no diagnostic. Service errors also
        // use status 1 but include a diagnostic, which must never reach application logs.
        if (lookup.status() == 0) return false;
        if (lookup.status() == 1 && !lookup.diagnostic() && lookup.output().length == 0)
            return true;
        throw unavailable();
    }

    /**
     * Scopes each request by application and profile, passing secrets only through standard input.
     */
    private LinuxCommand.Result call(String operation, byte[] input) throws IOException {
        try {
            if (operation.equals("store")) {
                return commands.run(
                        Path.of("/"),
                        input,
                        "secret-tool",
                        operation,
                        "--label=" + label,
                        "application",
                        identity.service(),
                        "profile",
                        identity.profileId());
            }
            return commands.run(
                    Path.of("/"),
                    null,
                    "secret-tool",
                    operation,
                    "application",
                    identity.service(),
                    "profile",
                    identity.profileId());
        } catch (IOException failure) {
            throw new IOException(
                    "Check /usr/bin/secret-tool and unlock the desktop Secret Service.", failure);
        }
    }

    /** Reports a keyring failure without disclosing utility output. */
    private static IOException unavailable() {
        return new IOException(
                "The desktop Secret Service could not access a valid activation key.");
    }
}
