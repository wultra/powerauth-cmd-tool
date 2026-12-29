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

import com.wultra.authenticator.core.KeyProtection;
import com.wultra.authenticator.storage.Vault;

import java.nio.file.Files;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * Opt-in test of native storage in the launching user's session. No server or deployment profile.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class CheckStorage {
    /**
     * Exercises native key storage with disposable activation data and removes the test record on
     * completion.
     */
    public static void main(String[] args) throws Exception {
        if (args.length != 1 || !"--native".equals(args[0])) {
            System.out.println(
                    "Pass --native to create, reopen and remove a temporary key in the OS key store.");
            return;
        }
        var random = new SecureRandom();
        var profile = HexFormat.of().formatHex(random.generateSeed(32));
        var sample = random.generateSeed(64);
        var root = Files.createTempDirectory("authenticator-check-");
        var directory = root.resolve(profile);
        System.out.println("Temporary test profile " + directory);
        KeyProtection mode;
        try (var vault = Vault.open(root, profile, null)) {
            vault.write(sample);
            mode = vault.protection();
        }
        try (var vault = Vault.open(root, profile, null)) {
            try {
                if (!Arrays.equals(sample, vault.read().orElseThrow())
                        || vault.protection() != mode) {
                    throw new IllegalStateException("The saved test record failed verification.");
                }
            } finally {
                vault.clear();
            }
        }
        Files.delete(directory.resolve("activation.lock"));
        Files.delete(directory);
        Files.delete(root);
        System.out.println("Verified write, reopen and cleanup with " + mode);
    }
}
