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

package com.wultra.authenticator.powerauth;

import static org.junit.jupiter.api.Assertions.*;

import static java.nio.charset.StandardCharsets.UTF_8;

import com.wultra.authenticator.core.Distribution;
import com.wultra.authenticator.core.Features;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.security.Security;
import java.util.List;

/**
 * Checks how packaged metadata isolates installations and limits profile selection.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
class DistributionConfigTest {
    /** Parses a synthetic distribution resource from an in-memory stream. */
    static Distribution read(String json) throws IOException {
        return DistributionConfig.read(new ByteArrayInputStream(json.getBytes(UTF_8)));
    }

    /** Verifies that a locked distribution depends on a valid embedded profile. */
    @Test
    void lockedBuildRequiresAValidBundledProfile() throws IOException {
        var build = Config.bundledDistribution();
        if (build.lockedProfile()) {
            Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
            assertEquals(build, Config.load(null).distribution());
            assertThrows(Config.InvalidProfile.class, () -> Config.load(Path.of("ignored")));
        }
    }

    /** Checks that a locked build rejects an external path before attempting file access. */
    @Test
    void lockedBuildRejectsAnExternalFileBeforeReadingIt() throws IOException {
        var build = read("{\"lockedProfile\":true}");
        var failure =
                assertThrows(
                        Config.InvalidProfile.class, () -> Config.load(Path.of("ignored"), build));
        assertTrue(failure.getMessage().contains("bundled"));
    }

    /** Verifies that a custom package starts with isolated storage and no default link handler. */
    @Test
    void newPackageDefaultsToItsOwnStorageAndNoInheritedLinkHandler() throws IOException {
        assertEquals(Distribution.DEFAULT, read("{}"));
        var custom = read("{\"packageId\":\"com.example.key\"}");
        assertEquals("com.example.key", custom.storageNamespace());
        assertFalse(custom.supportsLinks());
        assertTrue(Distribution.DEFAULT.supportsLinks());
        assertFalse(read("{\"features\":{\"browserLinks\":false}}").supportsLinks());
    }

    /** Checks optional distribution metadata without making network requests. */
    @Test
    void optionalMetadataParsesWithoutConnectingToAnyDomain() throws IOException {
        var build =
                read(
                        """
                {"packageId":"com.bank.key","publisher":"Česká banka","verifiedDomains":["links.bank.example"],
                 "linkScheme":"","storageNamespace":"com.bank.prod","updateChannel":"beta",
                 "distributionMode":"store","updateUrl":"https://store.example/app",
                 "appleTeamId":"ABCDE12345","features":{"notifications":false}}
                """);
        assertEquals("Česká banka", build.publisher());
        assertEquals("com.bank.prod", build.storageNamespace());
        assertTrue(build.supportsLinks());
        assertEquals(List.of("links.bank.example"), build.verifiedDomains());
        assertEquals("https://store.example/app", build.updateUrl());
        assertEquals(new Features(true, true, false, true, true), build.features());
    }

    /** Rejects absent, invalid or ambiguous metadata before applying build permissions. */
    @Test
    void missingBadOrAmbiguousMetadataFailsClosed() {
        assertThrows(IOException.class, () -> DistributionConfig.read(null));
        for (String invalid :
                List.of(
                        "null",
                        "{}{}",
                        "{\"lockedProfile\":true,\"lockedProfile\":false}",
                        "{\"lockedProfile\":\"false\"}",
                        "{\"packageId\":\"../other\"}",
                        "{\"storageNamespace\":\"con.example\"}",
                        "{\"packageId\":\"bank.key\",\"storageNamespace\":\"com.wultra.authenticator\"}",
                        "{\"packageId\":\"bank.key\",\"linkScheme\":\"wultra-authenticator\"}",
                        "{\"linkScheme\":\"https\"}",
                        "{\"linkScheme\":\"a-b://bad\"}",
                        "{\"verifiedDomains\":[\"*.example\"]}",
                        "{\"verifiedDomains\":[\"b.example:443\"]}",
                        "{\"verifiedDomains\":[\"b.example\",\"b.example\"]}",
                        "{\"verifiedDomains\":[\"user@host.example\"]}",
                        "{\"verifiedDomains\":[\"127.0.0.1\"]}",
                        "{\"appleTeamId\":\"bad\"}",
                        "{\"distributionMode\":\"beta\"}",
                        "{\"updateChannel\":\"beta; rm\"}",
                        "{\"updateUrl\":\"https://store.example\"}",
                        "{\"distributionMode\":\"store\",\"updateUrl\":\"file:///tmp\"}",
                        "{\"debug\":true}",
                        "{\"features\":{\"browserLinks\":1}}",
                        "{\"publisher\":\"<b>\"}")) {
            assertThrows(IOException.class, () -> read(invalid), invalid);
        }
    }
}
