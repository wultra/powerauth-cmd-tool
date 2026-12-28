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

import com.wultra.authenticator.core.Distribution;
import com.wultra.authenticator.core.Features;
import com.wultra.authenticator.core.Language;
import com.wultra.authenticator.core.PasswordPolicy;
import com.wultra.security.powerauth.crypto.lib.enums.EcCurve;
import com.wultra.security.powerauth.crypto.lib.sdk.SdkConfiguration;
import com.wultra.security.powerauth.crypto.lib.sdk.SdkConfigurationSerializer;
import com.wultra.security.powerauth.crypto.lib.util.KeyConvertor;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;

/**
 * Verifies deployment profile validation, defaults and activation identity.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
class ConfigTest {
    @TempDir Path temp;
    private static String p384, ml65, ml87, sdk;

    /**
     * Generates public keys for both supported hybrid suites and serializes the test SDK settings.
     */
    @BeforeAll
    static void testKeys() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        var ec = KeyPairGenerator.getInstance("EC", "BC");
        ec.initialize(new ECGenParameterSpec("secp384r1"));
        p384 =
                encode(
                        new KeyConvertor()
                                .convertPublicKeyToBytes(
                                        EcCurve.P384, ec.generateKeyPair().getPublic()));
        ml65 =
                encode(
                        KeyPairGenerator.getInstance("ML-DSA-65", "BC")
                                .generateKeyPair()
                                .getPublic()
                                .getEncoded());
        ml87 =
                encode(
                        KeyPairGenerator.getInstance("ML-DSA-87", "BC")
                                .generateKeyPair()
                                .getPublic()
                                .getEncoded());
        sdk = serialize(p384, ml65, ml87);
    }

    /** Checks that localized field errors identify the setting without revealing its value. */
    @Test
    void profileErrorsTranslateTrustedFieldNamesWithoutEchoingTheInput() throws IOException {
        Path path =
                Files.writeString(
                        temp.resolve("invalid.json"),
                        "{\"enrollmentUrl\":\"https://user:secret@example.com\"}");
        var failure =
                assertThrows(
                        Config.InvalidProfile.class, () -> Config.load(path, Distribution.DEFAULT));
        assertEquals(
                "Use an HTTPS base URL without credentials, query or fragment for enrollmentUrl.",
                failure.getMessage());
        assertEquals(
                "Do pole enrollmentUrl zadejte základní adresu HTTPS bez přihlašovacích údajů, parametrů dotazu a fragmentu.",
                failure.message(Language.CZECH));
    }

    /** Encodes fixture key bytes in the SDK's Base64 format. */
    private static String encode(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    /** Builds SDK configuration data with the supplied public key slots. */
    private static String serialize(String ec, String l3, String l5) throws Exception {
        String app = encode(new byte[16]);
        return SdkConfigurationSerializer.serialize(
                new SdkConfiguration(app, app, null, ec, l3, l5));
    }

    /** Writes a temporary deployment profile and loads it under the default distribution rules. */
    private Config load(String url, String mobile, String extra) throws IOException {
        return Config.load(
                Files.writeString(
                        temp.resolve("profile.json"),
                        "{\"enrollmentUrl\":\""
                                + url
                                + "\",\"mobileSdkConfig\":\""
                                + mobile
                                + "\""
                                + extra
                                + "}"),
                Distribution.DEFAULT);
    }

    /**
     * Checks that allowed preferences take precedence over defaults without changing the vault ID.
     */
    @Test
    void defaultsRespectAnAllowedPreferenceAndNeverChangeTheActivation() throws IOException {
        var original = load("https://host.test", sdk, "");
        assertFalse(original.initialDark(""));
        assertEquals(Language.ENGLISH, original.initialLanguage(""));
        assertEquals(Features.ALL, original.features());
        var profile =
                load(
                        "https://host.test",
                        sdk,
                        """
                ,"languages":["en","cs"],"defaultLanguage":"cs","defaultAppearance":"dark",
                "features":{"changePassword":false,"removeActivation":false,"notifications":false,
                            "badges":false,"browserLinks":false}
                """);
        assertEquals(original.profileId(), profile.profileId());
        assertEquals(Language.CZECH, profile.initialLanguage(""));
        assertEquals(Language.CZECH, profile.initialLanguage("de"));
        assertEquals(Language.ENGLISH, profile.initialLanguage("en"));
        assertTrue(profile.initialDark(""));
        assertFalse(profile.initialDark("false"));
        assertEquals(new Features(false, false, false, false, false), profile.features());
    }

    /** Verifies that an external profile cannot re-enable features disabled by the build. */
    @Test
    void editableProfileCanOnlyNarrowBuildPermissions() throws IOException {
        var build =
                DistributionConfigTest.read(
                        """
                {"features":{"removeActivation":false,"browserLinks":false,"notifications":false}}
                """);
        var path =
                Files.writeString(
                        temp.resolve("features.json"),
                        """
                {"enrollmentUrl":"https://host.test","mobileSdkConfig":"%s",
                 "features":{"removeActivation":true,"changePassword":false,"browserLinks":true}}
                """
                                .formatted(sdk));
        assertEquals(
                new Features(false, false, false, true, false),
                Config.load(path, build).features());
    }

    /** Rejects unknown feature names and attempts to override packaged settings. */
    @Test
    void rejectUnknownFeatureFlagsAndBuildOnlyKeys() {
        for (String invalid :
                List.of(
                        """
                "languages":["cs"],"defaultLanguage":"en"
                """,
                        """
                "defaultAppearance":"blue"
                """,
                        """
                "features":{"debug":true}
                """,
                        """
                "features":{"notifications":1}
                """,
                        """
                "features":{"browserLinks":null}
                """,
                        """
                "features":[]
                """,
                        """
                "storageNamespace":"com.another.key"
                """,
                        """
                "lockedProfile":false
                """,
                        """
                "updateUrl":"https://bad.example/"
                """)) {
            assertThrows(
                    Config.InvalidProfile.class,
                    () -> load("https://host.test", sdk, "," + invalid),
                    invalid);
        }
    }

    /** Checks polling defaults and canonical service URLs used for profile identity. */
    @Test
    void defaultsAndCanonicalProfile() throws Exception {
        var c = load("https://HOST.test:443/enrollment///", sdk, "");
        assertEquals("https://host.test/enrollment", c.enrollmentUrl());
        assertEquals(c.enrollmentUrl(), c.operationsUrl());
        assertEquals("EC_P384_ML_L5", c.algorithm());
        assertEquals(
                List.of(3, 30, 3, 15),
                List.of(
                        c.pendingSeconds(),
                        c.statusSeconds(),
                        c.operationsSeconds(),
                        c.blockedSeconds()));
        assertTrue(c.profileId().matches("[0-9a-f]{64}"));
        assertFalse(c.toString().contains(c.sdk().appSecret()));
        var copy =
                load(
                        c.enrollmentUrl(),
                        sdk,
                        ",\"statusSeconds\":12,\"operationsSeconds\":5,\"applicationName\":\"Test App\"");
        assertEquals(12, copy.statusSeconds());
        assertEquals(5, copy.operationsSeconds());
        assertEquals(c.profileId(), copy.profileId());
        var other = load(c.enrollmentUrl(), sdk, ",\"operationsUrl\":\"https://ops.test:8443/\"");
        assertEquals("https://ops.test:8443", other.operationsUrl());
        assertNotEquals(c.profileId(), other.profileId());
        assertNotEquals(
                c.profileId(),
                load(c.enrollmentUrl(), sdk, ",\"algorithm\":\"EC_P384_ML_L3\"").profileId());
        assertNotEquals(
                c.profileId(),
                load(c.enrollmentUrl(), serialize(p384, null, ml87), "").profileId());
    }

    /** Checks that palette overrides affect only the specified roles and preserve the vault ID. */
    @Test
    void brandingOverridesOnlyNamedRolesAndPreservesTheExistingActivation() throws IOException {
        var packaged = Config.bundledBranding();
        var standard = load("https://host.test", sdk, "");
        assertEquals(packaged, standard.branding());
        assertEquals(packaged.displayName(), standard.applicationName());
        assertEquals(packaged, load("https://host.test", sdk, ",\"branding\":{}").branding());

        var custom =
                load(
                        "https://host.test",
                        sdk,
                        """
                ,"branding":{"displayName":"  Klíč & Banka  ","light":{"primary":"#ABc321"},"dark":{"accent":"#012345"}}
                """);
        assertEquals(standard.profileId(), custom.profileId());
        assertEquals("Klíč & Banka", custom.branding().displayName());
        assertEquals("Klíč & Banka", custom.applicationName());
        var light = new HashMap<>(packaged.light());
        var dark = new HashMap<>(packaged.dark());
        light.put("primary", "#ABc321");
        dark.put("accent", "#012345");
        assertEquals(light, custom.branding().light());
        assertEquals(dark, custom.branding().dark());
        assertThrows(
                UnsupportedOperationException.class,
                () -> custom.branding().light().put("text", "#000000"));
        assertThrows(
                UnsupportedOperationException.class,
                () -> custom.branding().dark().put("text", "#ffffff"));
    }

    /** Verifies that the name sent during activation can differ from the displayed brand. */
    @Test
    void activationNameCanDifferFromTheUserFacingName() throws IOException {
        var config =
                load(
                        "https://host.test",
                        sdk,
                        """
                ,"applicationName":"Desktop","branding":{"displayName":"Bank Key"}
                """);
        assertEquals("Desktop", config.applicationName());
        assertEquals("Bank Key", config.branding().displayName());
        assertEquals(Config.bundledBranding().light(), config.branding().light());
    }

    /** Checks that invalid branding fails validation without disclosing the supplied text. */
    @Test
    void rejectsInvalidBrandingAndNeverEchoesInputInValidationErrors() {
        for (String invalid :
                List.of(
                        "null",
                        "false",
                        "[]",
                        "{\"secret\":1}",
                        "{\"displayName\":null}",
                        "{\"displayName\":123}",
                        "{\"displayName\":\"   \"}",
                        "{\"displayName\":\"<html>secret\"}",
                        "{\"displayName\":\"secret\\n\"}",
                        "{\"displayName\":\"\\u202esecret\"}",
                        "{\"displayName\":\"" + "x".repeat(49) + "\"}",
                        "{\"light\":null}",
                        "{\"dark\":[]}",
                        "{\"light\":{\"secret\":\"#123456\"}}",
                        "{\"dark\":{\"primary\":\"secret\"}}",
                        "{\"light\":{\"logo\":\"#abc\"}}",
                        "{\"light\":{\"primary\":\"#00112233\"}}",
                        "{\"dark\":{\"text\":true}}",
                        "{\"light\":{\"surface\":null}}",
                        "{\"light\":{\"primary\":\"#123456\",\"primary\":\"#654321\"}}")) {
            var failure =
                    assertThrows(
                            Config.InvalidProfile.class,
                            () -> load("https://host.test", sdk, ",\"branding\":" + invalid),
                            invalid);
            for (var language : Language.values()) {
                assertFalse(failure.message(language).contains("secret"));
            }
        }
    }

    /** Checks language order and fallback selection independently of activation identity. */
    @Test
    void allowedLanguagesHaveAnOrderedDefaultWithoutChangingActivationIdentity() throws Exception {
        var standard = load("https://host.test", sdk, "");
        assertEquals(List.of(Language.ENGLISH, Language.CZECH), standard.languages());
        var cs = load("https://host.test", sdk, ",\"languages\":[\"cs\"]");
        assertEquals(List.of(Language.CZECH), cs.languages());
        assertEquals(standard.profileId(), cs.profileId());
        assertEquals(Language.CZECH, Language.preferred(cs.languages(), "en"));
        var reverse = load("https://host.test", sdk, ",\"languages\":[\"cs\",\"en\"]");
        assertEquals(Language.CZECH, Language.preferred(reverse.languages(), ""));
        assertEquals(Language.ENGLISH, Language.preferred(reverse.languages(), "en"));
        for (String invalid :
                List.of("[]", "[\"cs\",\"cs\"]", "42", "null", "[\"cz\"]", "[true]")) {
            assertThrows(
                    IOException.class,
                    () -> load("https://host.test", sdk, ",\"languages\":" + invalid));
        }
    }

    /** Loads a temporary profile with the supplied password policy JSON. */
    private Config loadPolicy(String json) throws IOException {
        return load("https://host.test", sdk, ",\"passwordPolicy\":" + json);
    }

    /** Verifies that omitted policy fields retain defaults and overrides preserve the vault ID. */
    @Test
    void passwordPolicyOverridesPreserveActivationIdentityAndDefaultMissingSettings()
            throws IOException {
        var standard = load("https://host.test", sdk, "");
        assertEquals(new PasswordPolicy(4, false, true), standard.passwordPolicy());
        assertEquals(standard.passwordPolicy(), loadPolicy("{}").passwordPolicy());
        assertEquals(
                new PasswordPolicy(1, false, true),
                loadPolicy("{\"minLength\":1}").passwordPolicy());
        assertEquals(
                new PasswordPolicy(4, true, true),
                loadPolicy("{\"numericOnly\":true}").passwordPolicy());
        assertEquals(
                new PasswordPolicy(4, false, false),
                loadPolicy("{\"checkSimplePasswords\":false}").passwordPolicy());
        var custom =
                loadPolicy(
                        """
                {"minLength":128,"numericOnly":true,"checkSimplePasswords":false}
                """);
        assertEquals(new PasswordPolicy(128, true, false), custom.passwordPolicy());
        assertEquals(standard.profileId(), custom.profileId());
    }

    /** Checks bounded and fixed-length PIN policies against the same activation identity. */
    @Test
    void optionalMaximumAllowsRangesAndFixedLengthPinsWithoutChangingActivationIdentity()
            throws IOException {
        var standard = loadPolicy("{}");
        assertNull(standard.passwordPolicy().maxLength());
        var capped = loadPolicy("{\"maxLength\":256}");
        assertEquals(new PasswordPolicy(4, 256, false, true), capped.passwordPolicy());
        assertEquals(standard.profileId(), capped.profileId());
        var fixed =
                loadPolicy(
                        """
                {"minLength":6,"maxLength":6,"numericOnly":true,"checkSimplePasswords":false}
                """);
        assertEquals(new PasswordPolicy(6, 6, true, false), fixed.passwordPolicy());
        assertEquals(standard.profileId(), fixed.profileId());
    }

    /** Rejects invalid policy types and inconsistent limits instead of silently relaxing checks. */
    @Test
    void rejectsInvalidPasswordPolicyWithoutCoercionOrSilentlyDisablingChecks() {
        for (String invalid :
                List.of(
                        "null",
                        "true",
                        "[]",
                        "\"secret\"",
                        "{\"minimumLength\":6}",
                        "{\"minLength\":null}",
                        "{\"minLength\":0}",
                        "{\"minLength\":129}",
                        "{\"minLength\":4294967300}",
                        "{\"minLength\":4.0}",
                        "{\"minLength\":\"6\"}",
                        "{\"maxLength\":null}",
                        "{\"maxLength\":3}",
                        "{\"minLength\":6,\"maxLength\":5}",
                        "{\"maxLength\":2147483648}",
                        "{\"maxLength\":6.0}",
                        "{\"maxLength\":\"6\"}",
                        "{\"maxLength\":true}",
                        "{\"maxLength\":8,\"maxLength\":10}",
                        "{\"maximumLength\":8}",
                        "{\"numericOnly\":null}",
                        "{\"numericOnly\":1}",
                        "{\"numericOnly\":\"true\"}",
                        "{\"checkSimplePasswords\":null}",
                        "{\"checkSimplePasswords\":\"false\"}",
                        "{\"checkSimplePasswords\":true,\"checkSimplePasswords\":false}")) {
            assertThrows(Config.InvalidProfile.class, () -> loadPolicy(invalid), invalid);
        }
    }

    /** Checks that policy errors name trusted fields without repeating untrusted values. */
    @Test
    void passwordPolicyErrorsIdentifyKnownFieldsWithoutLeakingProfileValues() {
        var failure =
                assertThrows(
                        Config.InvalidProfile.class,
                        () -> loadPolicy("{\"numericOnly\":\"secret\"}"));
        var maximum =
                assertThrows(
                        Config.InvalidProfile.class,
                        () -> loadPolicy("{\"minLength\":7,\"maxLength\":\"secret\"}"));
        for (var language : Language.values()) {
            assertTrue(failure.message(language).contains("passwordPolicy.numericOnly"));
            assertFalse(failure.message(language).contains("secret"));
            assertTrue(maximum.message(language).contains("passwordPolicy.maxLength"));
            assertTrue(maximum.message(language).contains("7"));
            assertFalse(maximum.message(language).contains("secret"));
        }
    }

    /** Verifies that unsafe enrollment service roots fail local validation. */
    @Test
    void rejectsUnsafeBaseUrls() {
        for (String url :
                List.of(
                        "http://test",
                        "https://u:p@host",
                        "https://host/path?x",
                        "https://host/#x",
                        "https://host:65536",
                        "https://host/%2E%2E/path",
                        "https:///path",
                        "https://host:",
                        "/relative")) {
            assertThrows(IOException.class, () -> load(url, sdk, ""), url);
        }
        assertThrows(
                IOException.class,
                () -> load("https://host", sdk, ",\"operationsUrl\":\"http://ops\""));
    }

    /** Requires well-typed settings and rejects unsupported profile options. */
    @Test
    void rejectsMalformedOrUnsupportedFields() {
        for (String extra :
                List.of(
                        ",\"version\":\"3.3\"",
                        ",\"algorithm\":\"EC_P384\"",
                        ",\"typo\":1",
                        ",\"pendingSeconds\":0",
                        ",\"statusSeconds\":2.5",
                        ",\"blockedSeconds\":3601",
                        ",\"operationsSeconds\":\"10\"",
                        ",\"enrollmentUrl\":\"https://other\"",
                        ",\"operationsUrl\":null",
                        "} {",
                        ",")) {
            assertThrows(IOException.class, () -> load("https://host", sdk, extra), extra);
        }
    }

    /** Requires valid master public keys for the selected hybrid algorithm. */
    @Test
    void requiresValidKeysForTheSelectedSuite() throws Exception {
        for (String invalid :
                List.of(
                        "malformed",
                        serialize(null, ml65, ml87),
                        serialize(p384, ml65, null),
                        serialize(p384, null, ml65),
                        serialize(p384, null, "AQID"))) {
            IOException e =
                    assertThrows(IOException.class, () -> load("https://host", invalid, ""));
            assertFalse(e.getMessage().contains(invalid));
        }
    }
}
