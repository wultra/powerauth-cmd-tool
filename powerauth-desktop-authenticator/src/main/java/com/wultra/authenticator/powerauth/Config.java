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

import static java.nio.charset.StandardCharsets.UTF_8;

import com.wultra.authenticator.branding.Branding;
import com.wultra.authenticator.branding.Palette;
import com.wultra.authenticator.core.Distribution;
import com.wultra.authenticator.core.Features;
import com.wultra.authenticator.core.Language;
import com.wultra.authenticator.core.PasswordPolicy;
import com.wultra.security.powerauth.crypto.lib.enums.EcCurve;
import com.wultra.security.powerauth.crypto.lib.model.exception.GenericCryptoException;
import com.wultra.security.powerauth.crypto.lib.sdk.SdkConfiguration;
import com.wultra.security.powerauth.crypto.lib.sdk.SdkConfigurationSerializer;
import com.wultra.security.powerauth.crypto.lib.util.KeyConvertor;
import com.wultra.security.powerauth.crypto.lib.v4.ml.MlDsaKeyConvertor;

import tools.jackson.core.JacksonException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * One complete deployment profile. An external file replaces the entire embedded profile.
 *
 * @author Petr Dvorak, petr@wultra.com
 * @param enrollmentUrl base URL for activation and device management
 * @param operationsUrl base URL for pending operations and decisions
 * @param applicationName activation name sent to the server
 * @param sdk decoded mobile SDK configuration, including application credentials
 * @param algorithm PowerAuth 4 shared secret algorithm
 * @param profileId identifier for local activation storage
 * @param pendingSeconds registration polling interval while awaiting an external commit
 * @param statusSeconds fallback interval in seconds for other status checks
 * @param operationsSeconds polling interval for pending operations while the device is active
 * @param blockedSeconds registration polling interval while the device is blocked
 * @param languages selectable languages in display order
 * @param passwordPolicy local rules for newly chosen PINs and passwords
 * @param branding display name and theme colors
 * @param defaultLanguage initial language in the absence of a supported preference
 * @param defaultDark initial appearance in the absence of a saved preference
 * @param features requested features subject to build restrictions
 * @param distribution identity and restrictions supplied by the packaged application
 */
public record Config(
        String enrollmentUrl,
        String operationsUrl,
        String applicationName,
        SdkConfiguration sdk,
        String algorithm,
        String profileId,
        int pendingSeconds,
        int statusSeconds,
        int operationsSeconds,
        int blockedSeconds,
        List<Language> languages,
        PasswordPolicy passwordPolicy,
        Branding branding,
        Language defaultLanguage,
        boolean defaultDark,
        Features features,
        Distribution distribution) {
    /**
     * Copies the allowed languages, checks the default and limits features to those the build
     * permits.
     */
    public Config {
        languages = List.copyOf(languages);
        if (languages.isEmpty()) throw new IllegalArgumentException("Empty language list");
        Objects.requireNonNull(passwordPolicy);
        Objects.requireNonNull(branding);
        if (!languages.contains(defaultLanguage))
            throw new IllegalArgumentException("Invalid default language");
        features = features.limitedBy(distribution.features());
    }

    /** Uses the standard distribution, language choices, password policy and branding. */
    public Config(
            String enrollmentUrl,
            String operationsUrl,
            String applicationName,
            SdkConfiguration sdk,
            String algorithm,
            String profileId,
            int pendingSeconds,
            int statusSeconds,
            int operationsSeconds,
            int blockedSeconds) {
        this(
                enrollmentUrl,
                operationsUrl,
                applicationName,
                sdk,
                algorithm,
                profileId,
                pendingSeconds,
                statusSeconds,
                operationsSeconds,
                blockedSeconds,
                Language.DEFAULTS,
                PasswordPolicy.DEFAULT,
                Branding.DEFAULT,
                Language.ENGLISH,
                false,
                Features.ALL,
                Distribution.DEFAULT);
    }

    private static final String L3 = "EC_P384_ML_L3";
    private static final String L5 = "EC_P384_ML_L5";
    private static final int MAX_BYTES = 64 * 1024;
    private static final Set<String> FIELDS =
            Set.of(
                    "enrollmentUrl",
                    "operationsUrl",
                    "applicationName",
                    "mobileSdkConfig",
                    "version",
                    "algorithm",
                    "pendingSeconds",
                    "statusSeconds",
                    "operationsSeconds",
                    "blockedSeconds",
                    "languages",
                    "passwordPolicy",
                    "branding",
                    "defaultAppearance",
                    "defaultLanguage",
                    "features");
    private static final Set<String> FEATURE_FIELDS =
            Set.of("changePassword", "removeActivation", "notifications", "badges", "browserLinks");
    private static final Set<String> BRAND_FIELDS = Set.of("displayName", "light", "dark");
    // Keep product names on one line and exclude markup, controls, directional overrides and lone
    // surrogates.
    private static final Pattern UNSAFE_NAME =
            Pattern.compile("[<>\\p{Cc}\\p{Cf}\\p{Cs}\\p{Zl}\\p{Zp}]");
    private static final Set<String> POLICY_FIELDS =
            Set.of("minLength", "maxLength", "numericOnly", "checkSimplePasswords");
    private static final JsonMapper JSON =
            JsonMapper.builder()
                    .enable(
                            DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY,
                            DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .build();

    /**
     * Arguments are local field names or supported identifiers. Never echo values from the profile.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    public static final class InvalidProfile extends IOException {
        private final String key;
        private final Object[] arguments;

        /** Keeps an English exception message and the resource key for localized display. */
        private InvalidProfile(String key, Object... arguments) {
            super(Language.ENGLISH.text(key, arguments));
            this.key = key;
            this.arguments = arguments;
        }

        /** Formats the validation error in the user's selected language. */
        public String message(Language language) {
            return language.text(key, arguments);
        }
    }

    /**
     * Reads a single JSON value of up to 64 KiB. Duplicate fields and trailing content are errors.
     * Parser diagnostics stay private because they can contain SDK credentials.
     */
    static JsonNode readJson(InputStream input) throws IOException {
        byte[] bytes = input.readNBytes(MAX_BYTES + 1);
        if (bytes.length > MAX_BYTES) throw new InvalidProfile("profile.size");
        try {
            JsonNode object = JSON.readTree(bytes);
            if (object == null || object.isMissingNode()) throw new InvalidProfile("profile.json");
            return object;
        } catch (JacksonException invalid) {
            // Jackson's diagnostic can include configuration data. Keep it out of the UI and logs.
            throw new InvalidProfile("profile.json");
        }
    }

    /**
     * Independent of the selected server profile, so the chooser can use the packaged brand at
     * startup.
     */
    public static Branding bundledBranding() throws IOException {
        try (InputStream input = Config.class.getResourceAsStream("/branding/branding.json")) {
            return input == null ? Branding.DEFAULT : branding(readJson(input), Branding.DEFAULT);
        }
    }

    /** Reads the build identity and restrictions from the packaged {@code distribution.json}. */
    public static Distribution bundledDistribution() throws IOException {
        try (InputStream input = Config.class.getResourceAsStream("/distribution.json")) {
            return DistributionConfig.read(input);
        }
    }

    /**
     * Loads a complete deployment profile under the packaged build restrictions.
     *
     * @param path external profile, or {@code null} to use the embedded profile
     * @throws IOException if a resource is unreadable, a setting is invalid or the build disallows
     *     external profiles
     */
    public static Config load(Path path) throws IOException {
        return load(path, bundledDistribution());
    }

    /**
     * Enforces the profile lock before opening a file. Validates PowerAuth 4 endpoints, SDK keys
     * and deployment options, then derives a stable identifier for activation storage.
     */
    static Config load(Path path, Distribution build) throws IOException {
        if (path != null && build.lockedProfile()) throw new InvalidProfile("profile.locked");
        JsonNode config;
        try (InputStream input =
                path == null
                        ? Config.class.getResourceAsStream("/authenticator.json")
                        : Files.newInputStream(path)) {
            if (input == null) throw new InvalidProfile("profile.missing");
            config = readJson(input);
        }
        if (!config.isObject() || !FIELDS.containsAll(config.propertyNames())) {
            throw new InvalidProfile("profile.settings");
        }
        if (!"4.0".equals(text(config, "version", "4.0"))) {
            throw new InvalidProfile("profile.version");
        }
        String algorithm = text(config, "algorithm", L5);
        if (!L3.equals(algorithm) && !L5.equals(algorithm)) {
            throw new InvalidProfile("profile.algorithm");
        }
        String enrollment = baseUrl(text(config, "enrollmentUrl", null), "enrollmentUrl");
        String operations = baseUrl(text(config, "operationsUrl", enrollment), "operationsUrl");
        Branding branding = branding(config.get("branding"), bundledBranding());
        String name = text(config, "applicationName", branding.displayName());
        String encoded = text(config, "mobileSdkConfig", null);
        SdkConfiguration sdk = validateSdk(encoded, algorithm);
        // The wrapped-key format uses a separate directory and OS credential from older formats.
        // Policy and branding changes preserve the existing activation.
        String id = fingerprint("vault-v2", enrollment, operations, encoded, algorithm);
        List<Language> languages = languages(config.get("languages"));
        String tag = text(config, "defaultLanguage", languages.getFirst().tag);
        Language language =
                languages.stream()
                        .filter(l -> l.tag.equals(tag))
                        .findFirst()
                        .orElseThrow(() -> new InvalidProfile("profile.defaultLanguage"));
        String appearance = text(config, "defaultAppearance", "light");
        if (!Set.of("light", "dark").contains(appearance))
            throw new InvalidProfile("profile.defaultAppearance");
        return new Config(
                enrollment,
                operations,
                name,
                sdk,
                algorithm,
                id,
                seconds(config, "pendingSeconds", 3),
                seconds(config, "statusSeconds", 30),
                seconds(config, "operationsSeconds", 3),
                seconds(config, "blockedSeconds", 15),
                languages,
                passwordPolicy(config.get("passwordPolicy")),
                branding,
                language,
                appearance.equals("dark"),
                features(config.get("features")),
                build);
    }

    /** Restores a language tag only if the current deployment still offers it. */
    public Language initialLanguage(String saved) {
        return languages.stream()
                .filter(l -> l.tag.equals(saved))
                .findFirst()
                .orElse(defaultLanguage);
    }

    /** Uses the profile appearance when the saved preference is neither true nor false. */
    public boolean initialDark(String saved) {
        return switch (saved) {
            case "true" -> true;
            case "false" -> false;
            default -> defaultDark;
        };
    }

    /**
     * Reads feature switches. Omitted switches default to enabled before build restrictions apply.
     */
    static Features features(JsonNode node) throws InvalidProfile {
        if (node == null) return Features.ALL;
        if (!node.isObject() || !FEATURE_FIELDS.containsAll(node.propertyNames())) {
            throw new InvalidProfile("profile.features");
        }
        return new Features(
                flag(node, "changePassword", true, "features"),
                flag(node, "removeActivation", true, "features"),
                flag(node, "notifications", true, "features"),
                flag(node, "badges", true, "features"),
                flag(node, "browserLinks", true, "features"));
    }

    /** Applies a single-line display name and optional palette overrides to the base brand. */
    private static Branding branding(JsonNode node, Branding base) throws InvalidProfile {
        if (node == null) return base;
        if (!node.isObject() || !BRAND_FIELDS.containsAll(node.propertyNames())) {
            throw new InvalidProfile("profile.branding");
        }
        String name = base.displayName();
        JsonNode displayName = node.get("displayName");
        if (displayName != null) {
            if (!displayName.isString() || UNSAFE_NAME.matcher(displayName.asString()).find()) {
                throw new InvalidProfile("profile.brandName");
            }
            name = displayName.asString().strip();
            if (name.codePoints().allMatch(Character::isSpaceChar)
                    || name.codePointCount(0, name.length()) > 48) {
                throw new InvalidProfile("profile.brandName");
            }
        }
        return new Branding(
                name,
                colors(node.get("light"), base.light()),
                colors(node.get("dark"), base.dark()));
    }

    /** Overlays recognized color names and valid color values on one theme's palette. */
    private static Map<String, String> colors(JsonNode node, Map<String, String> base)
            throws InvalidProfile {
        if (node == null) return base;
        if (!node.isObject()) throw new InvalidProfile("profile.brandColors");
        var merged = new HashMap<>(base);
        for (String key : node.propertyNames()) {
            JsonNode value = node.get(key);
            if (!Palette.validKey(key)
                    || !value.isString()
                    || !Palette.validColor(value.asString())) {
                throw new InvalidProfile("profile.brandColors");
            }
            merged.put(key, value.asString());
        }
        return merged;
    }

    /** Reads offline PIN and password checks and rejects inconsistent length limits. */
    private static PasswordPolicy passwordPolicy(JsonNode node) throws InvalidProfile {
        PasswordPolicy defaults = PasswordPolicy.DEFAULT;
        if (node == null) return defaults;
        if (!node.isObject() || !POLICY_FIELDS.containsAll(node.propertyNames())) {
            throw new InvalidProfile("profile.passwordPolicy");
        }
        JsonNode minimum = node.get("minLength");
        if (minimum != null
                && (!minimum.isIntegralNumber()
                        || !minimum.canConvertToInt()
                        || minimum.asInt() < 1
                        || minimum.asInt() > PasswordPolicy.MAX_MIN_LENGTH)) {
            throw new InvalidProfile("profile.minLength", PasswordPolicy.MAX_MIN_LENGTH);
        }
        int minLength = minimum == null ? defaults.minLength() : minimum.asInt();
        JsonNode maximum = node.get("maxLength");
        if (maximum != null
                && (!maximum.isIntegralNumber()
                        || !maximum.canConvertToInt()
                        || maximum.asInt() < minLength)) {
            throw new InvalidProfile("profile.maxLength", minLength);
        }
        return new PasswordPolicy(
                minLength,
                maximum == null ? null : maximum.asInt(),
                flag(node, "numericOnly", defaults.numericOnly(), "passwordPolicy"),
                flag(
                        node,
                        "checkSimplePasswords",
                        defaults.checkSimplePasswords(),
                        "passwordPolicy"));
    }

    /** Requires an actual JSON boolean when present. Only an absent field uses the fallback. */
    static boolean flag(JsonNode policy, String field, boolean fallback, String section)
            throws InvalidProfile {
        JsonNode value = policy.get(field);
        if (value == null) return fallback;
        if (!value.isBoolean()) throw new InvalidProfile("profile.boolean", section + "." + field);
        return value.asBoolean();
    }

    /** Preserves profile order and requires at least one supported language with no duplicates. */
    private static List<Language> languages(JsonNode node) throws IOException {
        if (node == null) return Language.DEFAULTS;
        var available = new ArrayList<Language>();
        if (node.isArray()) {
            for (var item : node) {
                var value = item.isString() ? item.asString() : "";
                Language match =
                        Language.DEFAULTS.stream()
                                .filter(l -> l.tag.equals(value))
                                .findFirst()
                                .orElse(null);
                if (match == null || available.contains(match)) {
                    String tags =
                            String.join(", ", Language.DEFAULTS.stream().map(l -> l.tag).toList());
                    throw new InvalidProfile("profile.languages", tags);
                }
                available.add(match);
            }
        }
        if (available.isEmpty()) throw new InvalidProfile("profile.languagesEmpty");
        return available;
    }

    /**
     * Reads a trimmed, nonblank string without control characters. A {@code null} fallback makes
     * the field mandatory.
     */
    static String text(JsonNode root, String field, String fallback) throws IOException {
        JsonNode node = root.get(field);
        if (node == null && fallback != null) return fallback;
        if (node == null
                || !node.isString()
                || node.asString().isBlank()
                || node.asString().codePoints().anyMatch(Character::isISOControl)) {
            throw new InvalidProfile("profile.required", field);
        }
        return node.asString().strip();
    }

    /** Accepts whole polling intervals from one second to one hour. */
    private static int seconds(JsonNode root, String field, int fallback) throws IOException {
        JsonNode node = root.get(field);
        if (node == null) return fallback;
        if (!node.isIntegralNumber()
                || !node.canConvertToInt()
                || node.asInt() < 1
                || node.asInt() > 3600) {
            throw new InvalidProfile("profile.seconds", field);
        }
        return node.asInt();
    }

    /**
     * Validates an HTTPS service root and normalizes its host, default port and trailing slashes
     * before deriving the profile identifier.
     */
    private static String baseUrl(String raw, String field) throws IOException {
        URI uri;
        try {
            uri = new URI(raw);
        } catch (URISyntaxException invalid) {
            throw new InvalidProfile("profile.invalidUrl", field);
        }
        if (!"https".equalsIgnoreCase(uri.getScheme())
                || uri.getHost() == null
                || uri.getRawUserInfo() != null
                || uri.getRawQuery() != null
                || uri.getRawFragment() != null
                || uri.getRawAuthority().endsWith(":")
                || uri.getPort() == 0
                || uri.getPort() > 65535
                || uri.getPath().contains("\\")
                || uri.getPath().codePoints().anyMatch(Character::isISOControl)
                || Arrays.stream(uri.getPath().split("/"))
                        .anyMatch(s -> s.equals(".") || s.equals(".."))) {
            throw new InvalidProfile("profile.baseUrl", field);
        }
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        if (host.equals("example.invalid")) {
            throw new InvalidProfile("profile.example");
        }
        String port = uri.getPort() < 0 || uri.getPort() == 443 ? "" : ":" + uri.getPort();
        String path = uri.getRawPath();
        int end = path.length();
        while (end > 0 && path.charAt(end - 1) == '/') end--;
        return "https://" + host + port + path.substring(0, end);
    }

    /**
     * Requires a canonical SDK encoding and checks the public keys needed by the selected hybrid
     * algorithm.
     */
    private static SdkConfiguration validateSdk(String encoded, String algorithm)
            throws IOException {
        try {
            SdkConfiguration sdk = SdkConfigurationSerializer.deserialize(encoded);
            // Reject trailing bytes, unknown keys and duplicate key slots ignored by the decoder.
            if (!encoded.equals(SdkConfigurationSerializer.serialize(sdk))
                    || sdk.masterPublicKeyP384() == null
                    || (L3.equals(algorithm)
                                    ? sdk.masterPublicKeyMlDsa65()
                                    : sdk.masterPublicKeyMlDsa87())
                            == null) {
                throw new IllegalArgumentException();
            }
            var ec = new KeyConvertor();
            ec.convertBytesToPublicKey(
                    EcCurve.P384, Base64.getDecoder().decode(sdk.masterPublicKeyP384()));
            if (sdk.masterPublicKeyP256() != null) {
                ec.convertBytesToPublicKey(
                        EcCurve.P256, Base64.getDecoder().decode(sdk.masterPublicKeyP256()));
            }
            validateMlDsa(sdk.masterPublicKeyMlDsa65(), "ML-DSA-65");
            validateMlDsa(sdk.masterPublicKeyMlDsa87(), "ML-DSA-87");
            return sdk;
        } catch (Exception invalid) {
            throw new InvalidProfile(
                    "profile.sdk", L3.equals(algorithm) ? "ML-DSA-65" : "ML-DSA-87");
        }
    }

    /** Checks that a populated key slot contains the expected ML-DSA variant in canonical form. */
    private static void validateMlDsa(String value, String expected) throws GenericCryptoException {
        if (value == null) return;
        byte[] raw = Base64.getDecoder().decode(value);
        var key = new MlDsaKeyConvertor().convertBytesToPublicKey(raw);
        if (!expected.equals(key.getAlgorithm()) || !Arrays.equals(raw, key.getEncoded())) {
            throw new IllegalArgumentException();
        }
    }

    /** Hashes newline-separated deployment identifiers to name the activation vault. */
    private static String fingerprint(String... parts) {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of()
                    .formatHex(digest.digest(String.join("\n", parts).getBytes(UTF_8)));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 unavailable.", impossible);
        }
    }

    /** Omits all profile values so that incidental logging cannot expose SDK credentials. */
    @Override
    public String toString() {
        return "Config[redacted]";
    }
}
