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

package com.wultra.authenticator.branding;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;

/**
 * Optional contacts and public information bundled with the application. No deployment profile
 * overrides.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public record Support(
        String email,
        String phone,
        String helpUrl,
        String privacyUrl,
        String legalUrl,
        String legalText) {
    private static final int MAX_BYTES = 16 * 1024;
    private static final Set<String> KEYS =
            Set.of("email", "phone", "helpUrl", "privacyUrl", "legalUrl", "legalText");

    /** Validates each supplied contact and requires absolute HTTPS URLs for web destinations. */
    public Support {
        if (email != null && (email.length() > 254 || !email.matches("[^@\\s]+@[^@\\s]+"))) {
            throw new IllegalArgumentException("Invalid support email.");
        }
        if (phone != null && !phone.matches("\\+?[0-9][0-9 ().-]{2,46}")) {
            throw new IllegalArgumentException("Invalid support phone number.");
        }
        if (helpUrl != null) https(helpUrl);
        if (privacyUrl != null) https(privacyUrl);
        if (legalUrl != null) https(legalUrl);
    }

    /**
     * Parse only. The operating system opens a public web page solely on an explicit user action.
     */
    public static URI https(String value) {
        if (value.isBlank()
                || value.length() > 2048
                || !StandardCharsets.US_ASCII.newEncoder().canEncode(value)) {
            throw new IllegalArgumentException("Expected an ASCII HTTPS URL.");
        }
        URI uri = URI.create(value);
        if (!"https".equalsIgnoreCase(uri.getScheme())
                || uri.getHost() == null
                || uri.getRawUserInfo() != null
                || uri.getRawAuthority().endsWith(":")
                || uri.getPort() == 0
                || uri.getPort() > 65535) {
            throw new IllegalArgumentException(
                    "Expected an absolute HTTPS URL without credentials.");
        }
        return uri;
    }

    /** Returns whether the application can omit the support entry entirely. */
    public boolean isEmpty() {
        return email == null
                && phone == null
                && helpUrl == null
                && privacyUrl == null
                && legalUrl == null
                && legalText == null;
    }

    /** Loads the bundled defaults and overlays any entries for the locale's language. */
    public static Support load(Locale locale) throws IOException {
        try (var base = Support.class.getResourceAsStream("/branding/support.properties");
                var translated =
                        Support.class.getResourceAsStream(
                                "/branding/support_" + locale.getLanguage() + ".properties")) {
            return read(base, translated);
        }
    }

    /** Validate the base independently, then apply only keys present in the selected language. */
    static Support read(InputStream base, InputStream translated) throws IOException {
        Properties entries = entries(base);
        var defaults = from(entries);
        if (translated == null) return defaults;
        Properties merged = new Properties(entries);
        merged.putAll(entries(translated));
        return from(merged);
    }

    /**
     * Resolves the six optional support fields, including inherited defaults, before validation.
     */
    private static Support from(Properties values) {
        return new Support(
                values.getProperty("email"),
                values.getProperty("phone"),
                values.getProperty("helpUrl"),
                values.getProperty("privacyUrl"),
                values.getProperty("legalUrl"),
                values.getProperty("legalText"));
    }

    /** Reads up to 16 KiB of UTF-8 properties. A missing resource contributes no entries. */
    private static Properties entries(InputStream input) throws IOException {
        var entries =
                new Properties() {
                    /**
                     * Checks each entry while parsing so duplicate keys cannot silently replace
                     * earlier values.
                     */
                    @Override
                    public synchronized Object put(Object key, Object value) {
                        if (!KEYS.contains(key) || containsKey(key)) {
                            throw new IllegalArgumentException("Unknown or duplicate support key.");
                        }
                        String text = (String) value;
                        if (text.isBlank()
                                || text.length() > 2048
                                || text.matches(
                                        "(?s).*[<>\\p{Cc}\\p{Cf}\\p{Cs}\\p{Zl}\\p{Zp}].*")) {
                            throw new IllegalArgumentException(
                                    "Invalid plain text for " + key + ".");
                        }
                        return super.put(key, value);
                    }
                };
        if (input != null) {
            byte[] data = input.readNBytes(MAX_BYTES + 1);
            if (data.length > MAX_BYTES) throw new IOException("Support file exceeds 16 KiB.");
            entries.load(
                    new InputStreamReader(
                            new ByteArrayInputStream(data), StandardCharsets.UTF_8.newDecoder()));
        }
        return entries;
    }
}
