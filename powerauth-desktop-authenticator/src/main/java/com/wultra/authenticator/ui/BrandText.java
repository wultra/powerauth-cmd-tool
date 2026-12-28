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

package com.wultra.authenticator.ui;

import com.wultra.authenticator.branding.Support;
import com.wultra.authenticator.core.Language;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.util.EnumMap;
import java.util.Map;
import java.util.Properties;
import java.util.Set;

/**
 * Optional customer wording for setup, recovery and the empty operation list. Never replaces
 * server text or decisions.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class BrandText {
    private static final int MAX_BYTES = 16 * 1024;
    private static final Set<String> ALLOWED =
            Set.of(
                    "activation.welcome",
                    "activation.setupInfo",
                    "activation.setupPinInfo",
                    "activation.pendingInfo",
                    "activation.blockedInfo",
                    "activation.removedInfo",
                    "operations.emptyHint");
    private static final Map<Language, Properties> BUNDLED = new EnumMap<>(Language.class);

    private static final Map<Language, Support> SUPPORT = new EnumMap<>(Language.class);

    /** All windows use the same bundled language catalogs. */
    private BrandText() {}

    /** Returns the support content loaded for the requested language. */
    static Support support(Language language) {
        return SUPPORT.get(language);
    }

    /**
     * Use an exact language match. Missing entries retain their translation in the base catalog.
     */
    public static void load() throws IOException {
        for (var language : Language.values()) {
            SUPPORT.put(language, Support.load(language.locale()));
            String path = "/branding/strings_" + language.tag + ".properties";
            try (var input = BrandText.class.getResourceAsStream(path)) {
                if (input != null) {
                    byte[] data = input.readNBytes(MAX_BYTES + 1);
                    if (data.length > MAX_BYTES)
                        throw new IOException("Customer text exceeds 16 KiB.");
                    var bytes = new ByteArrayInputStream(data);
                    BUNDLED.put(
                            language,
                            read(
                                    new InputStreamReader(
                                            bytes, StandardCharsets.UTF_8.newDecoder())));
                }
            }
        }
    }

    /** Parses only the customer-editable plain text entries and rejects duplicate keys. */
    static Properties read(Reader input) throws IOException {
        var entries =
                new Properties() {
                    /**
                     * Validates each entry before {@link Properties} can overwrite an earlier
                     * value.
                     */
                    @Override
                    public synchronized Object put(Object key, Object value) {
                        if (!ALLOWED.contains(key) || containsKey(key)) {
                            throw new IllegalArgumentException(
                                    "Unknown or duplicate customer message key.");
                        }
                        String text = (String) value;
                        int limit = key.equals("activation.welcome") ? 32 : 240;
                        if (text.isBlank()
                                || text.codePointCount(0, text.length()) > limit
                                || text.matches(
                                        "(?s).*[<>\\p{Cc}\\p{Cf}\\p{Cs}\\p{Zl}\\p{Zp}].*")) {
                            throw new IllegalArgumentException(
                                    "Invalid plain text for " + key + ".");
                        }
                        return super.put(key, value);
                    }
                };
        entries.load(input);
        return entries;
    }

    /** Returns the exact language override, or {@code null} to use the standard translation. */
    static String lookup(Language language, String key) {
        Properties entries = BUNDLED.get(language);
        return entries == null ? null : entries.getProperty(key);
    }
}
