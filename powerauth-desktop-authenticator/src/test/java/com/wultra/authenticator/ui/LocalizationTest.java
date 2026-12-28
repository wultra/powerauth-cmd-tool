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

import static org.junit.jupiter.api.Assertions.*;

import com.wultra.authenticator.core.Language;
import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.Operation.Field;
import com.wultra.authenticator.core.PasswordPolicy;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.MessageFormat;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import javax.swing.SwingUtilities;

/**
 * Checks translation coverage, message formatting and the boundary between local and server text.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class LocalizationTest {
    private static final Pattern PLACEHOLDER = Pattern.compile("\\{(\\d+)[,}]");

    /** Reads a catalog directly so resource bundle fallback cannot hide missing translations. */
    private static Properties messages(Language language) throws IOException {
        String suffix = language == Language.ENGLISH ? "" : "_" + language.tag;
        String path = "/i18n/messages" + suffix + ".properties";
        var entries =
                new Properties() {
                    /**
                     * Fails on a duplicate key before the second translation replaces the first.
                     */
                    @Override
                    public synchronized Object put(Object key, Object value) {
                        assertFalse(containsKey(key), () -> path + " duplicates " + key);
                        return super.put(key, value);
                    }
                };
        try (var input = LocalizationTest.class.getResourceAsStream(path)) {
            assertNotNull(input, path);
            entries.load(new InputStreamReader(input, StandardCharsets.UTF_8));
        }
        return entries;
    }

    /** Collects argument indices independently of the order chosen by the translator. */
    private static Set<String> arguments(String pattern) {
        return PLACEHOLDER
                .matcher(pattern)
                .results()
                .map(match -> match.group(1))
                .collect(Collectors.toSet());
    }

    /**
     * Checks every catalog for complete keys, valid formats, matching arguments and replaceable
     * product names.
     */
    @Test
    void eachLanguageHasCompleteMessagesAndCompatiblePlaceholders() throws IOException {
        Properties english = messages(Language.ENGLISH);
        for (var language : Language.values()) {
            Properties translated = messages(language);
            assertEquals(
                    english.stringPropertyNames(), translated.stringPropertyNames(), language.tag);
            for (String key : english.stringPropertyNames()) {
                String pattern = translated.getProperty(key);
                String location = language.tag + " " + key;
                assertFalse(pattern.isBlank(), location);
                assertFalse(
                        pattern.contains("Wultra Authenticator"),
                        "Use a product name placeholder in " + location);
                assertEquals(arguments(english.getProperty(key)), arguments(pattern), location);
                assertDoesNotThrow(() -> new MessageFormat(pattern, language.locale()), location);
                assertEquals(pattern, language.text(key), location);
            }
        }
    }

    /** Checks English and Czech countdowns and warning counts, including English plural forms. */
    @Test
    void localizedTimeAndWarningCountsUseTheSelectedLanguage() {
        assertEquals("1:02:03 left", Language.ENGLISH.text("timer.hours", 1, 2, 3));
        assertEquals("Zbývá 1:02:03", Language.CZECH.text("timer.hours", 1, 2, 3));
        assertEquals(
                "Review 1 warning before approval.",
                Language.ENGLISH.text("operation.reviewWarnings", 1));
        assertEquals(
                "Review 3 warnings before approval.",
                Language.ENGLISH.text("operation.reviewWarnings", 3));
        assertEquals(
                "Před schválením si přečtěte 3 upozornění.",
                Language.CZECH.text("operation.reviewWarnings", 3));
    }

    /** Checks localized length guidance for numeric PINs, password ranges and exact lengths. */
    @Test
    void lengthHintsDescribeTheConfiguredRangeOrExactLength() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    Language saved = I18n.current();
                    try {
                        var range = new PasswordPolicy(4, 64, false, true);
                        var digits = new PasswordPolicy(2, 4, true, true);
                        var fixed = new PasswordPolicy(4, 4, false, true);
                        I18n.use(Language.ENGLISH);
                        assertEquals(
                                "Use 4–64 characters.",
                                I18n.passwordProblem("error.password.short", range));
                        assertEquals(
                                "Use 2–4 digits (0–9).",
                                I18n.passwordProblem("error.password.long", digits));
                        assertEquals(
                                "Use exactly 4 characters.",
                                I18n.passwordProblem("error.password.long", fixed));
                        I18n.use(Language.CZECH);
                        assertEquals(
                                "Použijte 4–64 znaků.",
                                I18n.passwordProblem("error.password.long", range));
                        assertEquals(
                                "Použijte 2–4 číslice (0–9).",
                                I18n.passwordProblem("error.password.short", digits));
                        assertEquals(
                                "Použijte přesně 4 znaky.",
                                I18n.passwordProblem("error.password.short", fixed));
                    } finally {
                        I18n.use(saved);
                    }
                });
    }

    /** Verifies that server values resembling translation keys remain literal in both languages. */
    @Test
    void onlyLocallyGeneratedOperationTextIsTranslated() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    Language saved = I18n.current();
                    try {
                        I18n.use(Language.CZECH);
                        Field server = new Field("field.section", "action.approve", false);
                        var operation =
                                new Operation(
                                        "id",
                                        "data",
                                        "operation.pending",
                                        "",
                                        List.of(server),
                                        null,
                                        true,
                                        "");
                        assertEquals("operation.pending", I18n.operationTitle(operation));
                        assertEquals("field.section", I18n.fieldLabel(server));
                        assertEquals("action.approve", I18n.fieldValue(server));

                        var untitled =
                                new Operation("id", "data", "", "", List.of(), null, true, "");
                        assertEquals("Čekající operace", I18n.operationTitle(untitled));
                        assertEquals(
                                "Oddíl",
                                I18n.fieldLabel(
                                        new Field("", "server", false, Field.Kind.SECTION)));
                        assertEquals(
                                "Ověření blízkosti zařízení",
                                I18n.fieldLabel(
                                        new Field("", "server", false, Field.Kind.PROXIMITY)));
                        assertEquals(
                                "Neúplné údaje",
                                I18n.fieldLabel(new Field("", "", true, Field.Kind.INCOMPLETE)));
                        assertEquals(
                                "1 EUR = 25 CZK (proměnlivý kurz)",
                                I18n.fieldValue(
                                        new Field(
                                                "Rate",
                                                "1 EUR = 25 CZK",
                                                false,
                                                Field.Kind.VARIABLE_RATE)));

                        I18n.use(Language.ENGLISH);
                        assertEquals("Pending operation", I18n.operationTitle(untitled));
                        assertEquals("operation.pending", I18n.operationTitle(operation));
                    } finally {
                        I18n.use(saved);
                    }
                });
    }
}
