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

package com.wultra.authenticator.core;

import java.text.MessageFormat;
import java.util.List;
import java.util.Locale;
import java.util.ResourceBundle;

/**
 * Supported interface languages and their corresponding HTTP language tags.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public enum Language {
    ENGLISH("en"),
    CZECH("cs");

    public static final List<Language> DEFAULTS = List.of(values());
    public final String tag;
    private final Locale locale;
    private final ResourceBundle messages;

    /** Loads this language's message bundle without falling back to the host's default locale. */
    Language(String tag) {
        this.tag = tag;
        locale = Locale.forLanguageTag(tag);
        // The root bundle is English. Never fall back to the computer's default language.
        messages =
                ResourceBundle.getBundle(
                        "i18n.messages",
                        locale,
                        ResourceBundle.Control.getNoFallbackControl(
                                ResourceBundle.Control.FORMAT_PROPERTIES));
    }

    /** Returns the locale used for localized resources and formatting. */
    public Locale locale() {
        return locale;
    }

    /**
     * Format only application-owned keys. MessageFormat instances cannot be shared across threads.
     */
    public String text(String key, Object... arguments) {
        String pattern = messages.getString(key);
        return arguments.length == 0
                ? pattern
                : new MessageFormat(pattern, locale).format(arguments);
    }

    /**
     * The profile's first language is the fallback when the preference is absent or unavailable.
     */
    public static Language preferred(List<Language> available, String saved) {
        return available.stream()
                .filter(language -> language.tag.equals(saved))
                .findFirst()
                .orElseGet(available::getFirst);
    }
}
