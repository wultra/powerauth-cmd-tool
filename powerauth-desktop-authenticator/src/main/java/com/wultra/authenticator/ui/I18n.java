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

import com.wultra.authenticator.core.Language;
import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.Operation.Field;
import com.wultra.authenticator.core.PasswordPolicy;

import java.util.Objects;

/**
 * The Swing event thread owns the UI language. Server text is always displayed verbatim.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class I18n {
    private static Language language = Language.ENGLISH;

    /** All windows share a single language selection. */
    private I18n() {}

    /** Selects the language for subsequent lookups on the Swing event thread. */
    public static void use(Language value) {
        language = Objects.requireNonNull(value);
    }

    /** Returns the language used by the current view. */
    static Language current() {
        return language;
    }

    /**
     * Prefers a plain customer override, otherwise formats the catalog message with its arguments.
     */
    static String tr(String key, Object... arguments) {
        String customerText = BrandText.lookup(language, key);
        return customerText != null ? customerText : language.text(key, arguments);
    }

    /** Chooses validation wording that matches the deployment's PIN or password policy. */
    static String passwordProblem(String key, PasswordPolicy policy) {
        return switch (key) {
            case "error.password.short", "error.password.long" -> passwordLengthHint(policy);
            case "error.password.simple" ->
                    tr(policy.numericOnly() ? "error.password.simplePin" : key);
            case "error.password.mismatch" ->
                    tr(policy.numericOnly() ? "error.password.pinMismatch" : key);
            default -> tr(key);
        };
    }

    /** Describes a minimum, exact length or range in digits or characters. */
    private static String passwordLengthHint(PasswordPolicy policy) {
        int min = policy.minLength();
        Integer max = policy.maxLength();
        if (max == null) {
            return tr(policy.numericOnly() ? "password.minDigits" : "password.minLength", min);
        }
        if (max == min) {
            return tr(policy.numericOnly() ? "password.exactDigits" : "password.exactLength", min);
        }
        return tr(policy.numericOnly() ? "password.rangeDigits" : "password.rangeLength", min, max);
    }

    /** Formats the attempts remaining or an availability message for a negative count. */
    static String attempts(int remaining) {
        return remaining < 0 ? tr("attempts.unavailable") : tr("attempts.remaining", remaining);
    }

    /** Uses the server title unless it is blank, in which case a localized placeholder is shown. */
    static String operationTitle(Operation operation) {
        return operation.title().isBlank() ? tr("operation.pending") : operation.title();
    }

    /** Preserves server labels and translates the captions for client-generated fields. */
    static String fieldLabel(Field field) {
        return switch (field.kind()) {
            case SERVER, VARIABLE_RATE -> field.label();
            case SECTION -> tr("field.section");
            case PROXIMITY -> tr("field.proximity");
            case INCOMPLETE -> tr("field.incomplete");
        };
    }

    /**
     * Preserves supplied values while adding local explanations for missing data or variable rates.
     */
    static String fieldValue(Field field) {
        return switch (field.kind()) {
            case SERVER, SECTION, PROXIMITY -> field.value();
            case INCOMPLETE -> tr("field.incompleteHint");
            case VARIABLE_RATE -> tr("field.variableRate", field.value());
        };
    }
}
