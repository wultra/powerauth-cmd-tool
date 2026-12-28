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

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Exercises offline checks for new PINs and passwords across deployment policies.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class PasswordPolicyTest {
    /** Checks the minimum in Unicode code points after excluding surrounding whitespace. */
    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"7", "123", "a🔑b", "🔑🔐", "     ", "  123  ", "\u00A0a\tb\u00A0"})
    void minimumCountsCodePointsAndIgnoresSurroundingSpaces(String value) {
        assertEquals(
                "error.password.short",
                PasswordPolicy.DEFAULT.problem(value == null ? null : value.toCharArray()));
    }

    /** Rejects repetition, sequences and common English and Czech passwords regardless of case. */
    @ParameterizedTest
    @ValueSource(
            strings = {
                "0000",
                "1212",
                "232323",
                " 🔑4🔑4 ",
                "aAaAa",
                "1234",
                "4321",
                "7890",
                "0987",
                "abcd",
                "ZYXW",
                "2580",
                "Password1!",
                "abcd1234",
                "pass",
                "  password123  ",
                "QWERTY",
                "qwertz",
                "Admin",
                "HESLO",
                "Heslo123",
                "TAJNÉ"
            })
    void deniesSimplePatternsAndCommonEnglishAndCzechCredentials(String value) {
        assertEquals("error.password.simple", PasswordPolicy.DEFAULT.problem(value.toCharArray()));
    }

    /** Checks that accepted Unicode passwords and PINs retain their original characters. */
    @ParameterizedTest
    @ValueSource(
            strings = {
                "7284",
                "0319",
                "1235",
                "92149",
                "Alfa",
                "a🔑bč",
                "  Čaj s medem  ",
                "můj dlouhý kód"
            })
    void acceptsArbitraryPasswordsWithoutModifyingTheInput(String value) {
        char[] input = value.toCharArray();
        assertNull(PasswordPolicy.DEFAULT.problem(input));
        assertArrayEquals(value.toCharArray(), input);
    }

    /** Requires ASCII digits throughout a PIN and preserves its leading zeros. */
    @Test
    void numericModeChecksTheExactInputAndKeepsLeadingZeros() {
        var policy = new PasswordPolicy(6, true, true);
        char[] pin = "007159".toCharArray();
        assertNull(policy.problem(pin));
        assertArrayEquals("007159".toCharArray(), pin);
        assertEquals("error.password.simple", policy.problem("123456".toCharArray()));
        for (String invalid :
                new String[] {" 007159", "007159 ", "1a3456", "+12345", "１２３４５６", "١٢٣٤٥٦"}) {
            assertEquals("error.password.numericOnly", policy.problem(invalid.toCharArray()));
        }
    }

    /** Verifies that disabling pattern checks leaves the length and numeric rules in force. */
    @Test
    void disablingSimpleChecksDoesNotDisableOtherRequirements() {
        var pin = new PasswordPolicy(6, true, false);
        assertNull(pin.problem("012345".toCharArray()));
        assertNull(pin.problem("0000000".toCharArray()));
        assertEquals("error.password.short", pin.problem("01234".toCharArray()));
        assertEquals("error.password.numericOnly", pin.problem("abcdef".toCharArray()));
        var password = new PasswordPolicy(5, false, false);
        assertNull(password.problem("password".toCharArray()));
        assertNull(password.problem("🔑🔑🔑🔑🔑".toCharArray()));
        assertEquals("error.password.short", password.problem(" 🔑🔑🔑🔑 ".toCharArray()));
        assertEquals("error.password.short", password.problem("     ".toCharArray()));
    }

    /**
     * Counts surrounding spaces toward the inclusive maximum and rejects excess input without
     * truncation.
     */
    @Test
    void inclusiveMaximumCountsTheFullPasswordInUnicodeCodePointsWithoutTruncation() {
        var policy = new PasswordPolicy(4, 6, false, false);
        assertNull(policy.problem("a🔑bč".toCharArray()));
        assertNull(policy.problem(" a🔑bč ".toCharArray()));
        assertEquals("error.password.short", policy.problem(" abc ".toCharArray()));
        char[] overLimit = "a🔑bčXYZ".toCharArray();
        assertEquals("error.password.long", policy.problem(overLimit));
        assertArrayEquals("a🔑bčXYZ".toCharArray(), overLimit);
        assertEquals("error.password.long", policy.problem(" a🔑bčX ".toCharArray()));
        assertThrows(IllegalArgumentException.class, () -> new PasswordPolicy(6, 5, true, true));
    }

    /** Combines an exact six-digit length with the standard pattern checks. */
    @Test
    void equalLimitsRequireAnExactPinAndKeepTheSimpleChecks() {
        var policy = new PasswordPolicy(6, 6, true, true);
        assertEquals("error.password.short", policy.problem("00715".toCharArray()));
        assertNull(policy.problem("007159".toCharArray()));
        assertEquals("error.password.long", policy.problem("0071592".toCharArray()));
        assertEquals("error.password.simple", policy.problem("123456".toCharArray()));
    }

    /**
     * Checks the allowed range of minimums and accepts longer passwords when no maximum is
     * configured.
     */
    @Test
    void configuredMinimumHasBoundsButDoesNotLimitThePasswordLength() {
        assertThrows(IllegalArgumentException.class, () -> new PasswordPolicy(0, false, true));
        assertThrows(IllegalArgumentException.class, () -> new PasswordPolicy(129, false, true));
        assertNull(new PasswordPolicy(1, true, true).problem("7".toCharArray()));
        assertNull(new PasswordPolicy(2, true, true).problem("73".toCharArray()));
        assertNull(new PasswordPolicy(128, false, true).problem("73x".repeat(43).toCharArray()));
    }
}
