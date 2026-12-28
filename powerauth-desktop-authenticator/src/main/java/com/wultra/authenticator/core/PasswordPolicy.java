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

import java.nio.CharBuffer;
import java.util.regex.Pattern;

/**
 * Local checks for newly chosen credentials only. Never change the value used for authentication.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public record PasswordPolicy(
        int minLength, Integer maxLength, boolean numericOnly, boolean checkSimplePasswords) {
    public static final int MAX_MIN_LENGTH = 128;
    public static final PasswordPolicy DEFAULT = new PasswordPolicy(4, false, true);

    private static final Pattern COMMON =
            Pattern.compile(
                    "0852|1004|1122|2000|2001|2580|123123|abc123|1234abcd|abcd1234"
                            + "|(?:pass|password|passw0rd|p@ssw0rd|admin|welcome|letmein|secret|test|heslo|tajné|tajne|ahoj|wultra)"
                            + "(?:1|12|123|1234)?!?"
                            + "|qwerty|qwerty123|qwertyuiop|qwertz|qwertz123|asdf|asdfgh|zxcvbn|iloveyou",
                    Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);

    /** Profiles without a maximum retain the original unbounded policy. */
    public PasswordPolicy(int minLength, boolean numericOnly, boolean checkSimplePasswords) {
        this(minLength, null, numericOnly, checkSimplePasswords);
    }

    /**
     * Checks the configured minimum and ensures the optional inclusive maximum can accommodate it.
     */
    public PasswordPolicy {
        if (minLength < 1 || minLength > MAX_MIN_LENGTH) {
            throw new IllegalArgumentException("Invalid password policy minimum length");
        }
        if (maxLength != null && maxLength < minLength) {
            throw new IllegalArgumentException(
                    "Maximum length must be at least the minimum length");
        }
    }

    /** Return a localization key, or null if the credential passes. The caller owns the array. */
    public String problem(char[] value) {
        if (value == null) return "error.password.short";
        int start = 0, end = value.length;
        if (numericOnly) {
            // Validate the exact input. Never parse a PIN as a number or discard a leading zero.
            for (char c : value) {
                if (c < '0' || c > '9') return "error.password.numericOnly";
            }
        } else {
            while (start < end && space(value[start])) start++;
            while (end > start && space(value[end - 1])) end--;
        }
        int length = Character.codePointCount(value, start, end - start);
        if (length < minLength) return "error.password.short";
        // Surrounding spaces cannot satisfy the minimum, but are part of the actual credential.
        if (maxLength != null && Character.codePointCount(value, 0, value.length) > maxLength) {
            return "error.password.long";
        }
        if (!checkSimplePasswords) return null;

        // CharBuffer lets the matcher inspect the original array without creating a password
        // String.
        if (COMMON.matcher(CharBuffer.wrap(value, start, end - start)).matches()
                || predictable(value, start, end, length)) return "error.password.simple";
        return null;
    }

    /** Identifies surrounding whitespace excluded from the minimum length and pattern checks. */
    private static boolean space(char c) {
        return Character.isWhitespace(c) || Character.isSpaceChar(c);
    }

    /**
     * Reject one repeated character, a repeated pair, and consecutive digits or letters in either
     * direction.
     */
    private static boolean predictable(char[] value, int start, int end, int length) {
        int first = 0, second = 0, previous = 0;
        boolean same = length >= 2, pair = length >= 4 && length % 2 == 0;
        boolean ascending = length >= 3, descending = length >= 3;
        for (int i = 0, offset = start; i < length; i++) {
            int point = Character.codePointAt(value, offset, end);
            offset += Character.charCount(point);
            int current = Character.toLowerCase(point);
            if (i == 0) first = current;
            if (i == 1) second = current;
            same &= current == first;
            pair &= current == (i % 2 == 0 ? first : second);
            if (i > 0) {
                ascending &= consecutive(previous, current);
                descending &= consecutive(current, previous);
            }
            if (!same && !pair && !ascending && !descending) return false;
            previous = current;
        }
        return true;
    }

    /**
     * Detects successive decimal digits, including nine to zero, or adjacent letter code points.
     */
    private static boolean consecutive(int a, int b) {
        if (Character.isDigit(a) && Character.isDigit(b)) {
            return (Character.digit(a, 10) + 1) % 10 == Character.digit(b, 10);
        }
        return b == a + 1 && Character.isLetter(a) && Character.isLetter(b);
    }
}
