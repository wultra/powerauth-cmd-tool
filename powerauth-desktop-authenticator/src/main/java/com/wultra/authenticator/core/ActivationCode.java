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

import java.util.Locale;

/**
 * Checks four groups of five Base32 characters before an activation request can use the code.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class ActivationCode {
    private static final String BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    /** Prevents construction of this stateless validator. */
    private ActivationCode() {}

    /** Validate the PowerAuth code's Base32 spelling and its CRC-16/ARC typo check locally. */
    public static String validate(String input) throws Failure {
        if (input == null) throw new Failure("error.code.empty");
        String code = input.strip().toUpperCase(Locale.ROOT);
        if (!code.matches("[A-Z2-7]{5}(-[A-Z2-7]{5}){3}")) {
            throw new Failure("error.code.format");
        }
        int crc = 0, index = 0, acc = 0, bits = 0, expected = 0;
        for (int i = 0; i < code.length(); i++) {
            char c = code.charAt(i);
            if (c == '-') continue;
            acc = (acc << 5) | BASE32.indexOf(c);
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                int b = (acc >>> bits) & 255;
                if (index++ < 10) {
                    crc ^= b;
                    for (int j = 0; j < 8; j++) crc = (crc >>> 1) ^ ((crc & 1) == 1 ? 0xA001 : 0);
                } else expected = (expected << 8) | b;
            }
        }
        if (crc != expected || (acc & 15) != 0) throw new Failure("error.code.check");
        return code;
    }
}
