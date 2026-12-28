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

import java.util.Arrays;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Customer-facing color names and built-in RGB values, independent of Swing.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public enum Palette {
    PAPER("surface", 0xffffff, 0x062536),
    BG("background", 0xf5f7fb, 0x021b28),
    INK("text", 0x192139, 0xe9f5fc),
    DIM("secondaryText", 0x57627a, 0xb8d5e6),
    EDGE("border", 0xdce1ea, 0x28536c),
    FIELD("field", 0xffffff, 0x104b68),
    OUTLINE("outline", 0xa6b1c6, 0x3986ad),
    ACCENT("accent", 0xc61660, 0x39b8ff),
    HIGHLIGHT("highlight", 0xffeff6, 0x073751),
    OPERATION_ACCENT("operationAccent", 0x1353af, 0x39b8ff),
    OPERATION_HIGHLIGHT("operationHighlight", 0xe8f4ff, 0x073751),
    PRIMARY_FILL("primary", 0xc61660, 0x096799),
    DANGER_FILL("danger", 0xba2a38, 0xd3127f),
    ACTION_TEXT("actionText", 0xffffff, 0xffffff),
    SECONDARY_FILL("secondary", 0xffffff, 0x103246),
    DISABLED("disabled", 0xe5e8ef, 0x163d52),
    MUTED("muted", 0x606a7d, 0x9ebdce),
    GREEN("success", 0x087757, 0x7fc000),
    GREEN_BG("successBackground", 0xe9f8f2, 0x15382e),
    AMBER("warning", 0x925008, 0xff9300),
    AMBER_BG("warningBackground", 0xfff6e1, 0x3e3022),
    RED("error", 0xba2a38, 0xff80c4),
    RED_BG("errorBackground", 0xffeff0, 0x3b203d),
    RED_EDGE("errorBorder", 0xefbdc2, 0xaa347e),
    FOCUS("focus", 0x096799, 0x39b8ff),
    SELECTION("selection", 0xcbe9fd, 0x096799),
    LOGO("logo", 0x000000, 0xffffff);

    private static final Set<String> KEYS =
            Arrays.stream(values()).map(Palette::key).collect(Collectors.toUnmodifiableSet());
    private static final Pattern HEX = Pattern.compile("#[0-9A-Fa-f]{6}");

    private final String key;
    private final int light;
    private final int dark;

    /** Associates a profile key with the light and dark defaults in 24-bit RGB. */
    Palette(String key, int light, int dark) {
        this.key = key;
        this.light = light;
        this.dark = dark;
    }

    /** Returns the key used in the profile's color maps. */
    public String key() {
        return key;
    }

    /** Returns the built-in RGB value for the requested theme. */
    public int rgb(boolean darkMode) {
        return darkMode ? dark : light;
    }

    /**
     * Reads this color from a validated override map, falling back to the theme default when
     * absent.
     */
    public int rgb(Map<String, String> overrides, boolean darkMode) {
        String hex = overrides.get(key);
        return hex == null ? rgb(darkMode) : Integer.parseInt(hex, 1, 7, 16);
    }

    /** Checks whether the application recognizes this case-sensitive palette key. */
    public static boolean validKey(String key) {
        return key != null && KEYS.contains(key);
    }

    /** Accepts only opaque RGB colors in the form {@code #RRGGBB}. */
    public static boolean validColor(String color) {
        return color != null && HEX.matcher(color).matches();
    }
}
