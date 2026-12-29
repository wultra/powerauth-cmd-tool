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

import com.wultra.authenticator.branding.Palette;

import java.awt.Color;
import java.awt.Component;
import java.util.EnumMap;
import java.util.Map;
import java.util.WeakHashMap;

import javax.swing.text.JTextComponent;

/**
 * The app has one appearance for all windows. Keep the roles of Swing properties so they can be
 * recolored on the EDT without rebuilding forms, resetting focus or losing a review. Custom
 * painting looks up the current color directly.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
enum Tone {
    PAPER,
    BG,
    INK,
    DIM,
    EDGE,
    FIELD,
    OUTLINE,
    ACCENT,
    HIGHLIGHT,
    OPERATION_ACCENT,
    OPERATION_HIGHLIGHT,
    PRIMARY_FILL,
    DANGER_FILL,
    ACTION_TEXT,
    SECONDARY_FILL,
    DISABLED,
    MUTED,
    GREEN,
    GREEN_BG,
    AMBER,
    AMBER_BG,
    RED,
    RED_BG,
    RED_EDGE,
    FOCUS,
    SELECTION,
    LOGO;

    private final Palette role = Palette.valueOf(name());
    private static Map<Tone, Color> lightColors = resolve(Map.of(), false);
    private static Map<Tone, Color> darkColors = resolve(Map.of(), true);
    private static boolean dark;
    // Values are enum constants. Neither map keeps discarded components or their contents alive.
    private static final WeakHashMap<Component, Tone> foregrounds = new WeakHashMap<>();
    private static final WeakHashMap<Component, Tone> backgrounds = new WeakHashMap<>();

    /**
     * Resolve both palettes before installing either. Overrides always start from the built-in
     * colors.
     */
    static void configure(Map<String, String> light, Map<String, String> dark) {
        var day = resolve(light, false);
        var night = resolve(dark, true);
        lightColors = day;
        darkColors = night;
        recolor();
    }

    /** Validates the supplied overrides and resolves every color role for one theme. */
    private static Map<Tone, Color> resolve(Map<String, String> overrides, boolean dark) {
        overrides.forEach(
                (key, value) -> {
                    if (!Palette.validKey(key) || !Palette.validColor(value)) {
                        throw new IllegalArgumentException("Invalid palette override");
                    }
                });
        var colors = new EnumMap<Tone, Color>(Tone.class);
        for (Tone tone : values()) {
            colors.put(tone, new Color(tone.role.rgb(overrides, dark)));
        }
        return colors;
    }

    /** Returns this role's color in the active theme. */
    Color color() {
        return (dark ? darkColors : lightColors).get(this);
    }

    /** Reports whether the dark palette is active. */
    static boolean dark() {
        return dark;
    }

    /** Switches palettes and updates registered components when the theme changes. */
    static void setDark(boolean enabled) {
        if (enabled == dark) return;
        dark = enabled;
        recolor();
    }

    /** Reapplies both color roles to the components still reachable in the application. */
    private static void recolor() {
        backgrounds.forEach((c, role) -> c.setBackground(role.color()));
        foregrounds.forEach((c, role) -> role.applyForeground(c));
    }

    /** Applies and remembers a foreground role for future theme changes. */
    static void fg(Component c, Tone role) {
        foregrounds.put(c, role);
        role.applyForeground(c);
    }

    /** Sets the foreground and keeps text selection, caret and disabled colors in sync. */
    private void applyForeground(Component c) {
        c.setForeground(color());
        if (c instanceof JTextComponent t) {
            t.setCaretColor(INK.color());
            t.setSelectionColor(SELECTION.color());
            t.setSelectedTextColor(INK.color());
            t.setDisabledTextColor(MUTED.color());
        }
    }

    /** Applies and remembers a background role for future theme changes. */
    static void bg(Component c, Tone role) {
        backgrounds.put(c, role);
        c.setBackground(role.color());
    }
}
