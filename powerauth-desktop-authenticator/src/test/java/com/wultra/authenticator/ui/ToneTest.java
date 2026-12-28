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

import com.wultra.authenticator.branding.Palette;

import org.junit.jupiter.api.Test;

import java.awt.Color;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;

import javax.swing.JTextField;
import javax.swing.SwingUtilities;

/**
 * Tests the mapping from deployment colors to Swing component properties.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class ToneTest {
    /**
     * Checks each role's unique profile key and requires six hexadecimal RGB digits after the hash.
     */
    @Test
    void eachThemeRoleHasOneProfileKeyAndOnlyRgbColorsAreAccepted() {
        var keys = new HashSet<String>();
        for (Palette role : Palette.values()) {
            assertTrue(keys.add(role.key()), role.key());
            assertTrue(Palette.validKey(role.key()));
            assertNotNull(Tone.valueOf(role.name()));
        }
        assertFalse(Palette.validKey("primaryFill"));
        assertTrue(Palette.validColor("#a1B2c3"));
        assertFalse(Palette.validColor(null));
        for (String invalid :
                List.of(
                        "white",
                        "#FFF",
                        "#12345678",
                        " #123456",
                        "#12345g",
                        "0x123456",
                        "123456")) {
            assertFalse(Palette.validColor(invalid), invalid);
        }
    }

    /**
     * Verifies live recoloring, atomic rejection of invalid palettes and restoration of defaults.
     */
    @Test
    void partialOverridesRecolorTrackedFieldsAndResetCleanly() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    boolean original = Tone.dark();
                    try {
                        Tone.setDark(false);
                        var field = new JTextField();
                        Tone.bg(field, Tone.FIELD);
                        Tone.fg(field, Tone.INK);
                        var light =
                                new HashMap<>(
                                        Map.of(
                                                "primary", "#003AAA", "field", "#efffff", "text",
                                                "#101010"));
                        Tone.configure(
                                light,
                                Map.of(
                                        "field",
                                        "#203040",
                                        "selection",
                                        "#567890",
                                        "muted",
                                        "#99aaBB"));
                        light.clear();
                        assertEquals(new Color(0x003aaa), Tone.PRIMARY_FILL.color());
                        assertEquals(new Color(0xefffff), field.getBackground());
                        assertEquals(new Color(0x101010), field.getForeground());
                        assertEquals(field.getForeground(), field.getCaretColor());
                        Tone.setDark(true);
                        assertEquals(new Color(0x096799), Tone.PRIMARY_FILL.color());
                        assertEquals(new Color(0x203040), field.getBackground());
                        assertEquals(new Color(0x567890), field.getSelectionColor());
                        assertEquals(new Color(0x99aabb), field.getDisabledTextColor());
                        Tone.setDark(false);
                        assertEquals(new Color(0x003aaa), Tone.PRIMARY_FILL.color());
                        assertThrows(
                                IllegalArgumentException.class,
                                () ->
                                        Tone.configure(
                                                Map.of("primary", "#ffffff"),
                                                Map.of("primary", "red")));
                        assertEquals(new Color(0x003aaa), Tone.PRIMARY_FILL.color());
                        Tone.configure(Map.of(), Map.of());
                        assertEquals(new Color(0xc61660), Tone.PRIMARY_FILL.color());
                        assertEquals(Color.WHITE, field.getBackground());
                    } finally {
                        Tone.configure(Map.of(), Map.of());
                        Tone.setDark(original);
                    }
                });
    }
}
