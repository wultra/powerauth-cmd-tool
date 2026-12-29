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

import static com.wultra.authenticator.ui.Tone.*;

import static org.junit.jupiter.api.Assertions.*;

import com.wultra.authenticator.core.Language;
import com.wultra.authenticator.core.RejectionReason;

import org.junit.jupiter.api.Test;

import java.awt.image.BufferedImage;

import javax.swing.*;

/**
 * Checks themed rendering of language and rejection dropdowns.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class SelectorUITest {
    /**
     * Checks that disabling each selector preserves its value and uses the active theme's colors.
     */
    @Test
    void disabledAndReenabledFieldsFollowThePaletteAcrossThemeChanges() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    boolean original = Tone.dark();
                    try {
                        var language =
                                new LanguageSelector(ignored -> fail("Unexpected language change"));
                        language.configure(Language.DEFAULTS);
                        var reasons = RejectionDialog.reasonSelector();
                        for (boolean dark : new boolean[] {true, false}) {
                            Tone.setDark(dark);
                            for (boolean enabled : new boolean[] {true, false, true}) {
                                language.setEnabled(enabled);
                                reasons.setEnabled(enabled);
                                checkField(
                                        language,
                                        enabled ? SECONDARY_FILL : DISABLED,
                                        enabled ? DIM : MUTED);
                                checkField(
                                        reasons, enabled ? FIELD : DISABLED, enabled ? INK : MUTED);
                                assertEquals(I18n.current(), language.getSelectedItem());
                                assertEquals(RejectionReason.UNKNOWN, reasons.getSelectedItem());
                            }
                        }
                    } finally {
                        Tone.setDark(original);
                    }
                });
    }

    /** Samples the painted field and arrow backgrounds and checks the renderer's text color. */
    private static <T> void checkField(JComboBox<T> box, Tone fill, Tone text) {
        box.setSize(box.getPreferredSize());
        box.doLayout();
        var image = new BufferedImage(box.getWidth(), box.getHeight(), BufferedImage.TYPE_INT_ARGB);
        var g = image.createGraphics();
        try {
            box.printAll(g);
        } finally {
            g.dispose();
        }
        // Sample both the value and the arrow areas, away from text and antialiased edges.
        assertEquals(fill.color().getRGB(), image.getRGB(6, box.getHeight() / 2));
        assertEquals(fill.color().getRGB(), image.getRGB(box.getWidth() - 6, box.getHeight() / 2));
        var cell =
                box.getRenderer()
                        .getListCellRendererComponent(
                                new JList<>(),
                                box.getItemAt(box.getSelectedIndex()),
                                -1,
                                false,
                                false);
        assertEquals(text.color(), cell.getForeground());
    }

    /** Checks that highlighting a different row leaves the check mark on the committed reason. */
    @Test
    void popupKeepsTheCheckMarkOnTheSelectedReasonWhenAnotherRowIsHighlighted() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var reasons = RejectionDialog.reasonSelector();
                    var list = new JList<>(reasons.getModel());
                    var renderer = reasons.getRenderer();
                    int current = reasons.getSelectedIndex();
                    var checked =
                            (JLabel)
                                    renderer.getListCellRendererComponent(
                                            list, RejectionReason.UNKNOWN, current, false, false);
                    assertNotNull(checked.getIcon());
                    assertEquals(PAPER.color(), checked.getBackground());
                    var hover =
                            (JLabel)
                                    renderer.getListCellRendererComponent(
                                            list, reasons.getItemAt(0), 0, true, false);
                    assertNull(hover.getIcon());
                    assertEquals(HIGHLIGHT.color(), hover.getBackground());
                    assertEquals(INK.color(), hover.getForeground());
                });
    }
}
