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

import org.junit.jupiter.api.Test;

import java.awt.Color;
import java.awt.image.BufferedImage;
import java.util.Map;

import javax.swing.JInternalFrame;
import javax.swing.SwingUtilities;

/**
 * Checks window and root pane colors before the main content is ready.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class WindowBackgroundTest {
    /** Paints an empty root pane across theme switches to detect a mismatched first frame. */
    @Test
    void firstPaintAndLiveThemeChangesUseTheBrandedSurface() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    boolean original = Tone.dark();
                    try {
                        Tone.configure(Map.of("surface", "#f0f3ff"), Map.of("surface", "#102030"));
                        Tone.setDark(true);
                        // JInternalFrame has a real Swing root pane without requiring a window
                        // server.
                        var window = new JInternalFrame();
                        var root = window.getRootPane();
                        root.setOpaque(false);
                        DesktopStyle.windowBackground(window, Tone.PAPER);
                        assertFalse(window.isDisplayable());
                        assertTrue(root.isOpaque());
                        root.setSize(10, 10);
                        root.getContentPane()
                                .setVisible(
                                        false); // Simulate the interval before content is ready.
                        for (boolean dark : new boolean[] {true, false, true}) {
                            Tone.setDark(dark);
                            Color expected = new Color(dark ? 0x102030 : 0xf0f3ff);
                            assertEquals(expected, window.getBackground());
                            assertEquals(expected, root.getBackground());
                            var image = new BufferedImage(10, 10, BufferedImage.TYPE_INT_RGB);
                            var g = image.createGraphics();
                            try {
                                root.paint(g);
                            } finally {
                                g.dispose();
                            }
                            assertEquals(expected.getRGB(), image.getRGB(5, 5));
                        }
                    } finally {
                        Tone.configure(Map.of(), Map.of());
                        Tone.setDark(original);
                    }
                });
    }
}
