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

import java.awt.AWTError;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Container;
import java.awt.image.BufferedImage;
import java.io.File;
import java.util.ArrayList;
import java.util.List;

import javax.swing.*;

/**
 * Tests native profile selection, chooser fallback and startup recovery.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class ProfileChooserTest {
    /** Accepts mixed-case JSON extensions and preserves spaces and accented characters in paths. */
    @Test
    void nativeFilterHandlesMixedCaseAndPathsWithSpaces() {
        var dir = new File("Test Profiles");
        assertTrue(ProfileChooser.JSON_FILES.accept(dir, "Žlutý profil.JsOn"));
        assertFalse(ProfileChooser.JSON_FILES.accept(dir, "profile.json.bak"));
        assertFalse(ProfileChooser.JSON_FILES.accept(dir, "profile"));
        var file = new File(dir, "Žlutý profil.JsOn");
        assertEquals(file.toPath(), ProfileChooser.selection(new File[] {file}));
    }

    /** Verifies that only a single selected file yields a profile path. */
    @Test
    void cancelOrUnexpectedMultipleSelectionDoesNotLoadAnything() {
        assertNull(ProfileChooser.selection(new File[0]));
        assertNull(ProfileChooser.selection(new File[] {new File("a.json"), new File("b.json")}));
    }

    /**
     * Checks that native picker failures trigger fallback while selection and cancellation end the
     * flow.
     */
    @Test
    void fallbackOnlyOpensIfTheNativePickerIsUnavailable() {
        var file = new File("Žlutý profil.json").toPath();
        assertSame(file, ProfileChooser.open(() -> file, () -> fail("Already chosen")));
        assertNull(ProfileChooser.open(() -> null, () -> fail("Cancelled")));
        assertSame(
                file,
                ProfileChooser.open(
                        () -> {
                            throw new AWTError("no native dialog");
                        },
                        () -> file));
        assertSame(
                file,
                ProfileChooser.open(
                        () -> {
                            throw new UnsatisfiedLinkError();
                        },
                        () -> file));
        assertSame(
                file,
                ProfileChooser.open(
                        () -> {
                            throw new UnsupportedOperationException();
                        },
                        () -> file));
    }

    /**
     * Checks both palettes, wrapped error text and recovery actions before the main view exists.
     */
    @Test
    void configurationErrorUsesTheWholePaletteBeforeTheMainWindowIsCreated() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    boolean original = Tone.dark();
                    try {
                        for (boolean dark : new boolean[] {true, false}) {
                            Tone.setDark(dark);
                            var decisions = new ArrayList<String>();
                            String message =
                                    "Invalid configuration JSON. Check for duplicate fields and trailing content.";
                            var content =
                                    new ProfileChooser.ProfileError(
                                            message,
                                            () -> decisions.add("cancel"),
                                            () -> decisions.add("retry"));
                            var layout = (BorderLayout) content.getLayout();
                            var heading = (JLabel) layout.getLayoutComponent(BorderLayout.NORTH);
                            var detail = (JTextArea) layout.getLayoutComponent(BorderLayout.CENTER);
                            assertTrue(content.isOpaque());
                            assertEquals(Tone.PAPER.color(), content.getBackground());
                            assertEquals(Tone.INK.color(), heading.getForeground());
                            assertFalse(detail.isOpaque());
                            assertEquals(Tone.DIM.color(), detail.getForeground());
                            assertEquals(message, detail.getText());
                            assertFalse(detail.isEditable());
                            assertTrue(detail.getLineWrap());
                            content.setSize(content.getPreferredSize());
                            layoutTree(content);
                            assertTrue(detail.getHeight() >= detail.getPreferredSize().height);
                            var image =
                                    new BufferedImage(
                                            content.getWidth(),
                                            content.getHeight(),
                                            BufferedImage.TYPE_INT_RGB);
                            var g = image.createGraphics();
                            try {
                                content.printAll(g);
                            } finally {
                                g.dispose();
                            }
                            assertEquals(Tone.PAPER.color().getRGB(), image.getRGB(4, 4));
                            JButton cancel = findCancel(content);
                            assertNotNull(cancel);
                            assertTrue(cancel.getWidth() > 0 && content.choose.getWidth() > 0);
                            cancel.doClick(0);
                            assertEquals(List.of("cancel"), decisions);
                            content.choose.doClick(0);
                            assertEquals(List.of("cancel", "retry"), decisions);
                        }
                    } finally {
                        Tone.setDark(original);
                    }
                });
    }

    /** Lays out each nested panel before the recovery screen is painted offscreen. */
    private static void layoutTree(Container node) {
        node.doLayout();
        for (Component child : node.getComponents())
            if (child instanceof Container c) layoutTree(c);
    }

    /** Returns the first Cancel button in the recovery panel or {@code null} if absent. */
    private static JButton findCancel(Container node) {
        for (Component child : node.getComponents()) {
            if (child instanceof JButton b && "Cancel".equals(b.getText())) return b;
            if (child instanceof Container c) {
                JButton result = findCancel(c);
                if (result != null) return result;
            }
        }
        return null;
    }
}
