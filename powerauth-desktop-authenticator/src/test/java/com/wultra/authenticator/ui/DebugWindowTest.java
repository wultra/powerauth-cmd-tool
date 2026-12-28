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

import com.wultra.authenticator.DebugBuildOnly;
import com.wultra.authenticator.core.Ui;
import com.wultra.authenticator.diagnostics.BuildFeatures;
import com.wultra.authenticator.diagnostics.Diagnostics;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.awt.Component;
import java.awt.Container;
import java.awt.Font;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;

import javax.swing.*;

/**
 * Exercises the diagnostic viewer and capture settings on the Swing event thread.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
class DebugWindowTest {
    /** Resets the shared diagnostics session before and after each test. */
    @BeforeEach
    @AfterEach
    void reset() {
        Diagnostics.start(false);
    }

    /**
     * Checks that logging starts on request and disabling it clears the viewer and stored entries.
     */
    @DebugBuildOnly
    @Test
    void logsOnlyAfterOptInAndDisablingClearsTheDisplayAndBuffer() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var viewer = new DebugWindow();
                    try {
                        var enable = option(viewer, "Enable debug logging");
                        var output = find(viewer, JScrollPane.class).getViewport().getView();
                        var log = assertInstanceOf(JTextArea.class, output);
                        assertEquals(Font.MONOSPACED, log.getFont().getName());
                        assertFalse(log.isEditable());
                        assertTrue(log.isFocusable());
                        assertFalse(enable.isSelected());
                        assertFalse(button(viewer, "Copy log").isEnabled());
                        assertFalse(button(viewer, "Clear log").isEnabled());
                        enable.doClick(0);
                        assertTrue(Diagnostics.enabled());
                        assertEquals("Debug log on", viewer.control().getText());
                        Diagnostics.append("HTTP 400\n<html>Plain response text</html>");
                        viewer.refresh(false);
                        assertEquals(Diagnostics.text(), log.getText());
                        assertTrue(button(viewer, "Copy log").isEnabled());
                        log.selectAll();
                        enable.doClick(0);
                        assertFalse(Diagnostics.enabled());
                        assertEquals("Debug log", viewer.control().getText());
                        assertTrue(log.getText().isEmpty());
                        assertTrue(Diagnostics.text().isEmpty());
                    } finally {
                        viewer.dispose();
                    }
                });
    }

    /**
     * Verifies the plaintext warning, separate consent and clearing of exposed entries on disable.
     */
    @DebugBuildOnly
    @Test
    void unmaskedCaptureRequiresOptInAndDisablingItClearsTheViewer() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var viewer = new DebugWindow();
                    try {
                        var enable = option(viewer, "Enable debug logging");
                        var unmask = option(viewer, "Unmasked HTTP and plaintext");
                        var log =
                                (JTextArea) find(viewer, JScrollPane.class).getViewport().getView();
                        assertFalse(unmask.isEnabled());
                        assertFalse(unmask.isSelected());
                        unmask.doClick(0);
                        assertFalse(Diagnostics.unmasked());
                        enable.doClick(0);
                        assertTrue(unmask.isEnabled());
                        assertFalse(unmask.isSelected());
                        var warning = find(viewer, JTextArea.class);
                        assertTrue(warning.isVisible());
                        assertEquals(
                                warning.getText(),
                                unmask.getAccessibleContext().getAccessibleDescription());
                        for (String phrase :
                                List.of(
                                        "before encryption",
                                        "after decryption",
                                        "activation codes",
                                        "token secrets",
                                        "browser links",
                                        "proximity OTPs",
                                        "Use test accounts only")) {
                            assertTrue(warning.getText().contains(phrase));
                        }
                        Diagnostics.append("Filtered request");
                        unmask.doClick(0);
                        assertTrue(Diagnostics.unmasked());
                        assertFalse(Diagnostics.consoleUnmasked());
                        assertTrue(
                                warning.getText().contains("Closing this window keeps logging on"));
                        assertEquals(Tone.RED.color(), warning.getForeground());
                        assertTrue(viewer.control().getText().contains("Unmasked"));
                        assertEquals(Tone.RED.color(), viewer.control().getForeground());
                        assertTrue(log.getText().contains("Filtered request"));
                        Diagnostics.append("Synthetic HTTP response");
                        viewer.refresh(true);
                        assertTrue(log.getText().contains("Synthetic HTTP response"));
                        assertTrue(button(viewer, "Copy unmasked log").isEnabled());
                        log.selectAll();
                        unmask.doClick(0);
                        assertTrue(Diagnostics.enabled());
                        assertFalse(Diagnostics.unmasked());
                        assertTrue(Diagnostics.text().isEmpty());
                        assertTrue(log.getText().isEmpty());
                        assertFalse(button(viewer, "Copy log").isEnabled());
                        assertEquals("Debug log on", viewer.control().getText());

                        unmask.doClick(0);
                        Diagnostics.append("Synthetic HTTP response");
                        viewer.refresh(true);
                        enable.doClick(0);
                        assertFalse(unmask.isEnabled());
                        assertFalse(unmask.isSelected());
                        assertFalse(Diagnostics.unmasked());
                        assertTrue(log.getText().isEmpty());
                        enable.doClick(0);
                        assertFalse(unmask.isSelected());
                    } finally {
                        viewer.dispose();
                    }
                });
    }

    /** Switches between raw and formatted entries without restarting capture. */
    @DebugBuildOnly
    @Test
    void prettyJsonSwitchesViewsWithoutChangingCaptureOrLosingEntries() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var viewer = new DebugWindow();
                    try {
                        var pretty = option(viewer, "Pretty JSON");
                        var unmask = option(viewer, "Unmasked HTTP and plaintext");
                        var log =
                                (JTextArea) find(viewer, JScrollPane.class).getViewport().getView();
                        assertTrue(pretty.isSelected());
                        assertFalse(pretty.isEnabled());
                        option(viewer, "Enable debug logging").doClick(0);
                        assertFalse(pretty.isEnabled());
                        unmask.doClick(0);
                        assertTrue(pretty.isEnabled());
                        var ticket = Diagnostics.capture();
                        Diagnostics.append(
                                ticket,
                                "filtered",
                                () -> new Diagnostics.Rendered("raw", "pretty"));
                        viewer.refresh(true);
                        String formatted = log.getText();
                        assertTrue(formatted.endsWith("pretty"));
                        pretty.doClick(0);
                        assertTrue(log.getText().endsWith("raw"));
                        assertEquals(Diagnostics.text(false), log.getText());
                        pretty.doClick(0);
                        assertEquals(formatted, log.getText());
                        assertSame(ticket, Diagnostics.capture());
                        unmask.doClick(0);
                        assertFalse(pretty.isEnabled());
                        assertTrue(log.getText().isEmpty());
                        assertTrue(Diagnostics.text(false).isEmpty());
                        assertTrue(Diagnostics.text(true).isEmpty());
                    } finally {
                        viewer.dispose();
                    }
                });
    }

    /** Checks that the warning explains when terminal output survives clearing the viewer. */
    @DebugBuildOnly
    @Test
    void terminalCaptureShowsPersistentOutputWarning() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    Diagnostics.start(true, true);
                    var viewer = new DebugWindow();
                    try {
                        var unmask = option(viewer, "Unmasked HTTP and plaintext");
                        assertTrue(unmask.isSelected());
                        assertTrue(
                                unmask.getAccessibleContext()
                                        .getAccessibleDescription()
                                        .contains("leaves terminal output intact"));
                        unmask.doClick(0);
                        assertFalse(Diagnostics.consoleUnmasked());
                        assertFalse(
                                unmask.getAccessibleContext()
                                        .getAccessibleDescription()
                                        .contains("terminal"));
                    } finally {
                        viewer.dispose();
                    }
                });
    }

    /**
     * Keeps selected text stable until the user requests new entries and clears the log without
     * stopping capture.
     */
    @DebugBuildOnly
    @Test
    void preservesSelectionWhilePollingAndClearsWithoutStoppingLogging() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    Diagnostics.setEnabled(true);
                    Diagnostics.append("HTTP 503");
                    var viewer = new DebugWindow();
                    try {
                        var log =
                                (JTextArea) find(viewer, JScrollPane.class).getViewport().getView();
                        String first = log.getText();
                        log.selectAll();
                        Diagnostics.append("HTTP 429");
                        viewer.refresh(false);
                        assertEquals(first, log.getSelectedText());
                        var latest = button(viewer, "Show latest");
                        assertTrue(latest.isVisible());
                        latest.doClick(0);
                        assertFalse(latest.isVisible());
                        assertEquals(Diagnostics.text(), log.getText());
                        assertTrue(log.getText().endsWith("HTTP 429"));
                        button(viewer, "Clear log").doClick(0);
                        assertTrue(log.getText().isEmpty());
                        assertTrue(Diagnostics.text().isEmpty());
                        assertTrue(Diagnostics.enabled());
                    } finally {
                        viewer.dispose();
                    }
                });
    }

    /**
     * Checks the diagnostics button against the build setting on every page and hides it in
     * previews.
     */
    @Test
    void controlFollowsBuildPolicyOnAllDesktopScreensAndIsAbsentInPreview() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var actions =
                            (Ui.Actions)
                                    java.lang.reflect.Proxy.newProxyInstance(
                                            Ui.class.getClassLoader(),
                                            new Class<?>[] {Ui.Actions.class},
                                            (p, m, args) -> fail(m.getName()));
                    var desktop = new DesktopView(actions, "Test", false, true);
                    var preview = new DesktopView(actions, "Preview", false);
                    try {
                        for (var page : Ui.Page.values()) {
                            var state =
                                    new Ui.State(page, "", List.of(), null, true, true, "", false);
                            desktop.render(state);
                            assertEquals(
                                    BuildFeatures.DEBUG_ENABLED,
                                    children(desktop.content())
                                            .anyMatch(
                                                    c ->
                                                            c instanceof JButton b
                                                                    && b.getText()
                                                                            .startsWith(
                                                                                    "Debug log")));
                            if (BuildFeatures.DEBUG_ENABLED)
                                assertTrue(button(desktop.content(), "Debug log").isEnabled());
                        }
                        assertFalse(
                                children(preview.content())
                                        .anyMatch(
                                                c ->
                                                        c instanceof JButton b
                                                                && b.getText()
                                                                        .startsWith("Debug log")));
                    } finally {
                        desktop.dispose();
                        preview.dispose();
                    }
                });
    }

    /** Traverses descendants in depth-first order, excluding the parent. */
    private static Stream<Component> children(Container parent) {
        return Arrays.stream(parent.getComponents())
                .flatMap(
                        c ->
                                c instanceof Container child
                                        ? Stream.concat(Stream.of(c), children(child))
                                        : Stream.of(c));
    }

    /** Returns the first descendant of the requested type or fails if none exists. */
    private static <T> T find(Container root, Class<T> type) {
        return children(root).filter(type::isInstance).map(type::cast).findFirst().orElseThrow();
    }

    /** Finds a viewer action by its displayed caption. */
    private static JButton button(Container root, String text) {
        return children(root)
                .filter(c -> c instanceof JButton b && text.equals(b.getText()))
                .map(JButton.class::cast)
                .findFirst()
                .orElseThrow();
    }

    /** Finds a capture or display option by its checkbox label. */
    private static JCheckBox option(Container root, String text) {
        return children(root)
                .filter(c -> c instanceof JCheckBox b && text.equals(b.getText()))
                .map(JCheckBox.class::cast)
                .findFirst()
                .orElseThrow();
    }
}
