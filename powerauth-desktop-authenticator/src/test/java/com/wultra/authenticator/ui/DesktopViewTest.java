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

import static com.wultra.authenticator.core.Ui.*;
import static com.wultra.authenticator.diagnostics.BuildFeatures.DEBUG_ENABLED;

import static org.junit.jupiter.api.Assertions.*;

import com.wultra.authenticator.branding.Branding;
import com.wultra.authenticator.core.Features;
import com.wultra.authenticator.core.KeyProtection;
import com.wultra.authenticator.core.Language;
import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.Operation.Field;
import com.wultra.authenticator.core.PasswordPolicy;
import com.wultra.authenticator.core.PreApproval;
import com.wultra.authenticator.core.RejectionReason;
import com.wultra.authenticator.core.Review;
import com.wultra.authenticator.powerauth.WarningFixture;
import com.wultra.authenticator.ui.DecisionPrompt.Decision;

import org.junit.jupiter.api.Test;

import java.awt.Component;
import java.awt.Container;
import java.awt.event.MouseEvent;
import java.awt.image.BufferedImage;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import javax.swing.*;

/**
 * Exercises the desktop workflow through Swing events and simulated controller updates.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
class DesktopViewTest {
    private static final Instant FUTURE = Instant.parse("2100-01-01T12:00:00Z");
    private static final Operation PAYMENT =
            new Operation(
                    "a",
                    "fixture",
                    "Confirm payment",
                    "Please check the following details.",
                    List.of(new Field("Account", "X".repeat(75), false)),
                    FUTURE,
                    true,
                    "");
    private static final Operation LOGIN =
            new Operation(
                    "b",
                    "fixture",
                    "Login",
                    "Check the origin.",
                    List.of(),
                    FUTURE,
                    false,
                    "restriction.password.disallowed");
    private static final Operation BROWSER =
            new Operation(
                    "c",
                    "fixture",
                    "Confirm sign-in",
                    "Check the origin.",
                    List.of(),
                    FUTURE,
                    false,
                    "restriction.proximity.required",
                    true);

    /**
     * Checks that one refresh control shows progress beside the last sync time during both kinds of
     * refresh.
     */
    @Test
    void singleRefreshPreservesTimeDuringManualAndScheduledWork() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    int[] refreshes = {0};
                    var view =
                            new DesktopView(
                                    new Events() {
                                        /**
                                         * Counts requests from the status bar to detect duplicate
                                         * refreshes.
                                         */
                                        @Override
                                        public void refresh() {
                                            refreshes[0]++;
                                        }
                                    },
                                    "example.test",
                                    false,
                                    true);
                    try {
                        var ready = active(false, PAYMENT);
                        view.render(ready);
                        var root = view.content();
                        root.setSize(800, 620);
                        layout(root);
                        var refresh = button(root, "Refresh");
                        var theme = button(root, "Dark mode");
                        var controls = find(root, JButton.class);
                        assertEquals(
                                1,
                                controls.stream()
                                        .filter(
                                                b ->
                                                        b.getText() != null
                                                                && b.getText()
                                                                        .startsWith("Refresh"))
                                        .count());
                        assertEquals(
                                DEBUG_ENABLED,
                                controls.stream()
                                        .anyMatch(
                                                b ->
                                                        b.getText() != null
                                                                && b.getText()
                                                                        .startsWith("Debug log")));
                        var time =
                                find(root, JLabel.class).stream()
                                        .filter(
                                                l ->
                                                        l.getText() != null
                                                                && l.getText()
                                                                        .startsWith(
                                                                                "Last updated at "))
                                        .findFirst()
                                        .orElseThrow();
                        var stamp = time.getText();
                        var progress = find(root, Spinner.class).getFirst();
                        assertFalse(progress.isVisible());
                        refresh.doClick(0);
                        assertEquals(1, refreshes[0]);
                        for (boolean manual : new boolean[] {true, false}) {
                            view.render(
                                    new State(
                                            Page.ACTIVE,
                                            "",
                                            ready.operations(),
                                            ready.lastSync(),
                                            manual,
                                            false,
                                            "",
                                            false,
                                            null,
                                            3,
                                            null,
                                            !manual));
                            layout(root);
                            assertEquals(stamp, time.getText());
                            assertTrue(progress.isVisible());
                            assertFalse(refresh.isEnabled());
                            assertEquals(!manual, button(root, "Approve").isEnabled());
                            assertEquals(
                                    !manual,
                                    find(root, LanguageSelector.class).getFirst().isEnabled());
                            int left =
                                    SwingUtilities.convertPoint(
                                                    refresh, refresh.getWidth(), 0, root)
                                            .x;
                            int clock = SwingUtilities.convertPoint(time, 0, 0, root).x;
                            int spinner = SwingUtilities.convertPoint(progress, 0, 0, root).x;
                            int right = SwingUtilities.convertPoint(theme, 0, 0, root).x;
                            assertTrue(
                                    left < clock
                                            && clock + time.getWidth() < spinner
                                            && spinner < right);
                            if (DEBUG_ENABLED) {
                                var log = button(root, "Debug log");
                                assertTrue(
                                        SwingUtilities.convertPoint(log, log.getWidth(), 0, root).x
                                                <= right);
                            }
                        }
                        view.render(ready);
                        assertTrue(find(root, LanguageSelector.class).getFirst().isEnabled());
                        assertFalse(progress.isVisible());
                        assertTrue(refresh.isEnabled());
                    } finally {
                        view.dispose();
                    }
                });
    }

    /**
     * Checks that hiding management actions leaves operation decisions and blocked device recovery
     * available.
     */
    @Test
    void managementButtonsAreOptionalIndependentlyOfDecisionsAndBlockedDeviceRecovery()
            throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    for (Features features :
                            List.of(
                                    new Features(false, true, true, true, true),
                                    new Features(true, false, true, true, true),
                                    new Features(false, false, true, true, true))) {
                        var view =
                                new DesktopView(
                                        new Events(), "example.test", false, false, features);
                        try {
                            view.render(active(false, PAYMENT));
                            var root = view.content();
                            var labels =
                                    find(root, JButton.class).stream()
                                            .map(JButton::getText)
                                            .toList();
                            assertEquals(
                                    features.changePassword(),
                                    labels.contains("Change PIN/password"));
                            assertEquals(
                                    features.removeActivation(),
                                    labels.contains("Remove activation"));
                            assertTrue(button(root, "Approve").isEnabled());
                            assertTrue(button(root, "Reject").isEnabled());
                            view.render(
                                    new State(
                                            Page.BLOCKED,
                                            "device",
                                            List.of(),
                                            Instant.now(),
                                            false,
                                            false,
                                            "",
                                            false));
                            assertTrue(button(root, "Start new activation…").isEnabled());
                        } finally {
                            view.dispose();
                        }
                    }
                });
    }

    /**
     * Verifies that local removal requires a current, explicit confirmation while the device is
     * blocked.
     */
    @Test
    void startingOverOnBlockedDeviceRequiresExplicitLocalConfirmation() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    int[] resets = {0};
                    var view =
                            new DesktopView(
                                    new Events() {
                                        /**
                                         * Counts local resets so cancellation and stale clicks can
                                         * be checked for side effects.
                                         */
                                        @Override
                                        public void reset() {
                                            resets[0]++;
                                        }
                                    },
                                    "example.test",
                                    false);
                    var blocked =
                            new State(
                                    Page.BLOCKED,
                                    "device",
                                    List.of(),
                                    Instant.now(),
                                    false,
                                    false,
                                    "",
                                    false);
                    var root = view.content();
                    try {
                        view.render(blocked);
                        button(root, "Start new activation…").doClick(0);
                        assertTrue(hasText(root, "from this device only"));
                        button(root, "Cancel").doClick(0);
                        assertEquals(0, resets[0]);
                        button(root, "Start new activation…").doClick(0);
                        var stale = button(root, "Remove locally");
                        view.render(active(false, PAYMENT));
                        stale.doClick(0);
                        assertEquals(0, resets[0]);
                        view.render(blocked);
                        button(root, "Start new activation…").doClick(0);
                        view.render(
                                new State(
                                        Page.BLOCKED,
                                        "device",
                                        List.of(),
                                        null,
                                        false,
                                        true,
                                        "",
                                        true));
                        assertFalse(button(root, "Remove locally").isEnabled());
                        view.render(blocked);
                        button(root, "Remove locally").doClick(0);
                        assertEquals(1, resets[0]);
                        view.render(
                                new State(
                                        Page.WELCOME,
                                        "",
                                        List.of(),
                                        null,
                                        false,
                                        false,
                                        "",
                                        false));
                        assertEquals(3, find(root, JTextField.class).size());
                    } finally {
                        view.dispose();
                    }
                });
    }

    /**
     * Switches languages while preserving input and refreshes operations only when active.
     */
    @Test
    void languageChoicePreservesInputAndSelectionAndRefreshesOperations() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var changes = new ArrayList<Language>();
                    int[] refreshed = {0};
                    var view =
                            new DesktopView(
                                    new Events() {
                                        /** Counts the requests for translated operation text. */
                                        @Override
                                        public void refresh() {
                                            refreshed[0]++;
                                        }
                                    },
                                    "example.test",
                                    false,
                                    true);
                    try {
                        view.configureLanguages(Language.DEFAULTS, changes::add);
                        var root = view.content();
                        view.render(
                                new State(
                                        Page.WELCOME,
                                        "",
                                        List.of(),
                                        null,
                                        false,
                                        false,
                                        "error.code.check",
                                        true));
                        assertTrue(hasText(root, "Check the activation code for typing errors."));
                        var field = find(root, JPasswordField.class).getFirst();
                        field.setText("test");
                        var selector = find(root, LanguageSelector.class).getFirst();
                        assertEquals(Language.ENGLISH, selector.getSelectedItem());
                        assertEquals(2, selector.getItemCount());
                        selector.setSelectedItem(Language.CZECH);
                        assertEquals("Jazyk", selector.getAccessibleContext().getAccessibleName());
                        assertTrue(
                                hasText(
                                        root,
                                        "Zkontrolujte, zda jste aktivační kód zadali správně."));
                        assertFalse(hasText(root, "error.code.check"));
                        assertEquals(4, field.getDocument().getLength());
                        assertTrue(field.echoCharIsSet());
                        assertTrue(hasText(root, "Zadejte aktivační kód"));
                        assertFalse(button(root, "Aktivovat").isEnabled());
                        assertEquals(0, refreshed[0]);
                        view.render(active(false, PAYMENT, LOGIN));
                        var list = find(root, JList.class).getFirst();
                        list.setSelectedIndex(1);
                        assertTrue(button(root, "Obnovit").isEnabled());
                        selector.setSelectedItem(Language.ENGLISH);
                        assertEquals(1, refreshed[0]);
                        assertEquals(LOGIN, find(root, JList.class).getFirst().getSelectedValue());
                        assertTrue(button(root, "Refresh").isEnabled());
                        assertEquals(List.of(Language.CZECH, Language.ENGLISH), changes);
                        view.configureLanguages(List.of(Language.ENGLISH), ignored -> fail());
                        assertTrue(find(root, LanguageSelector.class).isEmpty());
                    } finally {
                        I18n.use(Language.ENGLISH);
                        view.dispose();
                    }
                });
    }

    /** Checks that only operating system key protection shows the localized fallback warning. */
    @Test
    void fallbackWarningReflectsTheActualKeyAndLanguage() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var view = new DesktopView(new Events(), "example.test", false);
                    var root = view.content();
                    try {
                        var selector = find(root, LanguageSelector.class).getFirst();
                        view.configureLanguages(
                                List.of(Language.CZECH, Language.ENGLISH), ignored -> {});
                        assertEquals(Language.CZECH, selector.getItemAt(0));
                        assertEquals(Language.ENGLISH, selector.getSelectedItem());
                        for (var mode :
                                List.of(
                                        KeyProtection.NONE,
                                        KeyProtection.HARDWARE,
                                        KeyProtection.OPERATING_SYSTEM)) {
                            view.render(
                                    new State(
                                            Page.CONFIRM,
                                            "",
                                            List.of(),
                                            null,
                                            false,
                                            false,
                                            "",
                                            false,
                                            null,
                                            3,
                                            null,
                                            false,
                                            mode));
                            var warning =
                                    find(root, JLabel.class).stream()
                                            .filter(
                                                    label ->
                                                            label.getToolTipText() != null
                                                                    && label.getToolTipText()
                                                                            .contains(
                                                                                    "without hardware wrapping"))
                                            .findFirst()
                                            .orElseThrow();
                            assertEquals(
                                    mode == KeyProtection.OPERATING_SYSTEM, warning.isVisible());
                            assertEquals(
                                    warning.getToolTipText(),
                                    warning.getAccessibleContext().getAccessibleName());
                            if (warning.isVisible()) {
                                assertNotNull(warning.getIcon());
                                selector.setSelectedItem(Language.CZECH);
                                assertTrue(warning.getToolTipText().contains("operační systém"));
                                view.render(active(false, PAYMENT));
                                assertFalse(warning.isVisible());
                            }
                        }
                    } finally {
                        I18n.use(Language.ENGLISH);
                        view.dispose();
                    }
                });
    }

    /** Checks the English caption for each rejection reason sent to the server. */
    @Test
    void rejectionReasonsHaveHumanReadableLabels() {
        assertEquals(
                "The operation data is incorrect",
                RejectionDialog.rejectionLabel(RejectionReason.INCORRECT_DATA));
        assertEquals(
                "I did not submit this operation",
                RejectionDialog.rejectionLabel(RejectionReason.UNEXPECTED_OPERATION));
        assertEquals(
                "I prefer not to say", RejectionDialog.rejectionLabel(RejectionReason.UNKNOWN));
    }

    /** Checks the neutral default and permits a single rejection of the unchanged payment. */
    @Test
    void rejectionDefaultsToUnknownAndOnlySubmitsOnceForTheOriginalOperation() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var reasons = RejectionDialog.reasonSelector();
                    assertEquals(RejectionReason.UNKNOWN, reasons.getSelectedItem());
                    assertEquals(RejectionReason.values().length, reasons.getItemCount());

                    var rejected = new ArrayList<RejectionReason>();
                    var events =
                            new Events() {
                                /**
                                 * Records the selected reason only after verifying the rejected
                                 * payment.
                                 */
                                @Override
                                public void reject(Operation operation, RejectionReason reason) {
                                    assertEquals(PAYMENT, operation);
                                    rejected.add(reason);
                                }
                            };
                    var original = active(false, PAYMENT);
                    var prompt = new DecisionPrompt(Decision.REJECT, PAYMENT, original);
                    var changed =
                            new Operation(
                                    PAYMENT.id(),
                                    "new data",
                                    PAYMENT.title(),
                                    PAYMENT.message(),
                                    PAYMENT.fields(),
                                    FUTURE,
                                    true,
                                    "");
                    assertFalse(
                            prompt.submit(
                                    active(false, changed), events, null, RejectionReason.UNKNOWN));
                    prompt.dismiss(events);
                    assertFalse(prompt.submit(original, events, null, RejectionReason.UNKNOWN));

                    var next = new DecisionPrompt(Decision.REJECT, PAYMENT, original);
                    reasons.setSelectedItem(RejectionReason.UNEXPECTED_OPERATION);
                    assertTrue(
                            next.submit(
                                    original,
                                    events,
                                    null,
                                    (RejectionReason) reasons.getSelectedItem()));
                    assertFalse(next.submit(original, events, null, RejectionReason.UNKNOWN));
                    assertEquals(List.of(RejectionReason.UNEXPECTED_OPERATION), rejected);
                });
    }

    /** Checks unknown, singular and plural attempt counts in Czech and English. */
    @Test
    void attemptCounterUsesTheSamePluralRulesAcrossScreens() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    Language saved = I18n.current();
                    try {
                        I18n.use(Language.CZECH);
                        assertEquals("Počet pokusů není znám", I18n.attempts(-1));
                        assertEquals("Zbývá 0 pokusů", I18n.attempts(0));
                        assertEquals("Zbývá 1 pokus", I18n.attempts(1));
                        assertEquals("Zbývají 2 pokusy", I18n.attempts(2));
                        assertEquals("Zbývají 4 pokusy", I18n.attempts(4));
                        assertEquals("Zbývá 5 pokusů", I18n.attempts(5));
                        I18n.use(Language.ENGLISH);
                        assertEquals("Attempts unavailable", I18n.attempts(-1));
                        assertEquals("1 attempt left", I18n.attempts(1));
                        assertEquals("2 attempts left", I18n.attempts(2));
                    } finally {
                        I18n.use(saved);
                    }
                });
    }

    /** Paints every page offscreen and checks that labels treat markup as plain text. */
    @Test
    void allScreensRenderAndTreatRemoteTextAsPlainText() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var view = new DesktopView(new Events(), "Preview", false);
                    var image = new BufferedImage(800, 620, BufferedImage.TYPE_INT_RGB);
                    var g = image.createGraphics();
                    try {
                        for (Page page : Page.values()) {
                            view.render(
                                    new State(
                                            page,
                                            "1234 5678",
                                            List.of(PAYMENT, LOGIN),
                                            null,
                                            false,
                                            false,
                                            "operation.approved",
                                            false));
                            JComponent root = view.content();
                            root.setSize(800, 620);
                            layout(root);
                            layout(root);
                            root.printAll(g);
                        }
                        var remote = DesktopStyle.label("<html><b>test</b>", 13, false, Tone.INK);
                        assertNull(remote.getClientProperty("html"));
                    } finally {
                        g.dispose();
                        view.dispose();
                    }
                });
    }

    /**
     * Changes themes while preserving selection and masked input, then checks a newly opened
     * prompt.
     */
    @Test
    void darkModeKeepsSelectionAndInputAndAlsoRestylesNewDialogs() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var changes = new ArrayList<Boolean>();
                    var view = new DesktopView(new Events(), "Test", false, true);
                    try {
                        view.configureAppearance(false, changes::add);
                        view.render(
                                new State(
                                        Page.WELCOME,
                                        "",
                                        List.of(),
                                        null,
                                        false,
                                        false,
                                        "",
                                        false));
                        var root = view.content();
                        var field = find(root, JPasswordField.class).getFirst();
                        field.setText("test");
                        button(root, "Dark mode").doClick(0);
                        assertEquals(new java.awt.Color(0x021b28), root.getBackground());
                        assertEquals(new java.awt.Color(0x104b68), field.getBackground());
                        assertEquals(4, field.getDocument().getLength());
                        assertTrue(field.echoCharIsSet());
                        view.render(active(false, PAYMENT, LOGIN));
                        var list = find(root, JList.class).getFirst();
                        list.setSelectedIndex(1);
                        button(root, "Light mode").doClick(0);
                        assertEquals(LOGIN, list.getSelectedValue());
                        assertEquals(java.awt.Color.WHITE, list.getBackground());
                        button(root, "Dark mode").doClick(0);
                        assertEquals(LOGIN, list.getSelectedValue());
                        assertEquals(new java.awt.Color(0x062536), list.getBackground());
                        assertEquals(List.of(true, false, true), changes);
                        button(root, "Remove activation").doClick(0);
                        var dialog = view.pinContent();
                        assertEquals(Tone.PAPER.color(), dialog.getBackground());
                        assertEquals(
                                Tone.FIELD.color(),
                                find(dialog, JPasswordField.class).getFirst().getBackground());
                        dialog.cancel();
                        // Restoring an existing preference must never trigger the save hook.
                        view.configureAppearance(false, ignored -> fail());
                        assertEquals(java.awt.Color.WHITE, list.getBackground());
                    } finally {
                        Tone.setDark(false);
                        view.dispose();
                    }
                });
    }

    /**
     * Checks that each reveal button affects only its own field and resets on focus loss or
     * clearing.
     */
    @Test
    void eyesAreIndependentAndRemaskWhenFocusLeavesOrInputIsCleared() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var view = new DesktopView(new Events(), "Test", false);
                    try {
                        view.render(
                                new State(
                                        Page.WELCOME,
                                        "",
                                        List.of(),
                                        null,
                                        false,
                                        false,
                                        "",
                                        false));
                        var root = view.content();
                        var fields = find(root, JPasswordField.class);
                        assertEquals(2, fields.size());
                        assertEquals(2, find(root, PasswordVisibility.class).size());
                        var pin = fields.getFirst();
                        var eye = find(pin, PasswordVisibility.class).getFirst();
                        assertFalse(eye.isEnabled());
                        assertTrue(pin.echoCharIsSet());
                        pin.setText("a long test value ".repeat(10));
                        pin.setSize(300, 42);
                        pin.doLayout();
                        assertTrue(eye.getX() >= pin.getWidth() - pin.getInsets().right);
                        assertTrue(eye.getX() + eye.getWidth() <= pin.getWidth());
                        assertEquals(
                                "Show password", eye.getAccessibleContext().getAccessibleName());
                        eye.doClick(0);
                        assertEquals(
                                "Hide password", eye.getAccessibleContext().getAccessibleName());
                        assertFalse(pin.echoCharIsSet());
                        assertTrue(fields.getLast().echoCharIsSet());
                        assertTrue(pin.getDocument().getLength() > 0);
                        var lost =
                                new java.awt.event.FocusEvent(
                                        pin,
                                        java.awt.event.FocusEvent.FOCUS_LOST,
                                        false,
                                        fields.getLast());
                        for (var listener : pin.getFocusListeners()) listener.focusLost(lost);
                        assertTrue(pin.echoCharIsSet());
                        eye.doClick(0);
                        assertFalse(pin.echoCharIsSet());
                        pin.setText("");
                        assertTrue(pin.echoCharIsSet());
                        assertFalse(eye.isEnabled());
                        view.render(
                                new State(
                                        Page.CONFIRM,
                                        "",
                                        List.of(),
                                        null,
                                        false,
                                        false,
                                        "",
                                        false));
                        assertEquals(1, find(root, PasswordVisibility.class).size());
                        assertTrue(find(root, JPasswordField.class).getFirst().echoCharIsSet());
                    } finally {
                        view.dispose();
                    }
                });
    }

    /**
     * Checks that approval and removal restore masking and ignore reveal clicks during submission.
     */
    @Test
    void bothPinActionsMaskAgainOnSubmitAndNeverResubmitFromTheEye() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var calls = new ArrayList<String>();
                    var view =
                            new DesktopView(
                                    new Events() {
                                        /**
                                         * Records removal requests to detect extra submissions from
                                         * the reveal button.
                                         */
                                        @Override
                                        public void remove(char[] password) {
                                            calls.add("Remove activation");
                                        }

                                        /**
                                         * Records approvals to detect extra submissions from the
                                         * reveal button.
                                         */
                                        @Override
                                        public void approve(
                                                Operation op,
                                                char[] password,
                                                long reference,
                                                Review.Completion review) {
                                            calls.add("Approve");
                                        }
                                    },
                                    "Test",
                                    false);
                    try {
                        for (String action : List.of("Approve", "Remove activation")) {
                            view.render(attemptState(PAYMENT, null, 2, false, null));
                            button(view.content(), action).doClick(0);
                            var pane = view.pinContent();
                            var pin = find(pane, JPasswordField.class).getFirst();
                            var eye = find(pin, PasswordVisibility.class).getFirst();
                            pin.setText("test");
                            eye.doClick(0);
                            assertFalse(pin.echoCharIsSet());
                            assertTrue(calls.isEmpty());
                            pin.postActionEvent();
                            assertTrue(pin.echoCharIsSet());
                            assertFalse(eye.isSelected());
                            assertFalse(eye.isEnabled());
                            eye.doClick(0);
                            assertEquals(List.of(action), calls);
                            calls.clear();
                            view.render(attemptState(PAYMENT, null, 2, true, null));
                            view.render(
                                    attemptState(
                                            PAYMENT,
                                            null,
                                            1,
                                            false,
                                            action.equals("Approve")
                                                    ? new ApprovalRetry(PAYMENT, 0, null)
                                                    : RemovalRetry.INSTANCE));
                            assertSame(pane, view.pinContent());
                            assertTrue(pin.echoCharIsSet());
                            assertEquals(0, pin.getDocument().getLength());
                            pane.cancel();
                        }
                    } finally {
                        view.dispose();
                    }
                });
    }

    /**
     * Checks that a six-digit PIN policy applies to new credentials while an existing password
     * remains usable.
     */
    @Test
    void numericProfileGuidesSetupAndChangeWithoutRestrictingTheCurrentPassword() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var view = new DesktopView(new Events(), "Preview", false);
                    var root = view.content();
                    var policy = new PasswordPolicy(6, 6, true, false);
                    Language original = I18n.current();
                    try {
                        view.render(
                                new State(
                                        Page.WELCOME,
                                        "",
                                        List.of(),
                                        null,
                                        false,
                                        false,
                                        "",
                                        false,
                                        null,
                                        3,
                                        null,
                                        false,
                                        KeyProtection.NONE,
                                        policy));
                        var fields = find(root, JTextField.class);
                        fields.getFirst().setText("test-code");
                        var activate = button(root, "Activate");
                        assertTrue(hasText(root, "Use exactly 6 digits (0–9)."));
                        var languages = find(root, LanguageSelector.class).getFirst();
                        languages.setSelectedItem(Language.CZECH);
                        assertTrue(hasText(root, "Použijte přesně 6 číslic (0–9)."));
                        fields.get(1).setText("0123456");
                        fields.get(2).setText("0123456");
                        assertFalse(activate.isEnabled());
                        assertTrue(hasText(root, "Použijte přesně 6 číslic (0–9)."));
                        fields.get(1).setText("00123x");
                        fields.get(2).setText("00123x");
                        assertFalse(activate.isEnabled());
                        assertTrue(hasText(root, "Použijte pouze číslice 0–9."));
                        fields.get(1).setText("012345");
                        fields.get(2).setText("012345");
                        assertTrue(activate.isEnabled());
                        languages.setSelectedItem(Language.ENGLISH);

                        view.render(
                                new State(
                                        Page.ACTIVE,
                                        "",
                                        List.of(PAYMENT),
                                        Instant.now(),
                                        false,
                                        false,
                                        "",
                                        false,
                                        null,
                                        3,
                                        null,
                                        false,
                                        KeyProtection.NONE,
                                        policy));
                        button(root, "Change PIN/password").doClick(0);
                        var pane = view.pinContent();
                        var passwords = find(pane, JPasswordField.class);
                        var save = button(pane, "Save changes");
                        passwords.getFirst().setText("old password");
                        passwords.get(1).setText("0123456");
                        passwords.get(2).setText("0123456");
                        assertFalse(save.isEnabled());
                        assertTrue(hasText(pane, "Use exactly 6 digits (0–9)."));
                        passwords.get(1).setText("7492");
                        passwords.get(2).setText("7492");
                        assertFalse(save.isEnabled());
                        assertTrue(hasText(pane, "Use exactly 6 digits (0–9)."));
                        passwords.get(1).setText("012345");
                        assertFalse(save.isEnabled());
                        passwords.get(2).setText("012345");
                        assertTrue(save.isEnabled());
                    } finally {
                        view.dispose();
                        I18n.use(original);
                    }
                });
    }

    /**
     * Checks localized validation of short and common credentials before activation or password
     * change.
     */
    @Test
    void newCredentialsAreCheckedBeforeSetupOrChangeAndUseTheCurrentLanguage() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var view = new DesktopView(new Events(), "Preview", false);
                    var root = view.content();
                    Language original = I18n.current();
                    try {
                        view.render(
                                new State(
                                        Page.WELCOME,
                                        "",
                                        List.of(),
                                        null,
                                        false,
                                        false,
                                        "",
                                        false));
                        var fields = find(root, JTextField.class);
                        fields.getFirst().setText("test-code");
                        var activate = button(root, "Activate");
                        assertTrue(hasText(root, "Use at least 4 characters."));
                        fields.get(1).setText("825");
                        fields.get(2).setText("825");
                        fields.get(2).postActionEvent();
                        assertFalse(activate.isEnabled());
                        assertTrue(hasText(root, "Use at least 4 characters."));
                        fields.get(1).setText("1234");
                        fields.get(2).setText("1234");
                        assertFalse(activate.isEnabled());
                        assertTrue(hasText(root, "Avoid common passwords"));
                        var languages = find(root, LanguageSelector.class).getFirst();
                        languages.setSelectedItem(Language.CZECH);
                        assertTrue(hasText(root, "Vyhněte se běžným heslům"));
                        fields.get(1).setText("4927");
                        fields.get(2).setText("4927");
                        assertTrue(activate.isEnabled());
                        languages.setSelectedItem(Language.ENGLISH);

                        view.render(active(false, PAYMENT));
                        button(root, "Change PIN/password").doClick(0);
                        var pane = view.pinContent();
                        var passwords = find(pane, JPasswordField.class);
                        var save = button(pane, "Save changes");
                        passwords
                                .getFirst()
                                .setText("7"); // Existing credentials can predate the policy.
                        for (String invalid :
                                List.of("123", "0000", "1212", "password", "Heslo123")) {
                            passwords.get(1).setText(invalid);
                            passwords.get(2).setText(invalid);
                            assertFalse(save.isEnabled());
                            passwords.get(2).postActionEvent();
                            assertSame(pane, view.pinContent());
                            assertTrue(
                                    hasText(
                                            pane,
                                            invalid.length() < 4
                                                    ? "Use at least 4"
                                                    : "Avoid common"));
                        }
                        passwords.get(1).setText("a🔑bč");
                        passwords.get(2).setText("a🔑bč");
                        assertTrue(save.isEnabled());
                        assertFalse(hasText(pane, "Avoid common"));
                    } finally {
                        view.dispose();
                        I18n.use(original);
                    }
                });
    }

    /** Checks that a toast preserves the panel layout and stays dismissed across repeated polls. */
    @Test
    void toastsFloatAboveOperationsWithoutMovingThemOrReappearingOnPoll() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var view = new DesktopView(new Events(), "Preview", false);
                    try {
                        var ready = active(false, PAYMENT, LOGIN);
                        view.render(ready);
                        var root = view.content();
                        root.setSize(800, 620);
                        layout(root);
                        var operationsPane = find(root, OperationsPane.class).getFirst();
                        var list = find(root, JList.class).getFirst();
                        list.setSelectedIndex(1);
                        var bounds =
                                SwingUtilities.convertRectangle(
                                        operationsPane.getParent(),
                                        operationsPane.getBounds(),
                                        root);
                        var layer = find(root, ToastLayer.class).getFirst();
                        var toast =
                                (JPanel) layer.getComponentsInLayer(JLayeredPane.POPUP_LAYER)[0];
                        assertFalse(toast.isVisible());
                        var success =
                                new State(
                                        Page.ACTIVE,
                                        "",
                                        ready.operations(),
                                        ready.lastSync(),
                                        false,
                                        false,
                                        "operation.approved",
                                        false);
                        view.render(success);
                        layout(root);
                        assertTrue(toast.isVisible());
                        assertTrue(hasText(toast, "Operation approved."));
                        assertTrue(toast.getWidth() < root.getWidth() / 2);
                        assertTrue(toast.getBounds().intersects(operationsPane.getBounds()));
                        assertEquals(
                                bounds,
                                SwingUtilities.convertRectangle(
                                        operationsPane.getParent(),
                                        operationsPane.getBounds(),
                                        root));
                        button(toast, "×").doClick(0);
                        view.render(success);
                        assertFalse(toast.isVisible());
                        view.render(
                                new State(
                                        Page.ACTIVE,
                                        "",
                                        ready.operations(),
                                        ready.lastSync(),
                                        false,
                                        true,
                                        "error.password.uncertain",
                                        true));
                        layout(root);
                        assertTrue(toast.isVisible());
                        assertTrue(hasText(toast, "The list may be out of date."));
                        assertTrue(layer.getBounds().contains(toast.getBounds()));
                        var body = find(toast, JTextArea.class).getFirst();
                        assertTrue(body.getHeight() >= body.getPreferredSize().height);
                        assertEquals(
                                bounds,
                                SwingUtilities.convertRectangle(
                                        operationsPane.getParent(),
                                        operationsPane.getBounds(),
                                        root));
                        view.render(ready);
                        layout(root);
                        assertFalse(toast.isVisible());
                        assertEquals(
                                bounds,
                                SwingUtilities.convertRectangle(
                                        operationsPane.getParent(),
                                        operationsPane.getBounds(),
                                        root));
                        assertEquals(LOGIN, list.getSelectedValue());
                        view.render(success);
                        assertTrue(toast.isVisible());
                    } finally {
                        view.dispose();
                    }
                });
    }

    /**
     * Checks exact password matching including spaces and replaces the cleared setup form with
     * progress.
     */
    @Test
    void validatesPasswordWithoutChangingWhitespaceAndClearsFieldsAfterSubmit() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    Events events = new Events();
                    var view = new DesktopView(events, "Preview", false);
                    view.render(
                            new State(Page.WELCOME, "", List.of(), null, false, false, "", false));
                    var root = view.content();
                    var fields = find(root, JTextField.class);
                    var activate = button(root, "Activate");
                    assertEquals(3, fields.size());
                    fields.get(0).setText("test-code");
                    fields.get(1).setText(" fixture ");
                    assertFalse(activate.isEnabled());
                    fields.get(2).setText("fixture");
                    assertFalse(activate.isEnabled());
                    fields.get(2).setText(" fixture ");
                    assertTrue(activate.isEnabled());
                    activate.doClick(0);
                    assertEquals(1, events.activations);
                    var language = find(root, LanguageSelector.class).getFirst();
                    assertFalse(language.isEnabled());
                    for (var field : fields) {
                        assertEquals(0, field.getDocument().getLength());
                        assertFalse(field.isEnabled());
                    }
                    assertTrue(find(root, JTextField.class).isEmpty());
                    assertEquals(
                            1,
                            find(root, Spinner.class).stream()
                                    .filter(Component::isVisible)
                                    .count());
                    assertFalse(activate.isEnabled());
                    activate.doClick(0);
                    assertEquals(1, events.activations);
                    view.render(
                            new State(Page.WELCOME, "", List.of(), null, true, false, "", false));
                    assertEquals(
                            1,
                            find(root, Spinner.class).stream()
                                    .filter(Component::isVisible)
                                    .count());
                    view.render(
                            new State(
                                    Page.WELCOME,
                                    "",
                                    List.of(),
                                    null,
                                    false,
                                    false,
                                    "error.code.check",
                                    true));
                    assertTrue(find(root, Spinner.class).stream().noneMatch(Component::isVisible));
                    assertTrue(hasText(root, "Check the activation code for typing errors."));
                    assertTrue(language.isEnabled());
                    assertEquals(3, find(root, JTextField.class).size());
                    assertTrue(fields.getFirst().isEnabled());
                    view.dispose();
                });
    }

    /**
     * Tracks selection across reordering and removal and disables decisions on stale or expired
     * operations.
     */
    @Test
    void selectionSurvivesReorderButNotRemovalAndStaleOrExpiredDecisionsAreDisabled()
            throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var view = new DesktopView(new Events(), "Preview", false);
                    var root = view.content();
                    view.render(active(false, PAYMENT, LOGIN));
                    var list = find(root, JList.class).getFirst();
                    assertEquals(PAYMENT, list.getSelectedValue());
                    assertTrue(button(root, "Approve").isEnabled());
                    list.setSelectedIndex(1);
                    assertFalse(button(root, "Approve").isEnabled());
                    assertTrue(button(root, "Reject").isEnabled());
                    view.render(active(false, LOGIN, PAYMENT));
                    assertEquals(LOGIN, list.getSelectedValue());
                    view.render(active(false, PAYMENT));
                    assertTrue(list.isSelectionEmpty());
                    list.setSelectedIndex(0);
                    view.render(active(true, PAYMENT));
                    assertFalse(button(root, "Approve").isEnabled());
                    assertFalse(button(root, "Reject").isEnabled());
                    assertTrue(button(root, "Refresh").isEnabled());
                    var expired =
                            new Operation(
                                    "a",
                                    "fixture",
                                    "Expired",
                                    "",
                                    List.of(),
                                    Instant.EPOCH,
                                    true,
                                    "");
                    view.render(active(false, expired));
                    assertFalse(button(root, "Approve").isEnabled());
                    assertFalse(button(root, "Reject").isEnabled());
                    view.dispose();
                });
    }

    /**
     * Checks that the unconfigured help icon stays hidden while its accessible name follows the
     * language.
     */
    @Test
    void helpIconStaysHiddenWithoutConfigurationAndKeepsItsLocalizedAccessibleName()
            throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    Language original = I18n.current();
                    boolean dark = Tone.dark();
                    I18n.use(Language.ENGLISH);
                    var view = new DesktopView(new Events(), "host.test", false);
                    try {
                        var root = view.content();
                        view.render(
                                new State(
                                        Page.WELCOME,
                                        "",
                                        List.of(),
                                        null,
                                        false,
                                        false,
                                        "",
                                        false));
                        var help =
                                find(root, JButton.class).stream()
                                        .filter(
                                                b ->
                                                        b.getIcon()
                                                                        instanceof
                                                                        DesktopStyle.Symbol icon
                                                                && icon.shape()
                                                                        == DesktopStyle.Shape.INFO)
                                        .findFirst()
                                        .orElseThrow();
                        for (var language : List.of(Language.ENGLISH, Language.CZECH)) {
                            view.configureAppearance(language == Language.CZECH, enabled -> {});
                            find(root, LanguageSelector.class).getFirst().setSelectedItem(language);
                            assertFalse(help.isVisible());
                            assertTrue(help.getText() == null || help.getText().isEmpty());
                            assertEquals(language.text("help.action"), help.getToolTipText());
                            assertEquals(
                                    help.getToolTipText(),
                                    help.getAccessibleContext().getAccessibleName());
                        }
                    } finally {
                        view.dispose();
                        I18n.use(original);
                        Tone.setDark(dark);
                    }
                });
    }

    /** Checks that branding and deployment details stay distinct across themes and languages. */
    @Test
    void brandSurvivesAppearanceAndLanguageSwitchesWithoutChangingTheEnvironment()
            throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    boolean dark = Tone.dark();
                    Language original = I18n.current();
                    String name = "Klíč & Banka";
                    BrandStyle.install(
                            new Branding(
                                    name,
                                    Map.of("background", "#e7f2fe"),
                                    Map.of("background", "#112244")));
                    var view =
                            new DesktopView(
                                    new Events() {
                                        /**
                                         * Verifies that the requested language takes effect before
                                         * refreshing the operation list.
                                         */
                                        @Override
                                        public void refresh() {
                                            assertEquals(Language.CZECH, I18n.current());
                                        }
                                    },
                                    "host.test",
                                    false);
                    try {
                        I18n.use(Language.ENGLISH);
                        Tone.setDark(false);
                        var root = view.content();
                        view.render(browser(Link.waiting()));
                        find(root, JList.class).getFirst().setSelectedIndex(2);
                        assertTrue(hasText(root, "Open in " + name));
                        assertTrue(
                                find(root, JLabel.class).stream()
                                        .anyMatch(l -> name.equals(l.getText())));
                        assertTrue(
                                find(root, JLabel.class).stream()
                                        .anyMatch(l -> "host.test".equals(l.getText())));
                        assertEquals(new java.awt.Color(0xe7f2fe), root.getBackground());
                        Tone.setDark(true);
                        assertEquals(new java.awt.Color(0x112244), root.getBackground());
                        find(root, LanguageSelector.class)
                                .getFirst()
                                .setSelectedItem(Language.CZECH);
                        assertTrue(hasText(root, "Otevřít ve " + name));
                        assertEquals("Ladicí protokol — " + name, BrandStyle.text("debug.window"));
                        assertTrue(BrandStyle.text("profile.title").startsWith(name));
                    } finally {
                        view.dispose();
                        I18n.use(original);
                        BrandStyle.install(Branding.DEFAULT);
                        Tone.setDark(dark);
                    }
                });
    }

    /**
     * Verifies that each valid browser link selects its operation only once and leaves approval to
     * the user.
     */
    @Test
    void browserLinkSelectsOnceAndAlwaysRequiresAnExplicitDecision() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    Events events = new Events();
                    var view = new DesktopView(events, "Test", false);
                    try {
                        var root = view.content();
                        view.render(active(false, PAYMENT, LOGIN, BROWSER));
                        var list = find(root, JList.class).getFirst();
                        list.setSelectedIndex(2);
                        String restriction =
                                "This operation requires a proximity check. Use a supported mobile authenticator.";
                        assertTrue(hasText(root, restriction));
                        assertFalse(hasText(root, BROWSER.restriction()));
                        assertFalse(button(root, "Approve").isEnabled());
                        view.render(browser(Link.waiting()));
                        assertFalse(hasText(root, restriction));
                        assertTrue(hasText(root, "Open in Wultra Authenticator"));
                        assertFalse(button(root, "Approve").isEnabled());
                        assertTrue(button(root, "Reject").isEnabled());
                        list.setSelectedIndex(0);
                        view.render(browser(new Link(1, LOGIN.id(), FUTURE)));
                        assertEquals(PAYMENT, list.getSelectedValue());
                        view.render(browser(new Link(2, BROWSER.id(), Instant.EPOCH)));
                        assertEquals(PAYMENT, list.getSelectedValue());
                        Link received = new Link(3, BROWSER.id(), FUTURE);
                        view.render(browser(received));
                        assertEquals(BROWSER, list.getSelectedValue());
                        assertTrue(hasText(root, "Browser link received"));
                        assertTrue(button(root, "Approve").isEnabled());
                        assertTrue(button(root, "Reject").isEnabled());
                        list.setSelectedIndex(1);
                        view.render(browser(received));
                        assertEquals(LOGIN, list.getSelectedValue());
                        assertTrue(
                                hasText(
                                        root,
                                        "This operation does not allow approval with a PIN or password."));
                        assertFalse(button(root, "Approve").isEnabled());
                        view.render(browser(new Link(4, BROWSER.id(), FUTURE)));
                        assertEquals(BROWSER, list.getSelectedValue());
                        view.render(browser(Link.waiting()));
                        assertFalse(button(root, "Approve").isEnabled());
                        assertTrue(hasText(root, "Open in Wultra Authenticator"));
                        assertFalse(hasText(root, "Browser link received"));
                        assertEquals(0, events.approved);
                        assertEquals(0, events.discarded);
                    } finally {
                        view.dispose();
                    }
                });
    }

    /** Checks that a stale prompt wipes the PIN and can discard only its original link. */
    @Test
    void aDialogCannotSubmitToANewerLinkOrDiscardItsReplacement() {
        var events = new Events();
        var link = new Link(7, BROWSER.id(), FUTURE);
        var first = browser(link);
        var ordinary = new DecisionPrompt(Decision.APPROVE, PAYMENT, first);
        var prompt = new DecisionPrompt(Decision.APPROVE, BROWSER, first);
        assertTrue(prompt.current(first));
        assertFalse(
                prompt.current(
                        new State(
                                Page.ACTIVE,
                                "",
                                first.operations(),
                                null,
                                true,
                                false,
                                "",
                                false,
                                link)));
        assertFalse(
                prompt.current(
                        new State(
                                Page.ACTIVE,
                                "",
                                first.operations(),
                                null,
                                false,
                                true,
                                "",
                                false,
                                link)));
        assertFalse(prompt.current(browser(Link.waiting())));
        var replacement = browser(new Link(8, BROWSER.id(), FUTURE));
        assertFalse(ordinary.current(replacement));
        ordinary.dismiss(events);
        assertEquals(0, events.discarded);
        assertFalse(prompt.current(replacement));
        char[] pin = "fixture".toCharArray();
        prompt.submit(replacement, events, pin, null);
        assertArrayEquals(new char[pin.length], pin);
        prompt.dismiss(events);
        assertEquals(7, events.discarded);
        assertEquals(0, events.approved);
    }

    /**
     * Checks that cancellation releases a link once and successful submission retains it for
     * processing.
     */
    @Test
    void cancelledLinkedDialogDiscardsOnceAndSuccessfulSubmissionDoesNotDiscard() {
        var events = new Events();
        var first = browser(new Link(10, BROWSER.id(), FUTURE));
        var cancelled = new DecisionPrompt(Decision.APPROVE, BROWSER, first);
        cancelled.dismiss(events);
        cancelled.dismiss(events);
        assertFalse(cancelled.current(first));
        assertEquals(10, events.discarded);
        var next = browser(new Link(11, BROWSER.id(), FUTURE));
        var confirmed = new DecisionPrompt(Decision.APPROVE, BROWSER, next);
        confirmed.submit(next, events, "fixture".toCharArray(), null);
        confirmed.dismiss(events);
        assertFalse(confirmed.current(next));
        assertEquals(11, events.approved);
        assertEquals(10, events.discarded);
    }

    /**
     * Checks how a matching link and its expiry affect an operation that normally permits direct
     * approval.
     */
    @Test
    void matchedOrdinaryOperationUsesTheBoundProofOnlyForThatSelection() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    Events events = new Events();
                    var view = new DesktopView(events, "Test", false);
                    try {
                        var root = view.content();
                        view.render(browser(Link.waiting()));
                        assertFalse(hasText(root, "Open in Wultra Authenticator"));
                        var linked = browser(new Link(12, PAYMENT.id(), FUTURE));
                        view.render(linked);
                        assertTrue(hasText(root, "Browser link received"));
                        var prompt = new DecisionPrompt(Decision.APPROVE, PAYMENT, linked);
                        prompt.submit(linked, events, "fixture".toCharArray(), null);
                        assertEquals(12, events.approved);
                        var expired = browser(new Link(12, PAYMENT.id(), Instant.EPOCH));
                        view.render(expired);
                        assertFalse(button(root, "Approve").isEnabled());
                        assertFalse(
                                new DecisionPrompt(Decision.APPROVE, PAYMENT, expired)
                                        .current(expired));
                        view.render(browser(Link.waiting()));
                        assertTrue(button(root, "Approve").isEnabled());
                        assertFalse(hasText(root, "Browser link received"));
                        assertFalse(hasText(root, "Open in Wultra Authenticator"));
                    } finally {
                        view.dispose();
                    }
                });
    }

    /**
     * Pairs the operation under review with another payment so a link can redirect the selection.
     */
    private static State warnings(Operation operation, Link link) {
        return new State(
                Page.ACTIVE,
                "",
                List.of(operation, PAYMENT),
                Instant.now(),
                false,
                false,
                "",
                false,
                link);
    }

    /** Checks that the countdown allows decline and a policy change invalidates the open review. */
    @Test
    void countdownDisablesContinueButLeavesDeclineAvailable() throws Exception {
        var op = WarningFixture.payment(true);
        SwingUtilities.invokeAndWait(
                () -> {
                    var linked = warnings(op, new Link(6, op.id(), FUTURE));
                    assertFalse(new DecisionPrompt(Decision.APPROVE, op, linked).current(linked));
                    var pane = new OperationsPane((decision, selected, review, phone) -> fail());
                    pane.render(linked);
                    button(pane, "Review").doClick(0);
                    var dialog = pane.warningContent();
                    assertNotNull(dialog);
                    assertTrue(find(pane, WarningPane.class).isEmpty());
                    assertFalse(find(pane, JList.class).getFirst().isEnabled());
                    for (String action : List.of("Review", "Reject", "Remove activation")) {
                        assertFalse(button(pane, action).isEnabled());
                    }
                    button(dialog, "Continue").doClick(0);
                    assertFalse(button(dialog, "Continue anyway").isEnabled());
                    assertTrue(button(dialog, "Decline payment").isEnabled());
                    // A changed policy with the same operation ID invalidates a started review.
                    var changed =
                            new Operation(
                                    op.id(),
                                    op.data(),
                                    op.title(),
                                    op.message(),
                                    op.fields(),
                                    op.expires(),
                                    false,
                                    BROWSER.restriction(),
                                    true,
                                    new PreApproval(false, op.preApproval().screens()));
                    pane.render(warnings(changed, Link.waiting()));
                    assertNull(pane.warningContent());
                    button(dialog, "Decline payment").doClick(0);
                    assertTrue(find(pane, JList.class).getFirst().isEnabled());
                    assertTrue(button(pane, "Review").isEnabled());
                });
    }

    /** Checks that review can start before link arrival and requires a complete slide to finish. */
    @Test
    void warningsCanBeReviewedBeforeLinkAndTheSliderRequiresAFullGesture() throws Exception {
        var op = WarningFixture.payment(false);
        SwingUtilities.invokeAndWait(
                () -> {
                    var decisions = new ArrayList<Decision>();
                    var pane =
                            new OperationsPane(
                                    (decision, selected, review, phone) -> {
                                        assertEquals(op, selected);
                                        if (decision == Decision.REJECT) {
                                            assertEquals("+12025550123", phone);
                                            assertNull(review);
                                        } else {
                                            assertNotNull(review);
                                            assertNull(phone);
                                        }
                                        decisions.add(decision);
                                    });
                    pane.render(warnings(op, Link.waiting()));
                    var review = button(pane, "Review");
                    var layout = (java.awt.BorderLayout) review.getParent().getLayout();
                    assertEquals(java.awt.BorderLayout.WEST, layout.getConstraints(review));
                    assertEquals(
                            java.awt.BorderLayout.EAST,
                            layout.getConstraints(button(pane, "Reject")));
                    review.doClick(0);
                    var dialog = pane.warningContent();
                    assertFalse(hasText(pane, "Unusual payment"));
                    assertTrue(hasText(dialog, "Unusual payment"));
                    assertTrue(hasText(dialog, "Consider declining."));
                    dialog.setSize(dialog.getPreferredSize());
                    layout(dialog);
                    layout(dialog);
                    var alert =
                            find(dialog, JTextArea.class).stream()
                                    .filter(a -> a.getText().equals("Consider declining."))
                                    .findFirst()
                                    .orElseThrow();
                    int innerHeight =
                            alert.getHeight() - alert.getInsets().top - alert.getInsets().bottom;
                    assertTrue(
                            innerHeight >= alert.getFontMetrics(alert.getFont()).getHeight(),
                            "Clipped warning text");
                    button(dialog, "Back").doClick(0);
                    assertNull(pane.warningContent());
                    button(pane, "Review").doClick(0);
                    dialog = pane.warningContent();
                    button(dialog, "Continue").doClick(0);
                    assertTrue(hasText(dialog, "Beware of pressure"));
                    assertFalse(hasText(dialog, "Earlier app versions only"));
                    var link = new Link(7, op.id(), FUTURE);
                    pane.render(warnings(op, link));
                    // A second delivery of the same link pauses this step without restarting it.
                    pane.render(attemptState(op, link, 3, true, null));
                    assertFalse(button(dialog, "Continue anyway").isEnabled());
                    pane.render(warnings(op, link));
                    assertSame(dialog, pane.warningContent());
                    button(dialog, "Continue anyway").doClick(0);
                    assertTrue(hasText(dialog, "Are you sure?"));
                    assertTrue(decisions.isEmpty());
                    button(dialog, "Call  +12025550123").doClick(0);
                    assertNull(pane.warningContent());
                    assertEquals(List.of(Decision.REJECT), decisions);
                    button(pane, "Review").doClick(0);
                    dialog = pane.warningContent();
                    button(dialog, "Continue").doClick(0);
                    button(dialog, "Continue anyway").doClick(0);
                    pane.render(warnings(op, Link.waiting()));
                    assertSame(dialog, pane.warningContent());
                    var slide = find(dialog, WarningPane.Slide.class).getFirst();
                    slide.setSize(300, 46);
                    drag(slide, 280, 290);
                    drag(slide, 15, 170);
                    assertFalse(hasText(pane, "Warnings reviewed"));
                    drag(slide, 15, 290);
                    assertNull(pane.warningContent());
                    assertTrue(hasText(pane, "Warnings reviewed"));
                    assertFalse(button(pane, "Approve").isEnabled());
                    pane.render(warnings(op, new Link(8, op.id(), FUTURE)));
                    assertTrue(button(pane, "Approve").isEnabled());
                    button(pane, "Approve").doClick(0);
                    assertEquals(List.of(Decision.REJECT, Decision.APPROVE), decisions);
                    assertTrue(button(pane, "Review").isEnabled());
                });
    }

    /**
     * Checks that canceled, offline or superseded warning screens cannot advance a later review.
     */
    @Test
    void closingOrInvalidatingAWarningCannotCompleteAnOldReview() throws Exception {
        var op = WarningFixture.payment(false);
        SwingUtilities.invokeAndWait(
                () -> {
                    var pane = new OperationsPane((decision, selected, review, phone) -> fail());
                    var active = warnings(op, Link.waiting());
                    pane.render(active);
                    button(pane, "Review").doClick(0);
                    var previous = pane.warningContent();
                    button(previous, "Continue").doClick(0);
                    previous.cancel();
                    assertNull(pane.warningContent());
                    button(pane, "Review").doClick(0);
                    button(previous, "Continue anyway").doClick(0);
                    assertTrue(hasText(pane.warningContent(), "Unusual payment"));
                    pane.render(
                            new State(
                                    Page.ACTIVE,
                                    "",
                                    active.operations(),
                                    Instant.now(),
                                    false,
                                    true,
                                    "",
                                    true,
                                    Link.waiting()));
                    assertNull(pane.warningContent());
                    pane.render(active);
                    button(pane, "Review").doClick(0);
                    pane.render(warnings(op, new Link(9, PAYMENT.id(), FUTURE)));
                    assertNull(pane.warningContent());
                    assertEquals(PAYMENT, find(pane, JList.class).getFirst().getSelectedValue());
                    pane.render(warnings(op, new Link(10, op.id(), FUTURE)));
                    button(pane, "Review").doClick(0);
                    pane.render(
                            new State(
                                    Page.ACTIVE,
                                    "",
                                    List.of(PAYMENT),
                                    Instant.now(),
                                    false,
                                    false,
                                    "",
                                    false,
                                    Link.waiting()));
                    assertNull(pane.warningContent());
                    pane.render(warnings(op, new Link(11, op.id(), FUTURE)));
                    button(pane, "Review").doClick(0);
                    pane.clear();
                    assertNull(pane.warningContent());
                });
    }

    /**
     * Creates an active state for one attempt with a chosen link, retry result and remaining count.
     */
    private static State attemptState(
            Operation op, Link link, int left, boolean busy, PinRetry retry) {
        return new State(
                Page.ACTIVE,
                "",
                List.of(op),
                Instant.now(),
                busy,
                false,
                "",
                retry != null,
                link,
                left,
                retry);
    }

    /** Checks the visible English attempt count in either the header or a credential prompt. */
    private static void checkCount(Container root, int left) {
        var label = left + (left == 1 ? " attempt left" : " attempts left");
        assertTrue(
                find(root, JLabel.class).stream()
                        .anyMatch(l -> l.isVisible() && label.equals(l.getText())),
                label);
    }

    /**
     * Checks that an explicit denial keeps the approval dialog open with a cleared PIN and updated
     * count.
     */
    @Test
    void approvalStaysOpenAfterDenialAndClearsThePinBeforeEveryAttempt() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    List<Long> requests = new ArrayList<>();
                    var view =
                            new DesktopView(
                                    new Events() {
                                        /**
                                         * Checks each payment attempt against the expected PIN and
                                         * records its link reference.
                                         */
                                        @Override
                                        public void approve(
                                                Operation op,
                                                char[] password,
                                                long reference,
                                                Review.Completion review) {
                                            assertEquals(PAYMENT, op);
                                            assertArrayEquals(
                                                    (requests.isEmpty() ? "first" : "second")
                                                            .toCharArray(),
                                                    password);
                                            java.util.Arrays.fill(password, (char) 0);
                                            requests.add(reference);
                                        }
                                    },
                                    "Test",
                                    false);
                    var active = attemptState(PAYMENT, null, 2, false, null);
                    view.render(active);
                    checkCount(view.content(), 2);
                    button(view.content(), "Approve").doClick(0);
                    var pane = view.pinContent();
                    checkCount(pane, 2);
                    var field = find(pane, JPasswordField.class).getFirst();
                    assertFalse(button(pane, "Approve").isEnabled());
                    field.setText("first");
                    field.postActionEvent();
                    field.postActionEvent();
                    assertEquals(List.of(0L), requests);
                    assertFalse(field.isEnabled());
                    assertEquals(0, field.getDocument().getLength());
                    assertFalse(button(pane, "Cancel").isEnabled());
                    view.render(active); // Last result from an earlier background poll.
                    var busy = attemptState(PAYMENT, null, 2, true, null);
                    view.render(busy);
                    assertSame(pane, view.pinContent());
                    view.render(
                            attemptState(
                                    PAYMENT, null, 1, false, new ApprovalRetry(PAYMENT, 0, null)));
                    assertSame(pane, view.pinContent());
                    assertTrue(hasText(pane, "Authentication failed"));
                    checkCount(view.content(), 1);
                    checkCount(pane, 1);
                    assertTrue(field.isEnabled());
                    assertEquals(0, field.getDocument().getLength());
                    assertFalse(button(pane, "Approve").isEnabled());
                    field.setText("second");
                    button(pane, "Approve").doClick(0);
                    assertEquals(List.of(0L, 0L), requests);
                    view.render(attemptState(PAYMENT, null, 1, true, null));
                    view.render(
                            new State(
                                    Page.ACTIVE,
                                    "",
                                    List.of(),
                                    Instant.now(),
                                    false,
                                    false,
                                    "operation.approved",
                                    false,
                                    null,
                                    3));
                    assertNull(view.pinContent());
                    checkCount(view.content(), 3);
                    view.dispose();
                });
    }

    /** Compares the removal and approval counters and checks that retry requires fresh input. */
    @Test
    void removalSharesTheApprovalLayoutAndWaitsForAnExplicitRetry() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    List<Integer> submissions = new ArrayList<>();
                    var view =
                            new DesktopView(
                                    new Events() {
                                        /**
                                         * Checks each removal password, records its length and
                                         * wipes the submitted array.
                                         */
                                        @Override
                                        public void remove(char[] password) {
                                            assertArrayEquals(
                                                    (submissions.isEmpty() ? "first" : "second")
                                                            .toCharArray(),
                                                    password);
                                            submissions.add(password.length);
                                            java.util.Arrays.fill(password, (char) 0);
                                        }
                                    },
                                    "Test",
                                    false);
                    var active = attemptState(PAYMENT, null, 2, false, null);
                    view.render(active);
                    button(view.content(), "Approve").doClick(0);
                    var approve = view.pinContent();
                    var position = counterPosition(approve);
                    approve.cancel();
                    button(view.content(), "Remove activation").doClick(0);
                    var pane = view.pinContent();
                    assertEquals(position, counterPosition(pane));
                    assertTrue(position.width > 0 && position.height > 0);
                    checkCount(pane, 2);
                    var pin = find(pane, JPasswordField.class).getFirst();
                    var submit = button(pane, "Remove activation");
                    assertFalse(submit.isEnabled());
                    pin.setText("first");
                    submit.doClick(0);
                    submit.doClick(0);
                    assertEquals(1, submissions.size());
                    assertFalse(pin.isEnabled());
                    assertEquals(0, pin.getDocument().getLength());
                    assertFalse(button(pane, "Cancel").isEnabled());
                    view.render(active); // Last result from an earlier background poll.
                    view.render(attemptState(PAYMENT, null, 2, true, null));
                    assertSame(pane, view.pinContent());
                    view.render(attemptState(PAYMENT, null, 1, false, RemovalRetry.INSTANCE));
                    assertSame(pane, view.pinContent());
                    assertTrue(hasText(pane, "Authentication failed"));
                    checkCount(view.content(), 1);
                    checkCount(pane, 1);
                    assertTrue(pin.isEnabled());
                    assertFalse(submit.isEnabled());
                    assertEquals(1, submissions.size());
                    pin.setText("second");
                    pin.postActionEvent();
                    assertEquals(2, submissions.size());
                    view.render(attemptState(PAYMENT, null, 1, true, null));
                    view.render(
                            new State(
                                    Page.WELCOME,
                                    "",
                                    List.of(),
                                    Instant.now(),
                                    false,
                                    false,
                                    "activation.removed",
                                    false));
                    assertNull(view.pinContent());
                    view.dispose();
                });
    }

    /**
     * Checks exact replacement confirmation and a fresh attempt in the same dialog after denial.
     */
    @Test
    void changePasswordRequiresMatchingEntriesAndKeepsTheDialogAfterADenial() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var calls = new ArrayList<Integer>();
                    var view =
                            new DesktopView(
                                    new Events() {
                                        /**
                                         * Checks both copies of the new password and wipes all
                                         * three inputs after each attempt.
                                         */
                                        @Override
                                        public void changePassword(
                                                char[] current, char[] replacement, char[] repeat) {
                                            assertArrayEquals(
                                                    (calls.isEmpty() ? "wrong" : "correct")
                                                            .toCharArray(),
                                                    current);
                                            assertArrayEquals(
                                                    " new PIN č ".toCharArray(), replacement);
                                            assertArrayEquals(replacement, repeat);
                                            calls.add(replacement.length);
                                            for (var secret : List.of(current, replacement, repeat))
                                                java.util.Arrays.fill(secret, '\0');
                                        }
                                    },
                                    "Test",
                                    false);
                    try {
                        var ready = attemptState(PAYMENT, null, 2, false, null);
                        view.render(ready);
                        button(view.content(), "Remove activation").doClick(0);
                        var position = counterPosition(view.pinContent());
                        view.pinContent().cancel();
                        button(view.content(), "Change PIN/password").doClick(0);
                        var pane = view.pinContent();
                        assertEquals(position, counterPosition(pane));
                        var fields = find(pane, JPasswordField.class);
                        assertEquals(3, fields.size());
                        var save = button(pane, "Save changes");
                        fields.get(1).setText(" new PIN č ");
                        fields.get(2).setText(" new PIN č ");
                        assertFalse(save.isEnabled());
                        fields.get(0).setText("wrong");
                        fields.get(2).setText(" new PIN č");
                        fields.get(2).postActionEvent();
                        assertTrue(hasText(pane, "do not match"));
                        assertFalse(save.isEnabled());
                        assertTrue(calls.isEmpty());
                        fields.get(2).setText(" new PIN č ");
                        assertFalse(hasText(pane, "do not match"));
                        assertTrue(save.isEnabled());
                        var eyes = find(pane, PasswordVisibility.class);
                        assertEquals(3, eyes.size());
                        eyes.forEach(eye -> eye.doClick(0));
                        fields.get(2).postActionEvent();
                        save.doClick(0);
                        assertEquals(1, calls.size());
                        assertFalse(button(pane, "Cancel").isEnabled());
                        for (var field : fields) {
                            assertTrue(field.echoCharIsSet());
                            assertFalse(field.isEnabled());
                            assertEquals(0, field.getDocument().getLength());
                        }
                        view.render(ready); // A poll finishing while the command was queued.
                        view.render(attemptState(PAYMENT, null, 2, true, null));
                        view.render(
                                attemptState(
                                        PAYMENT, null, 1, false, PasswordChangeRetry.INSTANCE));
                        assertSame(pane, view.pinContent());
                        assertTrue(hasText(pane, "Check your current PIN or password"));
                        checkCount(view.content(), 1);
                        checkCount(pane, 1);
                        assertFalse(save.isEnabled());
                        assertTrue(fields.stream().allMatch(Component::isEnabled));
                        fields.get(0).setText("correct");
                        fields.get(1).setText(" new PIN č ");
                        fields.get(2).setText(" new PIN č ");
                        save.doClick(0);
                        assertEquals(2, calls.size());
                        view.render(attemptState(PAYMENT, null, 1, true, null));
                        view.render(
                                new State(
                                        Page.ACTIVE,
                                        "",
                                        List.of(PAYMENT),
                                        Instant.now(),
                                        false,
                                        false,
                                        "password.changed",
                                        false,
                                        null,
                                        3));
                        assertNull(view.pinContent());
                        checkCount(view.content(), 3);
                        assertTrue(hasText(view.content(), "PIN or password changed."));
                    } finally {
                        view.dispose();
                    }
                });
    }

    /**
     * Checks that cancellation, blocking, lost connectivity or exhausted attempts clear all
     * password fields.
     */
    @Test
    void changePasswordClearsEveryFieldOnCancellationOrLossOfEligibility() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var view = new DesktopView(new Events(), "Test", false);
                    try {
                        for (State next :
                                new State[] {
                                    null,
                                    attemptState(PAYMENT, null, 0, false, null),
                                    active(true, PAYMENT),
                                    new State(
                                            Page.BLOCKED,
                                            "",
                                            List.of(),
                                            null,
                                            false,
                                            false,
                                            "",
                                            false)
                                }) {
                            view.render(attemptState(PAYMENT, null, 2, false, null));
                            button(view.content(), "Change PIN/password").doClick(0);
                            var pane = view.pinContent();
                            var fields = find(pane, JPasswordField.class);
                            fields.forEach(field -> field.setText("secret"));
                            if (next == null) pane.cancel();
                            else view.render(next);
                            assertNull(view.pinContent());
                            assertTrue(
                                    fields.stream()
                                            .allMatch(f -> f.getDocument().getLength() == 0));
                        }
                    } finally {
                        view.dispose();
                    }
                });
    }

    /** Measures the attempt counter in dialog coordinates for comparison across actions. */
    private static java.awt.Rectangle counterPosition(PinPane pane) {
        pane.setSize(pane.getPreferredSize());
        layout(pane);
        var count =
                find(pane, JLabel.class).stream()
                        .filter(l -> "2 attempts left".equals(l.getText()))
                        .findFirst()
                        .orElseThrow();
        return SwingUtilities.convertRectangle(count.getParent(), count.getBounds(), pane);
    }

    /**
     * Checks PIN clearing on cancel and closes removal on stale, unrelated or uncertain results.
     */
    @Test
    void removalClearsThePinOnCancelAndClosesOnStaleOrUnrelatedResults() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var view =
                            new DesktopView(
                                    new Events() {
                                        /**
                                         * Wipes the submitted password while the test supplies the
                                         * removal result.
                                         */
                                        @Override
                                        public void remove(char[] password) {
                                            java.util.Arrays.fill(password, (char) 0);
                                        }
                                    },
                                    "Test",
                                    false);
                    var active = attemptState(PAYMENT, null, 3, false, null);
                    view.render(active);
                    button(view.content(), "Remove activation").doClick(0);
                    var pane = view.pinContent();
                    var pin = find(pane, JPasswordField.class).getFirst();
                    pin.setText("test");
                    button(pane, "Cancel").doClick(0);
                    assertEquals(0, pin.getDocument().getLength());
                    assertNull(view.pinContent());
                    for (var result :
                            List.of(
                                    active(true, PAYMENT),
                                    attemptState(PAYMENT, null, 0, false, null),
                                    attemptState(
                                            PAYMENT,
                                            null,
                                            2,
                                            false,
                                            new ApprovalRetry(PAYMENT, 0, null)),
                                    new State(
                                            Page.BLOCKED,
                                            "",
                                            List.of(),
                                            null,
                                            false,
                                            false,
                                            "",
                                            false),
                                    new State(
                                            Page.ACTIVE,
                                            "",
                                            List.of(PAYMENT),
                                            null,
                                            false,
                                            false,
                                            "error.removal.verify",
                                            true))) {
                        view.render(active);
                        button(view.content(), "Remove activation").doClick(0);
                        pane = view.pinContent();
                        find(pane, JPasswordField.class).getFirst().setText("test");
                        button(pane, "Remove activation").doClick(0);
                        view.render(attemptState(PAYMENT, null, 3, true, null));
                        view.render(result);
                        assertNull(view.pinContent());
                    }
                    view.dispose();
                });
    }

    /** A duplicate link pauses approval without discarding the proof or the PIN being entered. */
    @Test
    void duplicateLinkPreservesTheBoundPromptUntilTheWorkerIsIdle() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var events = new Events();
                    var view = new DesktopView(events, "Test", false);
                    var link = new Link(7, BROWSER.id(), FUTURE);
                    var ready = attemptState(BROWSER, link, 3, false, null);
                    var busy = attemptState(BROWSER, link, 3, true, null);
                    var reject = new DecisionPrompt(Decision.REJECT, BROWSER, ready);
                    try {
                        view.render(ready);
                        button(view.content(), "Approve").doClick(0);
                        var pane = view.pinContent();
                        var pin = find(pane, JPasswordField.class).getFirst();
                        pin.setText("fixture");
                        view.render(busy);
                        assertSame(pane, view.pinContent());
                        assertFalse(pin.isEnabled());
                        assertFalse(button(pane, "Approve").isEnabled());
                        assertTrue(reject.matches(busy));
                        assertFalse(reject.current(busy));
                        pin.postActionEvent();
                        assertEquals(0, events.approved);

                        view.render(ready);
                        assertSame(pane, view.pinContent());
                        assertTrue(pin.isEnabled());
                        assertTrue(reject.current(ready));
                        pin.postActionEvent();
                        assertEquals(7, events.approved);
                        assertEquals(0, events.discarded);
                    } finally {
                        view.dispose();
                    }
                });
    }

    /** A different proof or a missing operation invalidates the paused prompt and wipes its PIN. */
    @Test
    void staleDecisionStillClosesAfterLinkLookup() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var original = new Link(7, BROWSER.id(), FUTURE);
                    var replacement = new Link(8, BROWSER.id(), FUTURE);
                    for (var stale :
                            List.of(
                                    attemptState(BROWSER, replacement, 3, false, null),
                                    attemptState(PAYMENT, original, 3, true, null))) {
                        var events = new Events();
                        var view = new DesktopView(events, "Test", false);
                        try {
                            view.render(attemptState(BROWSER, original, 3, false, null));
                            button(view.content(), "Approve").doClick(0);
                            var pin = find(view.pinContent(), JPasswordField.class).getFirst();
                            pin.setText("fixture");
                            view.render(attemptState(BROWSER, original, 3, true, null));
                            view.render(stale);
                            assertNull(view.pinContent());
                            assertEquals(0, pin.getDocument().getLength());
                            assertEquals(7, events.discarded);
                            assertEquals(0, events.approved);
                        } finally {
                            view.dispose();
                        }
                    }
                });
    }

    /**
     * Checks that a denied browser approval waits for a new matching link and fresh PIN in the same
     * dialog.
     */
    @Test
    void linkedDenialAwaitsNewProofForTheSameOperationWithoutClosingOrReusingInput()
            throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var refs = new ArrayList<Long>();
                    var view =
                            new DesktopView(
                                    new Events() {
                                        /**
                                         * Records the proof reference for each browser approval
                                         * after checking its target.
                                         */
                                        @Override
                                        public void approve(
                                                Operation op,
                                                char[] password,
                                                long reference,
                                                Review.Completion review) {
                                            assertEquals(BROWSER, op);
                                            java.util.Arrays.fill(password, (char) 0);
                                            refs.add(reference);
                                        }
                                    },
                                    "Test",
                                    false);
                    var first = new Link(8, BROWSER.id(), FUTURE);
                    view.render(attemptState(BROWSER, first, 3, false, null));
                    button(view.content(), "Approve").doClick(0);
                    var pane = view.pinContent();
                    var pin = find(pane, JPasswordField.class).getFirst();
                    pin.setText("test");
                    pin.postActionEvent();
                    view.render(attemptState(BROWSER, first, 3, true, null));
                    view.render(
                            attemptState(
                                    BROWSER,
                                    Link.waiting(),
                                    2,
                                    false,
                                    new ApprovalRetry(BROWSER, 8, null)));
                    assertSame(pane, view.pinContent());
                    assertFalse(pin.isEnabled());
                    assertTrue(hasText(pane, "fresh browser link"));
                    checkCount(pane, 2);
                    view.render(attemptState(BROWSER, Link.waiting(), 2, true, null));
                    var replacement = new Link(9, BROWSER.id(), FUTURE);
                    view.render(attemptState(BROWSER, replacement, 2, false, null));
                    assertSame(pane, view.pinContent());
                    assertTrue(pin.isEnabled());
                    assertEquals(0, pin.getDocument().getLength());
                    assertEquals(List.of(8L), refs);
                    pin.setText("new");
                    pin.postActionEvent();
                    view.render(attemptState(BROWSER, replacement, 2, true, null));
                    assertEquals(List.of(8L, 9L), refs);
                    view.render(
                            new State(
                                    Page.BLOCKED,
                                    "",
                                    List.of(),
                                    Instant.now(),
                                    false,
                                    false,
                                    "",
                                    false,
                                    Link.waiting(),
                                    0));
                    assertNull(view.pinContent());
                    checkCount(view.content(), 0);
                    view.dispose();
                });
    }

    /** Checks that a missing operation or uncertain result closes the prompt without a retry. */
    @Test
    void staleOrUncertainApprovalClosesWithoutOfferingAnotherAttempt() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var view = new DesktopView(new Events(), "Test", false);
                    view.render(active(false, PAYMENT));
                    button(view.content(), "Approve").doClick(0);
                    var pane = view.pinContent();
                    var field = find(pane, JPasswordField.class).getFirst();
                    field.setText("fixture");
                    view.render(active(false, LOGIN));
                    assertNull(view.pinContent());
                    assertEquals(0, field.getDocument().getLength());
                    view.render(active(false, PAYMENT));
                    find(view.content(), JList.class).getFirst().setSelectedIndex(0);
                    button(view.content(), "Approve").doClick(0);
                    pane = view.pinContent();
                    find(pane, JPasswordField.class).getFirst().setText("fixture");
                    button(pane, "Approve").doClick(0);
                    view.render(attemptState(PAYMENT, null, 3, true, null));
                    view.render(active(true, PAYMENT));
                    assertNull(view.pinContent());
                    view.dispose();
                });
    }

    /**
     * Dispatches a pointer press, drag and release at the requested horizontal positions in pixels.
     */
    private static void drag(JComponent slider, int start, int end) {
        for (int type :
                List.of(
                        MouseEvent.MOUSE_PRESSED,
                        MouseEvent.MOUSE_DRAGGED,
                        MouseEvent.MOUSE_RELEASED)) {
            boolean move = type == MouseEvent.MOUSE_DRAGGED;
            slider.dispatchEvent(
                    new MouseEvent(
                            slider,
                            type,
                            0,
                            move ? MouseEvent.BUTTON1_DOWN_MASK : 0,
                            type == MouseEvent.MOUSE_PRESSED ? start : end,
                            22,
                            1,
                            false,
                            move ? MouseEvent.NOBUTTON : MouseEvent.BUTTON1));
        }
    }

    /** Checks visible text areas for the requested message fragment. */
    private static boolean hasText(Container root, String text) {
        return find(root, JTextArea.class).stream()
                .anyMatch(a -> a.isVisible() && a.getText().contains(text));
    }

    /** Creates a list with a payment, a restricted login and a browser operation. */
    private static State browser(Link link) {
        return new State(
                Page.ACTIVE,
                "",
                List.of(PAYMENT, LOGIN, BROWSER),
                Instant.now(),
                false,
                false,
                "",
                false,
                link);
    }

    /** Builds an active page with the supplied operations and connectivity state. */
    private static State active(boolean offline, Operation... operations) {
        return new State(
                Page.ACTIVE, "", List.of(operations), Instant.now(), false, offline, "", offline);
    }

    /** Lays out the component tree recursively before offscreen painting or measurement. */
    private static void layout(Container root) {
        root.doLayout();
        for (Component component : root.getComponents())
            if (component instanceof Container c) layout(c);
    }

    /** Finds an action by its displayed button text or fails if the caption is missing. */
    private static JButton button(Container root, String text) {
        return find(root, JButton.class).stream()
                .filter(b -> text.equals(b.getText()))
                .findFirst()
                .orElseThrow();
    }

    /** Collects all matching descendants in depth-first order, including nested controls. */
    private static <T> List<T> find(Container root, Class<T> type) {
        List<T> result = new ArrayList<>();
        for (Component child : root.getComponents()) {
            if (type.isInstance(child)) result.add(type.cast(child));
            if (child instanceof Container c) result.addAll(find(c, type));
        }
        return result;
    }

    /**
     * Records expected activation and browser callbacks and fails on unexpected controller actions.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static class Events implements Actions {
        private int activations;
        private long approved, discarded;

        /**
         * Checks the activation code and both untrimmed passwords before counting the submission.
         */
        @Override
        public void activate(String code, char[] password, char[] repeated) {
            assertEquals("test-code", code);
            assertArrayEquals(" fixture ".toCharArray(), password);
            assertArrayEquals(password, repeated);
            activations++;
        }

        /** Fails on unexpected activation confirmation. */
        @Override
        public void confirm(char[] password) {
            fail();
        }

        /** Validates the operation and fixture password before recording the approval reference. */
        @Override
        public void approve(
                Operation op, char[] password, long reference, Review.Completion completion) {
            assertTrue(op.equals(BROWSER) || op.equals(PAYMENT));
            assertNull(completion);
            assertEquals(0, approved);
            assertArrayEquals("fixture".toCharArray(), password);
            approved = reference;
        }

        /** Records a discarded link and detects a second discard. */
        @Override
        public void discardLink(long reference) {
            assertEquals(0, discarded);
            discarded = reference;
        }

        /** Fails on rejection unless the test installs a dedicated handler. */
        @Override
        public void reject(Operation op, RejectionReason reason) {
            fail();
        }

        /** Fails on an unplanned operation poll. */
        @Override
        public void refresh() {
            fail();
        }

        /** Fails on an unexpected password change. */
        @Override
        public void changePassword(char[] current, char[] replacement, char[] repeat) {
            fail();
        }

        /** Fails on an unexpected activation removal. */
        @Override
        public void remove(char[] password) {
            fail();
        }

        /** Fails on an unexpected local reset. */
        @Override
        public void reset() {
            fail();
        }

        /** Fails if an interaction unexpectedly requests application shutdown. */
        @Override
        public void close() {
            fail();
        }
    }
}
