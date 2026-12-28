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

import static com.wultra.authenticator.ui.DesktopStyle.*;
import static com.wultra.authenticator.ui.I18n.tr;
import static com.wultra.authenticator.ui.Tone.*;

import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.Review;
import com.wultra.authenticator.core.Ui.Actions;
import com.wultra.authenticator.core.Ui.ApprovalRetry;
import com.wultra.authenticator.core.Ui.Page;
import com.wultra.authenticator.core.Ui.PasswordChangeRetry;
import com.wultra.authenticator.core.Ui.RemovalRetry;
import com.wultra.authenticator.core.Ui.State;
import com.wultra.authenticator.ui.DecisionPrompt.Decision;

import java.awt.*;
import java.time.Instant;

import javax.swing.*;

/**
 * Shared modal flow for approvals, password changes and removal, bound to the initial decision.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class PinPane extends JPanel {
    /**
     * Tracks one attempt from entry through dispatch and a possible wait for a fresh browser link.
     * A poll can finish while the attempt is queued, so only a busy-to-idle transition after
     * dispatch counts as a result.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private enum Phase {
        READY,
        QUEUED,
        SENDING,
        WAITING_FOR_LINK,
        CLOSED
    }

    private final Decision decision;
    private final String title;
    private final Operation operation;
    private final Actions actions;
    private final Runnable close;
    private final JPasswordField pin = passwordField();
    private final JPasswordField replacement;
    private final JPasswordField repeated;
    private final JLabel attempts = label("", 13, true, DIM);
    private final JTextArea feedback = text("", 14, false, RED);
    private final JButton submit;
    private final JButton cancel = button(tr("action.cancel"), Kind.SECONDARY, this::cancel);
    private final JPanel progress = panel(new BorderLayout(8, 0));
    private JDialog window;
    private State state;
    private Review.Completion review;
    private DecisionPrompt binding;
    private Phase phase = Phase.READY;
    private boolean replacementConfirmed;
    private long reference;

    /**
     * Builds a prompt for the selected action using the activation's current policy and attempt
     * count.
     *
     * @param decision approval, removal or password change
     * @param op the operation for approval, otherwise {@code null}
     * @param review completed warning steps when required for approval
     * @param initial workflow snapshot at the time of the request
     * @param actions controller callbacks for submission and cancellation
     * @param close releases the owner's reference to this prompt after disposal
     */
    PinPane(
            Decision decision,
            Operation op,
            Review.Completion review,
            State initial,
            Actions actions,
            Runnable close) {
        super(new BorderLayout(0, 18));
        boolean change = decision == Decision.CHANGE_PASSWORD;
        boolean pinOnly = initial.passwordPolicy().numericOnly();
        if ((decision == Decision.APPROVE) != (op != null)) {
            throw new IllegalArgumentException();
        }
        this.decision = decision;
        replacement = change ? passwordField() : null;
        repeated = change ? passwordField() : null;
        String subtitle;
        String working;
        switch (decision) {
            case APPROVE -> {
                title = tr("approval.title");
                subtitle = I18n.operationTitle(op);
                working = tr("approval.working");
                submit = button(tr("action.approve"), Kind.PRIMARY, this::send);
            }
            case REMOVE -> {
                title = tr("action.remove");
                subtitle = tr("removal.newCode");
                working = tr("removal.working");
                submit = button(title, Kind.DANGER, this::send);
            }
            case CHANGE_PASSWORD -> {
                title = tr("password.change");
                subtitle = tr(pinOnly ? "password.changePinHint" : "password.changeHint");
                working = tr("password.changing");
                submit = button(tr("password.save"), Kind.PRIMARY, this::send);
            }
            default -> throw new IllegalArgumentException();
        }
        this.operation = op;
        this.actions = actions;
        this.close = close;
        this.review = review;
        state = initial;
        bind();
        bg(this, PAPER);
        setBorder(padding(24, 28, 22, 28));
        setPreferredSize(new Dimension(466, change ? 466 : 306));
        var heading = panel(new BorderLayout(0, 8));
        heading.add(label(title, 21, true, INK), BorderLayout.NORTH);
        heading.add(label(subtitle, 14, false, DIM));
        add(heading, BorderLayout.NORTH);

        var fields = column();
        var caption = panel(new BorderLayout(8, 0));
        var prompt = label(tr(change ? "password.current" : "password.label"), 13, true, INK);
        prompt.setLabelFor(pin);
        caption.add(prompt);
        caption.add(attempts, BorderLayout.EAST);
        caption.setMaximumSize(new Dimension(Integer.MAX_VALUE, caption.getPreferredSize().height));
        stack(fields, 0, caption);
        stack(fields, 7, pin);
        if (change) {
            addField(fields, 14, tr(pinOnly ? "password.newPin" : "password.new"), replacement);
            addField(
                    fields,
                    14,
                    tr(pinOnly ? "password.repeatNewPin" : "password.repeatNew"),
                    repeated);
        }
        // Reserve the entire area below the input, including when feedback is initially empty.
        var body = panel(new BorderLayout(0, 10));
        body.add(fields, BorderLayout.NORTH);
        body.add(feedback);
        add(body);
        var buttons = panel(new BorderLayout(10, 0));
        progress.add(new Spinner(18), BorderLayout.WEST);
        progress.add(label(working, 13, false, DIM));
        buttons.add(progress, BorderLayout.WEST);
        buttons.add(row(cancel, Box.createHorizontalStrut(10), submit), BorderLayout.EAST);
        add(buttons, BorderLayout.SOUTH);
        onEdit(this::updateControls, pin);
        if (change) {
            onEdit(this::validateReplacement, replacement, repeated);
            validateReplacement();
            pin.addActionListener(e -> replacement.requestFocusInWindow());
            replacement.addActionListener(e -> repeated.requestFocusInWindow());
            repeated.addActionListener(e -> send());
        } else {
            pin.addActionListener(e -> send());
        }
        updateControls();
    }

    /**
     * Captures the browser link reference and prepares a single submission for the current attempt.
     */
    private void bind() {
        reference = state.linked(operation) ? state.link().reference() : 0;
        binding = new DecisionPrompt(decision, operation, state, review);
    }

    /**
     * Shows the modal prompt and clears it on exit. With no owner, the panel remains usable in
     * headless tests.
     */
    void open(JFrame owner) {
        if (owner == null) return; // Exercise the same panel and events in headless tests.
        var dialog = new AppDialog(owner, title, Dialog.ModalityType.APPLICATION_MODAL);
        window = dialog;
        dialog.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        dialog.addWindowListener(
                new java.awt.event.WindowAdapter() {
                    /**
                     * Routes native window closure through the same cancellation checks as Escape.
                     */
                    @Override
                    public void windowClosing(java.awt.event.WindowEvent e) {
                        cancel();
                    }
                });
        dialog.setContentPane(this);
        dialog.getRootPane().setDefaultButton(submit);
        dialog.getRootPane()
                .registerKeyboardAction(
                        e -> cancel(),
                        KeyStroke.getKeyStroke("ESCAPE"),
                        JComponent.WHEN_IN_FOCUSED_WINDOW);
        dialog.pack();
        dialog.setResizable(false);
        dialog.setLocationRelativeTo(owner);
        SwingUtilities.invokeLater(pin::requestFocusInWindow);
        try {
            dialog.setVisible(true);
        } finally {
            dispose();
        }
    }

    /** Checks the new password against the policy and its confirmation while the user types. */
    private void validateReplacement() {
        replacementConfirmed =
                phase == Phase.READY
                        && validateNewPassword(
                                state.passwordPolicy(), replacement, repeated, feedback);
        updateControls();
    }

    /** Updates the attempt count and locks submission and cancellation during dispatch. */
    private void updateControls() {
        boolean ready = phase == Phase.READY && binding.current(state);
        pin.setEnabled(ready);
        boolean complete = pin.getDocument().getLength() > 0;
        if (replacement != null) {
            replacement.setEnabled(ready);
            repeated.setEnabled(ready);
            complete = complete && replacementConfirmed;
        }
        submit.setEnabled(ready && complete);
        cancel.setEnabled(phase == Phase.READY || phase == Phase.WAITING_FOR_LINK);
        progress.setVisible(phase == Phase.QUEUED || phase == Phase.SENDING);
        showAttempts(attempts, state.remainingAttempts());
    }

    /**
     * Rechecks the prompt, clears its fields and hands the credential arrays to the bound decision
     * once.
     */
    private void send() {
        if (phase != Phase.READY || !submit.isEnabled()) return;
        if (!binding.current(state)) {
            dispose();
            return;
        }
        phase = Phase.QUEUED;
        char[] entered = pin.getPassword();
        char[] next = replacement == null ? null : replacement.getPassword();
        char[] repeat = repeated == null ? null : repeated.getPassword();
        clearInputs();
        feedback.setText("");
        updateControls();
        boolean accepted =
                decision == Decision.CHANGE_PASSWORD
                        ? binding.submitChange(state, actions, entered, next, repeat)
                        : binding.submit(state, actions, entered, null);
        if (!accepted) dispose();
    }

    /** Clears the current password and any replacement and confirmation fields. */
    private void clearInputs() {
        pin.setText("");
        if (replacement != null) {
            replacement.setText("");
            repeated.setText("");
        }
    }

    /**
     * Applies a workflow snapshot, closing stale prompts and handling the result of a submitted
     * attempt.
     */
    void render(State next) {
        if (phase == Phase.CLOSED) return;
        state = next;
        if (next.page() != Page.ACTIVE
                || next.offline()
                || (operation != null
                        && (!next.operations().contains(operation)
                                || operation.expiredAt(Instant.now())))
                || next.remainingAttempts() == 0) {
            dispose();
            return;
        }
        if (phase == Phase.QUEUED && next.busy()) phase = Phase.SENDING;
        if (phase == Phase.SENDING && !next.busy() && !prepareRetry()) {
            dispose();
            return;
        }
        if (phase == Phase.WAITING_FOR_LINK) checkReplacementLink();
        if (phase == Phase.READY && !binding.matches(next)) dispose();
        if (phase != Phase.CLOSED) updateControls();
    }

    /** Only an explicit denial for this exact attempt allows a retry in the existing dialog. */
    private boolean prepareRetry() {
        if (decision == Decision.APPROVE) {
            if (!(state.retry() instanceof ApprovalRetry retry)
                    || !operation.equals(retry.operation())
                    || retry.previousReference() != reference) return false;
            review = retry.review();
        } else if (decision == Decision.CHANGE_PASSWORD) {
            if (state.retry() != PasswordChangeRetry.INSTANCE) return false;
        } else if (state.retry() != RemovalRetry.INSTANCE) {
            return false;
        }

        fg(feedback, RED);
        if (reference != 0) {
            phase = Phase.WAITING_FOR_LINK;
            feedback.setText(tr("error.auth.freshLink"));
        } else {
            feedback.setText(
                    tr(
                            decision == Decision.CHANGE_PASSWORD
                                    ? "error.auth.current"
                                    : "error.auth.password"));
            resumeEntry();
        }
        return true;
    }

    /**
     * Resumes entry only for a new browser link to the same operation. An unrelated link closes the
     * prompt.
     */
    private void checkReplacementLink() {
        var link = state.link();
        if (link == null || (link.reference() != 0 && !state.linked(operation))) {
            dispose();
        } else if (!state.busy() && state.linked(operation) && link.reference() != reference) {
            fg(feedback, GREEN);
            feedback.setText(tr("link.retry"));
            resumeEntry();
        }
    }

    /** Binds a fresh attempt and schedules focus after the password field is enabled. */
    private void resumeEntry() {
        phase = Phase.READY;
        bind();
        SwingUtilities.invokeLater(pin::requestFocusInWindow);
    }

    /** Allows dismissal during credential entry or while waiting for a replacement link. */
    void cancel() {
        if (phase == Phase.READY || phase == Phase.WAITING_FOR_LINK) dispose();
    }

    /** Clears all fields, dismisses any unused decision and notifies the owner exactly once. */
    void dispose() {
        if (phase == Phase.CLOSED) return;
        phase = Phase.CLOSED;
        clearInputs();
        binding.dismiss(actions);
        if (window != null) window.dispose();
        close.run();
    }
}
