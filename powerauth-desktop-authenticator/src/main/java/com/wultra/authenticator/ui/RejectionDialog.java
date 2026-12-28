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
import com.wultra.authenticator.core.RejectionReason;
import com.wultra.authenticator.core.Ui.State;

import java.awt.*;
import java.util.function.Consumer;

import javax.swing.*;

/**
 * The only action that submits a reason is an explicit rejection. Cancel is the default.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class RejectionDialog extends AppDialog {
    private final DecisionPrompt binding;
    private final JButton submit;

    /**
     * Builds the modal rejection form and includes the support number when the user chose a phone
     * action.
     */
    RejectionDialog(
            JFrame owner,
            Operation op,
            String phone,
            DecisionPrompt binding,
            Consumer<RejectionReason> submitReason) {
        super(owner, tr("rejection.title"), Dialog.ModalityType.APPLICATION_MODAL);
        this.binding = binding;
        setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        JPanel form = column();
        form.setOpaque(true);
        bg(form, PAPER);
        form.setBorder(padding(24, 28, 24, 28));
        stack(form, 0, label(getTitle(), 21, true, INK));
        JLabel titleLabel = label(I18n.operationTitle(op), 15, false, DIM);
        titleLabel.setMaximumSize(new Dimension(354, titleLabel.getPreferredSize().height));
        stack(form, 10, titleLabel);
        if (phone != null) {
            stack(form, 12, text(tr("rejection.call", phone), 15, true, AMBER));
        }
        var reasons = reasonSelector();
        addField(form, 18, tr("rejection.reason"), reasons);
        JButton cancel = button(tr("action.cancel"), Kind.SECONDARY, this::dispose);
        submit =
                button(
                        tr("action.reject"),
                        Kind.DANGER,
                        () -> {
                            if (!isShowing()) return;
                            dispose();
                            submitReason.accept((RejectionReason) reasons.getSelectedItem());
                        });
        JPanel buttons = panel(new BorderLayout());
        buttons.add(row(cancel, Box.createHorizontalStrut(10), submit), BorderLayout.EAST);
        stack(form, 24, buttons);
        setContentPane(form);
        getRootPane().setDefaultButton(cancel);
        getRootPane()
                .registerKeyboardAction(
                        e -> dispose(),
                        KeyStroke.getKeyStroke("ESCAPE"),
                        JComponent.WHEN_IN_FOCUSED_WINDOW);
        pack();
        setSize(420, getHeight());
        setResizable(false);
        setLocationRelativeTo(owner);
        SwingUtilities.invokeLater(reasons::requestFocusInWindow);
    }

    /** Pause submission during a lookup and close only if the original decision is stale. */
    void closeIfStale(State state) {
        if (!binding.matches(state)) dispose();
        else submit.setEnabled(!state.busy());
    }

    /** Creates the localized reason selector with the neutral reason selected by default. */
    static JComboBox<RejectionReason> reasonSelector() {
        JComboBox<RejectionReason> reasons = new JComboBox<>(RejectionReason.values());
        SelectorUI.install(reasons, SelectorUI.Style.FORM, RejectionDialog::rejectionLabel);
        reasons.setSelectedItem(RejectionReason.UNKNOWN);
        return reasons;
    }

    /** Maps a protocol reason to its user-facing label. */
    static String rejectionLabel(RejectionReason reason) {
        return switch (reason) {
            case INCORRECT_DATA -> tr("reason.incorrect");
            case UNEXPECTED_OPERATION -> tr("reason.unexpected");
            case UNKNOWN -> tr("reason.unknown");
        };
    }
}
