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

import java.awt.*;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

import javax.swing.*;

/**
 * A single application-modal review across all warning steps for one operation snapshot.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class WarningDialog extends JPanel {
    private final Review review;
    private final BooleanSupplier available;
    private final Consumer<Review.Completion> finish;
    private final Consumer<String> reject;
    private WarningPane pane;
    private JDialog window;
    private boolean closed;
    private int generation;

    /**
     * Starts the review for one operation and prepares the first screen before showing the window.
     *
     * @param operation pending operation whose warnings will be shown
     * @param available whether the selected operation can still be reviewed
     * @param finish receives the completed review or {@code null} on cancellation
     * @param reject requests a separate rejection prompt with an optional phone number
     */
    WarningDialog(
            Operation operation,
            BooleanSupplier available,
            Consumer<Review.Completion> finish,
            Consumer<String> reject) {
        super(new BorderLayout());
        this.review = new Review(operation);
        this.available = available;
        this.finish = finish;
        this.reject = reject;
        bg(this, PAPER);
        setBorder(padding(16, 8, 8, 8));
        setPreferredSize(new Dimension(560, 530));
        showStep();
    }

    /**
     * Shows all review steps in one modal window. With no owner, the panel remains usable in
     * headless tests.
     */
    void open(Window owner) {
        // An unattached panel can exercise the entire review flow without a native window.
        if (owner == null) return;
        window =
                new AppDialog(owner, tr("operation.review"), Dialog.ModalityType.APPLICATION_MODAL);
        window.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        window.setContentPane(this);
        window.getRootPane()
                .registerKeyboardAction(
                        e -> cancel(),
                        KeyStroke.getKeyStroke("ESCAPE"),
                        JComponent.WHEN_IN_FOCUSED_WINDOW);
        window.setMinimumSize(new Dimension(480, 430));
        window.pack();
        window.setLocationRelativeTo(owner);
        try {
            window.setVisible(true);
        } finally {
            // The window close button, owner disposal and Escape can all end the modal loop.
            if (!closed) cancel();
        }
    }

    /**
     * Reports completion or replaces the current screen, invalidating callbacks from older screens.
     */
    private void showStep() {
        if (review.completion() != null) {
            finish.accept(review.completion());
            return;
        }
        int current = ++generation;
        pane =
                new WarningPane(
                        review,
                        () -> !closed && current == generation && available.getAsBoolean(),
                        this::showStep,
                        this::cancel,
                        reject);
        removeAll();
        add(pane);
        revalidate();
        repaint();
    }

    /** Updates the active step's countdown and controls between server polls. */
    void updateActions() {
        if (!closed) pane.updateActions();
    }

    /** Reports cancellation to the owner so it can clear the review. */
    void cancel() {
        if (!closed) finish.accept(null);
    }

    /** Invalidates remaining callbacks and releases the window without submitting a decision. */
    void dispose() {
        closed = true;
        if (window != null) window.dispose();
    }
}
