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
import static com.wultra.authenticator.ui.DesktopStyle.Shape;
import static com.wultra.authenticator.ui.I18n.tr;
import static com.wultra.authenticator.ui.Tone.*;

import com.wultra.authenticator.core.PreApproval;
import com.wultra.authenticator.core.Review;

import java.awt.*;
import java.awt.event.*;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

import javax.swing.*;

/**
 * One warning at a time. No screen here accepts credentials or sends an operation decision.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class WarningPane extends JPanel {
    private final Review review;
    private final BooleanSupplier active;
    private final Runnable changed;
    private final Consumer<String> reject;
    private final JButton decline;
    private final JComponent proceed;
    private final JLabel delay = label("", 13, true, DIM);
    private final int step;

    /**
     * Renders one warning with the server's control order and confirmation gesture.
     *
     * @param review progress through the warning sequence
     * @param active whether this screen still belongs to the current review
     * @param changed rebuilds the view after a step transition
     * @param exit leaves the review from its first step
     * @param reject requests rejection with an optional phone number
     */
    WarningPane(
            Review review,
            BooleanSupplier active,
            Runnable changed,
            Runnable exit,
            Consumer<String> reject) {
        super(new BorderLayout(0, 10));
        this.review = review;
        this.active = active;
        this.changed = changed;
        this.reject = reject;
        step = review.step();
        var screen = review.screen();
        var controls = screen.controls();
        setOpaque(false);
        setBorder(padding(6, 18, 14, 18));
        JPanel header = panel(new BorderLayout());
        var progress =
                label(
                        tr(
                                "warning.progress",
                                step,
                                review.operation().preApproval().screens().size()),
                        14,
                        true,
                        RED);
        progress.setIcon(new Symbol(Shape.WARNING, 19, RED));
        progress.setIconTextGap(8);
        header.add(progress, BorderLayout.WEST);
        if (screen.backButton())
            header.add(
                    button(
                            tr("action.back"),
                            Kind.LINK,
                            () -> {
                                if (current()) {
                                    if (review.back()) changed.run();
                                    else exit.run();
                                }
                            }),
                    BorderLayout.EAST);
        add(header, BorderLayout.NORTH);

        var body = new OperationsPane.Details();
        body.setBorder(padding(6, 0, 12, 8));
        stack(body, 0, text(screen.heading(), 21, true, INK));
        if (!screen.message().isEmpty()) stack(body, 10, text(screen.message(), 15, false, INK));
        for (var element : screen.elements()) {
            switch (element.kind()) {
                case LIST_ITEM -> stack(body, 13, text("•  " + element.text(), 15, false, INK));
                case WARNING, DANGER -> {
                    var color = element.kind() == PreApproval.Kind.DANGER ? RED : AMBER;
                    var alert = text(element.text(), 15, true, color);
                    alert.setOpaque(true);
                    bg(alert, color == RED ? RED_BG : AMBER_BG);
                    alert.setBorder(padding(11, 12, 11, 12));
                    stack(body, 15, alert);
                }
                case PHONE -> {
                    // Show the number and ask for an explicit rejection. Never launch a remote URI.
                    var phone =
                            button(
                                    element.text() + "  " + element.phone(),
                                    Kind.SECONDARY,
                                    () -> {
                                        if (current()) reject.accept(element.phone());
                                    });
                    stack(body, 12, phone);
                    stack(body, 5, text(tr("warning.callHint"), 13, false, DIM));
                }
            }
        }
        add(OperationsPane.scroll(body));

        decline =
                button(
                        controls.decline(),
                        Kind.REJECT,
                        () -> {
                            if (current()) reject.accept(null);
                        });
        proceed =
                controls.slider()
                        ? new Slide(controls.approve(), () -> advance(true))
                        : button(controls.approve(), Kind.PRIMARY, () -> advance(false));
        decline.setBorder(padding(12, 10, 12, 10));
        if (proceed instanceof JButton button) button.setBorder(padding(12, 10, 12, 10));
        boolean vertical = controls.vertical();
        JPanel buttons = panel(new GridLayout(vertical ? 2 : 1, vertical ? 1 : 2, 8, 8));
        // Horizontal actions proceed on the right. Stacked actions proceed at the top.
        boolean proceedFirst = vertical != controls.flip();
        buttons.add(proceedFirst ? proceed : decline);
        buttons.add(proceedFirst ? decline : proceed);
        var footer = panel(new BorderLayout(0, 7));
        footer.add(delay, BorderLayout.NORTH);
        footer.add(buttons);
        add(footer, BorderLayout.SOUTH);
        updateActions();
    }

    /** Checks that a queued event still belongs to the active step of an unfinished review. */
    private boolean current() {
        return review.completion() == null && review.step() == step && active.getAsBoolean();
    }

    /** Asks the review to advance after a button press or completed slide. */
    private void advance(boolean slid) {
        if (current() && review.advance(slid)) changed.run();
    }

    /** Keeps decline available during the countdown while delaying the next step. */
    void updateActions() {
        if (review.completion() != null) return;
        int left = review.secondsLeft();
        boolean ready = current();
        decline.setEnabled(ready);
        proceed.setEnabled(ready && left == 0);
        delay.setText(
                left > 0
                        ? tr("warning.countdown", left)
                        : review.screen().controls().slider() ? tr("warning.sliderContinue") : " ");
    }

    /**
     * The gesture must start on the handle and end on the right. A click on the track does nothing.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    static final class Slide extends JPanel {
        // TODO(review): Verify hold-to-confirm, cancellation and countdown feedback with VoiceOver
        // and Narrator.
        private static final int HANDLE = 38;
        private final Runnable confirmed;
        private final String caption;
        private boolean dragging;
        private int progress;

        /** Configures pointer dragging and a keyboard alternative using the Right Arrow key. */
        Slide(String caption, Runnable confirmed) {
            this.confirmed = confirmed;
            this.caption = caption;
            setOpaque(false);
            setFocusable(true);
            setPreferredSize(new Dimension(180, 46));
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            getAccessibleContext().setAccessibleName(tr("warning.slide", caption));
            getAccessibleContext().setAccessibleDescription(tr("warning.sliderHint"));
            var mouse =
                    new MouseAdapter() {
                        /** Starts a drag only when the primary button is pressed on the handle. */
                        @Override
                        public void mousePressed(MouseEvent e) {
                            if (isEnabled()
                                    && SwingUtilities.isLeftMouseButton(e)
                                    && e.getX() <= HANDLE + 4) {
                                requestFocusInWindow();
                                dragging = true;
                            }
                        }

                        /**
                         * Maps the handle position to progress between zero and one hundred
                         * percent.
                         */
                        @Override
                        public void mouseDragged(MouseEvent e) {
                            if (!isEnabled() || !dragging) return;
                            progress =
                                    Math.clamp(
                                            (e.getX() - HANDLE / 2)
                                                    * 100
                                                    / Math.max(1, getWidth() - HANDLE),
                                            0,
                                            100);
                            repaint();
                        }

                        /**
                         * Confirms only a nearly complete drag released inside the end of the
                         * track.
                         */
                        @Override
                        public void mouseReleased(MouseEvent e) {
                            boolean done =
                                    isEnabled()
                                            && dragging
                                            && progress >= 98
                                            && contains(e.getPoint())
                                            && e.getX() >= getWidth() - HANDLE;
                            reset();
                            if (done) confirmed.run();
                        }
                    };
            addMouseListener(mouse);
            addMouseMotionListener(mouse);
            addFocusListener(
                    new FocusAdapter() {
                        /** Cancels a partial gesture when focus leaves the slider. */
                        @Override
                        public void focusLost(FocusEvent e) {
                            reset();
                        }
                    });
            addKeyListener(
                    new KeyAdapter() {
                        /**
                         * Advances by five percentage points on each Right Arrow press or repeat.
                         */
                        @Override
                        public void keyPressed(KeyEvent e) {
                            if (!isEnabled() || dragging || e.getKeyCode() != KeyEvent.VK_RIGHT)
                                return;
                            progress = Math.min(100, progress + 5);
                            repaint();
                            if (progress == 100) {
                                reset();
                                confirmed.run();
                            }
                        }

                        /** Discards partial progress on key release. */
                        @Override
                        public void keyReleased(KeyEvent e) {
                            reset();
                        }
                    });
        }

        /** Returns the handle to the start without advancing the review. */
        private void reset() {
            progress = 0;
            dragging = false;
            repaint();
        }

        /** Cancels any gesture in progress when the control is disabled. */
        @Override
        public void setEnabled(boolean enabled) {
            if (!enabled) reset();
            super.setEnabled(enabled);
        }

        /** Draws the track, focus ring and moving handle, hiding the caption while sliding. */
        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D gg = smooth(g);
            int w = getWidth(), h = getHeight();
            int x = 4 + progress * (w - HANDLE - 8) / 100;
            gg.setColor((isEnabled() ? HIGHLIGHT : BG).color());
            gg.fillRoundRect(1, 1, w - 2, h - 2, h, h);
            gg.setColor((isFocusOwner() ? FOCUS : EDGE).color());
            gg.drawRoundRect(1, 1, w - 3, h - 3, h, h);
            gg.setFont(font(14, true));
            gg.setColor((isEnabled() ? ACCENT : DIM).color());
            var metrics = gg.getFontMetrics();
            int baseline = (h + metrics.getAscent() - metrics.getDescent()) / 2;
            if (progress == 0)
                gg.drawString(caption, (w + HANDLE - metrics.stringWidth(caption)) / 2, baseline);
            gg.setColor((isEnabled() ? PRIMARY_FILL : DIM).color());
            gg.fillOval(x, (h - HANDLE) / 2, HANDLE, HANDLE);
            gg.setColor(ACTION_TEXT.color());
            gg.drawString("→", x + (HANDLE - metrics.stringWidth("→")) / 2, baseline);
            gg.dispose();
        }
    }
}
