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

import java.awt.*;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.awt.event.HierarchyEvent;

import javax.swing.*;

/**
 * A trailing button changes only the echo character of the original password field.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class PasswordVisibility extends JToggleButton {
    private final JPasswordField field;
    private final char mask;

    /**
     * Binds the toggle to the original echo character and masks the field when hidden or disabled.
     */
    PasswordVisibility(JPasswordField field) {
        this.field = field;
        mask = field.echoCharIsSet() ? field.getEchoChar() : '•';
        setOpaque(false);
        setBorderPainted(false);
        setContentAreaFilled(false);
        setRolloverEnabled(true);
        setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        setRequestFocusEnabled(false);
        setFocusable(true);
        setPreferredSize(new Dimension(38, 36));
        addItemListener(e -> apply());
        var maskOnExit =
                new FocusAdapter() {
                    /**
                     * Restores masking when focus leaves both the password field and the eye
                     * button.
                     */
                    @Override
                    public void focusLost(FocusEvent e) {
                        if (e.getOppositeComponent() != field
                                && e.getOppositeComponent() != PasswordVisibility.this)
                            setSelected(false);
                    }
                };
        field.addFocusListener(maskOnExit);
        addFocusListener(maskOnExit);
        field.addPropertyChangeListener("enabled", e -> sync());
        field.addHierarchyListener(
                e -> {
                    if ((e.getChangeFlags() & HierarchyEvent.SHOWING_CHANGED) != 0
                            && !field.isShowing()) setSelected(false);
                });
        onEdit(this::sync, field);
        sync();
        apply();
    }

    /** Disables visibility and restores the mask for an empty or disabled field. */
    private void sync() {
        boolean enabled = field.isEnabled() && field.getDocument().getLength() > 0;
        if (!enabled) setSelected(false);
        setEnabled(enabled);
    }

    /** Applies the selected echo mode without copying or replacing the password. */
    private void apply() {
        if (isSelected() && !isFocusOwner()) field.requestFocusInWindow();
        field.setEchoChar(isSelected() ? (char) 0 : mask);
        refreshLanguage();
        field.revalidate();
        field.repaint();
        repaint();
    }

    /** Labels the next action for mouse and screen reader users. */
    void refreshLanguage() {
        String action = isSelected() ? tr("password.hide") : tr("password.show");
        setToolTipText(action);
        getAccessibleContext().setAccessibleName(action);
    }

    /** Draws the reveal or hide symbol with keyboard focus and hover feedback. */
    @Override
    protected void paintComponent(Graphics g) {
        Graphics2D gg = smooth(g);
        try {
            if (isFocusOwner() || isEnabled() && getModel().isRollover()) {
                gg.setColor(BG.color());
                gg.fillRoundRect(2, 1, getWidth() - 4, getHeight() - 2, 10, 10);
            }
            if (isFocusOwner()) {
                gg.setColor(FOCUS.color());
                gg.drawRoundRect(2, 1, getWidth() - 5, getHeight() - 3, 10, 10);
            }
            var eye =
                    new Symbol(
                            isSelected() ? Shape.HIDE : Shape.SHOW,
                            21,
                            !isEnabled() ? OUTLINE : isSelected() ? ACCENT : DIM);
            eye.paintIcon(this, gg, (getWidth() - 21) / 2, (getHeight() - 21) / 2);
        } finally {
            gg.dispose();
        }
    }
}
