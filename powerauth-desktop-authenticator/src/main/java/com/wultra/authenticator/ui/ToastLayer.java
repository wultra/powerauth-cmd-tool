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

import java.awt.*;

import javax.swing.*;

/**
 * The header and content keep the same bounds whether or not a message is visible.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class ToastLayer extends JLayeredPane {
    private final JComponent header;
    private final JComponent content;
    private final JLabel icon = new JLabel();
    private final JTextArea message = text("", 14, false, INK);
    private final JPanel wrapper = panel(new GridBagLayout());
    private final JButton dismiss = button("×", Kind.LINK, this::hideMessage);
    private final JPanel toast =
            new JPanel(new BorderLayout(10, 0)) {
                /** Paints the shadow and status-colored background beneath the toast controls. */
                @Override
                protected void paintComponent(Graphics g) {
                    var gg = smooth(g);
                    int w = getWidth() - 10, h = getHeight() - 10;
                    gg.setColor(new Color(0, 0, 0, 12));
                    for (int i = 4; i > 0; i--) {
                        gg.fillRoundRect(5 - i, 5 - i, w + 2 * i, h + 2 * i, 16 + i, 16 + i);
                    }
                    gg.setColor((error ? RED_BG : GREEN_BG).color());
                    gg.fillRoundRect(5, 3, w, h, 16, 16);
                    gg.setComposite(AlphaComposite.SrcOver.derive(0.28f));
                    gg.setColor((error ? RED : GREEN).color());
                    gg.drawRoundRect(5, 3, w, h, 16, 16);
                    gg.dispose();
                }
            };
    private String currentKey;
    private boolean error;

    /** Positions a dismissible message over the content without reserving layout space. */
    ToastLayer(JComponent header, JComponent content) {
        this.header = header;
        this.content = content;
        add(header, DEFAULT_LAYER);
        add(content, DEFAULT_LAYER);
        toast.setOpaque(false);
        toast.setBorder(padding(11, 20, 15, 13));
        dismiss.setFont(font(19, false));
        dismiss.setBorder(padding(1, 6, 1, 6));
        dismiss.setPreferredSize(new Dimension(28, 28));
        wrapper.add(message);
        toast.add(icon, BorderLayout.WEST);
        toast.add(wrapper);
        toast.add(dismiss, BorderLayout.EAST);
        toast.setVisible(false);
        add(toast, POPUP_LAYER);
    }

    /** The controller owns expiry. Dismissing a message keeps it hidden across background polls. */
    void display(String key, boolean error, boolean stale) {
        if (key.equals(currentKey) && !toast.isVisible()) return;
        currentKey = key;
        this.error = error;
        String value = tr(key) + (stale ? " " + tr("operations.stale") : "");
        Tone color = error ? RED : GREEN;
        icon.setIcon(
                new Symbol(
                        error ? DesktopStyle.Shape.WARNING : DesktopStyle.Shape.CHECK, 22, color));
        fg(message, color);
        fg(dismiss, color);
        dismiss.setToolTipText(tr("action.dismiss"));
        dismiss.getAccessibleContext().setAccessibleName(tr("action.dismiss"));
        toast.getAccessibleContext().setAccessibleName(value);
        if (!value.equals(message.getText())) message.setText(value);
        toast.setVisible(true);
        revalidate();
        repaint();
    }

    /** Forgets the last message key so a later occurrence can be shown again. */
    void clear() {
        currentKey = null;
        hideMessage();
    }

    /** Hides the message while retaining its key to suppress repeat notifications. */
    private void hideMessage() {
        toast.setVisible(false);
        if (!message.getText().isEmpty()) message.setText("");
    }

    /** Centers the toast across the header boundary and wraps long text within the window width. */
    @Override
    public void doLayout() {
        int split = header.getPreferredSize().height;
        header.setBounds(0, 0, getWidth(), split);
        content.setBounds(0, split, getWidth(), Math.max(0, getHeight() - split));
        if (!toast.isVisible()) return;

        int textWidth =
                message.getFontMetrics(message.getFont()).stringWidth(message.getText()) + 4;
        // Allow extra width for long recovery instructions so they clear the inbox headings.
        int limit = textWidth > 800 ? 600 : 420;
        textWidth = Math.max(1, Math.min(textWidth, Math.min(limit, getWidth() - 144)));
        // DesktopStyle.text measures wrapped height using the width of its immediate parent.
        wrapper.setSize(textWidth, wrapper.getHeight());
        Dimension size = toast.getPreferredSize();
        toast.setBounds((getWidth() - size.width) / 2, split - 21, size.width, size.height);
    }
}
