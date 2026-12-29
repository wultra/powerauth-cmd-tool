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
import static com.wultra.authenticator.ui.Tone.*;

import java.awt.*;
import java.util.function.Function;

import javax.swing.*;
import javax.swing.plaf.basic.BasicButtonUI;
import javax.swing.plaf.basic.BasicComboBoxUI;
import javax.swing.plaf.basic.BasicComboPopup;
import javax.swing.plaf.basic.ComboPopup;

/**
 * Local styling for app dropdowns. Swing still handles the popup, keyboard and accessibility.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class SelectorUI extends BasicComboBoxUI {
    /**
     * Selects compact footer spacing or a full-size form control.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    enum Style {
        FOOTER,
        FORM
    }

    private final boolean compact;

    /** Stores the layout choice for this dropdown. */
    private SelectorUI(Style style) {
        compact = style == Style.FOOTER;
    }

    /** Installs a themed dropdown renderer while preserving the original typed model. */
    static <T> void install(JComboBox<T> box, Style style, Function<T, String> caption) {
        var ui = new SelectorUI(style);
        box.setUI(ui);
        box.setOpaque(false);
        box.setBorder(null);
        box.setFont(font(ui.compact ? 13 : 15, false));
        box.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        bg(box, ui.compact ? SECONDARY_FILL : FIELD);
        fg(box, ui.compact ? DIM : INK);
        box.setRenderer(ui.renderer(box, caption));
        ui.arrowButton.setFocusable(false);
    }

    /**
     * Renders the closed selection and popup rows, distinguishing the committed value from keyboard
     * focus.
     */
    private <T> ListCellRenderer<T> renderer(JComboBox<T> box, Function<T, String> caption) {
        var item = label("", box.getFont().getSize(), false, INK);
        item.setIconTextGap(7);
        var globe = new Symbol(Shape.GLOBE, 16, DIM);
        var mutedGlobe = new Symbol(Shape.GLOBE, 16, MUTED);
        var check = new Symbol(Shape.CHECK, 16, ACCENT);
        var valuePadding = compact ? padding(7, 11, 7, 0) : padding(11, 14, 11, 0);
        var checkedPadding = padding(9, 10, 9, 10);
        var rowPadding = padding(9, 10 + check.getIconWidth() + item.getIconTextGap(), 9, 10);
        return (list, value, index, selected, focused) -> {
            item.setText(value == null ? "" : caption.apply(value));
            if (index < 0) {
                // The closed field paints a rounded background behind the current value.
                item.setOpaque(false);
                item.setForeground(box.isEnabled() ? box.getForeground() : MUTED.color());
                item.setBorder(valuePadding);
                item.setIcon(compact ? (box.isEnabled() ? globe : mutedGlobe) : null);
            } else {
                // Keyboard navigation can highlight a different row from the committed selection.
                boolean checked = index == box.getSelectedIndex();
                item.setOpaque(true);
                item.setBackground((selected ? HIGHLIGHT : PAPER).color());
                item.setForeground(INK.color());
                item.setBorder(checked ? checkedPadding : rowPadding);
                item.setIcon(checked ? check : null);
            }
            return item;
        };
    }

    /** Uses the standard popup with a themed border. */
    @Override
    protected ComboPopup createPopup() {
        var menu = new BasicComboPopup(comboBox);
        menu.setBorder(divider(true));
        return menu;
    }

    /** Creates a transparent chevron with a separate muted icon for the disabled state. */
    @Override
    protected JButton createArrowButton() {
        var arrow = new JButton(new Symbol(Shape.DOWN, 16, DIM));
        arrow.setDisabledIcon(new Symbol(Shape.DOWN, 16, MUTED));
        arrow.setUI(new BasicButtonUI());
        arrow.setBorder(null);
        arrow.setContentAreaFilled(false);
        arrow.setOpaque(false);
        return arrow;
    }

    /**
     * Paints a rounded field and highlights the border during keyboard focus or popup navigation.
     */
    @Override
    public void paintCurrentValueBackground(Graphics g, Rectangle bounds, boolean focused) {
        Graphics2D gg = smooth(g);
        boolean enabled = comboBox.isEnabled();
        boolean highlight = enabled && (focused || isPopupVisible(comboBox));
        int width = comboBox.getWidth() - 3;
        int height = comboBox.getHeight() - 3;
        gg.setColor(enabled ? comboBox.getBackground() : DISABLED.color());
        gg.fillRoundRect(1, 1, width, height, 12, 12);
        Tone border = compact || !enabled ? EDGE : OUTLINE;
        gg.setColor((highlight ? FOCUS : border).color());
        gg.setStroke(new BasicStroke(highlight ? 2 : 1));
        gg.drawRoundRect(1, 1, width, height, 12, 12);
        gg.dispose();
    }

    /** Uses the renderer's theme colors even when the field is disabled or focused. */
    @Override
    public void paintCurrentValue(Graphics g, Rectangle bounds, boolean focused) {
        // BasicComboBoxUI normally replaces renderer colors with system colors on focus or disable.
        var cell =
                comboBox.getRenderer()
                        .getListCellRendererComponent(
                                listBox, comboBox.getSelectedItem(), -1, false, false);
        currentValuePane.paintComponent(
                g, cell, comboBox, bounds.x, bounds.y, bounds.width, bounds.height);
    }
}
