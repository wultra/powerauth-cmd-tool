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

import static com.wultra.authenticator.ui.Tone.*;

import com.wultra.authenticator.core.PasswordPolicy;

import java.awt.*;
import java.awt.geom.Path2D;
import java.util.Arrays;

import javax.swing.*;
import javax.swing.border.AbstractBorder;
import javax.swing.border.EmptyBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.plaf.basic.BasicButtonUI;
import javax.swing.text.JTextComponent;
import javax.swing.text.View;

/**
 * Small, scale-independent set of controls shared by the desktop screens.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class DesktopStyle {
    private static final Font BASE = UIManager.getFont("Label.font");

    /** Component factories share the application's font and color settings. */
    private DesktopStyle() {}

    /** Derives a font from the current Swing label font at the requested point size. */
    static Font font(int size, boolean bold) {
        return BASE.deriveFont(bold ? Font.BOLD : Font.PLAIN, (float) size);
    }

    /**
     * Sets the native window and opaque root pane backgrounds before packing. AWT uses the window
     * color for its first clear before Swing paints. Both backgrounds follow later theme changes.
     */
    static <T extends Component & RootPaneContainer> void windowBackground(T window, Tone role) {
        bg(window, role);
        var root = window.getRootPane();
        bg(root, role);
        root.setOpaque(true);
    }

    /**
     * Dialog with a themed background from the first native paint.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    static class AppDialog extends JDialog {
        /** Sets the dialog surface color before the owner can show it. */
        AppDialog(Window owner, String title, Dialog.ModalityType modality) {
            super(owner, title, modality);
            windowBackground(this, PAPER);
        }
    }

    /** Creates a transparent container that leaves the enclosing surface visible. */
    static JPanel panel(LayoutManager layout) {
        JPanel p = new JPanel(layout);
        p.setOpaque(false);
        return p;
    }

    /** Arranges components in a leading-aligned row with no implicit gaps. */
    static JPanel row(Component... parts) {
        JPanel row = panel(new FlowLayout(FlowLayout.LEADING, 0, 0));
        for (Component part : parts) row.add(part);
        return row;
    }

    /** Creates a transparent vertical stack for form controls. */
    static JPanel column() {
        JPanel panel = panel(null);
        panel.setLayout(new BoxLayout(panel, BoxLayout.Y_AXIS));
        return panel;
    }

    /** Adds a left-aligned component after an optional vertical gap. */
    static void stack(JPanel parent, int gap, JComponent part) {
        if (gap > 0) parent.add(Box.createVerticalStrut(gap));
        part.setAlignmentX(Component.LEFT_ALIGNMENT);
        parent.add(part);
    }

    /** Runs the same validation callback whenever any of the supplied documents changes. */
    static void onEdit(Runnable changed, JTextComponent... fields) {
        DocumentListener listener =
                new DocumentListener() {
                    /** {@inheritDoc} */
                    @Override
                    public void insertUpdate(DocumentEvent e) {
                        changed.run();
                    }

                    /** {@inheritDoc} */
                    @Override
                    public void removeUpdate(DocumentEvent e) {
                        changed.run();
                    }

                    /** {@inheritDoc} */
                    @Override
                    public void changedUpdate(DocumentEvent e) {
                        changed.run();
                    }
                };
        for (var field : fields) field.getDocument().addDocumentListener(listener);
    }

    /** Localizes the retry count and increases the visual warning as attempts run out. */
    static void showAttempts(JLabel label, int remaining) {
        label.setText(I18n.attempts(remaining));
        Tone tone =
                switch (remaining) {
                    case 0, 1 -> RED;
                    case 2 -> AMBER;
                    default -> DIM;
                };
        fg(label, tone);
    }

    /** Creates empty space around a component in top, left, bottom, right order. */
    static EmptyBorder padding(int top, int left, int bottom, int right) {
        return new EmptyBorder(top, left, bottom, right);
    }

    /** Creates a themed label with Swing HTML interpretation disabled for plain text. */
    static JLabel label(String value, int size, boolean bold, Tone color) {
        JLabel l = new JLabel();
        // Swing's default JLabel renderer treats some input as HTML, including remote images.
        l.putClientProperty("html.disable", Boolean.TRUE);
        l.setText(value);
        l.setFont(font(size, bold));
        fg(l, color);
        return l;
    }

    /** Wrap long server-supplied values, including uninterrupted account numbers. */
    static JTextArea text(String value, int size, boolean bold, Tone color) {
        JTextArea area =
                new JTextArea(value) {
                    /**
                     * Measures the wrapped height at the available width, including the text
                     * insets.
                     */
                    @Override
                    public Dimension getPreferredSize() {
                        int w = getParent() != null ? getParent().getWidth() : 0;
                        if (w > 0) {
                            Insets insets = getParent().getInsets();
                            w -= insets.left + insets.right;
                        }
                        if (w <= 0) w = 336;
                        View view = getUI().getRootView(this);
                        Insets padding = getInsets();
                        view.setSize(
                                Math.max(1, w - padding.left - padding.right), Integer.MAX_VALUE);
                        return new Dimension(
                                w,
                                (int) Math.ceil(view.getPreferredSpan(View.Y_AXIS))
                                        + padding.top
                                        + padding.bottom);
                    }

                    /** Allows horizontal expansion while preserving the measured line count. */
                    @Override
                    public Dimension getMaximumSize() {
                        return new Dimension(Integer.MAX_VALUE, getPreferredSize().height);
                    }

                    /** Keeps all wrapped lines visible when the parent narrows. */
                    @Override
                    public Dimension getMinimumSize() {
                        return new Dimension(0, getPreferredSize().height);
                    }
                };
        area.setEditable(false);
        area.setOpaque(false);
        area.setWrapStyleWord(true);
        area.setLineWrap(true);
        area.setBorder(null);
        area.setMargin(new Insets(0, 0, 0, 0));
        area.setFont(font(size, bold));
        fg(area, color);
        area.setFocusable(false);
        return area;
    }

    /** Creates a masked field with a built-in visibility toggle. */
    static JPasswordField passwordField() {
        // Keep the eye outside the editable area even when a long password scrolls horizontally.
        return input(
                new JPasswordField() {
                    private final PasswordVisibility eye = new PasswordVisibility(this);

                    {
                        setLayout(null);
                        add(eye);
                    }

                    /** Centers the toggle vertically in the reserved trailing margin. */
                    @Override
                    public void doLayout() {
                        eye.setBounds(Math.max(0, getWidth() - 42), (getHeight() - 36) / 2, 38, 36);
                    }
                });
    }

    /** Setup and change share the same hint, policy feedback and exact confirmation check. */
    static boolean validateNewPassword(
            PasswordPolicy policy,
            JPasswordField password,
            JPasswordField repeated,
            JTextArea feedback) {
        char[] first = password.getPassword();
        char[] second = repeated.getPassword();
        try {
            String problem = policy.problem(first);
            boolean same = Arrays.equals(first, second);
            if (problem == null && !same && second.length > 0) problem = "error.password.mismatch";
            fg(feedback, first.length == 0 && second.length == 0 ? DIM : RED);
            feedback.setText(problem == null ? " " : I18n.passwordProblem(problem, policy));
            return problem == null && same;
        } finally {
            Arrays.fill(first, '\0');
            Arrays.fill(second, '\0');
        }
    }

    /** Applies the shared field size, theme colors and keyboard focus outline. */
    static <T extends JTextComponent> T input(T field) {
        field.setFont(font(16, false));
        fg(field, INK);
        bg(field, FIELD);
        field.setBorder(new Outline(OUTLINE, 9, 12));
        field.setMaximumSize(new Dimension(Integer.MAX_VALUE, 42));
        field.setPreferredSize(new Dimension(336, 42));
        field.addFocusListener(
                new java.awt.event.FocusAdapter() {
                    /** Repaints the active outline as soon as the field gains focus. */
                    @Override
                    public void focusGained(java.awt.event.FocusEvent e) {
                        field.repaint();
                    }

                    /** Restores the neutral outline when focus leaves the field. */
                    @Override
                    public void focusLost(java.awt.event.FocusEvent e) {
                        field.repaint();
                    }
                });
        return field;
    }

    /** Associates an accessible label with its field and appends the pair to the form. */
    static void addField(JPanel target, int gap, String caption, JComponent field) {
        JLabel label = label(caption, 13, true, INK);
        label.setLabelFor(field);
        stack(target, gap, label);
        stack(target, 6, field);
    }

    /** Returns an antialiased graphics copy that the caller must dispose after painting. */
    static Graphics2D smooth(Graphics g) {
        Graphics2D copy = (Graphics2D) g.create();
        copy.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        return copy;
    }

    /** Creates a rounded panel with an optional outline using the current palette. */
    static JPanel surface(Tone background, Tone outline, int radius) {
        return new JPanel(new BorderLayout()) {
            {
                setOpaque(false);
            }

            /** Paints the rounded background and, when requested, its edge. */
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D gg = smooth(g);
                gg.setColor(background.color());
                gg.fillRoundRect(0, 0, getWidth(), getHeight(), radius, radius);
                if (outline != null) {
                    gg.setColor(outline.color());
                    gg.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, radius, radius);
                }
                gg.dispose();
            }
        };
    }

    /**
     * A field border that reflects keyboard focus and reserves space for the password toggle.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class Outline extends AbstractBorder {
        private final Tone color;
        private final int v;
        private final int h;

        /** Stores the normal outline tone and content padding. */
        Outline(Tone color, int vertical, int horizontal) {
            this.color = color;
            this.v = vertical;
            this.h = horizontal;
        }

        /**
         * Reserves a wider trailing margin in password fields to keep text clear of the eye button.
         */
        @Override
        public Insets getBorderInsets(Component c, Insets result) {
            result.set(v, h, v, c instanceof JPasswordField ? 46 : h);
            return result;
        }

        /** Draws a thicker focus ring when this field owns the keyboard focus. */
        @Override
        public void paintBorder(Component c, Graphics g, int x, int y, int w, int h) {
            Graphics2D gg = smooth(g);
            boolean focus = c.isFocusOwner();
            gg.setColor((focus ? FOCUS : color).color());
            gg.setStroke(new BasicStroke(focus ? 2 : 1));
            gg.drawRoundRect(x + 1, y + 1, w - 3, h - 3, 10, 10);
            gg.dispose();
        }
    }

    /** Creates a one-pixel top rule or a complete rectangular border. */
    static AbstractBorder divider(boolean allSides) {
        return new AbstractBorder() {
            /** Reserves space only on the sides where a line is drawn. */
            @Override
            public Insets getBorderInsets(Component c, Insets result) {
                int side = allSides ? 1 : 0;
                result.set(1, side, side, side);
                return result;
            }

            /** Draws the divider using the current edge color. */
            @Override
            public void paintBorder(Component c, Graphics g, int x, int y, int w, int h) {
                g.setColor(EDGE.color());
                if (allSides) g.drawRect(x, y, w - 1, h - 1);
                else g.drawLine(x, y, x + w - 1, y);
            }
        };
    }

    /**
     * Visual roles that distinguish the main action, destructive actions and secondary controls.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    enum Kind {
        PRIMARY,
        DANGER,
        REJECT,
        SECONDARY,
        LINK
    }

    /** Creates a plain text action button with consistent hover, focus and disabled states. */
    static JButton button(String caption, Kind kind, Runnable onClick) {
        Tone fill =
                switch (kind) {
                    case PRIMARY -> PRIMARY_FILL;
                    case DANGER -> DANGER_FILL;
                    case LINK -> null;
                    default -> SECONDARY_FILL;
                };
        Tone ink =
                switch (kind) {
                    case PRIMARY, DANGER -> ACTION_TEXT;
                    case REJECT -> RED;
                    case SECONDARY -> INK;
                    case LINK -> DIM;
                };
        JButton b =
                new JButton() {
                    /**
                     * Paints the current interaction state before Swing draws the caption and icon.
                     */
                    @Override
                    protected void paintComponent(Graphics g) {
                        Graphics2D gg = smooth(g);
                        ButtonModel model = getModel();
                        boolean over = model.isRollover() || model.isPressed();
                        Color bg = fill == null ? null : fill.color();
                        if (!isEnabled() && ink == ACTION_TEXT) bg = DISABLED.color();
                        else if (isEnabled() && over) {
                            if (fill == null || fill == SECONDARY_FILL)
                                bg = (model.isPressed() ? EDGE : BG).color();
                            else bg = bg.darker();
                        }
                        if (bg != null) {
                            gg.setColor(bg);
                            gg.fillRoundRect(1, 1, getWidth() - 2, getHeight() - 2, 12, 12);
                        }
                        if (fill == SECONDARY_FILL) {
                            gg.setColor(
                                    (kind == Kind.REJECT && isEnabled() ? RED_EDGE : EDGE).color());
                            gg.drawRoundRect(1, 1, getWidth() - 3, getHeight() - 3, 12, 12);
                        }
                        if (isFocusOwner()) {
                            gg.setStroke(new BasicStroke(2));
                            gg.setColor(FOCUS.color());
                            gg.drawRoundRect(1, 1, getWidth() - 3, getHeight() - 3, 12, 12);
                        }
                        gg.dispose();
                        super.paintComponent(g);
                    }
                };
        b.putClientProperty("html.disable", Boolean.TRUE);
        b.setText(caption);
        b.setUI(
                new BasicButtonUI() {
                    /** Uses the theme's muted text color for disabled captions. */
                    @Override
                    protected void paintText(
                            Graphics g, AbstractButton button, Rectangle bounds, String value) {
                        if (button.isEnabled()) {
                            super.paintText(g, button, bounds, value);
                        } else {
                            g.setColor(MUTED.color());
                            g.drawString(
                                    value, bounds.x, bounds.y + g.getFontMetrics().getAscent());
                        }
                    }
                });
        b.setOpaque(false);
        b.setRolloverEnabled(true);
        b.setContentAreaFilled(false);
        b.setFocusPainted(false);
        fg(b, ink);
        b.setBorder(kind == Kind.LINK ? padding(8, 8, 8, 8) : padding(12, 22, 12, 22));
        b.setFont(font(kind == Kind.LINK ? 13 : 14, kind != Kind.LINK));
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.addActionListener(event -> onClick.run());
        return b;
    }

    /** Creates the refresh link with its circular arrow icon. */
    static JButton refresh(String caption, Runnable action) {
        JButton b = button(caption, Kind.LINK, action);
        b.setIcon(new Symbol(Shape.REFRESH, 16, DIM));
        b.setIconTextGap(6);
        return b;
    }

    /**
     * Symbols available to the status bar, forms and operation details.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    enum Shape {
        MARK,
        INFO,
        CHECK,
        MINUS,
        REFRESH,
        TIME,
        DOT,
        WARNING,
        SHOW,
        HIDE,
        SUN,
        MOON,
        GLOBE,
        DOWN
    }

    /**
     * Square icon rendered from the current theme and a shared 32-unit drawing grid.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    record Symbol(Shape shape, int size, Tone color) implements Icon {
        /** {@inheritDoc} */
        @Override
        public int getIconWidth() {
            return size;
        }

        /** {@inheritDoc} */
        @Override
        public int getIconHeight() {
            return size;
        }

        /**
         * Scales the selected symbol to the requested size and paints it at the supplied origin.
         */
        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D gg = smooth(g);
            gg.translate(x, y);
            gg.scale(size / 32.0, size / 32.0);
            gg.setColor(color.color());
            gg.setStroke(new BasicStroke(2.6f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            switch (shape) {
                case DOWN -> {
                    gg.drawLine(7, 12, 16, 21);
                    gg.drawLine(16, 21, 25, 12);
                }
                case INFO -> {
                    gg.setStroke(
                            new BasicStroke(2.2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                    gg.drawOval(3, 3, 26, 26);
                    gg.fillOval(14, 8, 4, 4);
                    gg.drawLine(16, 15, 16, 22);
                }
                case GLOBE -> {
                    gg.drawOval(3, 3, 26, 26);
                    gg.drawOval(10, 3, 12, 26);
                    gg.drawLine(4, 16, 28, 16);
                }
                case WARNING -> {
                    var triangle = new Path2D.Double();
                    triangle.moveTo(16, 3);
                    triangle.lineTo(30, 28);
                    triangle.lineTo(2, 28);
                    triangle.closePath();
                    gg.draw(triangle);
                    gg.drawLine(16, 12, 16, 18);
                    gg.fillOval(14, 21, 4, 4);
                }
                case MARK -> BrandIcons.paint(gg, color.color(), Tone.dark());
                case SHOW, HIDE -> {
                    gg.setStroke(
                            new BasicStroke(2.2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                    var eye = new Path2D.Double();
                    eye.moveTo(2, 16);
                    eye.curveTo(10, 3, 22, 3, 30, 16);
                    eye.curveTo(22, 29, 10, 29, 2, 16);
                    eye.closePath();
                    gg.draw(eye);
                    gg.drawOval(12, 12, 8, 8);
                    if (shape == Shape.HIDE) gg.drawLine(5, 4, 27, 28);
                }
                case MOON -> {
                    var crescent = new Path2D.Double();
                    crescent.moveTo(14, 3);
                    crescent.curveTo(7, 17, 18, 24, 28, 19);
                    crescent.curveTo(23, 36, 1, 29, 4, 13);
                    crescent.curveTo(5, 8, 9, 4, 14, 3);
                    gg.draw(crescent);
                }
                case SUN -> {
                    gg.drawOval(9, 9, 14, 14);
                    for (int i = 0; i < 8; i++) {
                        gg.drawLine(16, 2, 16, 5);
                        gg.rotate(Math.PI / 4, 16, 16);
                    }
                }
                case REFRESH -> {
                    gg.drawArc(4, 4, 24, 24, 40, 290);
                    gg.drawPolyline(new int[] {18, 26, 26}, new int[] {9, 9, 1}, 3);
                }
                case DOT -> gg.fillOval(4, 4, 24, 24);
                case CHECK, MINUS, TIME -> {
                    gg.drawOval(3, 3, 26, 26);
                    if (shape == Shape.CHECK)
                        gg.drawPolyline(new int[] {10, 14, 22}, new int[] {16, 20, 12}, 3);
                    else if (shape == Shape.MINUS) gg.drawLine(10, 16, 22, 16);
                    else gg.drawPolyline(new int[] {16, 16, 21}, new int[] {9, 16, 19}, 3);
                }
            }
            gg.dispose();
        }
    }
}
