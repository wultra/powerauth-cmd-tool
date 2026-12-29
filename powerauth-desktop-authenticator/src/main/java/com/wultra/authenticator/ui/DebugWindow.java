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

import com.wultra.authenticator.diagnostics.Diagnostics;

import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;

import javax.swing.*;

/**
 * The modeless viewer follows the session's capture mode. Closing it leaves logging unchanged.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class DebugWindow extends JPanel {
    private final JButton control = button(tr("debug.title"), Kind.LINK, this::open);
    private final JCheckBox enabled = new JCheckBox(tr("debug.enable"));
    private final JCheckBox unmasked = new JCheckBox(tr("debug.unmasked"));
    private final JCheckBox pretty = new JCheckBox(tr("debug.pretty"), true);
    private final JTextArea warning = text("", 13, false, DIM);
    private final JTextArea output = new JTextArea();
    private final JScrollPane scroll = new JScrollPane(output);
    private final JLabel info = label("", 13, false, DIM);
    private final JButton latest = button(tr("debug.latest"), Kind.LINK, () -> refresh(true));
    private final JButton clear =
            button(
                    tr("debug.clear"),
                    Kind.SECONDARY,
                    () -> {
                        Diagnostics.clear();
                        refresh(true);
                    });
    private final JButton copy = button(tr("debug.copy"), Kind.PRIMARY, this::copyLog);
    private final Timer timer = new Timer(500, e -> refresh(false));
    private JDialog dialog;
    private String displayed = "";

    /** Builds the log controls without opening a window or changing the capture mode. */
    DebugWindow() {
        super(new BorderLayout(0, 16));
        bg(this, PAPER);
        setBorder(padding(20, 24, 20, 24));
        setPreferredSize(new Dimension(790, 520));

        JPanel header = panel(new BorderLayout(0, 8));
        header.add(label(tr("debug.title"), 21, true, INK), BorderLayout.WEST);
        for (var option : new JCheckBox[] {enabled, unmasked, pretty}) {
            option.setFont(font(14, true));
            fg(option, INK);
            option.setOpaque(false);
        }
        enabled.addActionListener(
                e -> {
                    Diagnostics.setEnabled(enabled.isSelected());
                    updateControl();
                    refresh(true);
                });
        unmasked.addActionListener(
                e -> {
                    Diagnostics.setUnmasked(unmasked.isSelected());
                    updateControl();
                    refresh(true);
                });
        pretty.setToolTipText(tr("debug.prettyHint"));
        pretty.addActionListener(e -> refresh(true));
        header.add(pretty, BorderLayout.EAST);
        JPanel capture = panel(new BorderLayout(0, 8));
        capture.add(row(enabled, Box.createHorizontalStrut(16), unmasked), BorderLayout.NORTH);
        capture.add(warning, BorderLayout.CENTER);
        header.add(capture, BorderLayout.SOUTH);
        add(header, BorderLayout.NORTH);

        output.setEditable(false);
        output.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        fg(output, INK);
        bg(output, BG);
        output.setMargin(new Insets(12, 14, 12, 14));
        output.setLineWrap(true);
        output.setWrapStyleWord(true);
        output.getAccessibleContext().setAccessibleName(tr("debug.title"));
        scroll.setBorder(divider(true));
        add(scroll);

        JPanel footer = panel(new BorderLayout(8, 0));
        footer.add(info);
        footer.add(
                row(
                        latest,
                        Box.createHorizontalStrut(8),
                        clear,
                        Box.createHorizontalStrut(8),
                        copy),
                BorderLayout.EAST);
        add(footer, BorderLayout.SOUTH);
        updateControl();
        refresh(true);
    }

    /**
     * Returns the status bar button that opens the viewer and indicates the current capture mode.
     */
    JButton control() {
        return control;
    }

    /** Synchronizes the warning, capture options and refresh timer with the session settings. */
    private void updateControl() {
        boolean on = Diagnostics.enabled();
        boolean raw = on && Diagnostics.unmasked();
        enabled.setSelected(on);
        unmasked.setEnabled(on);
        unmasked.setSelected(raw);
        fg(unmasked, raw ? RED : INK);
        pretty.setEnabled(raw);
        String scope =
                !raw
                        ? tr("debug.offHint")
                        : Diagnostics.consoleUnmasked()
                                ? tr("debug.terminalHint")
                                : tr("debug.closeHint");
        warning.setText(tr("debug.unmaskedHint") + "\n" + tr("debug.warning") + "\n" + scope);
        fg(warning, raw ? RED : DIM);
        unmasked.getAccessibleContext().setAccessibleDescription(warning.getText());
        Tone indicator = raw ? RED : on ? ACCENT : DIM;
        control.setText(
                raw ? tr("debug.unmaskedTitle") : on ? tr("debug.enabled") : tr("debug.title"));
        control.setIcon(on ? new Symbol(Shape.DOT, 11, indicator) : null);
        fg(control, indicator);
        control.setFont(font(13, raw));
        copy.setText(raw ? tr("debug.copyUnmasked") : tr("debug.copy"));
        if (on && dialog != null) timer.start();
        else timer.stop();
    }

    /**
     * Brings the existing viewer to the front or opens a modeless dialog owned by the main window.
     */
    private void open() {
        if (dialog != null) {
            dialog.toFront();
            return;
        }
        Window owner = SwingUtilities.getWindowAncestor(control);
        dialog =
                new AppDialog(owner, BrandStyle.text("debug.window"), Dialog.ModalityType.MODELESS);
        dialog.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        dialog.addWindowListener(
                new WindowAdapter() {
                    /** Releases the viewer when the user closes the native window. */
                    @Override
                    public void windowClosing(WindowEvent e) {
                        dispose();
                    }
                });
        dialog.getRootPane()
                .registerKeyboardAction(
                        e -> dispose(),
                        KeyStroke.getKeyStroke("ESCAPE"),
                        JComponent.WHEN_IN_FOCUSED_WINDOW);
        dialog.setContentPane(this);
        dialog.setMinimumSize(new Dimension(660, 360));
        dialog.pack();
        dialog.setLocationRelativeTo(owner);
        dialog.setVisible(true);
        updateControl();
        refresh(true);
    }

    /**
     * Updates the displayed log, deferring new entries while the user is reading an earlier
     * exchange.
     *
     * @param force whether to jump to the latest entry even with a selection or scroll position
     */
    void refresh(boolean force) {
        String next = Diagnostics.text(pretty.isSelected());
        if (!force && next.equals(displayed)) return;
        // Don't disrupt selection or scroll away from an exchange while the user is reading it.
        JScrollBar bar = scroll.getVerticalScrollBar();
        boolean reading =
                output.getSelectionStart() != output.getSelectionEnd()
                        || bar.isShowing()
                                && bar.getValue() + bar.getVisibleAmount() < bar.getMaximum() - 2;
        if (!force && !next.isEmpty() && !displayed.isEmpty() && reading) {
            latest.setVisible(true);
            info.setText(tr("debug.newEntries"));
            return;
        }
        latest.setVisible(false);
        if (next.startsWith(displayed)) output.append(next.substring(displayed.length()));
        else output.setText(next);
        displayed = next;
        output.setCaretPosition(next.length());
        clear.setEnabled(!next.isEmpty());
        copy.setEnabled(!next.isEmpty());
        fg(info, DIM);
        info.setText(
                !enabled.isSelected()
                        ? tr("debug.off")
                        : next.isEmpty() ? tr("debug.waiting") : tr("debug.showingLatest"));
    }

    /**
     * Copies the currently displayed text, including any visible unmasked values, to the system
     * clipboard.
     */
    private void copyLog() {
        // TODO(review): Confirm whether the deployment permits unmasked logs in clipboard history.
        try {
            Toolkit.getDefaultToolkit()
                    .getSystemClipboard()
                    .setContents(new StringSelection(displayed), null);
            fg(info, GREEN);
            info.setText(tr("debug.copied"));
        } catch (IllegalStateException | SecurityException | HeadlessException unavailable) {
            fg(info, RED);
            info.setText(tr("debug.clipboard"));
        }
    }

    /** Stops updates and releases the displayed text without clearing the session log. */
    void dispose() {
        timer.stop();
        if (dialog != null) {
            dialog.dispose();
            dialog = null;
        }
        displayed = "";
        output.setText("");
    }
}
