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

import com.wultra.authenticator.branding.Support;

import java.awt.*;
import java.io.IOException;
import java.net.URI;
import java.util.function.Consumer;

import javax.swing.*;

/**
 * The app displays static bundled information. Only a link button opens the system browser.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class HelpDialog {
    /** Each help request creates a fresh modal dialog through {@link #show}. */
    private HelpDialog() {}

    /**
     * Shows product details and contact options for the current language. Browser requests run
     * outside the Swing event thread.
     */
    public static void show(
            JFrame owner,
            Support support,
            String publisher,
            String channel,
            String updateUrl,
            String version) {
        JDialog dialog =
                new AppDialog(owner, tr("help.title"), Dialog.ModalityType.APPLICATION_MODAL);
        dialog.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        JPanel content = new JPanel(new BorderLayout(0, 14));
        bg(content, PAPER);
        content.setBorder(padding(24, 28, 20, 28));
        content.add(label(dialog.getTitle(), 21, true, INK), BorderLayout.NORTH);

        JTextArea failure = text("", 13, false, RED);
        Runnable failed = () -> failure.setText(tr("help.failed"));
        JPanel body =
                information(
                        support,
                        publisher,
                        channel,
                        updateUrl,
                        version,
                        uri -> {
                            failure.setText("");
                            Thread.startVirtualThread(
                                    () -> {
                                        try {
                                            Desktop.getDesktop().browse(uri);
                                        } catch (IOException
                                                | UnsupportedOperationException
                                                | SecurityException e) {
                                            SwingUtilities.invokeLater(failed);
                                        }
                                    });
                        });
        var scroll = OperationsPane.scroll(body);
        scroll.setPreferredSize(new Dimension(420, Math.min(390, body.getPreferredSize().height)));
        content.add(scroll, BorderLayout.CENTER);
        JButton close = button(tr("help.close"), Kind.SECONDARY, dialog::dispose);
        JPanel footer = panel(new BorderLayout(14, 0));
        footer.add(failure);
        footer.add(close, BorderLayout.EAST);
        content.add(footer, BorderLayout.SOUTH);
        dialog.setContentPane(content);
        dialog.getRootPane().setDefaultButton(close);
        dialog.getRootPane()
                .registerKeyboardAction(
                        e -> dialog.dispose(),
                        KeyStroke.getKeyStroke("ESCAPE"),
                        JComponent.WHEN_IN_FOCUSED_WINDOW);
        dialog.pack();
        dialog.setMinimumSize(new Dimension(390, Math.min(300, dialog.getHeight())));
        dialog.setLocationRelativeTo(owner);
        SwingUtilities.invokeLater(close::requestFocusInWindow);
        dialog.setVisible(true);
    }

    /**
     * Builds the scrollable information panel and delegates link activation to the supplied
     * handler.
     */
    static JPanel information(
            Support support,
            String publisher,
            String channel,
            String updateUrl,
            String version,
            Consumer<URI> open) {
        var body = new OperationsPane.Details();
        stack(body, 0, text(BrandStyle.name(), 16, true, INK));
        stack(body, 4, text(tr("help.details", publisher, version), 14, false, DIM));
        stack(body, 4, text(tr("help.channel", channel), 13, false, DIM));
        if (support.email() != null || support.phone() != null) {
            stack(body, 16, label(tr("help.contact"), 14, true, INK));
            if (support.email() != null) stack(body, 4, selectable(support.email()));
            if (support.phone() != null) stack(body, 4, selectable(support.phone()));
        }
        link(body, "help.web", support.helpUrl(), open);
        link(body, "help.privacy", support.privacyUrl(), open);
        link(body, "help.legal", support.legalUrl(), open);
        link(body, "help.updates", updateUrl, open);
        if (support.legalText() != null) stack(body, 16, selectable(support.legalText()));
        return body;
    }

    /**
     * Adds an optional HTTPS link with the full destination visible and available to screen
     * readers.
     */
    private static void link(JPanel body, String key, String url, Consumer<URI> open) {
        if (url == null) return;
        URI uri = Support.https(url);
        var link = button(tr(key) + " ↗", Kind.LINK, () -> open.accept(uri));
        link.getAccessibleContext().setAccessibleDescription(url);
        link.setBorder(padding(6, 0, 4, 8));
        link.setFont(font(14, true));
        fg(link, ACCENT);
        stack(body, 8, link);
        stack(body, 0, selectable(url));
    }

    /** Makes a read-only text block focusable so users can copy contact details or a URL. */
    private static JTextArea selectable(String value) {
        var area = text(value, 13, false, DIM);
        area.setFocusable(true);
        return area;
    }
}
