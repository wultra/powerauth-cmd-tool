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

import java.awt.AWTError;
import java.awt.BorderLayout;
import java.awt.Dialog;
import java.awt.FileDialog;
import java.awt.Frame;
import java.io.File;
import java.io.FilenameFilter;
import java.nio.file.Path;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import javax.swing.*;
import javax.swing.filechooser.FileNameExtensionFilter;

/**
 * The launcher validates profiles off the event thread. Only selection and recovery happen here.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class ProfileChooser {
    private static final String TITLE = "profile.title";
    static final FilenameFilter JSON_FILES =
            (directory, name) -> name.toLowerCase(Locale.ROOT).endsWith(".json");

    /** The launcher selects a profile before creating the main view. */
    private ProfileChooser() {}

    /**
     * Opens the profile chooser on the Swing event thread, optionally showing a previous load error
     * first. Call from the launch thread.
     *
     * @return the selected path, or {@code null} if the user cancels
     * @throws Exception if the wait is interrupted or the selection task fails
     */
    public static Path choose(boolean dark, String errorText) throws Exception {
        var selected = new AtomicReference<Path>();
        SwingUtilities.invokeAndWait(
                () -> {
                    // Profile selection happens before DesktopView applies the saved theme.
                    Tone.setDark(dark);
                    if (errorText != null && !retry(errorText)) return;
                    selected.set(open(ProfileChooser::openNative, ProfileChooser::openSwing));
                });
        return selected.get();
    }

    /**
     * Falls back to Swing only when the native picker is unavailable. Cancellation ends the flow.
     */
    static Path open(Supplier<Path> nativePicker, Supplier<Path> fallback) {
        try {
            return nativePicker.get(); // A cancelled native panel must not open another chooser.
        } catch (AWTError | LinkageError | UnsupportedOperationException unavailable) {
            return fallback.get();
        }
    }

    /** Asks the operating system for one profile file using JSON as a filename hint. */
    private static Path openNative() {
        // Let the desktop draw the whole chooser, including its title bar and file list.
        var picker = new FileDialog((Frame) null, BrandStyle.text(TITLE), FileDialog.LOAD);
        try {
            picker.setMultipleMode(false);
            picker.setFilenameFilter(JSON_FILES);
            // Windows can ignore FilenameFilter. The loader always validates the selected JSON.
            if (System.getProperty("os.name", "").startsWith("Windows")) picker.setFile("*.json");
            picker.setVisible(true);
            return selection(picker.getFiles());
        } finally {
            picker.dispose();
        }
    }

    /** Accepts exactly one selected file and returns {@code null} otherwise. */
    static Path selection(File[] files) {
        return files.length == 1 ? files[0].toPath() : null;
    }

    /** Offers a Swing file chooser on desktops without a native picker. */
    private static Path openSwing() {
        var picker = new JFileChooser();
        picker.setDialogTitle(BrandStyle.text(TITLE));
        picker.setFileFilter(new FileNameExtensionFilter(tr("profile.filter"), "json"));
        return picker.showOpenDialog(null) == JFileChooser.APPROVE_OPTION
                ? picker.getSelectedFile().toPath()
                : null;
    }

    /** Returns whether the user explicitly requested another attempt after a profile error. */
    private static boolean retry(String message) {
        var dialog = new AppDialog(null, BrandStyle.name(), Dialog.ModalityType.APPLICATION_MODAL);
        dialog.setIconImage(BrandIcons.appIcon(128));
        var retry = new AtomicBoolean();
        try {
            var content =
                    new ProfileError(
                            message,
                            dialog::dispose,
                            () -> {
                                retry.set(true);
                                dialog.dispose();
                            });
            dialog.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
            dialog.setContentPane(content);
            dialog.getAccessibleContext().setAccessibleDescription(message);
            dialog.getRootPane().setDefaultButton(content.choose);
            dialog.getRootPane()
                    .registerKeyboardAction(
                            e -> dialog.dispose(),
                            KeyStroke.getKeyStroke("ESCAPE"),
                            JComponent.WHEN_IN_FOCUSED_WINDOW);
            dialog.setResizable(false);
            dialog.pack();
            dialog.setLocationRelativeTo(null);
            dialog.setVisible(true);
            return retry.get();
        } finally {
            dialog.dispose();
        }
    }

    /**
     * Startup recovery panel that presents the validation message and two exit paths.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    static final class ProfileError extends JPanel {
        final JButton choose;

        /** Wires the cancel and choose-another actions to their respective callbacks. */
        ProfileError(String message, Runnable cancel, Runnable retry) {
            super(new BorderLayout(0, 16));
            bg(this, PAPER);
            setBorder(padding(24, 28, 24, 28));
            add(label(tr("profile.unavailable"), 21, true, INK), BorderLayout.NORTH);
            add(text(message, 15, false, DIM), BorderLayout.CENTER);
            choose = button(tr("profile.chooseAnother"), Kind.PRIMARY, retry);
            var actions = panel(new BorderLayout());
            actions.add(
                    row(
                            button(tr("action.cancel"), Kind.SECONDARY, cancel),
                            Box.createHorizontalStrut(10),
                            choose),
                    BorderLayout.EAST);
            add(actions, BorderLayout.SOUTH);
        }
    }
}
