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

package com.wultra.authenticator.desktop;

import java.awt.AWTException;
import java.awt.Frame;
import java.awt.SystemTray;
import java.awt.TrayIcon;

/**
 * Windows delivers the tray message according to the user's notification settings.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class WindowsNotifications implements Notifications {
    private final Frame frame;
    private TrayIcon icon;

    /** Uses the main window as the source of the tray icon and the target of activation. */
    WindowsNotifications(Frame frame) {
        this.frame = frame;
    }

    /** Creates the tray icon on demand and asks Windows to display a generic alert. */
    @Override
    public void show(String title, String message) {
        if (icon == null) {
            if (!SystemTray.isSupported()) return;
            var trayIcon = new TrayIcon(frame.getIconImage(), frame.getTitle());
            trayIcon.setImageAutoSize(true);
            trayIcon.addActionListener(
                    event -> {
                        if (!frame.isDisplayable()) return;
                        frame.setExtendedState(frame.getExtendedState() & ~Frame.ICONIFIED);
                        frame.toFront();
                    });
            try {
                SystemTray.getSystemTray().add(trayIcon);
                icon = trayIcon;
            } catch (AWTException unavailable) {
                return;
            }
        }
        icon.displayMessage(title, message, TrayIcon.MessageType.NONE);
    }

    /** Removes the tray icon when no operations remain. */
    @Override
    public void clear() {
        if (icon != null) {
            SystemTray.getSystemTray().remove(icon);
            icon = null;
        }
    }

    /** Releases the tray entry when the application exits. */
    @Override
    public void close() {
        clear();
    }
}
