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

import com.wultra.authenticator.core.Distribution;

import java.io.IOException;
import java.util.concurrent.TimeUnit;

/**
 * Send a freedesktop notification without waiting for the session bus on the Swing thread.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class LinuxNotifications implements Notifications {
    private final String displayName;
    private final String packageId;
    private Thread delivery;

    /** Uses the default desktop entry for a locally launched client. */
    LinuxNotifications(String displayName) {
        this(displayName, Distribution.DEFAULT_PACKAGE_ID);
    }

    /** Identifies the notification with the installed application name and desktop entry. */
    LinuxNotifications(String displayName, String packageId) {
        this.packageId = packageId;
        this.displayName = displayName;
    }

    /** Cancels any outstanding delivery and sends the new alert off the Swing thread. */
    @Override
    public void show(String title, String message) {
        clear();
        delivery =
                Thread.ofVirtual().name("desktop-notification").start(() -> send(title, message));
    }

    /**
     * Builds an argument list for notify-send with the title and message treated as literal text.
     */
    ProcessBuilder command(String title, String message) {
        return new ProcessBuilder(
                        "/usr/bin/notify-send",
                        "--app-name=" + displayName,
                        "--hint=string:desktop-entry:" + packageId,
                        "--",
                        title,
                        message)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD);
    }

    /**
     * Limits the lifetime of the notification helper and terminates it on timeout or cancellation.
     */
    private void send(String title, String message) {
        if (Thread.currentThread().isInterrupted()) return;
        try {
            Process process = command(title, message).start();
            try {
                process.getOutputStream().close();
                process.waitFor(3, TimeUnit.SECONDS);
            } finally {
                if (process.isAlive()) process.destroyForcibly();
            }
        } catch (IOException | SecurityException unavailable) {
            // libnotify is optional, including on minimal or remote desktops.
        } catch (InterruptedException cancelled) {
            Thread.currentThread().interrupt();
        }
    }

    /** Interrupts a delivery that has not yet finished. */
    @Override
    public void clear() {
        if (delivery != null) delivery.interrupt();
        delivery = null;
    }

    /** Cancels outstanding notification work at shutdown. */
    @Override
    public void close() {
        clear();
    }
}
