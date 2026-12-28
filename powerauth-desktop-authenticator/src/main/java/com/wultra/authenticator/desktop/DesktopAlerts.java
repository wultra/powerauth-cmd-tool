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

import com.wultra.authenticator.branding.Branding;
import com.wultra.authenticator.core.Features;
import com.wultra.authenticator.core.Language;
import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.Ui;

import java.awt.Frame;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Observes the same snapshots as the inbox. Native adapters see only a count and local text.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class DesktopAlerts implements Ui.Indicators {
    private final String displayName;
    private final IconBadge badge;
    private final Notifications notifications;
    private String activation;
    private Set<String> previous;
    private int count;
    private boolean prepared;
    private boolean closed;

    /**
     * Connects the main window to the badge and notification services allowed by the deployment.
     */
    public DesktopAlerts(Frame frame, Branding brand, String packageId, Features features) {
        this(
                features.badges() ? IconBadge.forWindow(frame, brand, packageId) : count -> {},
                features.notifications()
                        ? notifications(frame, brand.displayName(), packageId)
                        : (title, message) -> {},
                brand.displayName());
    }

    /** Accepts independent adapters so an inbox update can be tested without a live desktop. */
    DesktopAlerts(IconBadge badge, Notifications notifications, String displayName) {
        this.displayName = displayName;
        this.badge = badge;
        this.notifications = notifications;
    }

    /** Chooses the platform notification adapter or a silent fallback on an unsupported desktop. */
    private static Notifications notifications(Frame frame, String name, String packageId) {
        String os = System.getProperty("os.name", "");
        if (os.startsWith("Mac")) return new MacNotifications();
        if (os.startsWith("Windows")) return new WindowsNotifications(frame);
        if (os.startsWith("Linux")) return new LinuxNotifications(name, packageId);
        return (title, message) -> {};
    }

    /**
     * Updates the count and announces only new IDs after the first successful snapshot of each
     * activation.
     */
    @Override
    public void update(Ui.State state, Language language) {
        if (closed) return;
        boolean active = state.page() == Ui.Page.ACTIVE;
        if (!active || !Objects.equals(activation, state.fingerprint())) {
            activation = active ? state.fingerprint() : null;
            previous = null;
            setCount(0);
        }
        if (!active || state.busy() || state.refreshing()) return;

        // A confirmed decision removes its row even if the following refresh failed.
        setCount(state.operations().size());
        if (state.offline()) return;
        if (!prepared) {
            prepared = true;
            optional(notifications::prepare);
        }
        var ids = state.operations().stream().map(Operation::id).collect(Collectors.toSet());
        var known = previous;
        previous = ids;
        if (known == null)
            return; // Populate the initial badge silently, even after a failed startup.
        long arrivals = ids.stream().filter(id -> !known.contains(id)).count();
        if (arrivals == 0) return;
        String title = language.text(arrivals == 1 ? "notification.new" : "notification.several");
        String message =
                language.text(
                        arrivals == 1 ? "notification.review" : "notification.reviewSeveral",
                        displayName);
        optional(() -> notifications.show(title, message));
    }

    /** Avoids redundant badge updates and clears pending alerts when the inbox empties. */
    private void setCount(int value) {
        if (count == value) return;
        count = value;
        optional(() -> badge.setCount(value));
        if (value == 0) optional(notifications::clear);
    }

    /** Forgets observed operation IDs and releases both desktop adapters. */
    @Override
    public void close() {
        if (closed) return;
        closed = true;
        previous = null;
        activation = null;
        setCount(0);
        optional(badge::close);
        optional(notifications::close);
    }

    /** Isolates failures of optional desktop integrations from the main window. */
    private static void optional(Runnable action) {
        try {
            action.run();
        } catch (RuntimeException | LinkageError unavailable) {
            // A disabled or missing desktop feature must never interrupt the inbox or shutdown.
        }
    }
}
