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

import static com.wultra.authenticator.core.Language.*;

import static org.junit.jupiter.api.Assertions.*;

import com.wultra.authenticator.branding.Branding;
import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.Ui.Page;
import com.wultra.authenticator.core.Ui.State;

import org.junit.jupiter.api.Test;

import java.awt.image.BufferedImage;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Exercises notification privacy and badge changes across successive operation lists.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class DesktopAlertsTest {
    /** Creates a request with recognizable private values that must stay out of alerts. */
    private static Operation operation(String id) {
        return new Operation(
                id, "private data", "secret title", "private message", List.of(), null, true, "");
    }

    /** Creates an active snapshot with a successful refresh timestamp. */
    private static State activeState(Operation... operations) {
        return new State(
                Page.ACTIVE, "device", List.of(operations), Instant.now(), false, false, "", false);
    }

    private final Operation first = operation("first");
    private final Operation second = operation("second");
    private final List<Integer> badges = new ArrayList<>();
    private final List<String> notifications = new ArrayList<>();
    private final DesktopAlerts alerts =
            new DesktopAlerts(
                    badges::add,
                    new Notifications() {
                        /** Records initialization independently of message delivery. */
                        public void prepare() {
                            notifications.add("prepare");
                        }

                        /**
                         * Captures exactly the title and body that would reach the operating
                         * system.
                         */
                        public void show(String title, String message) {
                            notifications.add(title + " | " + message);
                        }

                        /** Records the dismissal of outstanding alerts. */
                        public void clear() {
                            notifications.add("clear");
                        }

                        /** Marks the end of the notification session. */
                        public void close() {
                            notifications.add("close");
                        }
                    },
                    Branding.DEFAULT.displayName());

    /**
     * The first successful list sets a silent baseline even after startup errors or a language
     * change.
     */
    @Test
    void firstSuccessfulListIsQuietEvenAfterFailedStartupAndSubsequentRefreshes() {
        alerts.update(
                new State(Page.ACTIVE, "device", List.of(), null, false, true, "", true), ENGLISH);
        assertTrue(notifications.isEmpty());
        alerts.update(activeState(first, second), ENGLISH);
        alerts.update(activeState(second, first), ENGLISH);
        alerts.update(
                new State(
                        Page.ACTIVE,
                        "device",
                        List.of(first, second),
                        Instant.now(),
                        false,
                        false,
                        "",
                        false,
                        null,
                        5,
                        null,
                        true),
                ENGLISH);
        var translated =
                new Operation(
                        first.id(), first.data(), "Jiný název", "", List.of(), null, true, "");
        alerts.update(activeState(translated, second), CZECH);
        assertEquals(List.of(2), badges);
        assertEquals(List.of("prepare"), notifications);
    }

    /** A new ID triggers a localized, generic message even when the list size stays the same. */
    @Test
    void sameCountReplacementAndBatchUseLocalMessagesWithoutOperationDetails() {
        alerts.update(activeState(first), ENGLISH);
        alerts.update(activeState(second), ENGLISH);
        alerts.update(activeState(second), ENGLISH);
        alerts.update(activeState(operation("third"), operation("fourth"), second), CZECH);
        alerts.update(activeState(second), CZECH);
        alerts.update(activeState(), CZECH);
        alerts.update(activeState(), CZECH);
        assertEquals(List.of(1, 3, 1, 0), badges);
        assertEquals(
                List.of(
                        "prepare",
                        "New operation | Open Wultra Authenticator to review the request.",
                        "Nové operace | Otevřete Wultra Authenticator a zkontrolujte požadavky.",
                        "clear"),
                notifications);
    }

    /** A failed poll does not make an already announced operation appear new after recovery. */
    @Test
    void emptyBaselineAndRecoveryPreserveTheLastSuccessfulComparison() {
        alerts.update(activeState(), ENGLISH);
        alerts.update(activeState(first), CZECH);
        alerts.update(
                new State(
                        Page.ACTIVE,
                        "device",
                        List.of(first),
                        Instant.now(),
                        false,
                        true,
                        "",
                        true),
                CZECH);
        alerts.update(activeState(first), CZECH);
        // A confirmed decision removed the row before a failed follow-up list request.
        alerts.update(
                new State(Page.ACTIVE, "device", List.of(), Instant.now(), false, true, "", true),
                CZECH);
        alerts.update(activeState(second), CZECH);
        assertEquals(List.of(1, 0, 1), badges);
        String message = "Nová operace | Otevřete Wultra Authenticator a zkontrolujte požadavek.";
        assertEquals(List.of("prepare", message, "clear", message), notifications);
    }

    /** A device change clears the comparison set and a closed observer ignores later snapshots. */
    @Test
    void blockRemovalAndDeviceChangesResetTheBaselineAndCloseIsFinal() {
        alerts.update(activeState(first), ENGLISH);
        for (var page : List.of(Page.BLOCKED, Page.REMOVED)) {
            alerts.update(
                    new State(page, "device", List.of(), null, false, false, "", false), ENGLISH);
            alerts.update(activeState(second), ENGLISH);
        }
        alerts.update(
                new State(Page.ACTIVE, "another", List.of(first), null, false, false, "", false),
                ENGLISH);
        alerts.close();
        alerts.close();
        alerts.update(activeState(second), ENGLISH);
        assertEquals(List.of(1, 0, 1, 0, 1, 0, 1, 0), badges);
        assertEquals(
                List.of("prepare", "clear", "clear", "clear", "clear", "close"), notifications);
    }

    /** An unavailable desktop service cannot cause a duplicate alert on the next refresh. */
    @Test
    void unavailableDesktopFeaturesAreIsolatedAndNeverReplayAnAlert() {
        var unavailable =
                new DesktopAlerts(
                        n -> {
                            throw new UnsupportedOperationException();
                        },
                        (title, body) -> {
                            notifications.add(title);
                            throw new UnsatisfiedLinkError();
                        },
                        Branding.DEFAULT.displayName());
        unavailable.update(activeState(), ENGLISH);
        unavailable.update(activeState(first, second), ENGLISH);
        unavailable.update(activeState(first, second), ENGLISH);
        unavailable.close();
        assertEquals(List.of("New operations"), notifications);
    }

    /** Checks that the configured identity is used for both popups and badges. */
    @Test
    void customerBrandAppliesToNotificationsAndWindowBadges() {
        var brand =
                new Branding(
                        "Klíč & Banka", java.util.Map.of("primary", "#405060"), java.util.Map.of());
        var custom =
                new DesktopAlerts(
                        badges::add, (title, body) -> notifications.add(body), brand.displayName());
        custom.update(activeState(), ENGLISH);
        custom.update(activeState(first), ENGLISH);
        custom.update(activeState(second), CZECH);
        assertEquals(
                List.of(
                        "Open Klíč & Banka to review the request.",
                        "Otevřete Klíč & Banka a zkontrolujte požadavek."),
                notifications);
        assertEquals(0xff405060, IconBadge.overlay(1, brand).getRGB(8, 32));
    }

    /**
     * Verifies that Linux notification text is passed as literal arguments to a fixed executable.
     */
    @Test
    void linuxUsesAnAbsoluteExecutableAndSeparateLiteralArguments() {
        var command =
                new LinuxNotifications("Bank Key")
                        .command("Nová operace", "Otevřete Wultra Authenticator.")
                        .command();
        assertEquals("/usr/bin/notify-send", command.getFirst());
        assertEquals("--app-name=Bank Key", command.get(1));
        assertEquals(
                List.of("--", "Nová operace", "Otevřete Wultra Authenticator."),
                command.subList(command.size() - 3, command.size()));
    }

    /** Checks that the badge overlay leaves the original application artwork intact. */
    @Test
    void transparentOverlayPreservesTheUnderlyingWindowIcon() {
        var base = new BufferedImage(128, 128, BufferedImage.TYPE_INT_ARGB);
        base.setRGB(24, 80, 0xff012345);
        for (int count : List.of(1, 12, 99, 100, 10000)) {
            var result = IconBadge.WindowBadge.badged(base, count, Branding.DEFAULT);
            assertEquals(0xff012345, result.getRGB(24, 80));
            assertEquals(0, result.getRGB(127, 0));
            assertEquals(255, result.getRGB(96, 32) >>> 24);
            assertEquals(0, base.getRGB(96, 32));
        }
    }
}
