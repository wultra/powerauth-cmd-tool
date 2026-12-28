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

import static com.wultra.authenticator.core.Ui.*;

import static org.junit.jupiter.api.Assertions.*;

import com.wultra.authenticator.core.Language;
import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.PreApproval;
import com.wultra.authenticator.ui.DecisionPrompt.Decision;

import org.junit.jupiter.api.Test;

import java.awt.Component;
import java.awt.Container;
import java.awt.Rectangle;
import java.awt.image.BufferedImage;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import javax.swing.*;

/**
 * Exercises pending list layout and decision controls without a native window.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class OperationsPaneTest {
    /**
     * Checks the right-aligned circular badge for up to four digits and verifies it hides at zero.
     */
    @Test
    void pendingCountIsCircularRightAlignedAndHiddenWhenEmpty() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    boolean dark = Tone.dark();
                    try {
                        var pane = new OperationsPane((decision, op, review, phone) -> fail());
                        pane.setSize(800, 620);
                        var items =
                                IntStream.range(0, 1000)
                                        .mapToObj(
                                                i ->
                                                        new Operation(
                                                                "op" + i, "data", "Payment", "",
                                                                List.of(), null, true, ""))
                                        .toList();
                        var title =
                                children(pane, JLabel.class)
                                        .filter(l -> "Pending operations".equals(l.getText()))
                                        .findFirst()
                                        .orElseThrow();
                        Container header = title.getParent();
                        var badge =
                                children(header, JLabel.class)
                                        .filter(l -> l != title)
                                        .findFirst()
                                        .orElseThrow();
                        for (int count : new int[] {0, 1, 12, 1000, 0}) {
                            pane.render(
                                    new State(
                                            Page.ACTIVE,
                                            "",
                                            items.subList(0, count),
                                            null,
                                            false,
                                            false,
                                            "",
                                            false));
                            layout(pane);
                            assertEquals(count > 0, badge.isVisible());
                            if (count == 0) continue;
                            assertEquals(Integer.toString(count), badge.getText());
                            assertEquals(
                                    "Pending operations (" + count + ")",
                                    badge.getAccessibleContext().getAccessibleName());
                            assertEquals(
                                    header.getWidth() - header.getInsets().right,
                                    badge.getX() + badge.getWidth());
                            assertEquals(badge.getWidth(), badge.getHeight());
                            assertTrue(
                                    badge.getWidth()
                                            > badge.getFontMetrics(badge.getFont())
                                                    .stringWidth(badge.getText()));
                            assertTrue(title.getWidth() >= title.getPreferredSize().width);
                            for (boolean night : new boolean[] {false, true}) {
                                Tone.setDark(night);
                                var image =
                                        new BufferedImage(
                                                badge.getWidth(),
                                                badge.getHeight(),
                                                BufferedImage.TYPE_INT_ARGB);
                                var g = image.createGraphics();
                                try {
                                    badge.paint(g);
                                } finally {
                                    g.dispose();
                                }
                                assertEquals(
                                        0, image.getRGB(0, 0), "Badge corners must be transparent");
                                assertEquals(
                                        Tone.PRIMARY_FILL.color().getRGB(),
                                        image.getRGB(2, badge.getHeight() / 2));
                                assertEquals(Tone.ACTION_TEXT.color(), badge.getForeground());
                            }
                        }
                    } finally {
                        Tone.setDark(dark);
                    }
                });
    }

    /** Checks both languages for adjacent management actions that dispatch only when eligible. */
    @Test
    void deviceLinksFitTogetherAndDispatchOnlyWhenAllowed() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var saved = I18n.current();
                    try {
                        for (var language : List.of(Language.ENGLISH, Language.CZECH)) {
                            I18n.use(language);
                            var actions = new ArrayList<Decision>();
                            var pane =
                                    new OperationsPane(
                                            (decision, op, review, phone) -> {
                                                assertNull(op);
                                                assertNull(review);
                                                assertNull(phone);
                                                actions.add(decision);
                                            });
                            pane.setSize(800, 620);
                            pane.render(
                                    new State(
                                            Page.ACTIVE,
                                            "",
                                            List.of(),
                                            null,
                                            false,
                                            false,
                                            "",
                                            false));
                            layout(pane);
                            var change =
                                    button(
                                            pane,
                                            language == Language.ENGLISH
                                                    ? "Change PIN/password"
                                                    : "Změnit PIN či heslo");
                            var remove =
                                    button(
                                            pane,
                                            language == Language.ENGLISH
                                                    ? "Remove activation"
                                                    : "Odstranit aktivaci");
                            assertSame(change.getParent(), remove.getParent());
                            assertEquals(change.getY(), remove.getY());
                            assertTrue(change.getX() + change.getWidth() < remove.getX());
                            for (var link : List.of(change, remove)) {
                                assertTrue(
                                        link.getParent()
                                                .contains(
                                                        link.getX() + link.getWidth() - 1,
                                                        link.getY()));
                                assertTrue(link.getWidth() >= link.getPreferredSize().width);
                                assertTrue(link.getHeight() >= 30);
                                link.doClick(0);
                            }
                            for (var disabled :
                                    List.of(
                                            new State(
                                                    Page.ACTIVE,
                                                    "",
                                                    List.of(),
                                                    null,
                                                    true,
                                                    false,
                                                    "",
                                                    false),
                                            new State(
                                                    Page.ACTIVE,
                                                    "",
                                                    List.of(),
                                                    null,
                                                    false,
                                                    true,
                                                    "",
                                                    true),
                                            new State(
                                                    Page.ACTIVE,
                                                    "",
                                                    List.of(),
                                                    null,
                                                    false,
                                                    false,
                                                    "",
                                                    false,
                                                    null,
                                                    0))) {
                                pane.render(disabled);
                                assertFalse(change.isEnabled());
                                assertFalse(remove.isEnabled());
                                change.doClick(0);
                                remove.doClick(0);
                            }
                            assertEquals(
                                    List.of(Decision.CHANGE_PASSWORD, Decision.REMOVE), actions);
                        }
                    } finally {
                        I18n.use(saved);
                    }
                });
    }

    /** Checks that the countdown rounds up fractional seconds and displays hours beyond a day. */
    @Test
    void countdownRoundsUpOnlyTheFractionalSecondAndIncludesHoursWhenNeeded() {
        assertEquals("0:01 left", OperationsPane.countdown(Duration.ofNanos(1)));
        assertEquals("1:00 left", OperationsPane.countdown(Duration.ofMillis(59_900)));
        assertEquals("59:59 left", OperationsPane.countdown(Duration.ofSeconds(3599)));
        assertEquals("1:00:00 left", OperationsPane.countdown(Duration.ofHours(1)));
        assertEquals(
                "25:01:02 left", OperationsPane.countdown(Duration.ofHours(25).plusSeconds(62)));
    }

    /**
     * Checks that the countdown fits beside both button orders and review locks management actions.
     */
    @Test
    void timerAndRightAlignedActionsFitAtMinimumWidthIncludingFlippedReview() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var pane = new OperationsPane((decision, selected, review, phone) -> fail());
                    var warning =
                            new PreApproval.Screen(
                                    "id",
                                    "Caution",
                                    "",
                                    "",
                                    false,
                                    List.of(),
                                    new PreApproval.Controls(
                                            false, false, "Decline", "Continue", false, 0));
                    for (boolean review : new boolean[] {false, true}) {
                        var policy =
                                review ? new PreApproval(true, List.of(warning)) : PreApproval.NONE;
                        var op =
                                new Operation(
                                        "a",
                                        "fixture",
                                        "Payment",
                                        "",
                                        List.of(),
                                        Instant.now().plusSeconds(90_000),
                                        !review,
                                        "",
                                        review,
                                        policy);
                        pane.render(
                                new State(
                                        Page.ACTIVE,
                                        "",
                                        List.of(op),
                                        null,
                                        false,
                                        false,
                                        "",
                                        false,
                                        Link.waiting()));
                        assertInstanceOf(JList.class, pane.focusTarget());
                        assertTrue(
                                children(pane, JButton.class)
                                        .noneMatch(b -> "Refresh".equals(b.getText())));
                        var timer =
                                children(pane, JLabel.class)
                                        .filter(l -> l.getText().endsWith(" left"))
                                        .findFirst()
                                        .orElseThrow();
                        assertNotNull(timer.getIcon());
                        assertFalse(timer.getText().contains("Expires"));
                        for (int width : new int[] {800, 940}) {
                            pane.setSize(width, 460);
                            layout(pane);
                            layout(pane);
                            Rectangle first = bounds(pane, review ? "Review" : "Reject");
                            Rectangle last = bounds(pane, review ? "Reject" : "Approve");
                            Rectangle time =
                                    SwingUtilities.convertRectangle(
                                            timer.getParent(), timer.getBounds(), pane);
                            assertTrue(
                                    time.width >= timer.getPreferredSize().width,
                                    "Countdown clipped");
                            assertEquals(time.getCenterY(), first.getCenterY());
                            assertTrue(time.getMaxX() < first.x);
                            assertEquals(10, last.x - first.getMaxX());
                            assertEquals(first.y, last.y);
                            assertTrue(last.getMaxX() > width - 65 && last.getMaxX() < width);
                        }
                        if (review) {
                            button(pane, "Review").doClick(0);
                            assertFalse(button(pane, "Change PIN/password").isEnabled());
                            assertFalse(button(pane, "Remove activation").isEnabled());
                            pane.warningContent().cancel();
                            assertTrue(button(pane, "Change PIN/password").isEnabled());
                            assertTrue(button(pane, "Remove activation").isEnabled());
                        }
                    }
                });
    }

    /** Finds an operation or registration action by caption. */
    private static JButton button(OperationsPane pane, String name) {
        return children(pane, JButton.class)
                .filter(b -> name.equals(b.getText()))
                .findFirst()
                .orElseThrow();
    }

    /** Converts a button's bounds to pane coordinates for alignment checks across containers. */
    private static Rectangle bounds(OperationsPane pane, String name) {
        JButton button = button(pane, name);
        return SwingUtilities.convertRectangle(button.getParent(), button.getBounds(), pane);
    }

    /** Lays out nested containers before measuring the offscreen pane. */
    private static void layout(Container root) {
        root.doLayout();
        for (Component child : root.getComponents())
            if (child instanceof Container container) layout(container);
    }

    /** Finds matching descendants, stopping at the first match along each branch. */
    private static <T> Stream<T> children(Container root, Class<T> type) {
        return Arrays.stream(root.getComponents())
                .flatMap(
                        c ->
                                type.isInstance(c)
                                        ? Stream.of(type.cast(c))
                                        : c instanceof Container child
                                                ? children(child, type)
                                                : Stream.empty());
    }
}
