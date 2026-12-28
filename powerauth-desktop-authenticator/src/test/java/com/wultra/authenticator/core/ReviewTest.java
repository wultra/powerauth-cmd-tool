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

package com.wultra.authenticator.core;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Exercises warning navigation and single-use review results with a controllable clock.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
class ReviewTest {
    /**
     * Builds a warning with the specified gesture, countdown in seconds and back navigation rule.
     */
    private static PreApproval.Screen screen(String id, boolean slider, int seconds, boolean back) {
        return new PreApproval.Screen(
                id,
                "Warning",
                "Review the payment.",
                "",
                back,
                List.of(),
                new PreApproval.Controls(slider, false, "Reject", "Continue", slider, seconds));
    }

    /** Creates a payment with an introduction, a timed warning and a final timed slide. */
    private static Operation payment(String data) {
        var policy =
                new PreApproval(
                        true,
                        List.of(
                                screen("intro", false, 0, true),
                                screen("read", false, 5, false),
                                screen("confirm", true, 5, false)));
        return new Operation(
                "a", data, "Payment", "Review", List.of(), null, false, "QR", true, policy);
    }

    /**
     * Checks each delay and gesture before consuming the completed review once for the exact
     * payment.
     */
    @Test
    void countdownRestartsForEachScreenAndASlideCannotBeReplacedByAClick() {
        var now = new AtomicLong();
        var operation = payment("100");
        var review = new Review(operation, now::get);
        assertFalse(review.advance(true));
        assertTrue(review.advance(false));
        assertEquals(2, review.step());
        assertFalse(review.back());
        assertEquals(5, review.secondsLeft());
        now.set(TimeUnit.SECONDS.toNanos(5) - 1);
        assertFalse(review.advance(false));
        assertEquals(1, review.secondsLeft());
        now.incrementAndGet();
        assertTrue(review.advance(false));
        assertNull(review.completion());
        assertEquals(5, review.secondsLeft());
        assertFalse(review.advance(true));
        now.addAndGet(TimeUnit.SECONDS.toNanos(5));
        assertFalse(review.advance(false));
        assertTrue(review.advance(true));
        assertFalse(review.advance(true));
        var receipt = review.completion();
        assertFalse(receipt.consume(payment("101")));
        assertTrue(receipt.consume(payment("100")));
        assertFalse(receipt.consume(operation));
    }
}
