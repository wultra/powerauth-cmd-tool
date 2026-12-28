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

import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * One ordered review of one exact operation. It can finish before a fresh browser proof arrives.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class Review {
    private final Operation operation;
    private final LongSupplier clock;
    private int index;
    private long started;
    private Completion completion;

    /** Starts the countdown for the first required warning. */
    public Review(Operation operation) {
        this(operation, System::nanoTime);
    }

    /**
     * Requires at least one warning and uses the supplied monotonic nanosecond clock for each step.
     */
    Review(Operation operation, LongSupplier clock) {
        if (operation.preApproval().screens().isEmpty())
            throw new IllegalArgumentException("No warnings to review.");
        this.operation = operation;
        this.clock = clock;
        started = clock.getAsLong();
    }

    /** Returns the exact snapshot the user is reviewing. */
    public Operation operation() {
        return operation;
    }

    /** Returns the one-based step number while the review is in progress. */
    public int step() {
        return index + 1;
    }

    /** Returns the current warning. Call only while the review is incomplete. */
    public PreApproval.Screen screen() {
        return operation.preApproval().screens().get(index);
    }

    /** Returns the single-use result, or {@code null} until the user finishes every warning. */
    public Completion completion() {
        return completion;
    }

    /** Rounds the current step's remaining delay up to whole seconds, with a minimum of zero. */
    public int secondsLeft() {
        long elapsed = Math.max(0, clock.getAsLong() - started);
        return (int)
                Math.max(
                        0, screen().controls().counter() - TimeUnit.NANOSECONDS.toSeconds(elapsed));
    }

    /**
     * Accepts a step only after its delay and with the required gesture. The final step issues the
     * completion.
     */
    public boolean advance(boolean slid) {
        if (completion != null || screen().controls().slider() != slid || secondsLeft() != 0)
            return false;
        if (++index == operation.preApproval().screens().size())
            completion = new Completion(operation);
        else started = clock.getAsLong();
        return true;
    }

    /**
     * Restarts the previous warning's countdown when back navigation is allowed. Returns false at
     * the first warning, when navigation is disabled or after completion.
     */
    public boolean back() {
        if (completion != null || !screen().backButton()) return false;
        if (index == 0) return false;
        index--;
        started = clock.getAsLong();
        return true;
    }

    /**
     * Only finishing every step can issue this single-use result. It never contains an OTP or
     * password.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    public static final class Completion {
        private final Operation reviewed;
        private boolean used;

        /**
         * Binds a completed review to the full operation snapshot, including the displayed
         * warnings.
         */
        private Completion(Operation reviewed) {
            this.reviewed = reviewed;
        }

        /** A confirmed denial can renew only the exact review just consumed by that attempt. */
        Completion retry() {
            if (!used) throw new IllegalStateException("Review has not been consumed.");
            return new Completion(reviewed);
        }

        /** Consumes this result once, only for an unchanged operation. */
        boolean consume(Operation operation) {
            if (used || !reviewed.equals(operation)) return false;
            used = true;
            return true;
        }
    }
}
