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

import java.time.Instant;
import java.util.List;

/**
 * Immutable snapshot of a pending operation. Only the original data is used for approval.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public record Operation(
        String id,
        String data,
        String title,
        String message,
        List<Field> fields,
        Instant expires,
        boolean canApprove,
        String restriction,
        boolean requiresLink,
        PreApproval preApproval) {
    /**
     * The view supplies local text by kind. Never treat server labels or values as translation
     * keys.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    public record Field(String label, String value, boolean warning, Kind kind) {
        /**
         * Distinguishes server-provided content from sections and locally worded notices.
         *
         * @author Petr Dvorak, petr@wultra.com
         */
        public enum Kind {
            SERVER,
            SECTION,
            PROXIMITY,
            INCOMPLETE,
            VARIABLE_RATE
        }

        /** Preserves the server's label and value as display text. */
        public Field(String label, String value, boolean warning) {
            this(label, value, warning, Kind.SERVER);
        }
    }

    /**
     * Freezes the fields and rejects a policy that permits direct approval while requiring a link.
     */
    public Operation {
        fields = List.copyOf(fields);
        java.util.Objects.requireNonNull(preApproval);
        if (canApprove && requiresLink)
            throw new IllegalArgumentException("Ambiguous approval policy.");
    }

    /** Creates a snapshot without mandatory browser verification or warning screens. */
    public Operation(
            String id,
            String data,
            String title,
            String message,
            List<Field> fields,
            Instant expires,
            boolean canApprove,
            String restriction) {
        this(id, data, title, message, fields, expires, canApprove, restriction, false);
    }

    /** Creates a snapshot with an explicit browser-link policy and no warning screens. */
    public Operation(
            String id,
            String data,
            String title,
            String message,
            List<Field> fields,
            Instant expires,
            boolean canApprove,
            String restriction,
            boolean requiresLink) {
        this(
                id,
                data,
                title,
                message,
                fields,
                expires,
                canApprove,
                restriction,
                requiresLink,
                PreApproval.NONE);
    }

    /** Returns whether the user must complete warning screens before approval. */
    public boolean needsReview() {
        return !preApproval.screens().isEmpty();
    }

    /** A server may enable proximity OTP without requesting a QR scan in the display template. */
    public boolean linkEligible() {
        return canApprove || requiresLink;
    }

    /** Treats the expiry instant itself as expired. A missing expiry imposes no local deadline. */
    public boolean expiredAt(Instant now) {
        return expires != null && !expires.isAfter(now);
    }

    /** Omits payment details and approval data from diagnostic output. */
    @Override
    public String toString() {
        return "Operation[redacted]";
    }
}
