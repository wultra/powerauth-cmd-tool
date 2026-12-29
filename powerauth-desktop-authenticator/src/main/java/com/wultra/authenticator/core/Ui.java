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
 * Presentation contract. Views receive immutable snapshots and send actions to the workflow.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public interface Ui {
    /**
     * Workflow pages, including the transient startup state and the recovery page for failed
     * checks.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    enum Page {
        STARTING,
        WELCOME,
        PENDING,
        CONFIRM,
        ACTIVE,
        BLOCKED,
        REMOVED,
        ERROR
    }

    /**
     * Public selection information only. The controller retains the short-lived code.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    record Link(long reference, String operationId, Instant expires) {
        /** Indicates that the build accepts browser links but has no matching proof. */
        public static Link waiting() {
            return new Link(0, "", Instant.EPOCH);
        }

        /** Omits the operation identifier and local reference from diagnostic output. */
        @Override
        public String toString() {
            return "Link[redacted]";
        }
    }

    /**
     * Delivered only after a confirmed denial and a fresh status check. No PIN or OTP is retained.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    sealed interface PinRetry permits ApprovalRetry, RemovalRetry, PasswordChangeRetry {}

    /**
     * Identifies the denied operation and its prior link reference, retaining only an eligible
     * renewed review.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    record ApprovalRetry(Operation operation, long previousReference, Review.Completion review)
            implements PinRetry {}

    /**
     * Requests fresh credentials in the registration removal dialog.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    enum RemovalRetry implements PinRetry {
        INSTANCE
    }

    /**
     * Requests fresh input in the password change dialog.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    enum PasswordChangeRetry implements PinRetry {
        INSTANCE
    }

    /**
     * A nonempty notice is a resource key, resolved when the view renders this snapshot.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    record State(
            Page page,
            String fingerprint,
            List<Operation> operations,
            Instant lastSync,
            boolean busy,
            boolean offline,
            String notice,
            boolean error,
            Link link,
            int remainingAttempts,
            PinRetry retry,
            boolean refreshing,
            KeyProtection keyProtection,
            PasswordPolicy passwordPolicy) {
        /**
         * Copies the pending list and requires a policy for validating newly chosen credentials.
         */
        public State {
            operations = List.copyOf(operations);
            java.util.Objects.requireNonNull(passwordPolicy);
        }

        /** Uses the default policy for newly chosen credentials. */
        public State(
                Page page,
                String fingerprint,
                List<Operation> operations,
                Instant lastSync,
                boolean busy,
                boolean offline,
                String notice,
                boolean error,
                Link link,
                int remainingAttempts,
                PinRetry retry,
                boolean refreshing,
                KeyProtection keyProtection) {
            this(
                    page,
                    fingerprint,
                    operations,
                    lastSync,
                    busy,
                    offline,
                    notice,
                    error,
                    link,
                    remainingAttempts,
                    retry,
                    refreshing,
                    keyProtection,
                    PasswordPolicy.DEFAULT);
        }

        /** Builds a snapshot without a reported key protection mechanism. */
        public State(
                Page page,
                String fingerprint,
                List<Operation> operations,
                Instant lastSync,
                boolean busy,
                boolean offline,
                String notice,
                boolean error,
                Link link,
                int remainingAttempts,
                PinRetry retry,
                boolean refreshing) {
            this(
                    page,
                    fingerprint,
                    operations,
                    lastSync,
                    busy,
                    offline,
                    notice,
                    error,
                    link,
                    remainingAttempts,
                    retry,
                    refreshing,
                    KeyProtection.NONE);
        }

        /** Builds a snapshot with the refresh indicator off. */
        public State(
                Page page,
                String fingerprint,
                List<Operation> operations,
                Instant lastSync,
                boolean busy,
                boolean offline,
                String notice,
                boolean error,
                Link link,
                int remainingAttempts,
                PinRetry retry) {
            this(
                    page,
                    fingerprint,
                    operations,
                    lastSync,
                    busy,
                    offline,
                    notice,
                    error,
                    link,
                    remainingAttempts,
                    retry,
                    false);
        }

        /** Builds a snapshot without a one-time request to retry a password. */
        public State(
                Page page,
                String fingerprint,
                List<Operation> operations,
                Instant lastSync,
                boolean busy,
                boolean offline,
                String notice,
                boolean error,
                Link link,
                int remainingAttempts) {
            this(
                    page,
                    fingerprint,
                    operations,
                    lastSync,
                    busy,
                    offline,
                    notice,
                    error,
                    link,
                    remainingAttempts,
                    null);
        }

        /** Marks the remaining attempt count as unknown. */
        public State(
                Page page,
                String fingerprint,
                List<Operation> operations,
                Instant lastSync,
                boolean busy,
                boolean offline,
                String notice,
                boolean error,
                Link link) {
            this(page, fingerprint, operations, lastSync, busy, offline, notice, error, link, -1);
        }

        /** Builds a snapshot for a view without browser link handling. */
        public State(
                Page page,
                String fingerprint,
                List<Operation> operations,
                Instant lastSync,
                boolean busy,
                boolean offline,
                String notice,
                boolean error) {
            this(page, fingerprint, operations, lastSync, busy, offline, notice, error, null);
        }

        /**
         * Matches the selected link to an eligible operation by identifier, independent of expiry.
         */
        public boolean linkTargets(Operation op) {
            return link != null
                    && link.reference() > 0
                    && op != null
                    && op.linkEligible()
                    && link.operationId().equals(op.id());
        }

        /**
         * Requires an unexpired selection and the exact operation snapshot in the list.
         */
        public boolean linked(Operation op) {
            return linkTargets(op)
                    && Instant.now().isBefore(link.expires())
                    && operations.contains(op);
        }

        /**
         * Checks the attempt limit and prevents an expired link from falling back to direct
         * approval.
         */
        public boolean canApprove(Operation op) {
            // An expired link must never turn an open password prompt into a direct approval.
            return remainingAttempts != 0
                    && (linkTargets(op) ? linked(op) : op != null && op.canApprove());
        }
    }

    /**
     * Optional desktop indicators observe pending operations without access to any actions.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    interface Indicators {
        /** Synchronizes desktop indicators with pending operations and the language. */
        void update(State state, Language language);

        /** Releases desktop integration resources when the view shuts down. */
        void close();
    }

    /**
     * Commands from the view. Passing credential arrays transfers ownership to the workflow for
     * erasure.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    interface Actions {
        /**
         * Begins registration after validating the new password, its repeat and the activation
         * code.
         */
        void activate(String code, char[] password, char[] repeat);

        /** Completes a committed registration using a freshly entered password. */
        void confirm(char[] password);

        /**
         * Approves the displayed snapshot with its required review and a link reference of zero for
         * direct approval.
         */
        void approve(
                Operation operation, char[] password, long linkReference, Review.Completion review);

        /** Releases the browser proof associated with a cancelled password prompt. */
        void discardLink(long reference);

        /** Rejects the displayed operation with a user-selected reason. */
        void reject(Operation operation, RejectionReason reason);

        /** Requests a status check followed by an operation poll if active. */
        void refresh();

        /**
         * Authenticates with the current password and installs a validated, repeated replacement.
         */
        void changePassword(char[] current, char[] replacement, char[] repeat);

        /** Removes an active registration using the supplied credential. */
        void remove(char[] password);

        /** Clears a blocked or removed registration locally to allow a new activation. */
        void reset();

        /** Starts shutdown of the view and its background workflow. */
        void close();
    }

    /** Applies the latest workflow snapshot on the view thread. */
    void render(State state);

    /** Ask on the view thread before losing pending changes. Default to keeping the session. */
    default boolean confirmDiscardChanges() {
        return false;
    }

    /** Releases view resources on the view thread when the workflow closes. */
    void dispose();
}
