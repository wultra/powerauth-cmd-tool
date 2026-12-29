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

import static com.wultra.authenticator.core.Ui.*;

import java.io.IOException;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * All mutable session state and server calls live on one worker. A foreground action can queue
 * behind a poll, but can neither race it nor run twice from a double click.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class Controller implements Actions {
    /**
     * Polling delays in seconds for pending commit, general status, operations and a blocked
     * device.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    public record Intervals(int pending, int status, int operations, int blocked) {}

    /**
     * Binds a browser proof to the exact pending operation under a single-use local reference.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private record LinkedOperation(
            Operation operation, ProximityProof proof, long reference, Consumer<String> trace) {
        /** Exposes the selection and deadline to the view while keeping the code on the worker. */
        Link view() {
            return new Link(reference, operation.id(), proof.expires());
        }
    }

    /**
     * A workflow step that can report a checked failure to its caller.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    @FunctionalInterface
    private interface Work {
        /** Performs this step on the controller worker. */
        void run() throws Exception;
    }

    private final ScheduledExecutorService worker =
            Executors.newSingleThreadScheduledExecutor(
                    Thread.ofPlatform().name("authenticator-io").factory());
    private final AtomicBoolean foreground = new AtomicBoolean();
    private final AtomicBoolean closing = new AtomicBoolean();
    private final Callable<Client> open;
    private final Intervals intervals;
    private final Executor dispatch;
    private final Ui ui;
    private final boolean browserLinks;
    private final PasswordPolicy passwordPolicy;
    private final Features features;

    // Only the worker changes session state.
    private Client client;
    private Page page = Page.STARTING;
    private List<Operation> operations = List.of();
    private long nextReference;
    private LinkedOperation linked;
    private PinRetry retry;
    private Instant lastSync;

    /**
     * Checks status, status followed by operations, or operations alone.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private enum Refresh {
        STATUS,
        FULL,
        OPERATIONS
    }

    // A single deadline prevents a separate status timer from firing during operation polling.
    private Refresh nextRefresh = Refresh.FULL;
    private long nextPoll, dismiss;
    private int failures;
    private boolean offline, error;
    private String notice = "";

    /**
     * The caller supplies a serial dispatcher on the view's thread and constructs the view there.
     */
    public Controller(
            Callable<Client> open,
            Intervals intervals,
            Executor dispatch,
            Function<Actions, Ui> makeView) {
        this(open, intervals, dispatch, makeView, false);
    }

    /** Configures browser link handling with the default policy for new credentials. */
    public Controller(
            Callable<Client> open,
            Intervals intervals,
            Executor dispatch,
            Function<Actions, Ui> makeView,
            boolean browserLinks) {
        this(open, intervals, dispatch, makeView, browserLinks, PasswordPolicy.DEFAULT);
    }

    /** Uses the supplied credential policy with all device management features available. */
    public Controller(
            Callable<Client> open,
            Intervals intervals,
            Executor dispatch,
            Function<Actions, Ui> makeView,
            boolean browserLinks,
            PasswordPolicy passwordPolicy) {
        this(open, intervals, dispatch, makeView, browserLinks, passwordPolicy, Features.ALL);
    }

    /** Creates the view immediately and defers opening the client until the first status check. */
    public Controller(
            Callable<Client> open,
            Intervals intervals,
            Executor dispatch,
            Function<Actions, Ui> makeView,
            boolean browserLinks,
            PasswordPolicy passwordPolicy,
            Features features) {
        this.passwordPolicy = Objects.requireNonNull(passwordPolicy);
        this.features = Objects.requireNonNull(features);
        this.browserLinks = browserLinks && features.browserLinks();
        this.open = open;
        this.intervals = intervals;
        this.dispatch = Objects.requireNonNull(dispatch);
        this.ui = makeView.apply(this);
    }

    /** Publishes the initial page and starts checking for due work twice a second. */
    public void start() {
        publish(false);
        worker.scheduleWithFixedDelay(this::poll, 0, 500, TimeUnit.MILLISECONDS);
    }

    /** Publishes a snapshot with the refresh indicator off. */
    private void publish(boolean busy) {
        publish(busy, false);
    }

    /**
     * Drops stale links and dispatches a snapshot, delivering any password retry to the view just
     * once.
     */
    private void publish(boolean busy, boolean refreshing) {
        if (linked != null && !validLink()) clearLink("Link expired or pending operation changed");
        Link link = linked != null ? linked.view() : browserLinks ? Link.waiting() : null;
        int left =
                !offline && (page == Page.ACTIVE || page == Page.CONFIRM || page == Page.BLOCKED)
                        ? client.remainingAttempts()
                        : -1;
        State snapshot =
                new State(
                        page,
                        client == null ? "" : client.fingerprint(),
                        operations,
                        lastSync,
                        busy,
                        offline,
                        notice,
                        error || retry != null,
                        link,
                        left,
                        retry,
                        refreshing,
                        client == null ? KeyProtection.NONE : client.keyProtection(),
                        passwordPolicy);
        retry = null;
        dispatch.execute(
                () -> {
                    if (!closing.get()) ui.render(snapshot);
                });
    }

    /** Converts a delay in seconds into a monotonic deadline in nanoseconds. */
    private static long after(int seconds) {
        return System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds);
    }

    /** Schedules a warning for twenty seconds or a confirmation for six seconds. */
    private void showNotice(String messageKey, boolean warning) {
        notice = messageKey;
        error = warning;
        dismiss = after(warning ? 20 : 6);
    }

    /** Clears both the notification key and its warning flag. */
    private void clearNotice() {
        notice = "";
        error = false;
    }

    /**
     * Runs the next due refresh or expires local links and notices when no foreground action is
     * pending.
     */
    private void poll() {
        if (closing.get() || foreground.get()) return;
        long now = System.nanoTime();
        if (page == Page.STARTING
                || (page != Page.REMOVED && page != Page.WELCOME && now >= nextPoll)) {
            // A background poll must not disable decisions or interrupt a password dialog.
            if (page != Page.STARTING) publish(false, true);
            tryRefresh(nextRefresh);
            publish(false);
        } else if (linked != null && !validLink()) {
            clearLink("Link or operation expired");
            showNotice("error.link.reopen", true);
            publish(false);
        } else if (!notice.isEmpty() && !offline && now >= dismiss) {
            clearNotice();
            publish(false);
        }
    }

    /**
     * Opens the client as needed, clears stale state on page changes and schedules the next poll.
     */
    private void updateStatus() throws Exception {
        // If this check fails, verify the registration again before trusting another list.
        nextRefresh = Refresh.FULL;
        if (client == null) client = open.call();
        Page result =
                switch (client.status()) {
                    case UNACTIVATED -> Page.WELCOME;
                    case PENDING -> Page.PENDING;
                    case CONFIRMATION_REQUIRED -> Page.CONFIRM;
                    case ACTIVE -> Page.ACTIVE;
                    case BLOCKED -> Page.BLOCKED;
                    case REMOVED -> Page.REMOVED;
                };
        if (result != page) {
            clearLink("Activation status changed");
            operations = List.of();
            clearNotice();
        }
        page = result;
        if (page == Page.ACTIVE) nextRefresh = Refresh.OPERATIONS;
        nextPoll =
                after(
                        switch (page) {
                            case ACTIVE -> intervals.operations();
                            case PENDING -> intervals.pending();
                            case BLOCKED -> intervals.blocked();
                            default -> intervals.status();
                        });
    }

    /** A failed status check or operation poll suspends actions even after a successful command. */
    private boolean tryRefresh(Refresh mode) {
        try {
            refresh(mode);
            return true;
        } catch (Exception | LinkageError e) {
            unavailable(e);
            return false;
        }
    }

    /**
     * Refreshes the requested state. A denied operation poll triggers one status check without
     * replaying the list request.
     */
    private void refresh(Refresh mode) throws Exception {
        Page previous = page;
        if (mode != Refresh.OPERATIONS) updateStatus();
        if (page == Page.ACTIVE && (mode != Refresh.STATUS || previous != page)) {
            try {
                var pending = client.list();
                Instant now = Instant.now();
                operations = pending.stream().filter(op -> !op.expiredAt(now)).toList();
                nextPoll = after(intervals.operations());
            } catch (Client.OperationsAccessDenied denied) {
                // Foreground refreshes already checked status. Only automatic operation polls
                // need a follow-up.
                if (mode != Refresh.OPERATIONS) throw denied;
                updateStatus();
                // A verified block or removal clears the list. Otherwise back off without
                // repeating the request.
                if (page == Page.ACTIVE) throw denied;
            }
        }
        // Keep the previous successful timestamp if either part of this refresh fails.
        lastSync = page == Page.WELCOME ? null : Instant.now();
        if (offline) clearNotice();
        offline = false;
        failures = 0;
    }

    /**
     * Discards the proof and suspends actions after a failed refresh. Recoverable checks back off
     * to sixty seconds.
     */
    private void unavailable(Throwable ex) {
        clearLink("Refresh failed");
        if (page == Page.STARTING || page == Page.WELCOME) page = Page.ERROR;
        if (page == Page.REMOVED) {
            showNotice("error.activation.clear", true);
            return;
        }
        offline = true;
        String messageKey =
                ex instanceof Failure f
                        ? f.messageKey
                        : client == null ? "error.storage.open" : "error.refresh.failed";
        showNotice(messageKey, true);
        int wait = Math.min(60, 3 << Math.min(failures++, 5));
        nextPoll = after(wait);
    }

    /** Submits a foreground action and takes ownership of all supplied credential arrays. */
    private void submit(Work task, char[]... secrets) {
        enqueue(task, () -> {}, secrets);
    }

    /**
     * Admits one foreground action at a time. Runs the cleanup callback if skipped and wipes
     * credentials on every path.
     */
    private synchronized void enqueue(Work task, Runnable skipped, char[]... secrets) {
        if (closing.get() || !foreground.compareAndSet(false, true)) {
            wipe(secrets);
            skipped.run();
            return;
        }
        worker.execute(
                () -> {
                    try {
                        if (closing.get()) {
                            skipped.run();
                            return;
                        }
                        publish(true);
                        task.run();
                    } catch (Failure e) {
                        if (e.offline) {
                            commandFailed(e);
                        } else if (retry != null) {
                            // The PIN dialog handles this denial once. A stored toast would
                            // reappear after Cancel.
                            clearNotice();
                        } else {
                            showNotice(e.messageKey, true);
                        }
                    } catch (Exception | LinkageError e) {
                        commandFailed(e);
                    } finally {
                        wipe(secrets);
                        foreground.set(false);
                        publish(false);
                    }
                });
    }

    /** Requires a fresh status check before recovering from a command with an uncertain outcome. */
    private void commandFailed(Throwable failure) {
        // A signed command with an uncertain outcome requires a fresh status before recovery.
        nextRefresh = Refresh.FULL;
        unavailable(failure);
    }

    /** Overwrites each supplied credential buffer, skipping absent values. */
    private static void wipe(char[]... secrets) {
        for (char[] secret : secrets) if (secret != null) Arrays.fill(secret, '\0');
    }

    /**
     * Rejects an action if the workflow has moved to another page or lost its verified online
     * state.
     */
    private void require(Page expected) throws Failure {
        if (page != expected || offline) throw new Failure("error.activation.changedStatus");
    }

    /**
     * Requires a nonempty existing credential without applying rules for newly chosen passwords.
     */
    private static void requirePassword(char[] password) throws Failure {
        if (password == null || password.length == 0) throw new Failure("password.prompt");
    }

    /** Checks the new credential against the profile policy and requires an exact repeat. */
    private void requireNewPassword(char[] password, char[] repeat) throws Failure {
        String problem = passwordPolicy.problem(password);
        if (problem != null) throw new Failure(problem);
        if (!Arrays.equals(password, repeat)) throw new Failure("error.password.mismatch");
    }

    /**
     * Checks the password and its repeat before using the code and confirms as soon as the server
     * allows it.
     */
    @Override
    public void activate(String code, char[] password, char[] repeat) {
        submit(
                () -> {
                    require(Page.WELCOME);
                    requireNewPassword(password, repeat);
                    String valid = ActivationCode.validate(code);
                    if (repeat != password) wipe(repeat);
                    client.activate(valid, password);
                    // The activation may already be stored if the status check fails.
                    page = Page.ERROR;
                    // Reaching ACTIVE also loads pending operations.
                    refresh(Refresh.STATUS);
                    if (page == Page.CONFIRM && !closing.get()) {
                        confirmAndRefresh(password);
                    }
                    // Never retain the setup password while waiting for an external commit.
                },
                password,
                repeat);
    }

    /** Requires a fresh credential entry when confirmation follows an external commit. */
    @Override
    public void confirm(char[] password) {
        submit(
                () -> {
                    require(Page.CONFIRM);
                    requirePassword(password);
                    confirmAndRefresh(password);
                },
                password);
    }

    /**
     * Confirms once and checks the resulting activation state before allowing any further action.
     */
    private void confirmAndRefresh(char[] password) throws Exception {
        authenticated(() -> client.confirm(password));
        // If verification fails, refresh the status before accepting another confirmation.
        tryRefresh(Refresh.FULL);
    }

    /**
     * Rechecks activation status after a definitive server error to detect a block or changed
     * attempt count.
     */
    private void authenticated(Work action) throws Exception {
        try {
            action.run();
        } catch (Failure failure) {
            if (failure.offline) throw failure;
            try {
                updateStatus();
            } catch (Exception ex) {
                throw new Failure("error.auth.refresh", true);
            }
            throw failure;
        }
    }

    /** Requires a fresh proof and the same unexpired operation on an active, online device. */
    private boolean validLink() {
        return page == Page.ACTIVE
                && !offline
                && linked.proof().fresh()
                && !linked.operation().expiredAt(Instant.now())
                && operations.contains(linked.operation());
    }

    /** Traces the discard reason and erases the retained browser proof. */
    private void clearLink(String reason) {
        if (linked == null) return;
        linked.proof().close();
        linked.trace().accept("DISCARDED  " + reason);
        linked = null;
    }

    /**
     * Called only by the desktop adapter. The link can select an operation, never authorize one.
     */
    public void receiveLink(ProximityProof proof, Consumer<String> trace) {
        Runnable discard =
                () -> {
                    if (proof != null) proof.close();
                    trace.accept(
                            browserLinks
                                    ? "IGNORED  Client busy or closing"
                                    : "IGNORED  Browser links disabled");
                };
        if (browserLinks) enqueue(() -> matchLink(proof, trace), discard);
        else discard.run();
    }

    /**
     * Matches a fresh proof against pending operations and closes any proof that was not retained.
     */
    private void matchLink(ProximityProof proof, Consumer<String> trace) throws Exception {
        try {
            if (proof != null && linked != null && validLink() && linked.proof().sameCode(proof)) {
                trace.accept("IGNORED  Duplicate of active reference=" + linked.reference());
                return;
            }
            clearLink("Replaced by another browser link");
            if (proof == null) throw new Failure("error.link.invalid");
            if (!proof.fresh()) throw new Failure("error.link.expired");
            if (page != Page.STARTING && (page != Page.ACTIVE || offline)) {
                throw new Failure("error.link.inactive");
            }
            trace.accept("LOOKUP  Refreshing activation and pending operations");
            if (!tryRefresh(Refresh.FULL)) {
                trace.accept("FAILED  Could not refresh activation or pending operations");
                return;
            }
            require(Page.ACTIVE);
            Operation op =
                    operations.stream()
                            .filter(item -> item.id().equals(proof.operationId()))
                            .findFirst()
                            .orElse(null);
            if (op == null) {
                trace.accept(
                        "NO MATCH  oid="
                                + proof.operationId()
                                + " pendingCount="
                                + operations.size());
                throw new Failure("error.link.noMatch");
            }
            trace.accept(
                    "MATCHED  operationId="
                            + op.id()
                            + " status=PENDING pendingCount="
                            + operations.size()
                            + " warnings="
                            + op.preApproval().screens().size()
                            + " flipButtons="
                            + op.preApproval().flipButtons());
            if (!op.linkEligible()) {
                throw new Failure(
                        op.restriction() == null || op.restriction().isBlank()
                                ? "error.approval.device"
                                : op.restriction());
            }
            if (!proof.fresh()) throw new Failure("error.link.expired");
            linked = new LinkedOperation(op, proof, ++nextReference, trace);
            trace.accept(
                    "READY  reference="
                            + linked.reference()
                            + " proximityStep="
                            + (op.requiresLink() ? "required" : "none")
                            + " expires="
                            + proof.expires()
                            + "  Awaiting user approval. OTP has not been verified.");
            clearNotice();
        } catch (Failure e) {
            trace.accept("BLOCKED  " + e.getMessage());
            throw e;
        } finally {
            if (proof != null && (linked == null || linked.proof() != proof)) proof.close();
        }
    }

    /** Cancels only the named reference so a closing dialog cannot discard a more recent link. */
    @Override
    public synchronized void discardLink(long reference) {
        if (!browserLinks || closing.get()) return;
        // A modal can close while a newer link is being processed. Cancel only its own proof.
        worker.execute(
                () -> {
                    if (linked != null && linked.reference() == reference) {
                        clearLink("Password prompt cancelled");
                        publish(false);
                    }
                });
    }

    /**
     * Consumes the required review and any matching proof for one attempt, even if a subsequent
     * check fails.
     */
    @Override
    public void approve(Operation op, char[] password, long reference, Review.Completion review) {
        submit(
                () -> {
                    if (op.needsReview() && (review == null || !review.consume(op))) {
                        throw new Failure("error.approval.review");
                    }
                    if (reference == 0) {
                        if (linked != null && linked.operation().id().equals(op.id())) {
                            throw new Failure("link.arrived");
                        }
                        requirePassword(password);
                        if (!op.canApprove()) throw new Failure("error.approval.unsupported");
                        decide(
                                op,
                                () -> authorize(op, password, review, null),
                                "operation.approved");
                        return;
                    }
                    if (linked == null
                            || linked.reference() != reference
                            || !linked.operation().equals(op)) {
                        throw new Failure("error.link.changed");
                    }
                    // Consume once, even on a failed preflight or an uncertain authorization
                    // response.
                    LinkedOperation attempt = linked;
                    Consumer<String> trace = attempt.trace();
                    try (ProximityProof proof = attempt.proof()) {
                        linked = null;
                        trace.accept(
                                "CONSUMED  User requested approval. Rechecking activation and operation.");
                        requirePassword(password);
                        decide(
                                op,
                                () -> {
                                    if (!proof.fresh()) throw new Failure("error.link.expired");
                                    trace.accept(
                                            "APPROVING  operationId=" + op.id() + " type=DEEPLINK");
                                    authorize(op, password, review, attempt);
                                    trace.accept("APPROVED  Server confirmed approval");
                                },
                                "operation.approved");
                    }
                },
                password);
    }

    /** Only a denial from the authorization call can offer a new, user-initiated attempt. */
    private void authorize(
            Operation op, char[] password, Review.Completion review, LinkedOperation attempt)
            throws Exception {
        if (client.remainingAttempts() == 0) throw new Failure("error.password.noAttempts");
        try {
            if (attempt == null) client.approve(op, password);
            else client.approveLinked(op, password, attempt.proof());
        } catch (Failure failure) {
            if (failure.offline) throw failure;
            try {
                // A failed signature can block the device or finish the operation on the server.
                refresh(failure.authenticationDenied ? Refresh.FULL : Refresh.STATUS);
            } catch (Exception ex) {
                throw new Failure("error.approval.failed", true);
            }
            if (canRetryAuthentication(failure)
                    && operations.contains(op)
                    && !op.expiredAt(Instant.now())) {
                retry =
                        new ApprovalRetry(
                                op,
                                attempt == null ? 0 : attempt.reference(),
                                review == null ? null : review.retry());
                if (attempt != null)
                    attempt.trace().accept("DENIED  A new attempt requires a fresh browser link.");
            }
            throw failure;
        }
    }

    /**
     * Allows another explicit attempt after a denial if the device remains active and attempts are
     * not exhausted.
     */
    private boolean canRetryAuthentication(Failure failure) {
        // TODO(review): Confirm whether local policy permits retries when the remaining attempt
        // count is unknown (-1).
        return failure.authenticationDenied
                && page == Page.ACTIVE
                && client.remainingAttempts() != 0;
    }

    /** Discards any matching proof and rejects the unchanged operation with the user's reason. */
    @Override
    public void reject(Operation op, RejectionReason reason) {
        submit(
                () -> {
                    Objects.requireNonNull(reason);
                    if (linked != null && linked.operation().equals(op))
                        clearLink("Operation rejected by user");
                    decide(op, () -> client.reject(op, reason), "operation.rejected");
                });
    }

    /**
     * Rechecks the full operation before sending one decision. A failed follow-up refresh preserves
     * the decision's success.
     */
    private void decide(Operation op, Work send, String successKey) throws Exception {
        require(Page.ACTIVE);
        if (!operations.contains(op)) throw new Failure("error.operation.changed");
        if (!tryRefresh(Refresh.FULL)) return;
        require(Page.ACTIVE);
        if (!operations.contains(op) || op.expiredAt(Instant.now())) {
            throw new Failure("error.operation.review");
        }
        if (closing.get()) return;
        send.run();
        operations = operations.stream().filter(other -> !other.id().equals(op.id())).toList();
        if (tryRefresh(Refresh.FULL)) {
            showNotice(successKey, false);
        } else {
            showNotice(successKey + ".refreshFailed", true);
        }
    }

    /**
     * Device actions check the same activation again without loading operations.
     */
    private boolean deviceAction(String linkReason, PinRetry onDenial, Work action)
            throws Exception {
        clearLink(linkReason);
        String fingerprint = client.fingerprint();
        if (!tryRefresh(Refresh.STATUS)) return false;
        require(Page.ACTIVE);
        if (!Objects.equals(fingerprint, client.fingerprint()))
            throw new Failure("error.activation.changed");
        if (client.remainingAttempts() == 0) throw new Failure("error.password.noAttempts");
        if (closing.get()) return false;
        try {
            authenticated(action);
            return true;
        } catch (Failure failure) {
            // authenticated() has already rechecked status after a definitive server error.
            if (canRetryAuthentication(failure)
                    && Objects.equals(fingerprint, client.fingerprint())) {
                retry = onDenial;
            }
            throw failure;
        }
    }

    /**
     * Checks the replacement before authenticating the current credential against the same active
     * device.
     */
    @Override
    public void changePassword(char[] current, char[] replacement, char[] repeat) {
        submit(
                () -> {
                    if (!features.changePassword()) throw new Failure("error.disabled");
                    require(Page.ACTIVE);
                    requirePassword(current);
                    requireNewPassword(replacement, repeat);
                    if (repeat != replacement && repeat != current) wipe(repeat);
                    if (!deviceAction(
                            "Changing password",
                            PasswordChangeRetry.INSTANCE,
                            () -> {
                                try {
                                    client.changePassword(current, replacement);
                                } finally {
                                    wipe(current, replacement);
                                }
                            })) return;
                    // The change is committed even if the follow-up check cannot reach the server.
                    if (tryRefresh(Refresh.STATUS)) showNotice("password.changed", false);
                    else showNotice("password.changed.refreshFailed", true);
                },
                current,
                replacement,
                repeat);
    }

    /** Requests authenticated removal only after verifying that the same device remains active. */
    @Override
    public void remove(char[] password) {
        submit(
                () -> {
                    if (!features.removeActivation()) throw new Failure("error.disabled");
                    require(Page.ACTIVE);
                    requirePassword(password);
                    if (!deviceAction(
                            "Removing activation",
                            RemovalRetry.INSTANCE,
                            () -> client.remove(password))) return;
                    refresh(Refresh.STATUS);
                    showNotice("activation.removed", false);
                },
                password);
    }

    /** Clears only local state for a removed device or one freshly verified as still blocked. */
    @Override
    public void reset() {
        submit(
                () -> {
                    if (page == Page.BLOCKED) {
                        require(Page.BLOCKED);
                        String fingerprint = client.fingerprint();
                        if (!tryRefresh(Refresh.STATUS)) return;
                        if (page != Page.BLOCKED
                                || !Objects.equals(fingerprint, client.fingerprint())) {
                            throw new Failure("error.activation.unblocked");
                        }
                    } else if (page != Page.REMOVED) {
                        throw new Failure("error.activation.check");
                    }
                    if (closing.get()) return;
                    try {
                        // Clear only the local profile. The server registration is unchanged.
                        client.reset();
                    } catch (Exception failure) {
                        throw new Failure("error.activation.clear");
                    }
                    refresh(Refresh.STATUS);
                });
    }

    /** Checks activation status before loading pending operations on manual refresh. */
    @Override
    public void refresh() {
        submit(
                () -> {
                    if (client != null) client.manualRefresh();
                    tryRefresh(Refresh.FULL);
                });
    }

    /** Serialize shutdown after any command that may still produce a new activation record. */
    @Override
    public synchronized void close() {
        if (closing.compareAndSet(false, true)) worker.execute(() -> finishClose(false));
    }

    /** Keep the worker, view and vault alive until pending changes are safe to release. */
    private void finishClose(boolean discard) {
        clearLink("Client closing");
        try {
            if (client != null) {
                if (discard) client.closeWithoutSaving();
                else client.close();
            }
        } catch (Client.UnsavedChanges pending) {
            dispatch.execute(() -> confirmClose(pending));
            return;
        } catch (IOException ignored) {
            // The vault has already released its key. No uncommitted record remains.
        }
        worker.shutdown();
        dispatch.execute(ui::dispose);
    }

    /** Ask on the view thread, then resume on the worker with the same in-memory registration. */
    private void confirmClose(Client.UnsavedChanges pending) {
        if (ui.confirmDiscardChanges()) {
            worker.execute(() -> finishClose(true));
            return;
        }
        worker.execute(
                () -> {
                    commandFailed(pending);
                    closing.set(false);
                    publish(false);
                });
    }
}
