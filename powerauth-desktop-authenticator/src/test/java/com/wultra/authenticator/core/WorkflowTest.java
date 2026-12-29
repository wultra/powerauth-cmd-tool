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

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

/**
 * Exercise the asynchronous worker with a deterministic service, independent of a UI toolkit.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
class WorkflowTest {
    private static final String CODE = "W65WE-3T7VI-7FBS2-A4OYA";
    private static final String PASS = " č 12 🔑 ";
    private static final String REPLACEMENT = " 6č 85 ";
    private static final Operation ORIGINAL = payment("100");

    /** Varies the amount and approval data while keeping the payment identifier fixed. */
    private static Operation payment(String amount) {
        return new Operation(
                "a", "PAY-" + amount, "Payment", amount + " EUR", List.of(), null, true, "");
    }

    private final LinkedBlockingQueue<State> events = new LinkedBlockingQueue<>();
    private final List<String> trace = new CopyOnWriteArrayList<>();
    private final Service service = new Service();
    private Controller controller;
    private PasswordPolicy policy = PasswordPolicy.DEFAULT;
    private Features features = Features.ALL;

    /** Starts the workflow with browser links disabled and a uniform polling delay in seconds. */
    private void start(DeviceStatus initial, Page expected, int seconds) throws Exception {
        start(initial, expected, seconds, false);
    }

    /** Applies the same polling delay to every device state with optional browser link support. */
    private void start(DeviceStatus initial, Page expected, int seconds, boolean links)
            throws Exception {
        start(
                initial,
                expected,
                new Controller.Intervals(seconds, seconds, seconds, seconds),
                links);
    }

    /** Connects the configured policy, service and event queue and waits for the expected page. */
    private void start(
            DeviceStatus initial, Page expected, Controller.Intervals schedule, boolean links)
            throws Exception {
        service.status = initial;
        controller =
                new Controller(
                        () -> service,
                        schedule,
                        Runnable::run,
                        actions ->
                                new Ui() {
                                    /** Enqueues each snapshot for assertions on the test thread. */
                                    @Override
                                    public void render(State state) {
                                        events.add(state);
                                    }

                                    /** Leaves the captured snapshots available after shutdown. */
                                    @Override
                                    public void dispose() {}
                                },
                        links,
                        policy,
                        features);
        controller.start();
        await(state -> state.page() == expected);
    }

    /** Waits up to six seconds for a matching snapshot with no command or refresh in progress. */
    private State await(Predicate<State> match) throws Exception {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(6);
        while (true) {
            var next = events.poll(Math.max(0, end - System.nanoTime()), TimeUnit.NANOSECONDS);
            assertNotNull(next, "Expected state was never rendered");
            if (!next.busy() && !next.refreshing() && match.test(next)) return next;
        }
    }

    /**
     * Closes the controller and checks the collected trace for test passwords and browser codes.
     */
    @AfterEach
    void close() {
        if (controller != null) controller.close();
        for (String secret : List.of(PASS.strip(), "00123456", "12345678")) {
            assertFalse(
                    trace.stream().anyMatch(line -> line.contains(secret)),
                    "Secret in a controller trace event");
        }
    }

    /** A failed close keeps the same session usable unless the user explicitly quits. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void closeWithUnsavedChangesRequiresConfirmation(boolean discard) throws Exception {
        var prompts = new LinkedBlockingQueue<Boolean>();
        var disposed = new LinkedBlockingQueue<Boolean>();
        service.status = DeviceStatus.ACTIVE;
        service.unsaved = true;
        controller =
                new Controller(
                        () -> service,
                        new Controller.Intervals(300, 300, 300, 300),
                        Runnable::run,
                        actions ->
                                new Ui() {
                                    /** Collects all state updates, including recovery. */
                                    public void render(State state) {
                                        events.add(state);
                                    }

                                    /** Records the user's decision before releasing the vault. */
                                    public boolean confirmDiscardChanges() {
                                        prompts.add(discard);
                                        return discard;
                                    }

                                    /** Signals that the client has finished closing. */
                                    public void dispose() {
                                        disposed.add(true);
                                    }
                                });
        try {
            controller.start();
            await(state -> state.page() == Page.ACTIVE);
            controller.close();
            assertEquals(Boolean.valueOf(discard), prompts.poll(3, TimeUnit.SECONDS));
            if (!discard) {
                assertEquals("error.storage.save", await(State::offline).notice());
                assertTrue(disposed.isEmpty());
                assertFalse(service.closed);
                service.unsaved = false;
                controller.refresh();
                await(state -> state.page() == Page.ACTIVE && !state.offline());
                controller.close();
            }
            assertEquals(Boolean.TRUE, disposed.poll(3, TimeUnit.SECONDS));
            assertTrue(service.closed);
            assertEquals(discard, service.discarded);
            assertTrue(prompts.isEmpty());
        } finally {
            service.unsaved = false;
        }
    }

    /** Verifies that rendering and disposal both wait for execution by the supplied dispatcher. */
    @Test
    void dispatchesViewUpdatesAndDisposalThroughTheSuppliedExecutor() throws Exception {
        var queue = new LinkedBlockingQueue<Runnable>();
        var disposed = new LinkedBlockingQueue<Boolean>();
        service.status = DeviceStatus.REMOVED;
        controller =
                new Controller(
                        () -> service,
                        new Controller.Intervals(60, 60, 60, 60),
                        queue::add,
                        actions ->
                                new Ui() {
                                    /**
                                     * Records the state when the test releases a queued rendering
                                     * task.
                                     */
                                    public void render(State state) {
                                        events.add(state);
                                    }

                                    /**
                                     * Signals that the test has released the queued disposal task.
                                     */
                                    public void dispose() {
                                        disposed.add(true);
                                    }
                                });
        controller.start();
        for (var page : List.of(Page.STARTING, Page.REMOVED)) {
            var delivery = queue.poll(3, TimeUnit.SECONDS);
            assertNotNull(delivery);
            assertTrue(events.isEmpty());
            delivery.run();
            assertEquals(page, events.remove().page());
        }
        controller.close();
        assertTrue(disposed.isEmpty());
        var release = queue.poll(3, TimeUnit.SECONDS);
        assertNotNull(release);
        release.run();
        assertTrue(disposed.remove());
    }

    /**
     * Rejects a weak credential before code validation or a registration call can consume the code.
     */
    @Test
    void activationRejectsWeakCredentialsBeforeValidatingOrUsingTheCode() throws Exception {
        start(DeviceStatus.UNACTIVATED, Page.WELCOME, 300);
        service.calls.clear();
        for (String candidate : List.of("123", "1234", "Password123", "  Heslo  ")) {
            char[] password = candidate.toCharArray(), repeat = candidate.toCharArray();
            controller.activate(candidate.equals("123") ? "not a code" : CODE, password, repeat);
            var result = await(State::error);
            assertEquals(
                    candidate.equals("123") ? "error.password.short" : "error.password.simple",
                    result.notice());
            assertEquals(Page.WELCOME, result.page());
            assertFalse(result.offline());
            assertArrayEquals(new char[password.length], password);
            assertArrayEquals(new char[repeat.length], repeat);
        }
        assertEquals(0, service.creates);
        assertTrue(service.calls.isEmpty());
    }

    /** Checks that the policy shown during setup also governs the first activation request. */
    @Test
    void deploymentPolicyIsDisplayedAndEnforcedBeforeActivation() throws Exception {
        policy = new PasswordPolicy(6, 6, true, false);
        start(DeviceStatus.UNACTIVATED, Page.WELCOME, 300);
        service.calls.clear();
        controller.activate(CODE, "0123456".toCharArray(), "0123456".toCharArray());
        assertEquals("error.password.long", await(State::error).notice());
        for (String candidate : List.of("12345", "a12345")) {
            controller.activate(CODE, candidate.toCharArray(), candidate.toCharArray());
            var result = await(State::error);
            assertEquals(policy, result.passwordPolicy());
            assertEquals(
                    candidate.startsWith("a")
                            ? "error.password.numericOnly"
                            : "error.password.short",
                    result.notice());
        }
        assertEquals(0, service.creates);
        assertTrue(service.calls.isEmpty());
        service.expectedPassword = "012345";
        controller.activate(CODE, "012345".toCharArray(), "012345".toCharArray());
        await(s -> s.page() == Page.PENDING);
        assertEquals(1, service.creates);
    }

    /**
     * Applies the new policy only to the replacement when the existing credential falls outside it.
     */
    @Test
    void deploymentPolicyAppliesOnlyToTheReplacementCredential() throws Exception {
        policy = new PasswordPolicy(6, 6, true, false);
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        service.calls.clear();
        assertEquals("error.password.short", changePassword(PASS, "7492", "7492").notice());
        assertEquals("error.password.long", changePassword(PASS, "0123456", "0123456").notice());
        assertEquals(
                "error.password.numericOnly", changePassword(PASS, "7492a1", "7492a1").notice());
        assertTrue(service.calls.isEmpty());
        service.expectedReplacement = "012345";
        assertEquals("password.changed", changePassword(PASS, "012345", "012345").notice());
        assertEquals("012345", service.expectedPassword);
    }

    /**
     * Checks that disabled account actions erase all input buffers without contacting the service.
     */
    @Test
    void disabledManagementActionsWipeCredentialsBeforeAnyServiceCall() throws Exception {
        features = new Features(false, false, true, true, true);
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        service.calls.clear();

        var change = changePassword(PASS, REPLACEMENT, REPLACEMENT);
        assertTrue(change.error());
        assertEquals("error.disabled", change.notice());
        assertNull(change.retry());

        var password = PASS.toCharArray();
        controller.remove(password);
        var removal = await(State::error);
        assertEquals("error.disabled", removal.notice());
        assertNull(removal.retry());
        assertArrayEquals(new char[password.length], password);
        assertEquals(Page.ACTIVE, removal.page());
        assertEquals(0, service.removals);
        assertTrue(service.calls.isEmpty());
    }

    /** Verifies that an external commit requires fresh password entry after the waiting period. */
    @Test
    void externalCommitWaitsAndRequestsFreshPassword() throws Exception {
        start(DeviceStatus.UNACTIVATED, Page.WELCOME, 1);
        char[] original = PASS.toCharArray(), mismatch = "other".toCharArray();
        controller.activate(CODE, original, mismatch);
        await(State::error);
        assertEquals(0, service.creates);
        assertArrayEquals(new char[original.length], original);
        assertArrayEquals(new char[mismatch.length], mismatch);
        char[] secret = PASS.toCharArray();
        controller.activate(CODE, secret, PASS.toCharArray());
        await(s -> s.page() == Page.PENDING);
        assertArrayEquals(new char[secret.length], secret);
        assertEquals(1, service.creates);
        service.status = DeviceStatus.CONFIRMATION_REQUIRED;
        await(s -> s.page() == Page.CONFIRM);
        assertEquals(0, service.confirms);
        controller.confirm(PASS.toCharArray());
        await(s -> s.page() == Page.ACTIVE);
        assertEquals(1, service.confirms);
        service.offer = List.of();
        await(s -> s.page() == Page.ACTIVE && s.operations().isEmpty());
        service.status = DeviceStatus.BLOCKED;
        await(s -> s.page() == Page.BLOCKED && s.operations().isEmpty());
    }

    /** Checks immediate confirmation and the activation status gate on user-requested refreshes. */
    @Test
    void automaticCommitAndStatusGatedManualRefreshes() throws Exception {
        service.afterSetup = DeviceStatus.CONFIRMATION_REQUIRED;
        start(DeviceStatus.UNACTIVATED, Page.WELCOME, 300);
        controller.activate(CODE, PASS.toCharArray(), PASS.toCharArray());
        await(s -> s.page() == Page.ACTIVE);
        assertEquals(1, service.creates);
        assertEquals(1, service.confirms);
        service.calls.clear();
        int checks = service.statusCalls;
        int lists = service.listCalls;
        controller.refresh();
        await(s -> s.page() == Page.ACTIVE);
        assertEquals(checks + 1, service.statusCalls);
        assertEquals(lists + 1, service.listCalls);
        controller.refresh();
        await(s -> s.page() == Page.ACTIVE);
        assertEquals(checks + 2, service.statusCalls);
        assertEquals(lists + 2, service.listCalls);
        assertEquals(List.of("status", "list", "status", "list"), service.calls);
    }

    /**
     * Requires a successful status refresh after confirmation leaves the device state uncertain.
     */
    @Test
    void unverifiedStatusAfterConfirmationRequiresRefreshBeforeAnotherAttempt() throws Exception {
        start(DeviceStatus.CONFIRMATION_REQUIRED, Page.CONFIRM, 300);
        service.statusFailure = new Failure("error.activation.invalid");
        controller.confirm(PASS.toCharArray());
        var failed = await(State::error);
        controller.confirm(PASS.toCharArray());
        await(State::error);
        assertEquals(1, service.confirms);
        assertTrue(failed.offline());
        assertEquals(0, service.listCalls);

        service.statusFailure = null;
        controller.refresh();
        assertEquals(List.of(ORIGINAL), await(s -> s.page() == Page.ACTIVE).operations());
        assertEquals(1, service.confirms);
    }

    /**
     * Verifies the operation polling interval even with a shorter status interval.
     */
    @Test
    void activePollOnlyFetchesOperationsEvenWhenTheStatusIntervalIsShorter() throws Exception {
        start(DeviceStatus.ACTIVE, Page.ACTIVE, new Controller.Intervals(300, 1, 2, 300), false);
        assertEquals(List.of("status", "list"), service.calls);
        service.offer = List.of();
        await(s -> s.operations().isEmpty());
        assertEquals(List.of("status", "list", "list"), service.calls);
    }

    /** Checks that a denied poll detects blocking once and resumes polling after recovery. */
    @Test
    void deniedPollChecksStatusOnceThenBlockedPollingCanRecover() throws Exception {
        start(DeviceStatus.ACTIVE, Page.ACTIVE, new Controller.Intervals(300, 300, 1, 1), false);
        service.calls.clear();
        service.status = DeviceStatus.BLOCKED;
        var blocked = await(s -> s.page() == Page.BLOCKED);
        assertFalse(blocked.offline());
        assertFalse(blocked.error());
        assertTrue(blocked.operations().isEmpty());
        assertEquals(List.of("list", "status"), service.calls);

        service.status = DeviceStatus.ACTIVE;
        assertEquals(List.of(ORIGINAL), await(s -> s.page() == Page.ACTIVE).operations());
        assertEquals(List.of("list", "status", "status", "list"), service.calls);
    }

    /** Drops pending items and the retained proof when a denied list request reveals removal. */
    @Test
    void deniedPollForRemovedDeviceClearsOperationsAndLink() throws Exception {
        service.offer = List.of(LINKED);
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 1, true);
        var proof = new ProximityProof(LINKED.id(), "00123456");
        linked(proof);
        service.calls.clear();
        service.status = DeviceStatus.REMOVED;
        var removed = await(s -> s.page() == Page.REMOVED);
        assertTrue(removed.operations().isEmpty());
        assertFalse(removed.offline());
        assertFalse(proof.fresh());
        assertEquals(List.of("list", "status"), service.calls);
    }

    /** Checks that an active device backs off after denial and retries only the list. */
    @Test
    void denialOnActiveDeviceBacksOffAndRetriesJustTheList() throws Exception {
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 1);
        service.calls.clear();
        service.denyList = true;
        var failed = await(State::offline);
        assertEquals(Page.ACTIVE, failed.page());
        assertTrue(failed.error());
        assertNull(failed.retry());
        assertEquals(List.of("list", "status"), service.calls);
        service.denyList = false;
        service.offer = List.of();
        await(s -> !s.offline() && !s.error() && s.operations().isEmpty());
        assertEquals(List.of("list", "status", "list"), service.calls);
    }

    /** Requires a successful status check before polling again after a failed denial follow-up. */
    @Test
    void failedFollowUpCheckMustRecoverBeforeAnotherOperationPoll() throws Exception {
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 1);
        service.calls.clear();
        service.statusFailure = new Failure("error.network.unavailable", true);
        service.denyList = true;
        assertEquals("error.network.unavailable", await(State::offline).notice());
        assertEquals(List.of("list", "status"), service.calls);
        service.status = DeviceStatus.BLOCKED;
        service.statusFailure = null;
        await(s -> s.page() == Page.BLOCKED && !s.offline());
        assertEquals(List.of("list", "status", "status"), service.calls);
    }

    /** Checks that manual refresh avoids repeating its status check after a denied list request. */
    @Test
    void manualRefreshDoesNotCheckStatusTwiceOnListDenial() throws Exception {
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        service.calls.clear();
        service.denyList = true;
        controller.refresh();
        await(State::offline);
        assertEquals(List.of("status", "list"), service.calls);
    }

    /** Skips polling and clears stale operations when manual refresh detects removal. */
    @Test
    void manualRefreshClearsRemovedActivationWithoutCallingTheListEndpoint() throws Exception {
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        service.status = DeviceStatus.REMOVED;
        controller.refresh();
        var removed = await(s -> s.page() == Page.REMOVED);
        assertFalse(removed.offline());
        assertTrue(removed.operations().isEmpty());
        assertEquals(2, service.statusCalls);
        assertEquals(1, service.listCalls);
    }

    /** Verifies that reset rechecks a blocked registration and erases only its local state. */
    @Test
    void blockedResetRechecksStatusAndClearsOnlyThisDevice() throws Exception {
        start(DeviceStatus.BLOCKED, Page.BLOCKED, 300);
        controller.reset();
        var welcome = await(s -> s.page() == Page.WELCOME);
        assertFalse(welcome.offline());
        assertNull(welcome.lastSync());
        assertEquals(1, service.resets);
        assertEquals(0, service.removals);
        assertEquals(0, service.listCalls);
        assertEquals(3, service.statusCalls);
    }

    /** Preserves the registration when its block clears during reset confirmation. */
    @Test
    void blockedResetPreservesAnActivationUnblockedWhileConfirming() throws Exception {
        start(DeviceStatus.BLOCKED, Page.BLOCKED, 300);
        service.status = DeviceStatus.ACTIVE;
        controller.reset();
        var active = await(s -> s.page() == Page.ACTIVE);
        assertTrue(active.error());
        assertEquals(List.of(ORIGINAL), active.operations());
        assertEquals(0, service.resets);
        assertEquals(0, service.removals);
    }

    /** Prevents local deletion if a blocked registration's status cannot be verified. */
    @Test
    void blockedResetCannotClearAnUnverifiedActivation() throws Exception {
        start(DeviceStatus.BLOCKED, Page.BLOCKED, 300);
        service.statusFailure = new Failure("error.network.unavailable", true);
        controller.reset();
        assertEquals(Page.BLOCKED, await(State::offline).page());
        assertEquals(0, service.resets);
        assertEquals(0, service.removals);
    }

    /**
     * Checks that the refresh indicator appears and a failed poll preserves the last successful
     * timestamp.
     */
    @Test
    void automaticRefreshAnnouncesProgressAndKeepsLastSuccessOnListFailure() throws Exception {
        start(DeviceStatus.ACTIVE, Page.ACTIVE, new Controller.Intervals(300, 300, 1, 300), false);
        service.unreachable = true;
        var updating = events.poll(4, TimeUnit.SECONDS);
        assertNotNull(updating);
        assertTrue(updating.refreshing());
        assertFalse(updating.busy());
        assertNotNull(updating.lastSync());
        var failed = await(State::offline);
        assertFalse(failed.refreshing());
        assertEquals(updating.lastSync(), failed.lastSync());
        assertEquals(List.of("status", "list", "list"), service.calls);
        service.unreachable = false;
        await(s -> !s.offline());
        assertEquals(List.of("status", "list", "list", "list"), service.calls);
    }

    /**
     * Verifies that an active registration loads pending operations without a second
     * status call.
     */
    @Test
    void alreadyActiveSetupLoadsOperationsWithOneFreshStatusCheck() throws Exception {
        service.afterSetup = DeviceStatus.ACTIVE;
        start(DeviceStatus.UNACTIVATED, Page.WELCOME, 300);
        controller.activate(CODE, PASS.toCharArray(), PASS.toCharArray());
        assertEquals(List.of(ORIGINAL), await(s -> s.page() == Page.ACTIVE).operations());
        assertEquals(2, service.statusCalls); // Startup and the post-activation status.
        assertEquals(1, service.listCalls);
    }

    /** Rejects both decisions when an existing identifier now refers to a different amount. */
    @Test
    void changedPaymentWithSameIdCannotBeApprovedOrRejected() throws Exception {
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        service.offer = List.of(payment("900"));
        controller.approve(ORIGINAL, PASS.toCharArray(), 0, null);
        State updated = await(State::error);
        assertEquals(service.offer, updated.operations());
        assertEquals(0, service.approvals);
        service.offer = List.of();
        controller.reject(updated.operations().getFirst(), RejectionReason.INCORRECT_DATA);
        await(s -> s.error() && s.operations().isEmpty());
        assertNull(service.reason);
    }

    /** Blocks further decisions after a failed refresh until operations are verified again. */
    @Test
    void failedRefreshSuspendsDecisionsUntilRecovery() throws Exception {
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        service.unreachable = true;
        controller.approve(ORIGINAL, PASS.toCharArray(), 0, null);
        await(State::offline);
        controller.reject(ORIGINAL, RejectionReason.UNKNOWN);
        await(s -> s.offline() && s.error());
        assertEquals(0, service.approvals);
        assertNull(service.reason);
        service.unreachable = false;
        controller.refresh();
        await(s -> !s.offline() && !s.error());
        controller.reject(ORIGINAL, RejectionReason.UNEXPECTED_OPERATION);
        await(s -> s.operations().isEmpty());
        assertEquals(RejectionReason.UNEXPECTED_OPERATION, service.reason);
    }

    private static final Operation LINKED =
            new Operation(
                    "b",
                    "PAY-200",
                    "Payment",
                    "200 EUR",
                    List.of(),
                    null,
                    false,
                    "restriction.proximity.required",
                    true);
    private static final Operation BLOCKED =
            new Operation(
                    "c",
                    "PAY-300",
                    "Payment",
                    "300 EUR",
                    List.of(),
                    null,
                    false,
                    "restriction.warning.controls");

    /** Delivers the proof and waits for the corresponding pending operation to appear linked. */
    private State linked(ProximityProof proof) throws Exception {
        controller.receiveLink(proof, trace::add);
        return await(
                s ->
                        s.operations().stream()
                                .anyMatch(
                                        op -> op.id().equals(proof.operationId()) && s.linked(op)));
    }

    /**
     * Starts a session with direct, proximity-required and unsupported payments.
     */
    private void startLinks() throws Exception {
        service.offer = List.of(ORIGINAL, LINKED, BLOCKED);
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300, true);
    }

    /**
     * Checks that disabling browser links discards proofs and prevents approval of link-only
     * payments.
     */
    @Test
    void standardBuildNeverAcceptsABrowserProof() throws Exception {
        service.offer = List.of(LINKED);
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        var proof = new ProximityProof("b", "00123456");
        controller.receiveLink(proof, trace::add);
        assertFalse(proof.fresh());
        controller.approve(LINKED, PASS.toCharArray(), 0, null);
        var denied = await(State::error);
        assertNull(denied.link());
        assertFalse(denied.canApprove(LINKED));
        assertEquals(0, service.approvals);
    }

    /**
     * Verifies that a link only selects a payment and that explicit approval rechecks the payment
     * and consumes the proof once.
     */
    @Test
    void freshLinkSelectsOnlyAndUserApprovalRechecksAndConsumesItExactlyOnce() throws Exception {
        startLinks();
        var proof = new ProximityProof("b", "00123456");
        var state = linked(proof);
        long ref = state.link().reference();
        assertTrue(state.canApprove(LINKED));
        assertTrue(trace.stream().anyMatch(line -> line.contains("proximityStep=required")));
        assertFalse(state.toString().contains("00123456"));
        assertTrue(state.canApprove(ORIGINAL));
        assertEquals(0, service.approvals);
        assertNull(service.reason);
        assertEquals(2, service.listCalls);
        var duplicate = new ProximityProof("b", "00123456");
        assertEquals(state.link(), linked(duplicate).link(), "Preserve the reference and expiry");
        assertTrue(proof.fresh());
        assertFalse(duplicate.fresh());
        assertEquals(2, service.listCalls);
        controller.approve(LINKED, PASS.toCharArray(), 0, null);
        await(State::error);
        assertEquals(0, service.approvals);
        char[] password = PASS.toCharArray();
        controller.approve(LINKED, password, ref, null);
        var done = await(s -> s.operations().isEmpty());
        assertEquals(Link.waiting(), done.link());
        assertEquals(LINKED, service.linkedApproval);
        assertEquals(1, service.approvals);
        assertEquals(3, service.checkedAtListCall);
        assertArrayEquals(new char[password.length], password);
        assertFalse(proof.fresh());
        assertThrows(IllegalStateException.class, proof::otp);
        controller.approve(LINKED, PASS.toCharArray(), ref, null);
        await(State::error);
        assertEquals(1, service.approvals);
    }

    /** Checks the trace for an unmatched identifier when the requested operation is absent. */
    @Test
    void traceReportsMissingOperationWithoutAMatch() throws Exception {
        startLinks();
        var absent = new ProximityProof("not-in-list", "00123456");
        controller.receiveLink(absent, trace::add);
        assertEquals(Link.waiting(), await(State::error).link());
        assertFalse(absent.fresh());
        assertTrue(trace.stream().anyMatch(line -> line.startsWith("NO MATCH  oid=not-in-list")));
        assertFalse(trace.stream().anyMatch(line -> line.startsWith("MATCHED")));
        assertEquals(0, service.approvals);
    }

    /** Distinguishes a matched but unsupported operation from an absent operation in the trace. */
    @Test
    void traceShowsMatchingButUnsupportedOperationAndTheReason() throws Exception {
        startLinks();
        var blocked = new ProximityProof(BLOCKED.id(), "00123456");
        controller.receiveLink(blocked, trace::add);
        var state = await(State::error);
        assertEquals(Link.waiting(), state.link());
        assertEquals(BLOCKED.restriction(), state.notice());
        assertFalse(blocked.fresh());
        assertTrue(
                trace.stream()
                        .anyMatch(
                                line -> line.startsWith("MATCHED  operationId=c status=PENDING")));
        assertTrue(
                trace.contains(
                        "BLOCKED  Unsupported warning controls. Use a supported mobile authenticator."));
        assertFalse(trace.contains("BLOCKED  " + BLOCKED.restriction()));
        assertFalse(trace.stream().anyMatch(line -> line.startsWith("READY")));
        assertEquals(0, service.approvals);
    }

    /** Prevents a direct approval from bypassing a link already matched to an ordinary payment. */
    @Test
    void matchingLinkOnAnOrdinaryPaymentCannotBeDowngradedToDirectApproval() throws Exception {
        startLinks();
        var proof = new ProximityProof(ORIGINAL.id(), "00123456");
        var selected = linked(proof);
        long reference = selected.link().reference();
        assertTrue(selected.canApprove(ORIGINAL));
        assertFalse(selected.linked(LINKED));
        assertTrue(
                trace.stream()
                        .anyMatch(
                                line -> line.startsWith("MATCHED  operationId=a status=PENDING")));
        assertTrue(
                trace.stream()
                        .anyMatch(
                                line ->
                                        line.startsWith(
                                                "READY  reference="
                                                        + reference
                                                        + " proximityStep=none")));

        controller.approve(ORIGINAL, PASS.toCharArray(), 0, null);
        assertEquals(reference, await(State::error).link().reference());
        assertTrue(proof.fresh());
        assertEquals(0, service.approvals);

        controller.approve(ORIGINAL, PASS.toCharArray(), reference, null);
        assertEquals(Link.waiting(), await(s -> s.operations().isEmpty()).link());
        assertEquals(ORIGINAL, service.linkedApproval);
        assertEquals(1, service.approvals);
        assertFalse(proof.fresh());
        assertTrue(trace.contains("APPROVING  operationId=a type=DEEPLINK"));
        assertTrue(trace.stream().anyMatch(line -> line.startsWith("APPROVED")));
    }

    /** Creates a payment with one slide-to-confirm warning and caller-supplied warning text. */
    private static Operation warnedPayment(String warning) {
        var controls = new PreApproval.Controls(true, false, "Reject", "Continue", true, 0);
        var screen =
                new PreApproval.Screen(
                        "risk", "Payment warning", warning, "", false, List.of(), controls);
        return new Operation(
                "a",
                "PAY-100",
                "Payment",
                "100 EUR",
                List.of(),
                null,
                true,
                "",
                false,
                new PreApproval(true, List.of(screen)));
    }

    /**
     * Completes the fixture's single warning with the required slide and returns its review result.
     */
    private static Review.Completion reviewed(Operation operation) {
        var review = new Review(operation);
        assertTrue(review.advance(true));
        return review.completion();
    }

    /** Verifies that cancelling a password retry leaves no duplicate error on subsequent polls. */
    @Test
    void automaticPollDoesNotReplayThePinDialogsErrorAfterCancellation() throws Exception {
        service.attempts = 3;
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 1);
        controller.approve(ORIGINAL, "wrong".toCharArray(), 0, null);
        var denial = await(s -> s.retry() != null);
        // Cancelling an ordinary PIN dialog is local. The next operation poll must be clean.
        var polled = await(s -> s.lastSync().isAfter(denial.lastSync()));
        assertNull(polled.retry());
        assertEquals("", polled.notice());
        assertFalse(polled.error());
        assertEquals(2, polled.remainingAttempts());
        assertEquals(1, service.approvals);
    }

    /**
     * Offers one explicit retry after rechecking both the attempt count and the pending payment.
     */
    @Test
    void wrongPasswordOffersOneManualRetryAfterRefreshingAttemptsAndPendingItem() throws Exception {
        service.attempts = 3;
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        controller.refresh();
        assertEquals(3, await(state -> state.page() == Page.ACTIVE).remainingAttempts());
        var wrong = "wrong".toCharArray();
        controller.approve(ORIGINAL, wrong, 0, null);
        var denied = await(State::error);
        assertArrayEquals(new char[wrong.length], wrong);
        assertEquals(2, denied.remainingAttempts());
        assertEquals(new ApprovalRetry(ORIGINAL, 0, null), denied.retry());
        assertEquals("", denied.notice(), "The PIN dialog owns retry feedback");
        assertEquals(4, service.listCalls); // Startup, manual refresh, preflight, denial recovery.
        assertEquals(1, service.approvals);

        controller.refresh();
        var refreshed = await(state -> state.page() == Page.ACTIVE);
        assertNull(refreshed.retry());
        assertEquals("", refreshed.notice());
        assertFalse(refreshed.error());
        assertEquals(2, refreshed.remainingAttempts());
        assertEquals(1, service.approvals);

        controller.approve(ORIGINAL, PASS.toCharArray(), 0, null);
        var approved = await(state -> state.operations().isEmpty());
        assertFalse(approved.error());
        assertNull(approved.retry());
        assertEquals(3, approved.remainingAttempts());
        assertEquals(2, service.approvals);
    }

    /** Submits a password change and checks that all three credential buffers are erased. */
    private State changePassword(String current, String replacement, String repeat)
            throws Exception {
        char[] old = current.toCharArray(),
                next = replacement.toCharArray(),
                confirmation = repeat.toCharArray();
        controller.changePassword(old, next, confirmation);
        var result = await(s -> true);
        for (var secret : List.of(old, next, confirmation))
            assertArrayEquals(new char[secret.length], secret);
        return result;
    }

    /**
     * Checks existing credentials outside the current length limits across confirmation, approval
     * and change.
     */
    @ParameterizedTest
    @ValueSource(strings = {"42", "longer than seven characters"})
    void existingCredentialsOutsideTheRangeStillWorkForConfirmationApprovalAndChange(String legacy)
            throws Exception {
        policy = new PasswordPolicy(4, 7, false, true);
        service.expectedPassword = legacy;
        start(DeviceStatus.CONFIRMATION_REQUIRED, Page.CONFIRM, 300);
        controller.confirm(legacy.toCharArray());
        await(s -> s.page() == Page.ACTIVE);
        controller.approve(ORIGINAL, legacy.toCharArray(), 0, null);
        assertFalse(await(s -> s.operations().isEmpty()).error());
        assertEquals("password.changed", changePassword(legacy, REPLACEMENT, REPLACEMENT).notice());
    }

    /**
     * Validates all password fields before checking status and preserves spaces in accepted input.
     */
    @Test
    void passwordChangeValidatesAllFieldsBeforeCheckingStatusAndPreservesSpaces() throws Exception {
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        service.calls.clear();
        assertTrue(changePassword("", REPLACEMENT, REPLACEMENT).error());
        assertTrue(changePassword(PASS, "", "").error());
        assertEquals("error.password.short", changePassword(PASS, "123", "123").notice());
        assertEquals("error.password.simple", changePassword(PASS, "0000", "0000").notice());
        assertEquals(
                "error.password.simple", changePassword(PASS, "heslo123", "heslo123").notice());
        assertEquals(
                "error.password.mismatch",
                changePassword(PASS, REPLACEMENT, REPLACEMENT.strip()).notice());
        assertTrue(service.calls.isEmpty());

        var result = changePassword(PASS, REPLACEMENT, REPLACEMENT);
        assertEquals("password.changed", result.notice());
        assertFalse(result.error());
        assertNull(result.retry());
        assertEquals(List.of(ORIGINAL), result.operations());
        assertEquals(List.of("status", "change", "status"), service.calls);
        controller.approve(ORIGINAL, REPLACEMENT.toCharArray(), 0, null);
        assertFalse(await(s -> s.operations().isEmpty()).error());
    }

    /**
     * Verifies that denial clears the retained proof and prompts for a new password change attempt.
     */
    @Test
    void passwordChangeDenialDropsBrowserProofAndRequiresFreshManualInput() throws Exception {
        service.attempts = 3;
        startLinks();
        var proof = new ProximityProof(LINKED.id(), "00123456");
        long reference = linked(proof).link().reference();
        service.calls.clear();
        var denied = changePassword("wrong", REPLACEMENT, REPLACEMENT);
        assertEquals(PasswordChangeRetry.INSTANCE, denied.retry());
        assertEquals("", denied.notice(), "The PIN dialog owns retry feedback");
        assertEquals(2, denied.remainingAttempts());
        assertEquals(Link.waiting(), denied.link());
        assertFalse(proof.fresh());
        assertEquals(List.of("status", "change", "status"), service.calls);
        controller.approve(LINKED, PASS.toCharArray(), reference, null);
        assertNull(await(State::error).retry());
        assertEquals(0, service.approvals);
        controller.refresh();
        assertNull(await(s -> s.page() == Page.ACTIVE).retry());
        assertEquals(List.of("status", "change", "status", "status", "list"), service.calls);
        var updated = changePassword(PASS, REPLACEMENT, REPLACEMENT);
        assertFalse(updated.error());
        assertNull(updated.retry());
        assertEquals(3, updated.remainingAttempts());
    }

    /**
     * Stops a password change if the activation changes or the preflight reports no attempts left.
     */
    @Test
    void passwordChangeStopsIfActivationChangesOrNoAttemptsRemain() throws Exception {
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        service.calls.clear();
        service.onStatus = () -> service.fingerprint = "different";
        assertEquals(
                "error.activation.changed",
                changePassword(PASS, REPLACEMENT, REPLACEMENT).notice());
        service.attempts = 0;
        assertEquals(
                "error.password.noAttempts",
                changePassword(PASS, REPLACEMENT, REPLACEMENT).notice());
        service.status = DeviceStatus.REMOVED;
        assertEquals(Page.REMOVED, changePassword(PASS, REPLACEMENT, REPLACEMENT).page());
        assertEquals(List.of("status", "status", "status"), service.calls);
    }

    /**
     * Suppresses retry when a denial is followed by a changed, blocked or unverifiable activation.
     */
    @Test
    void passwordChangeDenialDoesNotRetryForChangedBlockedOrUnverifiedActivation()
            throws Exception {
        service.attempts = 3;
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        service.afterDenial = () -> service.fingerprint = "different";
        assertNull(changePassword("wrong", REPLACEMENT, REPLACEMENT).retry());
        service.afterDenial =
                () -> service.statusFailure = new Failure("error.network.unavailable", true);
        var failed = changePassword("wrong", REPLACEMENT, REPLACEMENT);
        assertTrue(failed.offline());
        assertEquals(-1, failed.remainingAttempts());
        assertNull(failed.retry());
        service.statusFailure = null;
        controller.refresh();
        await(s -> !s.offline());
        service.afterDenial = () -> service.status = DeviceStatus.BLOCKED;
        var blocked = changePassword("wrong", REPLACEMENT, REPLACEMENT);
        assertEquals(Page.BLOCKED, blocked.page());
        assertEquals(0, blocked.remainingAttempts());
        assertNull(blocked.retry());
    }

    /** Verifies that an uncertain password change outcome cannot trigger automatic resubmission. */
    @Test
    void ambiguousPasswordChangeIsNeverReplayed() throws Exception {
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        service.calls.clear();
        service.changeFailure = new Failure("error.network.unavailable", true);
        var failed = changePassword(PASS, REPLACEMENT, REPLACEMENT);
        assertTrue(failed.offline());
        assertNull(failed.retry());
        assertTrue(changePassword(PASS, REPLACEMENT, REPLACEMENT).offline());
        controller.refresh();
        assertNull(await(s -> !s.offline()).retry());
        assertEquals(List.of("status", "change", "status", "list"), service.calls);
    }

    /** Preserves a confirmed password change when the subsequent status check fails. */
    @Test
    void successfulPasswordChangeSurvivesFailedFollowUpWithoutReplay() throws Exception {
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        service.calls.clear();
        service.afterChange =
                () -> service.statusFailure = new Failure("error.network.unavailable", true);
        var result = changePassword(PASS, REPLACEMENT, REPLACEMENT);
        assertEquals("password.changed.refreshFailed", result.notice());
        assertTrue(result.offline());
        assertNull(result.retry());
        service.statusFailure = null;
        controller.refresh();
        await(s -> !s.offline());
        assertEquals(List.of("status", "change", "status", "status", "list"), service.calls);
        controller.approve(ORIGINAL, REPLACEMENT.toCharArray(), 0, null);
        assertFalse(await(s -> s.operations().isEmpty()).error());
    }

    /** Requires explicit denial and a verified activation before offering a removal retry. */
    @Test
    void removalRetriesOnlyOnExplicitDenialAfterVerifyingActivationStatus() throws Exception {
        service.attempts = 3;
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300, true);
        var proof = new ProximityProof(ORIGINAL.id(), "00123456");
        linked(proof);
        int checks = service.statusCalls;
        var wrong = "wrong".toCharArray();
        controller.remove(wrong);
        var denied = await(State::error);
        assertArrayEquals(new char[wrong.length], wrong);
        assertEquals(2, denied.remainingAttempts());
        assertEquals(Page.ACTIVE, denied.page());
        assertEquals(RemovalRetry.INSTANCE, denied.retry());
        assertEquals("", denied.notice(), "The PIN dialog owns retry feedback");
        assertEquals(checks + 2, service.statusCalls); // Before sending and after denial.
        assertFalse(proof.fresh());
        assertEquals(Link.waiting(), denied.link());
        assertEquals(1, service.removals);
        controller.refresh();
        assertNull(await(s -> s.page() == Page.ACTIVE).retry());
        assertEquals(1, service.removals);
        var correct = PASS.toCharArray();
        controller.remove(correct);
        var removed = await(s -> s.page() == Page.WELCOME);
        assertArrayEquals(new char[correct.length], correct);
        assertFalse(removed.error());
        assertNull(removed.retry());
        assertEquals(2, service.removals);
    }

    /** Prevents a removal call when the status check reports blocking or exhausted attempts. */
    @Test
    void removalStopsIfPreflightFindsABlockedDeviceOrNoAttempts() throws Exception {
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        service.attempts = 0;
        controller.remove(PASS.toCharArray());
        var exhausted = await(State::error);
        assertNull(exhausted.retry());
        assertEquals(0, exhausted.remainingAttempts());
        service.status = DeviceStatus.BLOCKED;
        controller.remove(PASS.toCharArray());
        assertNull(await(s -> s.page() == Page.BLOCKED).retry());
        assertEquals(0, service.removals);
    }

    /** Suppresses removal retries after the final failed attempt or an uncertain outcome. */
    @Test
    void removalDoesNotRetryAfterLastAttemptOrAmbiguousFailure() throws Exception {
        service.attempts = 1;
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        service.denied = true;
        controller.remove(PASS.toCharArray());
        assertNull(await(State::error).retry());
        service.denied = false;
        service.afterDenial = () -> service.status = DeviceStatus.BLOCKED;
        controller.remove("wrong".toCharArray());
        var blocked = await(s -> s.page() == Page.BLOCKED);
        assertEquals(0, blocked.remainingAttempts());
        assertNull(blocked.retry());
        assertTrue(blocked.operations().isEmpty());
        assertEquals(2, service.removals);
        assertEquals(1, service.listCalls);
    }

    /** Combines the supplied warning with a mandatory browser proximity check. */
    private static Operation warnedLinkedPayment(String warning) {
        return new Operation(
                "a",
                "PAY-100",
                "Payment",
                "100 EUR",
                List.of(),
                null,
                false,
                LINKED.restriction(),
                true,
                warnedPayment(warning).preApproval());
    }

    /**
     * Renews only the exact review after denial and requires both a new proof and a fresh password.
     */
    @Test
    void deniedLinkedPaymentRenewsItsExactReviewButStillNeedsAFreshLinkAndExplicitPassword()
            throws Exception {
        var op = warnedLinkedPayment("Check the recipient.");
        service.attempts = 3;
        service.offer = List.of(op);
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300, true);
        var first = new ProximityProof(op.id(), "00123456");
        long reference = linked(first).link().reference();
        var original = reviewed(op);
        controller.approve(op, "wrong".toCharArray(), reference, original);
        var denied = await(State::error);
        assertEquals(2, denied.remainingAttempts());
        assertEquals(Link.waiting(), denied.link());
        assertFalse(denied.canApprove(op));
        assertFalse(first.fresh());
        assertFalse(original.consume(op));
        var retry = assertInstanceOf(ApprovalRetry.class, denied.retry());
        assertEquals("", denied.notice(), "The PIN dialog owns retry feedback");
        assertEquals(op, retry.operation());
        assertEquals(reference, retry.previousReference());
        assertNotNull(retry.review());
        assertNotSame(original, retry.review());
        assertFalse(retry.review().consume(warnedLinkedPayment("Changed warning.")));
        assertEquals(1, service.approvals);

        service.expectedOtp = "12345678";
        var replacement = new ProximityProof(op.id(), service.expectedOtp);
        var next = linked(replacement);
        assertNotEquals(reference, next.link().reference());
        assertNull(next.retry());
        assertEquals(1, service.approvals);
        controller.approve(op, PASS.toCharArray(), next.link().reference(), retry.review());
        assertNull(await(state -> state.operations().isEmpty()).retry());
        assertFalse(replacement.fresh());
        assertFalse(retry.review().consume(op));
        assertEquals(2, service.approvals);
    }

    /**
     * Checks that the last failed attempt leads to the blocked page without another poll.
     */
    @Test
    void finalWrongPasswordBlocksDeviceWithoutAnotherListRequestOrRetry() throws Exception {
        service.attempts = 1;
        service.afterDenial = () -> service.status = DeviceStatus.BLOCKED;
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        controller.approve(ORIGINAL, "wrong".toCharArray(), 0, null);
        var blocked = await(state -> state.page() == Page.BLOCKED);
        assertEquals(0, blocked.remainingAttempts());
        assertNull(blocked.retry());
        assertTrue(blocked.operations().isEmpty());
        assertFalse(blocked.offline());
        assertEquals(2, service.listCalls);
        assertEquals(1, service.approvals);
    }

    /** Disables approval when no attempts remain even if the activation still appears active. */
    @Test
    void exhaustedAttemptsDisableApprovalEvenIfStatusStillReportsActive() throws Exception {
        service.attempts = 1;
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        controller.approve(ORIGINAL, "wrong".toCharArray(), 0, null);
        var exhausted = await(State::error);
        assertEquals(0, exhausted.remainingAttempts());
        assertFalse(exhausted.canApprove(ORIGINAL));
        assertEquals(
                "error.auth.passwordOrDevice",
                exhausted.notice(),
                "No dialog can offer another attempt");
        assertNull(exhausted.retry());
        controller.approve(ORIGINAL, PASS.toCharArray(), 0, null);
        assertNull(await(State::error).retry());
        assertEquals(1, service.approvals);
    }

    /** Prevents retry from the original dialog if the payment changed after denial. */
    @Test
    void changedPaymentAfterDenialCannotBeRetriedFromTheOriginalPrompt() throws Exception {
        service.attempts = 3;
        service.afterDenial = () -> service.offer = List.of(payment("900"));
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        controller.approve(ORIGINAL, "wrong".toCharArray(), 0, null);
        var changed = await(State::error);
        assertEquals(List.of(payment("900")), changed.operations());
        assertEquals(2, changed.remainingAttempts());
        assertNull(changed.retry());
        assertEquals(1, service.approvals);
    }

    /** Withholds retry and the attempt count when pending operations cannot be rechecked. */
    @Test
    void failedOperationPollAfterDenialSuppressesRetryAndStaleAttemptCount() throws Exception {
        service.attempts = 3;
        service.afterDenial = () -> service.unreachable = true;
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300);
        controller.approve(ORIGINAL, "wrong".toCharArray(), 0, null);
        var offline = await(State::offline);
        assertEquals(-1, offline.remainingAttempts());
        assertNull(offline.retry());
        assertEquals(1, service.approvals);
    }

    /** Requires completion of the exact warning sequence even with a matched browser proof. */
    @Test
    void matchedProofStillRequiresReviewOfTheExactWarnings() throws Exception {
        var op = warnedPayment("Check the recipient.");
        service.offer = List.of(op);
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300, true);
        var proof = new ProximityProof(op.id(), "00123456");
        long reference = linked(proof).link().reference();
        assertTrue(trace.stream().anyMatch(line -> line.contains("warnings=1 flipButtons=true")));

        controller.approve(op, PASS.toCharArray(), reference, null);
        assertEquals(reference, await(State::error).link().reference());
        controller.approve(
                op, PASS.toCharArray(), reference, reviewed(warnedPayment("Different warning.")));
        assertEquals(reference, await(State::error).link().reference());
        assertTrue(proof.fresh());
        assertEquals(0, service.approvals);

        controller.approve(op, PASS.toCharArray(), reference, reviewed(op));
        await(s -> s.operations().isEmpty());
        assertEquals(op, service.linkedApproval);
        assertEquals(1, service.approvals);
        assertFalse(proof.fresh());
    }

    /**
     * Invalidates the review and consumes the proof when the refreshed payment contains a different
     * warning.
     */
    @Test
    void warningChangeDuringPreflightInvalidatesReviewAndConsumesTheProof() throws Exception {
        var op = warnedPayment("Check the recipient.");
        service.offer = List.of(op);
        start(DeviceStatus.ACTIVE, Page.ACTIVE, 300, true);
        var proof = new ProximityProof(op.id(), "00123456");
        long reference = linked(proof).link().reference();
        var completion = reviewed(op);
        service.offer = List.of(warnedPayment("Updated fraud warning."));
        controller.approve(op, PASS.toCharArray(), reference, completion);
        var changed = await(State::error);
        assertEquals(service.offer, changed.operations());
        assertEquals(Link.waiting(), changed.link());
        assertFalse(proof.fresh());
        assertEquals(0, service.approvals);
        assertFalse(trace.stream().anyMatch(line -> line.startsWith("APPROVING")));
    }

    /**
     * Checks that a changed amount or cancelled reference cannot authorize use of the retained
     * code.
     */
    @Test
    void changedAmountsAndCancelledReferencesNeverUseTheProof() throws Exception {
        startLinks();
        var first = new ProximityProof("b", "00123456");
        long oldRef = linked(first).link().reference();
        var second = new ProximityProof("b", "12345678");
        long ref = linked(second).link().reference();
        assertNotEquals(oldRef, ref);
        assertFalse(first.fresh());
        controller.discardLink(oldRef);
        controller.approve(LINKED, PASS.toCharArray(), oldRef, null);
        assertEquals(ref, await(State::error).link().reference());
        controller.discardLink(ref);
        await(s -> s.link().equals(Link.waiting()));
        assertFalse(second.fresh());
        var changed = new ProximityProof("b", "00123456");
        long current = linked(changed).link().reference();
        service.offer =
                List.of(
                        new Operation(
                                "b",
                                "PAY-300",
                                "Payment",
                                "300 EUR",
                                List.of(),
                                null,
                                false,
                                LINKED.restriction(),
                                true));
        controller.approve(LINKED, PASS.toCharArray(), current, null);
        assertEquals(Link.waiting(), await(State::error).link());
        assertFalse(changed.fresh());
        assertEquals(0, service.approvals);
    }

    /**
     * Verifies that expiry, missing input and service errors never permit reuse of a browser proof.
     */
    @Test
    void expiryMissingPasswordAndServerErrorsNeverRetryAProof() throws Exception {
        startLinks();
        var old =
                new ProximityProof(
                        "b",
                        "00123456",
                        Instant.now(),
                        System.nanoTime() - TimeUnit.SECONDS.toNanos(31));
        var sleeping =
                new ProximityProof(
                        "b", "00123456", Instant.now().minusSeconds(40), System.nanoTime());
        for (var expired : List.of(old, sleeping)) {
            controller.receiveLink(expired, trace::add);
            assertEquals(Link.waiting(), await(State::error).link());
            assertFalse(expired.fresh());
        }
        var proof = new ProximityProof("b", "00123456");
        controller.approve(LINKED, new char[0], linked(proof).link().reference(), null);
        assertEquals(Link.waiting(), await(State::error).link());
        assertFalse(proof.fresh());
        assertEquals(0, service.approvals);
        service.denied = true;
        var attempt = new ProximityProof("b", "00123456");
        long ref = linked(attempt).link().reference();
        controller.approve(LINKED, PASS.toCharArray(), ref, null);
        var failure = await(State::error);
        assertEquals(Link.waiting(), failure.link());
        assertNull(failure.retry(), "A generic failure is not an authentication denial");
        assertFalse(attempt.fresh());
        controller.approve(LINKED, PASS.toCharArray(), ref, null);
        await(State::error);
        assertEquals(1, service.approvals);
    }

    /**
     * Checks that a failed poll discards the proof and rejection after recovery uses only the
     * selected reason.
     */
    @Test
    void failedPollDropsProofAndRejectionStillUsesOnlyTheReason() throws Exception {
        startLinks();
        var proof = new ProximityProof("b", "00123456");
        linked(proof);
        service.unreachable = true;
        controller.refresh();
        assertEquals(Link.waiting(), await(State::offline).link());
        assertFalse(proof.fresh());
        service.unreachable = false;
        controller.refresh();
        assertFalse(await(s -> !s.offline()).canApprove(LINKED));
        controller.reject(LINKED, RejectionReason.UNKNOWN);
        await(s -> s.operations().isEmpty());
        assertEquals(RejectionReason.UNKNOWN, service.reason);
        assertEquals(0, service.approvals);
    }

    /**
     * Simulates activation, operation and credential changes while recording the order of service
     * calls.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class Service implements Client {
        volatile DeviceStatus status;
        DeviceStatus afterSetup = DeviceStatus.PENDING;
        volatile List<Operation> offer = List.of(ORIGINAL);
        final List<String> calls = new CopyOnWriteArrayList<>();
        volatile boolean denyList;
        volatile boolean unreachable;
        volatile boolean unsaved;
        boolean closed;
        boolean discarded;
        volatile Failure statusFailure;
        int resets;
        int creates, confirms, approvals, removals, statusCalls, listCalls, checkedAtListCall;
        int attempts = -1;
        Runnable afterDenial = () -> {};
        Runnable afterChange = () -> {};
        Runnable onStatus = () -> {};
        String fingerprint = "";
        Failure changeFailure;
        String expectedPassword = PASS;
        String expectedReplacement = REPLACEMENT;
        String expectedOtp = "00123456";
        boolean denied;
        Operation linkedApproval;
        RejectionReason reason;

        /**
         * Records the status check and applies the configured failure or transition before
         * replying.
         */
        public DeviceStatus status() throws Failure {
            calls.add("status");
            statusCalls++;
            if (statusFailure != null) throw statusFailure;
            onStatus.run();
            return status;
        }

        /**
         * Records the poll and simulates denied access or network loss before returning the pending
         * items.
         */
        public List<Operation> list() throws Failure {
            calls.add("list");
            listCalls++;
            if (denyList || status == DeviceStatus.BLOCKED || status == DeviceStatus.REMOVED) {
                throw new OperationsAccessDenied();
            }
            if (unreachable) throw new Failure("error.network.unavailable", true);
            return offer;
        }

        /** Supplies the mutable fingerprint used to simulate replacement of an activation. */
        public String fingerprint() {
            return fingerprint;
        }

        /** Reports the simulated attempt count, initially unknown. */
        public int remainingAttempts() {
            return attempts;
        }

        /**
         * Checks the submitted code and password and switches to the configured post-registration
         * state.
         */
        public void activate(String code, char[] password) {
            assertEquals(CODE, code);
            assertArrayEquals(expectedPassword.toCharArray(), password);
            creates++;
            status = afterSetup;
        }

        /** Checks the confirmation password and marks the device active. */
        public void confirm(char[] password) {
            assertArrayEquals(expectedPassword.toCharArray(), password);
            confirms++;
            status = DeviceStatus.ACTIVE;
        }

        /**
         * Verifies the payment is still offered and records which list request preceded approval.
         */
        public void approve(Operation op, char[] password) throws Failure {
            assertTrue(offer.contains(op));
            approvals++;
            checkedAtListCall = listCalls;
            if (denied) throw new Failure("error.approval.failed");
            checkPassword(password);
            offer = List.of();
        }

        /**
         * Decrements known attempts on denial and runs the configured callback before reporting
         * failure.
         */
        private void checkPassword(char[] password) throws Failure {
            if (!Arrays.equals(expectedPassword.toCharArray(), password)) {
                if (attempts > 0) attempts--;
                afterDenial.run();
                throw new Failure("error.auth.passwordOrDevice", false, true);
            }
            if (attempts >= 0) attempts = 3;
        }

        /**
         * Checks the proof's target and digits before applying the ordinary approval assertions.
         */
        public void approveLinked(Operation op, char[] password, ProximityProof proof)
                throws Failure {
            assertEquals(op.id(), proof.operationId());
            assertEquals(expectedOtp, proof.otp());
            linkedApproval = op;
            approve(op, password);
        }

        /** Records the selected rejection reason and clears the simulated list. */
        public void reject(Operation op, RejectionReason reason) {
            this.reason = reason;
            offer = List.of();
        }

        /**
         * Checks the current and replacement credentials and runs the post-change callback on
         * success.
         */
        public void changePassword(char[] current, char[] replacement) throws Failure {
            calls.add("change");
            if (changeFailure != null) throw changeFailure;
            checkPassword(current);
            assertArrayEquals(expectedReplacement.toCharArray(), replacement);
            expectedPassword = expectedReplacement;
            afterChange.run();
        }

        /** Counts removal attempts and clears registration only after successful authentication. */
        public void remove(char[] password) throws Failure {
            removals++;
            if (denied) throw new Failure("error.removal.verify");
            checkPassword(password);
            status = DeviceStatus.UNACTIVATED;
        }

        /** Counts local resets independently of authenticated server removal. */
        public void reset() {
            resets++;
            status = DeviceStatus.UNACTIVATED;
        }

        /** A failed save must leave the session open. */
        public void close() throws Client.UnsavedChanges {
            if (unsaved) throw new Client.UnsavedChanges();
            closed = true;
        }

        /** Records that an explicit discard was requested. */
        public void closeWithoutSaving() {
            discarded = true;
            closed = true;
        }
    }
}
