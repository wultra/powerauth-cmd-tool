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

import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.RejectionReason;
import com.wultra.authenticator.core.Review;
import com.wultra.authenticator.core.Ui.Actions;
import com.wultra.authenticator.core.Ui.Link;
import com.wultra.authenticator.core.Ui.Page;
import com.wultra.authenticator.core.Ui.State;

import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;

/**
 * Bind the dialog to the reviewed snapshot. A subsequent link must never redirect a PIN.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class DecisionPrompt {
    /**
     * Identifies the action authorized by this particular dialog.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    enum Decision {
        APPROVE,
        REJECT,
        REMOVE,
        CHANGE_PASSWORD
    }

    private final Decision decision;
    private final Operation operation;
    private final Link link;
    private final boolean linkedApproval;
    private final Review.Completion completion;
    private boolean finished;

    /** Captures the operation and link for an action with no completed warning sequence. */
    DecisionPrompt(Decision decision, Operation operation, State state) {
        this(decision, operation, state, null);
    }

    /** Binds the decision to the current browser link and any completed pre-approval steps. */
    DecisionPrompt(
            Decision decision, Operation operation, State state, Review.Completion completion) {
        this.completion = completion;
        this.decision = decision;
        this.operation = operation;
        link = state.link();
        linkedApproval = decision == Decision.APPROVE && state.linked(operation);
    }

    /** A matching prompt can submit only when the worker is idle. */
    boolean current(State state) {
        return !state.busy() && matches(state);
    }

    /**
     * A duplicate browser delivery temporarily occupies the worker while leaving the operation
     * and link unchanged. Keep the dialog bound until its original decision becomes stale.
     */
    boolean matches(State state) {
        if (finished || state.page() != Page.ACTIVE || state.offline()) return false;
        if (!Objects.equals(link, state.link())) return false;
        if (operation != null
                && (!state.operations().contains(operation)
                        || operation.expiredAt(Instant.now()))) {
            return false;
        }
        return switch (decision) {
            case REMOVE, CHANGE_PASSWORD -> state.remainingAttempts() != 0;
            case REJECT -> true;
            case APPROVE ->
                    state.canApprove(operation) && (!operation.needsReview() || completion != null);
        };
    }

    /**
     * Hands all three password arrays to the change handler once, or wipes them if the prompt is
     * stale.
     *
     * @return whether the request was submitted
     */
    boolean submitChange(
            State state,
            Actions actions,
            char[] currentPassword,
            char[] replacement,
            char[] repeat) {
        if (decision != Decision.CHANGE_PASSWORD || !current(state)) {
            Arrays.fill(currentPassword, '\0');
            Arrays.fill(replacement, '\0');
            Arrays.fill(repeat, '\0');
            return false;
        }
        finished = true;
        actions.changePassword(currentPassword, replacement, repeat);
        return true;
    }

    /**
     * Submits the bound decision once. A rejection takes a reason and needs no password.
     *
     * @return whether the request was submitted, independently of its eventual result
     */
    boolean submit(State state, Actions actions, char[] password, RejectionReason reason) {
        if (decision == Decision.CHANGE_PASSWORD || !current(state)) {
            if (password != null) Arrays.fill(password, '\0');
            return false;
        }
        finished = true;
        switch (decision) {
            case APPROVE ->
                    actions.approve(
                            operation, password, linkedApproval ? link.reference() : 0, completion);
            case REJECT -> actions.reject(operation, reason);
            case REMOVE -> actions.remove(password);
        }
        return true;
    }

    /** Cancels an unused prompt and discards only the browser link captured for its approval. */
    void dismiss(Actions actions) {
        if (finished) return;
        finished = true;
        if (linkedApproval) actions.discardLink(link.reference());
    }
}
