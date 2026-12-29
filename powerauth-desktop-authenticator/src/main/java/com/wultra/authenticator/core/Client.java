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

import java.io.IOException;
import java.util.List;

/**
 * Only the controller's single worker accesses the client.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public interface Client extends AutoCloseable {
    /** Checks the server's activation state when a local registration exists. */
    DeviceStatus status() throws Exception;

    /** Returns the fingerprint for comparing this activation with the one shown by the issuer. */
    String fingerprint();

    /** Returns the last known number of authentication attempts left, or {@code -1} if unknown. */
    int remainingAttempts();

    /**
     * Reports how the local activation key is protected, defaulting to {@link KeyProtection#NONE}.
     */
    default KeyProtection keyProtection() {
        return KeyProtection.NONE;
    }

    /**
     * Starts registration with a validated activation code and protects the local credentials with
     * the password.
     */
    void activate(String code, char[] password) throws Exception;

    /** Uses a fresh password entry to confirm a committed activation. */
    void confirm(char[] password) throws Exception;

    /** A human has requested a refresh after an uncertain token provisioning outcome. */
    default void manualRefresh() {}

    /**
     * An access denial during token creation or listing can indicate a blocked device.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    final class OperationsAccessDenied extends Failure {
        /** Signals that polling failed and the activation status needs checking. */
        public OperationsAccessDenied() {
            super("error.auth.device");
        }
    }

    /** Returns the current pending operations for the active registration. */
    List<Operation> list() throws Exception;

    /** Approves the reviewed operation with the user's knowledge factor. */
    void approve(Operation operation, char[] password) throws Exception;

    /**
     * Includes the browser proof in a password approval. Clients without link support must refuse
     * the request.
     */
    default void approveLinked(Operation operation, char[] password, ProximityProof proof)
            throws Exception {
        throw new Failure("link.unavailable");
    }

    /** Sends the selected rejection reason without requesting a password. */
    void reject(Operation operation, RejectionReason reason) throws Exception;

    /**
     * Authenticates with the current password and protects the credentials with its replacement.
     */
    void changePassword(char[] current, char[] replacement) throws Exception;

    /** Requests removal of the active registration and clears local state on success. */
    void remove(char[] password) throws Exception;

    /** Discards the local registration without requesting server-side removal. */
    void reset() throws Exception;

    /**
     * Signals that the vault could not be updated and the client is still open for recovery.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    final class UnsavedChanges extends Failure {
        /** Keeps the underlying storage details out of the UI. */
        public UnsavedChanges() {
            super("error.storage.save", true);
        }
    }

    /**
     * Exits after an explicit decision to discard pending changes. Clients without pending
     * writes can use their normal shutdown path.
     */
    default void closeWithoutSaving() throws IOException {
        close();
    }

    /**
     * Saves pending changes before releasing the registration.
     *
     * @throws UnsavedChanges if the caller must keep the session open or confirm discard
     * @throws IOException if releasing the underlying resources failed
     */
    @Override
    void close() throws IOException;
}
