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

package com.wultra.authenticator.powerauth;

import com.wultra.authenticator.core.Client;
import com.wultra.authenticator.core.DeviceStatus;
import com.wultra.authenticator.core.KeyProtection;
import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.ProximityProof;
import com.wultra.authenticator.core.RejectionReason;
import com.wultra.authenticator.network.Transport;
import com.wultra.authenticator.storage.Vault;

import java.io.IOException;
import java.util.List;

/**
 * Connects the controller to a PowerAuth 4 session and the operations client. Both share a
 * registration vault and temporary keys, so the controller serializes all access.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class PowerAuthClient implements Client {
    private final Vault vault;
    private final CmdSession session;
    private final OperationsClient operationsClient;

    /**
     * Opens the profile's vault and restores any saved registration. Closes the vault if session
     * initialization fails.
     */
    public PowerAuthClient(Config config) throws Exception {
        vault =
                Vault.open(
                        config.profileId(),
                        config.branding().displayName(),
                        config.distribution().storageNamespace());
        try {
            session = new CmdSession(config, vault);
            operationsClient =
                    new OperationsClient(
                            config.operationsUrl(),
                            config.enrollmentUrl(),
                            config.sdk(),
                            session::state,
                            session::save,
                            Transport::post,
                            session.temporaryKeys());
        } catch (Exception | LinkageError e) {
            vault.close();
            throw e;
        }
    }

    /** {@inheritDoc} */
    @Override
    public DeviceStatus status() throws Exception {
        return session.status();
    }

    /** {@inheritDoc} */
    @Override
    public String fingerprint() {
        return session.fingerprint();
    }

    /** Reports the level of protection in use by this profile's vault. */
    @Override
    public KeyProtection keyProtection() {
        return vault.protection();
    }

    /** {@inheritDoc} */
    @Override
    public int remainingAttempts() {
        return session.remainingAttempts();
    }

    /** {@inheritDoc} */
    @Override
    public void activate(String code, char[] password) throws Exception {
        session.activate(code, password);
    }

    /** {@inheritDoc} */
    @Override
    public void confirm(char[] password) throws Exception {
        session.confirm(password);
    }

    /** Allows the next poll to retry token provisioning after an uncertain result. */
    @Override
    public void manualRefresh() {
        operationsClient.manualRefresh();
    }

    /** Flushes outstanding registration changes before polling for pending operations. */
    @Override
    public List<Operation> list() throws Exception {
        session.flushPendingSave();
        return operationsClient.list();
    }

    /** {@inheritDoc} */
    @Override
    public void approve(Operation op, char[] password) throws Exception {
        operationsClient.approve(op, password);
    }

    /** Uses the latest status check's server time once to timestamp the browser proof. */
    @Override
    public void approveLinked(Operation op, char[] password, ProximityProof proof)
            throws Exception {
        operationsClient.approveLinked(op, password, proof, session.takeStatusTime());
    }

    /** {@inheritDoc} */
    @Override
    public void reject(Operation op, RejectionReason reason) throws Exception {
        operationsClient.reject(op, reason);
    }

    /** {@inheritDoc} */
    @Override
    public void changePassword(char[] current, char[] replacement) throws Exception {
        session.changePassword(current, replacement);
    }

    /** Clears token retry state after successful removal of the registration. */
    @Override
    public void remove(char[] password) throws Exception {
        session.remove(password);
        operationsClient.reset();
    }

    /** Discards the local registration and the corresponding token retry state. */
    @Override
    public void reset() throws Exception {
        session.reset();
        operationsClient.reset();
    }

    /** {@inheritDoc} */
    @Override
    public void closeWithoutSaving() throws IOException {
        session.closeWithoutSaving();
    }

    /** {@inheritDoc} */
    @Override
    public void close() throws IOException {
        session.close();
    }
}
