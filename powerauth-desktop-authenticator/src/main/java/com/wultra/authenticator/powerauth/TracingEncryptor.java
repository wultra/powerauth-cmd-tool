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

import com.wultra.authenticator.network.HttpTrace;
import com.wultra.security.powerauth.crypto.lib.encryptor.ClientEncryptor;
import com.wultra.security.powerauth.crypto.lib.encryptor.exception.EncryptorException;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptedRequest;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptedResponse;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptorId;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptorParameters;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptorSecrets;

/**
 * Observe only the byte arrays crossing this request's CMD encryptor, never its keys or context.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class TracingEncryptor implements ClientEncryptor<EncryptedRequest, EncryptedResponse> {
    private final ClientEncryptor<EncryptedRequest, EncryptedResponse> delegate;
    private final HttpTrace.Bodies bodies;
    private final String label;

    /** Returns the original encryptor unless body tracing is enabled for this exchange. */
    static ClientEncryptor<EncryptedRequest, EncryptedResponse> observe(
            ClientEncryptor<EncryptedRequest, EncryptedResponse> delegate,
            HttpTrace.Bodies bodies,
            String label) {
        return bodies.enabled() ? new TracingEncryptor(delegate, bodies, label) : delegate;
    }

    /** Associates one encryption layer with the trace for this request. */
    private TracingEncryptor(
            ClientEncryptor<EncryptedRequest, EncryptedResponse> delegate,
            HttpTrace.Bodies bodies,
            String label) {
        this.delegate = delegate;
        this.bodies = bodies;
        this.label = label;
    }

    /** Records the exact plaintext passed to the underlying CMD encryptor. */
    @Override
    public EncryptedRequest encryptRequest(byte[] data) throws EncryptorException {
        bodies.beforeEncryption(label, data);
        return delegate.encryptRequest(data);
    }

    /** Records plaintext only after the underlying encryptor successfully decrypts the response. */
    @Override
    public byte[] decryptResponse(EncryptedResponse response) throws EncryptorException {
        byte[] data = delegate.decryptResponse(response);
        bodies.afterDecryption(label, data);
        return data;
    }

    /** {@inheritDoc} */
    @Override
    public EncryptorId getEncryptorId() {
        return delegate.getEncryptorId();
    }

    /** {@inheritDoc} */
    @Override
    public EncryptorParameters getEncryptorParameters() {
        return delegate.getEncryptorParameters();
    }

    /** {@inheritDoc} */
    @Override
    public boolean canEncryptRequest() {
        return delegate.canEncryptRequest();
    }

    /** {@inheritDoc} */
    @Override
    public boolean canDecryptResponse() {
        return delegate.canDecryptResponse();
    }

    /** Passes secrets directly to the encryptor without copying them into the trace. */
    @Override
    public void configureSecrets(EncryptorSecrets secrets) throws EncryptorException {
        delegate.configureSecrets(secrets);
    }
}
