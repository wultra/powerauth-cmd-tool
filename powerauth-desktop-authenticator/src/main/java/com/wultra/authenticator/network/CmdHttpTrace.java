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

package com.wultra.authenticator.network;

import com.wultra.core.rest.model.base.request.ObjectRequest;
import com.wultra.core.rest.model.base.response.ObjectResponse;
import com.wultra.security.powerauth.lib.cmd.util.HttpUtil;
import com.wultra.security.powerauth.rest.api.model.request.TemporaryKeyRequest;

import java.util.HashMap;
import java.util.Map;

/**
 * Joins the CMD callbacks on the worker with HTTP events on the Spring client thread. When only CMD
 * objects are available, identify their reserialization explicitly.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class CmdHttpTrace implements CmdHttpObserver.Listener, AutoCloseable {
    public static final String ROUTE = "/pa/v4/keystore/create";
    private static final Map<String, String> CMD_HEADERS =
            Map.of("Accept", "application/json", "Content-Type", "application/json");
    private final String url;
    private final HttpTrace trace;
    private ObjectRequest<?> pending;
    private CmdHttpObserver scope;
    private Map<String, String> headers;
    private boolean sent;
    private boolean received;

    /** Binds this exchange to the keystore route under the enrollment base URL. */
    public CmdHttpTrace(String base) {
        url = base + ROUTE;
        trace = new HttpTrace(url);
    }

    /** Releases the client hook if CMD had to fetch a temporary key. */
    @Override
    public void close() {
        if (scope != null) scope.close();
    }

    /**
     * Captures the current application headers and installs the observer immediately before a
     * keystore POST. Only an unmasked session retains the envelope for fallback rendering.
     */
    public synchronized void sending(ObjectRequest<?> envelope) {
        headers = ClientHeaders.snapshot();
        scope = CmdHttpObserver.open(url, headers, trace.unmasked() ? this : null);
        if (trace.unmasked() && envelope.getRequestObject() instanceof TemporaryKeyRequest) {
            pending = envelope;
        } else {
            request(Map.of(), null);
        }
    }

    /** Records the observed request once and releases any pending fallback envelope. */
    @Override
    public synchronized void request(Map<String, ?> headers, byte[] bytes) {
        if (sent) return;
        sent = true;
        pending = null;
        trace.request(headers, bytes);
    }

    /**
     * Reconstructs a pending request from the CMD envelope if the HTTP observer supplied no bytes.
     */
    private void flushRequest() {
        if (sent || pending == null) return;
        sent = true;
        var reconstructed = new HashMap<>(CMD_HEADERS);
        reconstructed.putAll(headers);
        trace.request(reconstructed, serialize(pending), "\n[Reconstructed from CMD request]");
        pending = null;
    }

    /** Records the HTTP response once, ensuring its request appears first. */
    @Override
    public synchronized void response(int status, Map<String, ?> headers, byte[] bytes) {
        if (received) return;
        flushRequest();
        received = true;
        trace.response(status, headers, bytes, status < 200 || status >= 300);
    }

    /** Reconstructs a successful CMD response if the original HTTP response was unavailable. */
    public synchronized void fetched(ObjectResponse<?> response) {
        if (received) return;
        flushRequest();
        received = true;
        trace.response(
                0,
                Map.of(),
                serialize(response),
                false,
                "\n[Reconstructed from CMD response. HTTP headers unavailable.]");
    }

    /** Records the CMD error callback unless the HTTP observer already reported the response. */
    public synchronized void error(int status, Map<String, ?> headers, Object body) {
        if (received) return;
        flushRequest();
        received = true;
        trace.response(status, headers, body, true, "\n[HTTP error reported by CMD]");
    }

    /** Distinguishes connection failure from a failure processing an observed response. */
    public synchronized void network(Throwable failure) {
        flushRequest();
        if (received) ServerDiagnostics.invalid(ROUTE, "CMD could not process the HTTP response.");
        else ServerDiagnostics.network(ROUTE, failure);
    }

    /** Serializes a fallback envelope only while the original unmasked capture is still active. */
    private byte[] serialize(Object envelope) {
        if (!trace.unmasked()) return null;
        try {
            return HttpUtil.toRequestBytes(envelope);
        } catch (RuntimeException unavailable) {
            return null;
        }
    }
}
