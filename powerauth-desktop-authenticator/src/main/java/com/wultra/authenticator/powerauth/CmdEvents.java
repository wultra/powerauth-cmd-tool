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

import com.nimbusds.jose.JWSObjectJSON;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.wultra.authenticator.core.Failure;
import com.wultra.authenticator.network.CmdHttpTrace;
import com.wultra.authenticator.network.ServerDiagnostics;
import com.wultra.core.rest.model.base.request.ObjectRequest;
import com.wultra.core.rest.model.base.response.ObjectResponse;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptorScope;
import com.wultra.security.powerauth.lib.cmd.consts.PowerAuthVersion;
import com.wultra.security.powerauth.lib.cmd.logging.StepLogger;
import com.wultra.security.powerauth.lib.cmd.steps.context.StepContext;
import com.wultra.security.powerauth.lib.cmd.steps.model.BaseStepModel;
import com.wultra.security.powerauth.lib.cmd.util.SecurityUtil;
import com.wultra.security.powerauth.rest.api.model.request.TemporaryKeyRequest;
import com.wultra.security.powerauth.rest.api.model.response.TemporaryKeyResponse;

import java.text.ParseException;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Callable;

/**
 * Only the keystore HTTP exchange is traced. Never log generic CMD events. CMD checks the
 * signatures. Also bind each temporary key to our exact request before permitting the caller to
 * send any encrypted payload with it.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class CmdEvents implements StepLogger {
    private final CmdHttpTrace trace;

    /**
     * Tracks how far the keystore call progressed so a single failure is reported only once.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private enum Stage {
        INITIAL,
        REQUEST_SENT,
        RESPONSE_RECEIVED,
        REPORTED
    }

    private Stage stage = Stage.INITIAL;
    private String challenge;
    private String applicationKey;
    private String activationId;
    private String subject;
    private long expires, issued, sentAt;
    private final TemporaryKeys keys;
    private TemporaryKeys.Scope scope;
    private TemporaryKeys.Entry reused;
    private boolean unavailable;

    /**
     * Estimate server time from a freshly authenticated v4 activation status response.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    record ServerTime(long issueMillis, long midpointNanos, long expiresMillis) {
        /**
         * Advances the authenticated server timestamp using monotonic elapsed time.
         *
         * @throws Failure if the sample is at least 30 seconds old, the clock moved backwards or
         *     the key expired
         */
        Instant now() throws Failure {
            long elapsed = System.nanoTime() - midpointNanos;
            Instant time = Instant.ofEpochMilli(issueMillis).plusNanos(elapsed);
            if (elapsed < 0
                    || elapsed >= 30_000_000_000L
                    || !time.isBefore(Instant.ofEpochMilli(expiresMillis))) {
                throw new Failure("error.link.staleClock");
            }
            return time;
        }
    }

    /** Observes one step without sharing temporary keys with other steps. */
    CmdEvents(String enrollment) {
        this(enrollment, new TemporaryKeys());
    }

    /** Observes a step using the session cache and the configured enrollment endpoint. */
    CmdEvents(String enrollment, TemporaryKeys keys) {
        this.keys = keys;
        trace = new CmdHttpTrace(enrollment);
    }

    /**
     * Restores a cached key only for the matching server, application, activation and algorithm.
     * With a restored context CMD skips the keystore call.
     *
     * @throws Failure if the requested scope cannot be bound to this PowerAuth 4 step
     */
    static void restore(StepContext<?, ?> context, String applicationKey, EncryptorScope requested)
            throws Failure {
        if (!(context.getStepLogger() instanceof CmdEvents events)) return;
        var model = (BaseStepModel) context.getModel();
        String id =
                requested == EncryptorScope.APPLICATION_SCOPE
                        ? null
                        : model.getResultStatus().getActivationId();
        if (model.getVersion() != PowerAuthVersion.V4_0
                || requested == EncryptorScope.ACTIVATION_SCOPE && (id == null || id.isBlank())) {
            throw new Failure("error.key.scope");
        }
        events.scope =
                new TemporaryKeys.Scope(
                        model.getBaseUriString(),
                        applicationKey,
                        id,
                        SecurityUtil.resolveSharedSecretAlgorithm(context, requested));
        events.reused = events.keys.lookup(events.scope);
        if (events.reused != null) context.setTemporaryKeyContext(events.reused.context());
    }

    /**
     * Associates the authenticated status timestamp with the midpoint of the request. Call only
     * after decryption and status MAC verification.
     *
     * @param timestamp server time in milliseconds since the epoch
     * @param started monotonic send time in nanoseconds
     * @param received monotonic receive time in nanoseconds
     * @return a sample bounded by the key lifetime, or {@code null} if timing is unreliable
     */
    ServerTime statusTime(Long timestamp, long started, long received) {
        long elapsed = received - started;
        if (timestamp == null
                || timestamp <= 0
                || timestamp >= expires
                || elapsed < 0
                || elapsed >= 30_000_000_000L) {
            return null;
        }
        return new ServerTime(timestamp, started + elapsed / 2, expires);
    }

    /**
     * CMD 2.2 performs the temporary key exchange during request preparation. Some failures escape
     * without a callback, e.g. a missing HTTP status on a connection error. Preserve the original
     * exception and avoid duplicating a preceding server error.
     */
    <T> T prepare(Callable<T> action) throws Exception {
        try (trace) {
            return action.call();
        } catch (Exception failure) {
            if (stage == Stage.REQUEST_SENT) {
                network(failure);
            } else if (stage == Stage.RESPONSE_RECEIVED) {
                invalid("Could not verify the temporary key or prepare the encrypted request.");
            }
            throw failure;
        }
    }

    /** Reports the first local rejection of the keystore exchange. */
    private void invalid(String reason) {
        if (stage == Stage.REPORTED) return;
        stage = Stage.REPORTED;
        ServerDiagnostics.invalid(CmdHttpTrace.ROUTE, reason);
    }

    /** Reports a transport failure once, even when CMD also propagates an exception. */
    private void network(Throwable failure) {
        if (stage == Stage.REPORTED) return;
        stage = Stage.REPORTED;
        trace.network(failure);
    }

    /**
     * Matches the temporary key response to the outgoing challenge, application and activation. The
     * response remains provisional until CMD verifies it.
     */
    @Override
    public void writeItem(String id, String name, String description, String status, Object data) {
        try {
            if (id.endsWith("-temporary-key-request-sent")
                    && data instanceof ObjectRequest<?> envelope
                    && envelope.getRequestObject() instanceof TemporaryKeyRequest request) {
                var sent = SignedJWT.parse(request.getJwt()).getJWTClaimsSet();
                challenge = sent.getStringClaim("challenge");
                applicationKey = sent.getStringClaim("applicationKey");
                activationId = sent.getStringClaim("activationId");
                subject = null;
                stage = Stage.REQUEST_SENT;
                issued = System.currentTimeMillis();
                trace.sending(envelope);
                sentAt = System.nanoTime();
            } else if (id.endsWith("-temporary-key-fetched")) {
                stage = Stage.RESPONSE_RECEIVED;
                if (!(data instanceof ObjectResponse<?> envelope)
                        || !(envelope.getResponseObject()
                                instanceof TemporaryKeyResponse response)) {
                    throw new IllegalStateException("Missing temporary key response.");
                }
                trace.fetched(envelope);
                var payload = JWSObjectJSON.parse(response.getJwt()).getPayload();
                var claims = JWTClaimsSet.parse(payload.toJSONObject());
                if (challenge == null
                        || !challenge.equals(claims.getStringClaim("challenge"))
                        || applicationKey == null
                        || !applicationKey.equals(claims.getStringClaim("applicationKey"))
                        || !Objects.equals(activationId, claims.getStringClaim("activationId"))) {
                    throw new IllegalStateException("Temporary key does not match the request.");
                }
                expires =
                        claims.getClaim("exp_ms") == null
                                ? claims.getExpirationTime().getTime()
                                : claims.getLongClaim("exp_ms");
                subject = claims.getSubject();
                if (claims.getClaim("iat_ms") != null) issued = claims.getLongClaim("iat_ms");
                else if (claims.getIssueTime() != null) issued = claims.getIssueTime().getTime();
            }
        } catch (ParseException | RuntimeException e) {
            subject = null;
            if (stage == Stage.RESPONSE_RECEIVED)
                invalid("Malformed or mismatched temporary key response.");
            throw new IllegalStateException("Invalid temporary key response.");
        }
    }

    /**
     * Checks the prepared key before the encrypted request can be sent. Reused keys must still
     * match the cached context. Newly fetched keys enter the cache only after this check.
     *
     * @throws Failure if the key is expired, missing or inconsistent with the verified context
     */
    void verify(StepContext<?, ?> context) throws Failure {
        if (unavailable) throw new Failure("error.network.enrollment", true);
        var temp = context == null ? null : context.getTemporaryKeyContext();
        boolean prepared =
                temp != null
                        && temp.getTemporarySharedSecret() != null
                        && context.getSecurityContext() != null;
        if (reused != null) {
            if (!prepared
                    || stage != Stage.INITIAL
                    || !reused.id().equals(temp.getTemporaryKeyId())
                    || reused.secret() != temp.getTemporarySharedSecret()
                    || !reused.valid(System.currentTimeMillis(), System.nanoTime(), 0)) {
                keys.clear();
                throw new Failure("error.key.cached");
            }
            expires = reused.expires();
            return;
        }
        // The fetched event precedes CMD's signature checks. Only the successfully prepared
        // context has a verified key ID. Never populate the cache directly from a JWT callback.
        if (!prepared
                || stage != Stage.RESPONSE_RECEIVED
                || subject == null
                || subject.isBlank()
                || !subject.equals(temp.getTemporaryKeyId())
                || scope != null
                        && (!scope.applicationKey().equals(applicationKey)
                                || !Objects.equals(scope.activationId(), activationId))) {
            if (stage == Stage.RESPONSE_RECEIVED) invalid("Temporary key verification failed.");
            throw new Failure("error.network.tls");
        }
        var entry =
                new TemporaryKeys.Entry(
                        scope, subject, temp.getTemporarySharedSecret(), expires, issued, sentAt);
        if (!entry.valid(System.currentTimeMillis(), System.nanoTime(), 0)) {
            invalid("Temporary key expired. Check the device clock.");
            throw new Failure("error.key.expired");
        }
        if (scope != null) keys.remember(entry);
    }

    /** Classifies unavailable services separately and passes the first HTTP error to the trace. */
    @Override
    public void writeServerCallError(
            String id, int statusCode, Object body, Map<String, ?> headers) {
        unavailable =
                statusCode < 100 || statusCode == 408 || statusCode == 429 || statusCode >= 500;
        if (stage == Stage.REPORTED) return;
        stage = Stage.REPORTED;
        trace.error(statusCode, headers, body);
    }

    /** Marks enrollment unavailable when CMD reports a connection failure. */
    @Override
    public void writeServerCallConnectionError(String id, Exception exception) {
        unavailable = true;
        network(exception);
    }

    /** Requires no CLI logging session. */
    @Override
    public void start() {}

    /** Leaves the trace lifetime to {@link #prepare}, which also handles exceptional exits. */
    @Override
    public void close() {}

    /** Ignores generic CMD request dumps because the dedicated trace handles keystore traffic. */
    @Override
    public void writeServerCall(
            String id,
            String uri,
            String method,
            Object request,
            byte[] bytes,
            Map<String, ?> headers) {}

    /** Ignores generic success callbacks to avoid duplicating a captured exchange. */
    @Override
    public void writeServerCallOK(String id, Object response, Map<String, ?> headers) {}

    /** Maps known CMD failure identifiers to fixed descriptions without copying exception text. */
    @Override
    public void writeError(String id, String message) {
        if (id.endsWith("-error-signature-invalid"))
            invalid("Invalid temporary key response signature.");
        else if (id.endsWith("-error-rest-client"))
            invalid("Could not initialize the keystore HTTP client.");
    }

    /** Discards exceptions that may contain request data. */
    @Override
    public void writeError(String id, Exception ex) {}

    /** Discards unfiltered step names and diagnostic messages. */
    @Override
    public void writeError(String id, String name, String message) {}

    /** Ignores the combined message and exception callback to avoid leaking sensitive data. */
    @Override
    public void writeError(String id, String name, String message, Exception ex) {}

    /** Leaves successful completion to the caller that verifies the prepared step. */
    @Override
    public void writeDoneOK(String id) {}

    /** Leaves failure reporting to the specific keystore callback or preparation error. */
    @Override
    public void writeDoneFailed(String id) {}
}
