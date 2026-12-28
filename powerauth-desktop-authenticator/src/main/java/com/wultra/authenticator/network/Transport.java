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

import com.wultra.authenticator.core.Failure;
import com.wultra.security.powerauth.lib.cmd.steps.context.RequestContext;
import com.wultra.security.powerauth.lib.cmd.util.HttpUtil;

import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Post the exact bytes used by CMD's header providers. Trace only at the HTTP boundary.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class Transport {
    private static final HttpClient CLIENT =
            HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(8))
                    .version(HttpClient.Version.HTTP_1_1)
                    .followRedirects(HttpClient.Redirect.NEVER)
                    .build();
    private static final JsonMapper JSON =
            JsonMapper.builder()
                    .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                    .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .build();
    static final int MAX_BODY_BYTES = 2 * 1024 * 1024;

    /** Shares one HTTP client across desktop requests. */
    private Transport() {}

    /**
     * Only the API adapter needs the HTTP status, for example to renew a rejected token.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    public static final class HttpFailure extends Failure {
        /**
         * Distinguishes actionable service errors from generic HTTP failures.
         *
         * @author Petr Dvorak, petr@wultra.com
         */
        public enum Reason {
            OTHER,
            AUTHENTICATION,
            TEMPORARY_KEY,
            INVALID_ACTIVATION
        }

        public final int httpStatus;
        public final Reason reason;

        /** Preserves the HTTP status when the server does not identify a specific failure. */
        private HttpFailure(String messageKey, boolean offline, int httpStatus) {
            this(messageKey, offline, httpStatus, Reason.OTHER);
        }

        /** Maps confirmed authentication failures to the credential retry path. */
        private HttpFailure(String messageKey, boolean offline, int httpStatus, Reason reason) {
            super(messageKey, offline, reason == Reason.AUTHENTICATION);
            this.httpStatus = httpStatus;
            this.reason = reason;
        }
    }

    /**
     * Holds the original response bytes and headers until the caller validates them.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    public record Reply(int status, byte[] body, Map<String, ?> headers) {
        /** Wraps an HTTP 200 response when only its body is available. */
        public Reply(byte[] body) {
            this(200, body, Map.of());
        }

        /** Exposes only the HTTP status in incidental log output. */
        @Override
        public String toString() {
            return "Reply[HTTP " + status + "]";
        }
    }

    /**
     * Validates and decodes the body of a successful HTTP response.
     *
     * @author Petr Dvorak, petr@wultra.com
     * @param <T> application result produced by the decoder
     */
    @FunctionalInterface
    public interface Decoder<T> {
        /** Decodes the original bytes or throws if the response fails validation. */
        T decode(byte[] body) throws Exception;
    }

    /**
     * Sends prepared requests through either the shared HTTP client or an injected transport.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    @FunctionalInterface
    public interface Post {
        /** Sends the prepared request once and returns the raw reply before protocol validation. */
        Reply send(RequestContext context, HttpRequest prepared) throws Failure;

        /** Sends a request and decodes its response without collecting any plaintext layers. */
        default <T> T read(RequestContext request, Decoder<T> decoder) throws Exception {
            return read(request, null, decoder);
        }

        /**
         * Sends a serialized POST once and keeps the optional plaintext views next to their HTTP
         * entries. Decoder failures are traced as rejected responses.
         *
         * @param request prepared CMD context, including protocol headers
         * @param bodies plaintext observations for this exchange, or {@code null}
         * @param decoder validates the body after the HTTP status check
         * @return the validated result
         */
        default <T> T read(RequestContext request, HttpTrace.Bodies bodies, Decoder<T> decoder)
                throws Exception {
            var trace =
                    bodies == null
                            ? new HttpTrace(request.getUri())
                            : bodies.exchange(request.getUri());
            if (bodies != null) bodies.emit(trace);
            Reply reply = send(request, prepare(request, trace));
            boolean accepted = false;
            try {
                if (reply.status() != 200)
                    throw responseError(reply.status(), reply.body(), request.getUri());
                T decoded = decoder.decode(reply.body());
                accepted = true;
                return decoded;
            } finally {
                trace.response(reply.status(), reply.headers(), reply.body(), !accepted);
                if (bodies != null) bodies.emit(trace);
            }
        }

        /**
         * Requires both HTTP 200 and a successful service envelope when no result data is needed.
         */
        default void requireSuccess(RequestContext request) throws Exception {
            read(
                    request,
                    bytes -> {
                        success(bytes);
                        return null;
                    });
        }
    }

    /** The ordinary client and the CMD keystore hook accept the same service addresses. */
    static boolean isServiceUri(URI uri) {
        return "https".equals(uri.getScheme())
                && uri.getHost() != null
                && uri.getRawUserInfo() == null
                && uri.getRawQuery() == null
                && uri.getRawFragment() == null;
    }

    /**
     * Validates the HTTPS endpoint, serializes the CMD payload once and sends the same bytes to the
     * trace and the HTTP request builder.
     */
    static HttpRequest prepare(RequestContext request, HttpTrace trace) throws Failure {
        try {
            URI uri = URI.create(request.getUri());
            if (!isServiceUri(uri) || !"POST".equals(request.getHttpMethod().name())) {
                throw new Failure("error.network.address");
            }
            byte[] body = HttpUtil.toRequestBytes(request.getRequestObject());
            var builder =
                    HttpRequest.newBuilder(uri)
                            .timeout(Duration.ofSeconds(20))
                            .header("Accept", "application/json")
                            .header("Content-Type", "application/json")
                            .header("Cache-Control", "no-store")
                            .POST(
                                    body == null
                                            ? HttpRequest.BodyPublishers.noBody()
                                            : HttpRequest.BodyPublishers.ofByteArray(body));
            request.getHttpHeaders().forEach(builder::header);
            ClientHeaders.snapshot().forEach(builder::setHeader);
            HttpRequest prepared = builder.build();
            trace.request(prepared.headers().map(), body == null ? new byte[0] : body);
            return prepared;
        } catch (Failure e) {
            ServerDiagnostics.invalid(
                    request.getUri(), "Invalid service address. No request sent.");
            throw e;
        } catch (RuntimeException e) {
            ServerDiagnostics.invalid(request.getUri(), "Could not prepare the request.");
            throw new Failure("error.network.prepare");
        }
    }

    /**
     * Sends the prepared POST without redirects. A timeout or interruption cancels the outstanding
     * exchange, and a response exceeding 2 MiB aborts the body subscription.
     *
     * @param request CMD context used to identify the endpoint in failures
     * @param prepared request with its final headers and serialized body
     * @return the bounded HTTP reply, including error statuses
     * @throws Failure if no complete reply is available
     */
    public static Reply post(RequestContext request, HttpRequest prepared) throws Failure {
        try {
            var pending = CLIENT.sendAsync(prepared, info -> new LimitedBody(info.statusCode()));
            HttpResponse<byte[]> response;
            try {
                response = pending.get(22, TimeUnit.SECONDS);
            } catch (InterruptedException | TimeoutException e) {
                pending.cancel(true);
                throw e;
            }
            return new Reply(response.statusCode(), response.body(), response.headers().map());
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            ServerDiagnostics.network(request.getUri(), interrupted);
            throw new Failure("error.network.interrupted", true);
        } catch (ExecutionException | TimeoutException e) {
            if (e.getCause() instanceof TooLarge large) {
                ServerDiagnostics.invalid(
                        request.getUri(), "HTTP " + large.status + " — response exceeded 2 MiB.");
            } else {
                ServerDiagnostics.network(request.getUri(), e);
            }
            throw new Failure("error.network.verify", true);
        } catch (RuntimeException e) {
            ServerDiagnostics.network(request.getUri(), e);
            throw new Failure("error.network.send");
        }
    }

    /**
     * Requires a JSON object whose status is {@code OK}.
     *
     * @throws Failure if the body is malformed or reports a service error
     */
    public static void success(byte[] body) throws Failure {
        try {
            var root = JSON.readTree(body);
            if (root != null && root.isObject() && "OK".equals(root.path("status").asString("")))
                return;
        } catch (RuntimeException e) {
            throw new Failure("error.network.response", true);
        }
        throw responseError(200, body);
    }

    /** Classifies an error when the decoder knows only the HTTP status and body. */
    static Failure responseError(int http, byte[] body) {
        return responseError(http, body, "");
    }

    /**
     * Maps status and service error codes to local message keys. Only recognized error envelopes
     * trigger credential, temporary-key or activation recovery.
     */
    private static Failure responseError(int http, byte[] body, String uri) {
        String code = "";
        boolean errorEnvelope = false;
        boolean keyRejected = false;
        try {
            var root = JSON.readTree(body);
            errorEnvelope = "ERROR".equals(root.path("status").stringValue(""));
            var detail = root.path("responseObject");
            code = detail.path("code").stringValue("");
            String message = detail.path("message").stringValue("");
            keyRejected =
                    errorEnvelope
                            && ("ERR_TEMPORARY_KEY".equals(code)
                                    || "ERR_ENCRYPTION".equals(code)
                                    || "POWER_AUTH_TEMPORARY_KEY_FAILURE".equals(message)
                                    || "POWER_AUTH_ENCRYPTION_FAILED".equals(message));
        } catch (RuntimeException ignored) {
            // Keep server text out of user-facing errors. The trace uses a separate output channel.
        }
        if (keyRejected)
            return new HttpFailure(
                    "error.network.encrypted", true, http, HttpFailure.Reason.TEMPORARY_KEY);
        if (http == 429) return new HttpFailure("error.network.rateLimit", true, http);
        if (http >= 500) return new HttpFailure("error.network.unavailable", true, http);
        return switch (code) {
            case "OPERATION_ALREADY_CANCELED",
                    "OPERATION_ALREADY_APPROVED",
                    "OPERATION_NOT_FOUND",
                    "INVALID_OPERATION",
                    "OPERATION_EXPIRED" ->
                    new HttpFailure("error.operation.gone", false, http);
            case "ERR_AUTHENTICATION", "AUTHENTICATION_ERROR", "POWERAUTH_AUTH_FAIL" -> {
                boolean denied =
                        errorEnvelope && (http == 200 || http == 400 || http == 401 || http == 403);
                yield new HttpFailure(
                        "error.auth.passwordOrDevice",
                        false,
                        http,
                        denied ? HttpFailure.Reason.AUTHENTICATION : HttpFailure.Reason.OTHER);
            }
            case "INVALID_ACTIVATION" ->
                    new HttpFailure(
                            "error.activation.status",
                            false,
                            http,
                            errorEnvelope && http == 400
                                    ? HttpFailure.Reason.INVALID_ACTIVATION
                                    : HttpFailure.Reason.OTHER);
            case "ERR_ACTIVATION", "ACTIVATION_ERROR" ->
                    new HttpFailure(
                            uri.endsWith("/pa/v4/activation/create")
                                    ? "error.activation.create"
                                    : "error.activation.status",
                            false,
                            http);
            default ->
                    new HttpFailure(
                            switch (http) {
                                case 401, 403 -> "error.auth.device";
                                case 404 -> "error.network.service";
                                default -> "error.network.unconfirmed";
                            },
                            false,
                            http);
        };
    }

    /**
     * Carries the HTTP status across an asynchronous body-size rejection.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class TooLarge extends IOException {
        final int status;

        /** Retains the response status without retaining any body data. */
        TooLarge(int status) {
            this.status = status;
        }
    }

    /**
     * Enforces the response size limit before forwarding each batch to the byte-array collector.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class LimitedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final HttpResponse.BodySubscriber<byte[]> delegate =
                HttpResponse.BodySubscribers.ofByteArray();
        private Flow.Subscription subscription;
        private int remaining = MAX_BODY_BYTES;
        private final int status;

        /** Starts a new body budget for a response with the given HTTP status. */
        LimitedBody(int status) {
            this.status = status;
        }

        /** Returns the collector's completion stage, including any body-limit failure. */
        @Override
        public CompletionStage<byte[]> getBody() {
            return delegate.getBody();
        }

        /** Retains the subscription so an oversized body can be cancelled immediately. */
        @Override
        public void onSubscribe(Flow.Subscription sub) {
            subscription = sub;
            delegate.onSubscribe(sub);
        }

        /** Charges the entire batch against the byte limit before forwarding its buffers. */
        @Override
        public void onNext(List<ByteBuffer> buffers) {
            for (var b : buffers) {
                if (b.remaining() > remaining) {
                    subscription.cancel();
                    delegate.onError(new TooLarge(status));
                    return;
                }
                remaining -= b.remaining();
            }
            delegate.onNext(buffers);
        }

        /** Propagates a stream failure to the collector. */
        @Override
        public void onError(Throwable error) {
            delegate.onError(error);
        }

        /** Completes the collector once the response stream ends. */
        @Override
        public void onComplete() {
            delegate.onComplete();
        }
    }
}
