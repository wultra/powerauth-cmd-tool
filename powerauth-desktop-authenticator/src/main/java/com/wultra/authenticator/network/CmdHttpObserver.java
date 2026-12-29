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

import com.wultra.authenticator.diagnostics.Diagnostics;
import com.wultra.core.rest.client.base.DefaultRestClient;
import com.wultra.security.powerauth.lib.cmd.util.RestClientFactory;

import org.reactivestreams.Publisher;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.client.reactive.ClientHttpRequestDecorator;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;

import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Field;
import java.net.URI;
import java.nio.ByteBuffer;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * CMD builds its own temporary-key request without a public header customization API. Scope
 * the extra headers to that one POST on the serial worker. Only explicit unmasked tracing wraps the
 * body publishers. The original client still controls TLS, encoding and delivery.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class CmdHttpObserver implements AutoCloseable {
    /**
     * Receives complete copies of the keystore exchange while unmasked capture is active.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    interface Listener {
        /** Receives the request headers and serialized request body. */
        void request(Map<String, ?> headers, byte[] bytes);

        /** Receives the HTTP status, response headers and completed response body. */
        void response(int status, Map<String, ?> headers, byte[] bytes);
    }

    private static CmdHttpObserver active;
    private final AtomicBoolean claimed = new AtomicBoolean();
    private volatile Listener listener;
    private DefaultRestClient client;
    private Field field;
    private WebClient original;
    private WebClient observing;

    /** Starts with an inert scope that is safe to close even when installation fails. */
    private CmdHttpObserver() {}

    /**
     * Temporarily intercepts the first matching keystore POST. A concurrent observer, an invalid
     * endpoint or an incompatible CMD client leaves the shared client untouched.
     *
     * @param url exact keystore endpoint
     * @param headers application headers to add to that POST
     * @param listener optional recipient of unmasked body copies
     * @return a scope to close when CMD finishes preparing the request, including on failure
     */
    static synchronized CmdHttpObserver open(
            String url, Map<String, String> headers, Listener listener) {
        var scope = new CmdHttpObserver();
        if (active != null) return scope;
        try {
            URI uri = URI.create(url);
            if (!Transport.isServiceUri(uri) || !uri.getRawPath().endsWith(CmdHttpTrace.ROUTE))
                return scope;
            if (!(RestClientFactory.getRestClient() instanceof DefaultRestClient client))
                return scope;
            // TODO(review): On CMD upgrades, check for a public header hook and verify client
            // restoration
            // with CmdHttpObserverTest if the private webClient field is still needed.
            Field field = DefaultRestClient.class.getDeclaredField("webClient");
            if (!field.trySetAccessible() || !(field.get(client) instanceof WebClient original))
                return scope;
            WebClient observing =
                    original.mutate()
                            .filter(
                                    (request, next) -> {
                                        if (!HttpMethod.POST.equals(request.method())
                                                || !url.equals(request.url().toString())
                                                || !scope.claimed.compareAndSet(false, true)) {
                                            return next.exchange(request);
                                        }
                                        var prepared =
                                                ClientRequest.from(request)
                                                        .headers(h -> headers.forEach(h::set))
                                                        .build();
                                        if (scope.listener == null) return next.exchange(prepared);
                                        return next.exchange(scope.observeRequest(prepared))
                                                .map(scope::observeResponse);
                                    })
                            .build();
            scope.original = original;
            scope.observing = observing;
            scope.client = client;
            scope.field = field;
            scope.listener = Diagnostics.unmasked() ? listener : null;
            field.set(client, observing);
            active = scope;
        } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
            scope.listener = null; // CMD events remain available if the library changes.
        }
        return scope;
    }

    /**
     * Copies outbound buffers as CMD writes them, preserving the original publisher and its
     * framing.
     */
    private ClientRequest observeRequest(ClientRequest request) {
        try {
            return ClientRequest.from(request)
                    .body(
                            (output, context) -> {
                                var tap =
                                        new Tap(
                                                bytes -> {
                                                    Listener l = listener;
                                                    if (l != null)
                                                        l.request(
                                                                snapshot(output.getHeaders()),
                                                                bytes);
                                                });
                                var decorated =
                                        new ClientHttpRequestDecorator(output) {
                                            /**
                                             * Preserves a single-buffer body as a Mono so Netty can
                                             * retain its content length.
                                             */
                                            @Override
                                            public Mono<Void> writeWith(
                                                    Publisher<? extends DataBuffer> body) {
                                                // Keep a single-buffer publisher a Mono so Netty
                                                // retains its framing.
                                                if (body instanceof Mono<?>) {
                                                    return super.writeWith(
                                                            Mono.from(body)
                                                                    .doOnNext(tap::copy)
                                                                    .doOnSuccess(
                                                                            b -> tap.finish()));
                                                }
                                                return super.writeWith(
                                                        Flux.from(body)
                                                                .doOnNext(tap::copy)
                                                                .doOnComplete(tap::finish));
                                            }

                                            /**
                                             * Observes each group without changing the original
                                             * flush boundaries.
                                             */
                                            @Override
                                            public Mono<Void> writeAndFlushWith(
                                                    Publisher<
                                                                    ? extends
                                                                            Publisher<
                                                                                    ? extends
                                                                                            DataBuffer>>
                                                            groups) {
                                                return super.writeAndFlushWith(
                                                                Flux.from(groups)
                                                                        .map(
                                                                                group ->
                                                                                        Flux.from(
                                                                                                        group)
                                                                                                .doOnNext(
                                                                                                        tap
                                                                                                                ::copy)))
                                                        .doOnSuccess(v -> tap.finish());
                                            }
                                        };
                                return request.body().insert(decorated, context);
                            })
                    .build();
        } catch (RuntimeException | LinkageError unavailable) {
            return request;
        }
    }

    /** Observes the response as the downstream client consumes its buffers. */
    private ClientResponse observeResponse(ClientResponse response) {
        try {
            var tap =
                    new Tap(
                            bytes -> {
                                Listener l = listener;
                                if (l != null)
                                    l.response(
                                            response.statusCode().value(),
                                            snapshot(response.headers().asHttpHeaders()),
                                            bytes);
                            });
            return response.mutate()
                    .body(body -> body.doOnNext(tap::copy).doOnComplete(tap::finish))
                    .build();
        } catch (RuntimeException | LinkageError unavailable) {
            return response;
        }
    }

    /** Copies all header values before the HTTP client can reuse or mutate them. */
    private static Map<String, ?> snapshot(HttpHeaders headers) {
        var result = new LinkedHashMap<String, List<String>>();
        headers.forEach((name, values) -> result.put(name, List.copyOf(values)));
        return result;
    }

    /**
     * Observe the existing stream once. Do not retain, advance or release its buffers.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class Tap {
        private ByteArrayOutputStream data = new ByteArrayOutputStream();
        private final Consumer<byte[]> publish;

        /** Sends the completed body to the supplied callback at most once. */
        Tap(Consumer<byte[]> publish) {
            this.publish = publish;
        }

        /**
         * Copies readable bytes without advancing the source buffer. A failed or oversized copy
         * discards the entire observation.
         */
        void copy(DataBuffer buffer) {
            if (data == null) return;
            try {
                int count = buffer.readableByteCount();
                if (count > Transport.MAX_BODY_BYTES - data.size()) {
                    data = null; // Never report a partial body as complete.
                    return;
                }
                var bytes = new byte[count];
                buffer.toByteBuffer(buffer.readPosition(), ByteBuffer.wrap(bytes), 0, count);
                data.writeBytes(bytes);
            } catch (RuntimeException | LinkageError unavailable) {
                data = null;
            }
        }

        /** Delivers a complete body once and isolates callback failures from the HTTP exchange. */
        void finish() {
            if (data == null) return;
            var completed = data;
            data = null;
            try {
                publish.accept(completed.toByteArray());
            } catch (RuntimeException | LinkageError ignored) {
                // A failed diagnostic sink must not fail the request.
            }
        }
    }

    /**
     * Detaches the listener and restores the original client only if this scope still owns the
     * installed filter.
     */
    @Override
    public void close() {
        synchronized (CmdHttpObserver.class) {
            claimed.set(true);
            listener = null;
            if (active != this) return;
            try {
                if (field.get(client) == observing) field.set(client, original);
            } catch (ReflectiveOperationException | RuntimeException | LinkageError ignored) {
                // Even if restoration fails the installed filter is now inert.
            } finally {
                active = null;
            }
        }
    }
}
