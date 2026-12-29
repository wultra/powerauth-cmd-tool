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

import static org.junit.jupiter.api.Assertions.*;

import static java.nio.charset.StandardCharsets.UTF_8;

import com.wultra.authenticator.DebugBuildOnly;
import com.wultra.authenticator.diagnostics.Diagnostics;
import com.wultra.core.rest.client.base.DefaultRestClient;
import com.wultra.core.rest.model.base.request.ObjectRequest;
import com.wultra.security.powerauth.lib.cmd.util.RestClientFactory;
import com.wultra.security.powerauth.rest.api.model.request.TemporaryKeyRequest;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DefaultDataBufferFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.reactive.AbstractClientHttpRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeStrategies;
import org.springframework.web.reactive.function.client.WebClient;

import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Field;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Exercises the scoped CMD observer using an in-memory reactive HTTP client.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
class CmdHttpObserverTest {
    private static final String URL = "https://local.invalid/enrollment/pa/v4/keystore/create";
    private static final String BODY = "{\"requestObject\":{\"jwt\":\"sample\"}}";
    private final List<HttpHeaders> headers = new ArrayList<>();
    private final List<String> entries = new ArrayList<>();
    private final AtomicInteger calls = new AtomicInteger();
    private final CmdHttpObserver.Listener listener =
            new CmdHttpObserver.Listener() {
                /** Checks the request header and saves the observed bytes for comparison. */
                public void request(Map<String, ?> headers, byte[] bytes) {
                    assertEquals(List.of("request"), headers.get("X-Test"));
                    entries.add(new String(bytes, UTF_8));
                }

                /** Verifies the response status and repeated header before saving the body. */
                public void response(int status, Map<String, ?> headers, byte[] bytes) {
                    assertEquals(201, status);
                    assertEquals(List.of("one", "two"), headers.get("X-Test"));
                    entries.add(new String(bytes, UTF_8));
                }
            };
    private Field clients, web;
    private Object saved;
    private DefaultRestClient client;
    private WebClient fake;
    private String expected = BODY;

    /**
     * Installs a recording client that checks outbound bytes and returns a split UTF-8 response.
     */
    @BeforeEach
    void setup() throws Exception {
        Diagnostics.setEnabled(true);
        Diagnostics.setUnmasked(true);
        clients = RestClientFactory.class.getDeclaredField("restClient");
        clients.setAccessible(true);
        saved = clients.get(null);
        client = DefaultRestClient.builder().build();
        web = DefaultRestClient.class.getDeclaredField("webClient");
        web.setAccessible(true);
        fake =
                WebClient.builder()
                        .exchangeFunction(
                                request -> {
                                    calls.incrementAndGet();
                                    headers.add(request.headers());
                                    var written = new ByteArrayOutputStream();
                                    var sink =
                                            new AbstractClientHttpRequest() {
                                                /**
                                                 * Returns the HTTP method selected by the caller.
                                                 */
                                                public HttpMethod getMethod() {
                                                    return request.method();
                                                }

                                                /** Returns the outgoing URI for this exchange. */
                                                public URI getURI() {
                                                    return request.url();
                                                }

                                                /**
                                                 * Returns no native request because the fixture
                                                 * runs entirely in memory.
                                                 */
                                                public <T> T getNativeRequest() {
                                                    return null;
                                                }

                                                /**
                                                 * Supplies the shared heap buffer factory for the
                                                 * simulated exchange.
                                                 */
                                                public DefaultDataBufferFactory bufferFactory() {
                                                    return DefaultDataBufferFactory.sharedInstance;
                                                }

                                                /** Leaves headers in memory for inspection. */
                                                protected void applyHeaders() {}

                                                /**
                                                 * Skips cookie transmission in the in-memory
                                                 * client.
                                                 */
                                                protected void applyCookies() {}

                                                /** Completes a request with no body. */
                                                public Mono<Void> setComplete() {
                                                    return Mono.empty();
                                                }

                                                /**
                                                 * Copies the readable portion of each published
                                                 * buffer to the simulated wire.
                                                 */
                                                public Mono<Void> writeWith(
                                                        Publisher<? extends DataBuffer> body) {
                                                    return Flux.from(body)
                                                            .doOnNext(
                                                                    buffer -> {
                                                                        byte[] bytes =
                                                                                new byte
                                                                                        [buffer
                                                                                                .readableByteCount()];
                                                                        buffer.read(bytes);
                                                                        written.writeBytes(bytes);
                                                                    })
                                                            .then();
                                                }

                                                /**
                                                 * Concatenates flushed buffer groups in their
                                                 * original order.
                                                 */
                                                public Mono<Void> writeAndFlushWith(
                                                        Publisher<
                                                                        ? extends
                                                                                Publisher<
                                                                                        ? extends
                                                                                                DataBuffer>>
                                                                groups) {
                                                    return writeWith(
                                                            Flux.from(groups)
                                                                    .concatMap(Flux::from));
                                                }
                                            };
                                    return request.writeTo(sink, ExchangeStrategies.withDefaults())
                                            .then(
                                                    Mono.fromSupplier(
                                                            () -> {
                                                                assertEquals(
                                                                        expected,
                                                                        written.toString(UTF_8));
                                                                var first =
                                                                        sink.bufferFactory()
                                                                                .wrap(
                                                                                        "skip{\"text\":"
                                                                                                .getBytes(
                                                                                                        UTF_8))
                                                                                .readPosition(4);
                                                                var second =
                                                                        sink.bufferFactory()
                                                                                .wrap(
                                                                                        "\"Čau\"}"
                                                                                                .getBytes(
                                                                                                        UTF_8));
                                                                return ClientResponse.create(
                                                                                HttpStatus.CREATED)
                                                                        .header(
                                                                                "X-Test", "one",
                                                                                "two")
                                                                        .body(
                                                                                Flux.just(
                                                                                        first,
                                                                                        second))
                                                                        .build();
                                                            }));
                                })
                        .build();
        web.set(client, fake);
        clients.set(null, client);
    }

    /** Restores the previous CMD client, English headers and disabled logging. */
    @AfterEach
    void restore() throws Exception {
        Diagnostics.setEnabled(false);
        clients.set(null, saved);
        ClientHeaders.setLanguage("en");
    }

    /** Checks that invalid addresses and unrelated paths never install a client hook. */
    @Test
    void invalidAddressesAndUnrelatedRoutesLeaveTheCmdClientUntouched() throws Exception {
        for (String invalid :
                List.of(
                        URL.replace("https:", "http:"),
                        URL.replace("//", "//user@"),
                        URL + "?tenant=other",
                        URL + "#other",
                        URL.replace("keystore", "activation"))) {
            try (var scope = CmdHttpObserver.open(invalid, ClientHeaders.snapshot(), listener)) {
                assertSame(fake, web.get(client), invalid);
            }
        }
    }

    /**
     * Verifies that the first matching request gets the saved headers even with tracing disabled.
     */
    @Test
    void keystoreHeadersAreIndependentOfCaptureAndLimitedToOneMatchingRequest() throws Exception {
        Diagnostics.start(false);
        for (String language : List.of("cs", "en")) {
            headers.clear();
            ClientHeaders.setLanguage(language);
            var expected = ClientHeaders.snapshot();
            try (var trace = new CmdHttpTrace("https://local.invalid/enrollment")) {
                assertSame(fake, web.get(client), "A cached temporary key needs no client hook");
                trace.sending(new ObjectRequest<>(new TemporaryKeyRequest()));
                ClientHeaders.setLanguage("de");
                send(URL.replace("local", "elsewhere"));
                send(URL);
                send(URL);
            }
            assertSame(fake, web.get(client));
            assertEquals(3, headers.size());
            expected.forEach(
                    (name, value) -> {
                        assertNull(headers.get(0).getFirst(name));
                        assertEquals(List.of(value), headers.get(1).get(name));
                        assertNull(headers.get(2).getFirst(name));
                    });
            assertTrue(Diagnostics.text().isEmpty());
        }
    }

    /**
     * Checks that only unmasked mode captures bodies and exceptions restore the original client.
     */
    @DebugBuildOnly
    @Test
    void observesOnlyInExplicitUnmaskedModeAndRestoresOnFailure() throws Exception {
        Diagnostics.setUnmasked(false);
        try (var trace = new CmdHttpTrace("https://local.invalid/enrollment")) {
            trace.sending(new ObjectRequest<>(new TemporaryKeyRequest()));
            send(URL);
        }
        assertFalse(Diagnostics.text().contains(BODY));
        assertEquals("en", headers.getFirst().getFirst("Accept-Language"));
        assertSame(fake, web.get(client));
        Diagnostics.setUnmasked(true);
        assertThrows(
                IllegalStateException.class,
                () -> {
                    try (var active = new CmdHttpTrace("https://local.invalid/enrollment")) {
                        active.sending(new ObjectRequest<>(new TemporaryKeyRequest()));
                        send(URL);
                        throw new IllegalStateException("test");
                    }
                });
        assertSame(fake, web.get(client));
        String text = Diagnostics.text();
        for (String part :
                List.of(
                        "HTTP 201",
                        URL,
                        BODY,
                        "Čau",
                        "X-Test: request",
                        "X-Test: one",
                        "X-Test: two")) {
            assertTrue(text.contains(part), text);
        }
        assertTrue(text.contains("User-Agent: PowerAuthNetworking/2.0.0"));
        assertTrue(text.contains("Accept-Language: en"));
        assertEquals(2, calls.get());
    }

    /** Posts the fixture body and checks that the receiver gets the full UTF-8 response. */
    private void send(String url) throws Exception {
        WebClient current = (WebClient) web.get(client);
        String result =
                current.post()
                        .uri(url)
                        .header("X-Test", "request")
                        .bodyValue(expected)
                        .retrieve()
                        .bodyToMono(String.class)
                        .block();
        assertEquals("{\"text\":\"Čau\"}", result);
    }

    /**
     * Verifies that tracing one matching POST leaves both message bodies available to their
     * consumers.
     */
    @DebugBuildOnly
    @Test
    void capturesExactlyOneMatchingPostWithoutConsumingTheBodyAndRestoresClient() throws Exception {
        try (var scope = CmdHttpObserver.open(URL, ClientHeaders.snapshot(), listener)) {
            assertNotSame(fake, web.get(client));
            send(URL + "?other");
            send(URL.replace("local", "elsewhere"));
            assertTrue(entries.isEmpty());
            send(URL);
            send(URL);
            assertEquals(List.of(BODY, "{\"text\":\"Čau\"}"), entries);
        }
        assertSame(fake, web.get(client));
        assertEquals(4, calls.get());
    }

    /**
     * Checks that oversized bodies still reach the server and cleanup respects a replacement
     * client.
     */
    @DebugBuildOnly
    @Test
    void oversizeDiscardsObservationOnlyAndCloseDoesNotOverwriteAnotherClient() throws Exception {
        expected = "a".repeat(2 * 1024 * 1024 + 1);
        var replacement = fake.mutate().build();
        try (var scope = CmdHttpObserver.open(URL, ClientHeaders.snapshot(), listener)) {
            send(URL);
            assertEquals(List.of("{\"text\":\"Čau\"}"), entries);
            web.set(client, replacement);
        }
        assertSame(replacement, web.get(client));
        assertEquals(1, calls.get());
    }

    /** Verifies that listener failures neither interrupt nor repeat an HTTP exchange. */
    @DebugBuildOnly
    @Test
    void throwingListenerDoesNotAlterResultsOrRetry() throws Exception {
        try (var scope =
                CmdHttpObserver.open(
                        URL,
                        ClientHeaders.snapshot(),
                        new CmdHttpObserver.Listener() {
                            /** Simulates a failure while observing the request. */
                            public void request(Map<String, ?> headers, byte[] bytes) {
                                throw new IllegalStateException();
                            }

                            /** Simulates a failure while observing the response. */
                            public void response(int status, Map<String, ?> headers, byte[] bytes) {
                                throw new IllegalStateException();
                            }
                        })) {
            send(URL);
            assertEquals(1, calls.get());
        }
        assertSame(fake, web.get(client));
    }
}
