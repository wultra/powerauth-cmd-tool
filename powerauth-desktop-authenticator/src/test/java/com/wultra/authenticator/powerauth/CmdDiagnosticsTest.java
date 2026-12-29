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

import static org.junit.jupiter.api.Assertions.*;

import com.wultra.authenticator.DebugBuildOnly;
import com.wultra.authenticator.core.Failure;
import com.wultra.authenticator.diagnostics.Diagnostics;
import com.wultra.authenticator.storage.Vault;
import com.wultra.core.rest.client.base.RestClient;
import com.wultra.core.rest.client.base.RestClientException;
import com.wultra.security.powerauth.lib.cmd.util.RestClientFactory;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;

import java.lang.reflect.Proxy;
import java.net.ConnectException;
import java.nio.file.Path;
import java.util.Map;
import java.util.Optional;

/**
 * Exercises filtered keystore error reporting through the CMD callbacks.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
@DebugBuildOnly
final class CmdDiagnosticsTest {
    private static final String ROUTE = "/pa/v4/keystore/create";
    private static final String CODE = "W65WE-3T7VI-7FBS2-A4OYA";
    private static final String PRIVATE = "sensitive-test-marker";
    @TempDir Path home;

    /** Starts each test with an empty diagnostic log. */
    @BeforeEach
    void enable() {
        Diagnostics.setEnabled(true);
        Diagnostics.clear();
    }

    /** Clears the test history and disables diagnostic capture. */
    @AfterEach
    void disable() {
        Diagnostics.setEnabled(false);
        Diagnostics.clear();
    }

    /** Exercise the real CMD temporary key callback with a synthetic HTTP client. */
    private void failKeystore(RestClientException error) throws Exception {
        try (var service = new InMemoryKeyService()) {
            // The fixture restores CMD's previous client when closed, including on failure.
            var field = RestClientFactory.class.getDeclaredField("restClient");
            field.setAccessible(true);
            field.set(
                    null,
                    Proxy.newProxyInstance(
                            RestClient.class.getClassLoader(),
                            new Class<?>[] {RestClient.class},
                            (proxy, method, args) -> {
                                assertEquals("postObject", method.getName());
                                assertEquals(service.config().enrollmentUrl() + ROUTE, args[0]);
                                throw error;
                            }));
            var device =
                    new Vault.Keys() {
                        private byte[] stored;

                        /** Returns a copy of the test vault key when one exists. */
                        public Optional<byte[]> load() {
                            return Optional.ofNullable(stored).map(byte[]::clone);
                        }

                        /** Keeps a private copy of the key supplied by the vault. */
                        public void add(byte[] key) {
                            stored = key.clone();
                        }

                        /** Discards the in-memory vault key. */
                        public void remove() {
                            stored = null;
                        }
                    };
            var config = service.config();
            try (var session =
                    new CmdSession(
                            config,
                            Vault.open(home, config.profileId(), device),
                            (ignored, http) ->
                                    fail("Activation must stop when the keystore request fails"))) {
                assertThrows(Exception.class, () -> session.activate(CODE, PRIVATE.toCharArray()));
            }
        }
        String text = Diagnostics.text();
        assertTrue(text.contains(ROUTE));
        assertEquals(2, text.split(ROUTE).length - 1);
        assertFalse(text.contains(CODE));
        assertFalse(text.contains(PRIVATE));
    }

    /** Checks that a keystore failure records the server error without exposing credentials. */
    @Test
    void capturesKeystoreServerErrorWithoutRequestOrCredentials() throws Exception {
        HttpHeaders headers = new HttpHeaders();
        headers.add("Set-Cookie", PRIVATE);
        String body =
                """
                {"status":"ERROR","responseObject":{"code":"ERR_ACTIVATION","message":"Activation failed.",
                    "tokenSecret":"sensitive-test-marker"}}
                """;
        failKeystore(
                new RestClientException(PRIVATE, HttpStatus.SERVICE_UNAVAILABLE, body, headers));
        assertTrue(Diagnostics.text().contains("503"));
        assertTrue(Diagnostics.text().contains("ERR_ACTIVATION"));
    }

    /** Verifies that a missing status stays unknown in the diagnostic log. */
    @Test
    void coversMissingHttpStatusWithoutInventingAResponse() throws Exception {
        failKeystore(new RestClientException(PRIVATE, new ConnectException(PRIVATE)));
        assertFalse(Diagnostics.text().contains("HTTP 200"));
    }

    /** Checks that preparation preserves the original exception and reports each failure once. */
    @Test
    void preservesExceptionsAndDoesNotReportTheSameFailureTwice() {
        var events = new CmdEvents("https://offline.invalid");
        var original = new ConnectException(PRIVATE);
        var thrown =
                assertThrows(
                        ConnectException.class,
                        () ->
                                events.prepare(
                                        () -> {
                                            events.writeServerCallConnectionError("test", original);
                                            throw original;
                                        }));
        assertSame(original, thrown);
        String first = Diagnostics.text();
        assertTrue(first.contains(ROUTE));
        assertFalse(first.contains(PRIVATE));
        assertThrows(Failure.class, () -> events.verify(null));
        assertEquals(first, Diagnostics.text());
    }

    /** Ensures unrelated callbacks and malformed key responses cannot disclose their payloads. */
    @Test
    void discardsUnrelatedDataAndDoesNotEchoInvalidKeyResponses() {
        var events = new CmdEvents("https://offline.invalid");
        events.writeItem("activation-code", PRIVATE, PRIVATE, "OK", Map.of("activationCode", CODE));
        assertTrue(Diagnostics.text().isEmpty());
        assertThrows(
                IllegalStateException.class,
                () ->
                        events.prepare(
                                () -> {
                                    events.writeItem(
                                            "status-temporary-key-fetched",
                                            PRIVATE,
                                            PRIVATE,
                                            "OK",
                                            PRIVATE);
                                    return null;
                                }));
        String text = Diagnostics.text();
        assertTrue(text.contains(ROUTE));
        assertFalse(text.contains(PRIVATE));
        assertEquals(text.indexOf(ROUTE), text.lastIndexOf(ROUTE));
    }
}
