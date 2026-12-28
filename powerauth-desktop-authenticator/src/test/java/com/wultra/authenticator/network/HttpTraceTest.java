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

import com.wultra.authenticator.Authenticator;
import com.wultra.authenticator.DebugBuildOnly;
import com.wultra.authenticator.core.Failure;
import com.wultra.authenticator.diagnostics.Diagnostics;
import com.wultra.security.powerauth.lib.cmd.steps.context.RequestContext;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.util.List;
import java.util.Map;

/**
 * Checks the order, content and lifetime of explicitly unmasked HTTP traces.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
@DebugBuildOnly
final class HttpTraceTest {
    private static final String URL = "https://tenant.invalid/enrollment/pa/v4/activation/create";
    private static final String PAYLOAD =
            "{ \"encryptedData\" : \"sample-request==\", \"timestamp\": 101 }";
    private static final String ERROR =
            """
            {"status":"ERROR","responseObject":{"code":"ERR_ACTIVATION","message":"Activation failed: reason #123 (Č)."}}
            """;
    private static final String AUTH = "PowerAuth version=\"4.0\", application_key=\"sample-key\"";
    private static final RequestContext REQUEST =
            RequestContext.builder()
                    .uri(URL)
                    .httpHeaders(Map.of("X-PowerAuth-Encryption", AUTH))
                    .requestObject(PAYLOAD.getBytes(UTF_8))
                    .build();
    private static final Transport.Reply DENIED =
            new Transport.Reply(
                    400,
                    ERROR.getBytes(UTF_8),
                    Map.of(
                            "set-cookie",
                            List.of("cookie-one", "cookie-two"),
                            "x-request-id",
                            List.of("request-42")));
    private static final Transport.Post FAILURE = (context, outgoing) -> DENIED;

    /** Resets capture and console permissions between tests. */
    @BeforeEach
    @AfterEach
    void reset() {
        Diagnostics.start(false);
    }

    /** Verifies that launch options require explicit consent for unmasked logging. */
    @Test
    void commandLineRequiresDeliberateUnmasking() {
        assertTrue(Authenticator.Options.parse(new String[] {"--unmasked", "--debug"}).unmasked());
        assertTrue(
                Authenticator.Options.parse(
                                new String[] {"--config", "name", "--debug", "--unmasked"})
                        .unmasked());
        assertThrows(
                IllegalArgumentException.class,
                () -> Authenticator.Options.parse(new String[] {"--unmasked"}));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        Authenticator.Options.parse(
                                new String[] {"--debug", "--unmasked", "--unmasked"}));
        assertThrows(IllegalArgumentException.class, () -> Diagnostics.start(false, true));
        Diagnostics.setUnmasked(true);
        assertFalse(Diagnostics.unmasked());
        assertThrows(Failure.class, () -> FAILURE.requireSuccess(REQUEST));
        assertTrue(Diagnostics.text().isEmpty());
    }

    /** Compares the trace with the actual outgoing bytes, headers and server error in order. */
    @Test
    void realRequestBytesHeadersAndServerErrorAreAvailableInOrder() {
        Diagnostics.setEnabled(true);
        Diagnostics.setUnmasked(true);
        Transport.Post post =
                (context, outgoing) -> {
                    String sent = Diagnostics.text();
                    assertTrue(sent.contains("REQUEST"));
                    assertFalse(sent.contains("RESPONSE"));
                    assertEquals(URL, outgoing.uri().toString());
                    assertEquals(
                            AUTH,
                            outgoing.headers().firstValue("X-PowerAuth-Encryption").orElseThrow());
                    assertTrue(sent.contains("X-PowerAuth-Encryption: " + AUTH));
                    assertTrue(sent.contains("Content-Type: application/json"));
                    assertTrue(sent.contains(PAYLOAD));
                    assertArrayEquals(PAYLOAD.getBytes(UTF_8), TestHttp.publishedBody(outgoing));
                    return DENIED;
                };
        var e = assertThrows(Failure.class, () -> post.requireSuccess(REQUEST));
        assertEquals(400, assertInstanceOf(Transport.HttpFailure.class, e).httpStatus);
        assertFalse(e.getMessage().contains("#123"));
        var result = Diagnostics.text();
        for (String value :
                List.of(
                        URL,
                        "HTTP 400",
                        ERROR.strip(),
                        "set-cookie: cookie-one",
                        "set-cookie: cookie-two")) {
            assertTrue(result.contains(value), result);
        }
        assertFalse(result.contains("[omitted]"));
        assertTrue(result.indexOf("REQUEST") < result.indexOf("RESPONSE"));
        var markers =
                result.lines()
                        .filter(line -> line.contains("  #") && line.contains("POST"))
                        .toList();
        assertEquals(2, markers.size());
        assertEquals(markers.getFirst().split("  ")[1], markers.getLast().split("  ")[1]);
    }

    /**
     * Checks that successful and non-JSON responses remain readable with terminal controls escaped.
     */
    @Test
    void successAndNonJsonErrorsAreVisibleButTerminalControlsAreEscaped() throws Exception {
        Diagnostics.setEnabled(true);
        Diagnostics.setUnmasked(true);
        var ok = "{\"status\":\"OK\",\"responseObject\":{\"id\":\"sample-user\"}}";
        Transport.Post post = (context, http) -> new Transport.Reply(ok.getBytes(UTF_8));
        post.requireSuccess(REQUEST);
        assertTrue(Diagnostics.text().contains("HTTP 200"));
        assertTrue(Diagnostics.text().contains(ok));
        Transport.Post bad =
                (context, http) ->
                        new Transport.Reply(
                                502,
                                "Proxy failure: sample\u001b[0m".getBytes(UTF_8),
                                Map.of("X-Example", "value\r\nnext"));
        assertThrows(Failure.class, () -> bad.requireSuccess(REQUEST));
        assertTrue(Diagnostics.text().contains("Proxy failure: sample"));
        assertFalse(Diagnostics.text().contains("\u001b"));
        assertFalse(Diagnostics.text().contains("\r"));
    }

    /** Verifies that unmasking the viewer leaves filtered console output unchanged. */
    @Test
    void guiUnmaskingCannotElevateConsoleOutput() {
        var original = System.err;
        var terminal = new ByteArrayOutputStream();
        try (var stream = new PrintStream(terminal, true, UTF_8)) {
            System.setErr(stream);
            Diagnostics.start(true);
            Diagnostics.setUnmasked(true);
            assertThrows(Failure.class, () -> FAILURE.requireSuccess(REQUEST));
            assertTrue(Diagnostics.text().contains(ERROR.strip()));
            String safe = terminal.toString(UTF_8);
            for (String secret : List.of(AUTH, PAYLOAD, "tenant.invalid", "cookie-one", "#123")) {
                assertFalse(safe.contains(secret));
            }
            assertTrue(safe.contains("ERR_ACTIVATION"));
            terminal.reset();
            Diagnostics.start(true, true);
            assertTrue(Diagnostics.consoleUnmasked());
            assertThrows(Failure.class, () -> FAILURE.requireSuccess(REQUEST));
            assertTrue(terminal.toString(UTF_8).contains("{\n  \"status\" : \"ERROR\""));
            assertTrue(terminal.toString(UTF_8).contains("Activation failed: reason #123 (Č)."));
            assertTrue(terminal.toString(UTF_8).contains(AUTH));
        } finally {
            System.setErr(original);
        }
    }

    /**
     * Checks that plaintext stays with its original exchange and requires separate terminal
     * consent.
     */
    @Test
    void plaintextIsScopedToTheOriginalExchangeAndConsoleRequiresExplicitOptIn() throws Exception {
        var original = System.err;
        var terminal = new ByteArrayOutputStream();
        try (var stream = new PrintStream(terminal, true, UTF_8)) {
            System.setErr(stream);
            for (boolean rawConsole : List.of(false, true)) {
                terminal.reset();
                Diagnostics.start(true, rawConsole);
                Diagnostics.setUnmasked(true);
                var bodies = new HttpTrace.Bodies();
                var input = "secret-request".getBytes(UTF_8);
                bodies.beforeEncryption("Example", input);
                java.util.Arrays.fill(input, (byte) 0);
                Transport.Post post =
                        (context, outgoing) -> new Transport.Reply(PAYLOAD.getBytes(UTF_8));
                post.read(
                        REQUEST,
                        bodies,
                        bytes -> {
                            bodies.afterDecryption("Example", "secret-response".getBytes(UTF_8));
                            return null;
                        });
                var gui = Diagnostics.text();
                String console = terminal.toString(UTF_8);
                assertTrue(console.contains("HTTP 200"));
                for (String secret :
                        List.of(
                                "secret-request",
                                "secret-response",
                                "BEFORE ENCRYPTION",
                                "AFTER DECRYPTION")) {
                    assertTrue(gui.contains(secret));
                    assertEquals(rawConsole, console.contains(secret));
                }
                var ids =
                        gui.lines()
                                .filter(line -> line.contains("  #"))
                                .map(line -> line.split("  ")[1])
                                .toList();
                assertEquals(4, ids.size());
                assertEquals(1, ids.stream().distinct().count());
            }
        } finally {
            System.setErr(original);
        }
    }

    /** Verifies that clearing or changing the capture mode discards pending plaintext. */
    @Test
    void clearingOrChangingModeDuringAnExchangeDiscardsQueuedPlaintext() throws Exception {
        for (Runnable action :
                List.<Runnable>of(
                        Diagnostics::clear,
                        () -> Diagnostics.setUnmasked(false),
                        () -> Diagnostics.setEnabled(false))) {
            Diagnostics.setEnabled(true);
            Diagnostics.setUnmasked(true);
            var bodies = new HttpTrace.Bodies();
            bodies.beforeEncryption("Example", "sensitive".getBytes(UTF_8));
            Transport.Post post =
                    (context, outgoing) -> new Transport.Reply(PAYLOAD.getBytes(UTF_8));
            post.read(
                    REQUEST,
                    bodies,
                    bytes -> {
                        bodies.afterDecryption("Example", "sensitive".getBytes(UTF_8));
                        action.run();
                        Diagnostics.setEnabled(true);
                        Diagnostics.setUnmasked(true);
                        bodies.afterDecryption("Example", "another-sensitive".getBytes(UTF_8));
                        return null;
                    });
            assertTrue(Diagnostics.text().isEmpty());
        }
    }

    /** Checks that enabling unmasked capture cannot expose an already prepared exchange. */
    @Test
    void enablingRawModeAfterPreparationDoesNotRevealTheExchange() throws Exception {
        Diagnostics.setEnabled(true);
        var bodies = new HttpTrace.Bodies();
        bodies.beforeEncryption("Example", "sensitive".getBytes(UTF_8));
        Diagnostics.setUnmasked(true);
        Transport.Post post = (context, outgoing) -> new Transport.Reply(PAYLOAD.getBytes(UTF_8));
        post.read(
                REQUEST,
                bodies,
                bytes -> {
                    bodies.afterDecryption("Example", "sensitive".getBytes(UTF_8));
                    return null;
                });
        assertTrue(Diagnostics.text().isEmpty());
    }

    /** Ensures a late response cannot repopulate the log after capture is cleared or disabled. */
    @Test
    void disablingOrClearingCannotRepublishAnInFlightResponse() {
        Diagnostics.setEnabled(true);
        Diagnostics.setUnmasked(true);
        for (Runnable action :
                List.<Runnable>of(
                        Diagnostics::clear,
                        () -> Diagnostics.setUnmasked(false),
                        () -> Diagnostics.setEnabled(false))) {
            Transport.Post post =
                    (context, http) -> {
                        action.run();
                        Diagnostics.setEnabled(true);
                        Diagnostics.setUnmasked(true);
                        return DENIED;
                    };
            assertThrows(Failure.class, () -> post.requireSuccess(REQUEST));
            assertTrue(Diagnostics.text().isEmpty());
        }
    }
}
