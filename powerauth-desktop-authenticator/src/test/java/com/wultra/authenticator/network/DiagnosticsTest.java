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
import java.net.UnknownHostException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeoutException;

import javax.net.ssl.SSLHandshakeException;

/**
 * Exercises disclosure limits and retention in the filtered diagnostic log.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
@DebugBuildOnly
final class DiagnosticsTest {
    private static final String ROUTE = "/api/auth/token/app/operation/list";
    private static final String ERROR =
            """
            {"status":"ERROR","responseObject":{"code":"ERR_AUTHENTICATION","message":"Authentication failed.",
             "activationId":"private","tokenSecret":"private","details":{"user":"private"}},
             "stackTrace":"private","data":"private","customObject":{"message":"private"}}
            """;
    private static final RequestContext REQUEST =
            RequestContext.builder()
                    .uri("https://private.invalid/private" + ROUTE)
                    .authorizationHeader("private")
                    .requestObject("private")
                    .build();

    /** Clears captured diagnostics and restores disabled logging between tests. */
    @BeforeEach
    @AfterEach
    void reset() {
        Diagnostics.start(false);
    }

    /** Verifies that a password change failure exposes only the recognized route and error. */
    @Test
    void filteredPasswordChangeFailureOnlyIdentifiesTheKnownRouteAndError() {
        Diagnostics.setEnabled(true);
        new HttpTrace("https://private.invalid/private/pa/v4/password/change")
                .response(401, Map.of(), ERROR, true);
        String filtered = Diagnostics.text();
        assertTrue(filtered.contains("/pa/v4/password/change"));
        assertTrue(filtered.contains("ERR_AUTHENTICATION"));
        assertFalse(filtered.contains("private"));
    }

    /** Checks command-line option order and rejects conflicting or incomplete arguments. */
    @Test
    void commandLineSupportsEitherOrderAndRejectsMistakes() {
        var config = Path.of("my profile.json");
        var expected = new Authenticator.Options(config, true, false);
        assertEquals(
                expected,
                Authenticator.Options.parse(
                        new String[] {"--config", config.toString(), "--debug"}));
        assertEquals(
                expected,
                Authenticator.Options.parse(
                        new String[] {"--debug", "--config", config.toString()}));
        assertEquals(
                new Authenticator.Options(null, true, false),
                Authenticator.Options.parse(new String[] {"--debug"}));
        assertFalse(Authenticator.Options.parse(new String[0]).debug());
        assertFalse(
                Authenticator.Options.parse(new String[] {"--config", config.toString()}).debug());
        for (String[] bad :
                List.of(
                        new String[] {"--config"},
                        new String[] {"--config", "--debug"},
                        new String[] {"--debug", "--debug"},
                        new String[] {"--debug", "true"},
                        new String[] {"--raw"})) {
            assertThrows(IllegalArgumentException.class, () -> Authenticator.Options.parse(bad));
        }
    }

    /** Checks that disabled capture stays silent and console output requires a launch flag. */
    @Test
    void disabledIsSilentAndConsoleRequiresAnExplicitLaunchFlag() {
        var log = new ByteArrayOutputStream();
        PrintStream original = System.err;
        try (var console = new PrintStream(log, true, UTF_8)) {
            System.setErr(console);
            new HttpTrace(ROUTE).response(401, Map.of(), ERROR, true);
            assertTrue(Diagnostics.text().isEmpty());
            Diagnostics.setEnabled(true);
            new HttpTrace(ROUTE).response(401, Map.of(), ERROR, true);
            assertTrue(Diagnostics.text().contains("HTTP 401"));
            assertEquals(0, log.size());
            Diagnostics.start(true);
            new HttpTrace(ROUTE).response(401, Map.of(), ERROR, true);
            assertEquals(Diagnostics.text(), log.toString(UTF_8).strip());
            assertFalse(log.toString(UTF_8).contains("private"));
            Diagnostics.setEnabled(false);
            int length = log.size();
            ServerDiagnostics.network(ROUTE, new UnknownHostException("private"));
            assertEquals(length, log.size());
            assertTrue(Diagnostics.text().isEmpty());
        } finally {
            System.setErr(original);
        }
    }

    /** Verifies that filtered errors retain only approved fields and correlation identifiers. */
    @Test
    void errorResponseShowsOnlySelectedFieldsAndIdentifiers() {
        Diagnostics.setEnabled(true);
        var reply =
                new Transport.Reply(
                        403,
                        ERROR.getBytes(UTF_8),
                        Map.of(
                                "set-cookie",
                                List.of("private"),
                                "Authorization",
                                "private",
                                "x-request-id",
                                List.of("request-42"),
                                "X-Correlation-ID",
                                "trace-22",
                                "X-Trace-ID",
                                "private\nforged-entry"));
        Transport.Post post = (request, http) -> reply;
        var failure = assertThrows(Failure.class, () -> post.requireSuccess(REQUEST));
        assertEquals(403, assertInstanceOf(Transport.HttpFailure.class, failure).httpStatus);
        String log = Diagnostics.text();
        for (var value :
                List.of(
                        "POST " + ROUTE,
                        "HTTP 403",
                        "ERROR",
                        "ERR_AUTHENTICATION",
                        "Authentication failed.",
                        "X-Request-ID: request-42",
                        "X-Correlation-ID: trace-22")) {
            assertTrue(log.contains(value), log);
        }
        assertFalse(log.contains("private"));
        assertFalse(log.contains("forged-entry"));
        assertEquals(2, log.split(ROUTE).length - 1);
        assertFalse(failure.getMessage().contains("ERR_AUTHENTICATION"));
    }

    /** Checks that only exact PowerAuth identifiers pass the symbolic message filter. */
    @Test
    void onlyExactPowerAuthMessageIdentifiersPassTheSymbolicMessageFilter() {
        for (String message :
                List.of(
                        "POWER_AUTH_ACTIVATION_INVALID",
                        "POWER_AUTH_CODE_INVALID",
                        "POWER_AUTH_ENCRYPTION_FAILED",
                        "POWER_AUTH_TOKEN_ERROR")) {
            String body = "{\"responseObject\":{\"message\":\"" + message + "\"}}";
            assertTrue(
                    ServerDiagnostics.filteredResponse(ROUTE, 400, body, null).contains(message));
            for (String other :
                    List.of(
                            message + "_PRIVATE",
                            message + " W65WE-3T7VI-7FBS2-A4OYA",
                            "POWER_AUTH_PRIVATE",
                            "PRIVATE_" + message)) {
                String filtered =
                        ServerDiagnostics.filteredResponse(
                                ROUTE, 400, body.replace(message, other), null);
                assertTrue(filtered.contains("[omitted]"));
                assertFalse(filtered.contains(other));
            }
        }
    }

    /** Verifies that successful calls reveal only metadata in filtered mode. */
    @Test
    void filteredDebugShowsOnlyMetadataForSuccessfulCalls() throws Exception {
        Diagnostics.setEnabled(true);
        Transport.Post post =
                (r, http) ->
                        new Transport.Reply(
                                """
                {"status":"OK","responseObject":{"message":"private"}}
                """
                                        .getBytes(UTF_8));
        post.requireSuccess(REQUEST);
        assertTrue(Diagnostics.text().contains("REQUEST"));
        assertTrue(Diagnostics.text().contains("RESPONSE"));
        assertTrue(Diagnostics.text().contains("HTTP 200"));
        assertFalse(Diagnostics.text().contains("private"));
        var failure = new IllegalArgumentException("private");
        var original =
                assertThrows(
                        IllegalArgumentException.class,
                        () ->
                                post.read(
                                        REQUEST,
                                        bytes -> {
                                            throw failure;
                                        }));
        assertSame(failure, original);
        assertTrue(Diagnostics.text().contains("HTTP 200"));
        assertTrue(Diagnostics.text().contains("failed validation"));
        assertFalse(Diagnostics.text().contains("private"));
    }

    /** Checks that unusable or sensitive response bodies never appear as raw text. */
    @Test
    void encryptedMalformedAndOversizedDataNeverFallBackToRawOutput() {
        Diagnostics.setEnabled(true);
        for (String sample :
                List.of(
                        "<html>private</html>",
                        "{invalid private",
                        "private".repeat(10000),
                        "{\"encryptedData\":\"private\",\"message\":\"private\"}",
                        "{\"jwt\":\"private\"}",
                        "{\"code\":\"private\",\"code\":\"duplicate\"}",
                        "{\"error\":\"private\"} {}",
                        "{\"message\":\"PIN is private\"}",
                        "{\"message\":\"password private\"}",
                        "{\"message\":\"Bearer private\"}",
                        "{\"message\":\"private\\nforged\"}",
                        "{\"message\":\"private@example.com\"}",
                        "{\"code\":\"W65WE-3T7VI-7FBS2-A4OYA\"}",
                        "{\"message\":\"ABCDE-ABCDE-ABCDE-ABCDE\"}")) {
            Diagnostics.clear();
            new HttpTrace(ROUTE).response(400, Map.of(), sample, true);
            String log = Diagnostics.text();
            assertTrue(log.contains("HTTP 400"));
            for (String value : List.of("private", "forged", "W65WE", "ABCDE", "duplicate")) {
                assertFalse(log.contains(value), log);
            }
        }
        new HttpTrace(ROUTE)
                .response(
                        502,
                        Map.of(),
                        new Object() {
                            /**
                             * Fails the test if diagnostics stringify an arbitrary response object.
                             */
                            @Override
                            public String toString() {
                                throw new AssertionError("Untrusted object rendered");
                            }
                        },
                        true);
    }

    /** Checks that network failures retain their category without leaking exception text. */
    @Test
    void connectionFailuresHaveSpecificReasonsAndNeverIncludeExceptionText() {
        Diagnostics.setEnabled(true);
        ServerDiagnostics.network(
                ROUTE, new ExecutionException(new SSLHandshakeException("private")));
        ServerDiagnostics.network(ROUTE, new TimeoutException("private"));
        ServerDiagnostics.network(ROUTE, new UnknownHostException("private"));
        String log = Diagnostics.text();
        assertTrue(log.contains("TLS"));
        assertTrue(log.contains("timed out"));
        assertTrue(log.contains("DNS"));
        assertFalse(log.contains("private"));
        assertFalse(log.contains("HTTP 200"));
    }

    /** Verifies that the log evicts older failures once it reaches one hundred entries. */
    @Test
    void capacityIsBoundedToTheLastHundredFailures() {
        Diagnostics.setEnabled(true);
        for (int i = 0; i < 104; i++) Diagnostics.append("Entry-" + i + ".");
        String log = Diagnostics.text();
        assertFalse(log.contains("Entry-3."));
        assertTrue(log.contains("Entry-4."));
        assertTrue(log.contains("Entry-103."));
        assertEquals(100, log.split("Entry-").length - 1);
    }
}
