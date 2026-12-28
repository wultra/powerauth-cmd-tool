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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import tools.jackson.databind.json.JsonMapper;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * Checks formatted JSON and JWT claims against the original captured HTTP bodies.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
@DebugBuildOnly
final class TraceJsonTest {
    private static final String BASE = "https://tenant.invalid/enrollment";
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String MARKER = "Decoded JWT payload (unverified)";
    private static final String REQUEST =
            "{\"requestObject\":{\"jwt\":\"e30."
                    + encode(
                            """
            {"challenge":"privátní","sharedSecretRequest":{"algorithm":"test","encapsulationKeys":["one","two"]}}
            """)
                    + ".c2ln\"}}";
    private static final String PAYLOAD =
            encode(
                    """
            {"sub":"key-reference","iat_ms":1798040057277,"sharedSecretResponse":{"salt":"secret-salt"}}
            """);
    private static final Map<String, ?> GENERAL =
            Map.of(
                    "payload",
                    PAYLOAD,
                    "signatures",
                    List.of(
                            Map.of("protected", "e30", "signature", "c2ln"),
                            Map.of("protected", "e30", "signature", "c2lnMg")));
    private static final String RESPONSE = response(JSON.writeValueAsString(GENERAL));

    /** Encodes fixture JSON as unpadded Base64URL for a token segment. */
    private static String encode(String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(UTF_8));
    }

    /** Wraps a string or JSON token in a successful keystore response. */
    private static String response(Object jwt) {
        return JSON.writeValueAsString(
                Map.of("status", "OK", "responseObject", Map.of("jwt", jwt)));
    }

    /** Clears capture permissions and history before and after each test. */
    @BeforeEach
    @AfterEach
    void reset() {
        Diagnostics.start(false);
    }

    /** Enables unmasked capture in the diagnostic viewer. */
    private void capture() {
        Diagnostics.setEnabled(true);
        Diagnostics.setUnmasked(true);
    }

    /** Records a synthetic keystore exchange using the supplied response. */
    private void exchange(String response) {
        var trace = new CmdHttpTrace(BASE);
        trace.request(Map.of("Accept", "application/json"), REQUEST.getBytes(UTF_8));
        trace.response(200, Map.of("X-Example", "value"), response.getBytes(UTF_8));
    }

    /** Verifies that formatting adds claims from both JWT encodings while preserving raw bodies. */
    @Test
    void keystoreClaimsAppearNextToTheUnchangedCompactAndGeneralTokens() {
        for (String response : List.of(RESPONSE, response(GENERAL))) {
            capture();
            exchange(response);
            String raw = Diagnostics.text(false);
            assertTrue(raw.contains(REQUEST));
            assertTrue(raw.endsWith(response));
            assertFalse(raw.contains(MARKER));
            assertFalse(raw.contains("secret-salt"));
            String pretty = Diagnostics.text(true);
            assertEquals(2, pretty.lines().filter(MARKER::equals).count());
            assertEquals(2, pretty.lines().filter("HTTP body"::equals).count());
            assertTrue(pretty.contains("Accept: application/json\n\n" + MARKER));
            assertTrue(pretty.contains("X-Example: value\n\n" + MARKER));
            assertTrue(pretty.contains("\"challenge\" : \"privátní\""));
            assertTrue(pretty.contains("\"encapsulationKeys\" : [\n      \"one\",\n      \"two\""));
            assertTrue(pretty.contains("\"iat_ms\" : 1798040057277"));
            assertTrue(pretty.contains("\"salt\" : \"secret-salt\""));
            assertTrue(pretty.indexOf("privátní") < pretty.indexOf("RESPONSE  HTTP 200"));
            assertTrue(pretty.indexOf("RESPONSE  HTTP 200") < pretty.indexOf("secret-salt"));
            assertTrue(pretty.contains(PAYLOAD));
            assertEquals(raw, Diagnostics.text());
            Diagnostics.clear();
            assertTrue(Diagnostics.text(true).isEmpty());
            assertTrue(Diagnostics.text(false).isEmpty());
        }
    }

    /** Checks that the console and viewer require separate permission to show decoded claims. */
    @Test
    void bothConsoleAndViewerRequireTheirOwnUnmaskedOptIn() {
        var original = System.err;
        var terminal = new ByteArrayOutputStream();
        try (var stream = new PrintStream(terminal, true, UTF_8)) {
            System.setErr(stream);
            exchange(RESPONSE);
            assertTrue(Diagnostics.text(true).isEmpty());
            Diagnostics.start(true);
            exchange(RESPONSE);
            assertEquals(Diagnostics.text(false), Diagnostics.text(true));
            assertFalse(Diagnostics.text(true).contains("jwt"));
            assertFalse(Diagnostics.text(true).contains("secret-salt"));
            Diagnostics.setUnmasked(true);
            exchange(RESPONSE);
            assertTrue(Diagnostics.text(true).contains("secret-salt"));
            assertTrue(terminal.toString(UTF_8).contains(CmdHttpTrace.ROUTE));
            for (String secret : List.of(MARKER, "privátní", "secret-salt", PAYLOAD, "jwt")) {
                assertFalse(terminal.toString(UTF_8).contains(secret));
            }
            terminal.reset();
            Diagnostics.start(true, true);
            exchange(RESPONSE);
            assertEquals(2, terminal.toString(UTF_8).lines().filter(MARKER::equals).count());
            assertTrue(terminal.toString(UTF_8).contains("secret-salt"));
        } finally {
            System.setErr(original);
        }
    }

    /** Ensures JWT decoding stays limited to the expected keystore route and envelopes. */
    @Test
    void unrelatedEndpointsAndWrongEnvelopesNeverGetDecoded() {
        capture();
        var trace = new HttpTrace(BASE + "/pa/v4/activation/create");
        trace.request(Map.of(), REQUEST.getBytes(UTF_8));
        trace.response(200, Map.of(), RESPONSE, false);
        var keystore = new CmdHttpTrace(BASE);
        keystore.request(Map.of(), RESPONSE.getBytes(UTF_8));
        keystore.response(200, Map.of(), REQUEST.getBytes(UTF_8));
        String pretty = Diagnostics.text(true);
        assertTrue(pretty.contains("\n  \"responseObject\" : {"));
        assertTrue(pretty.contains(PAYLOAD));
        for (String value : List.of("privátní", "secret-salt", "JWT payload"))
            assertFalse(pretty.contains(value));
    }

    /** Verifies that parsing failures leave the original response available for diagnosis. */
    @Test
    void invalidJwsAndNonJsonCannotHideTheServerResponse() {
        capture();
        for (String broken :
                List.of(
                        "a.%.z",
                        "a.b.c.d.e",
                        "{\"noPayload\":0}",
                        "{",
                        "a._w.z",
                        "a." + encode("[]") + ".z",
                        "a." + encode("{\"dup\":1,\"dup\":2}") + ".z")) {
            String body = response(broken);
            new CmdHttpTrace(BASE).response(400, Map.of(), body.getBytes(UTF_8));
            assertTrue(Diagnostics.text().endsWith(body));
            String pretty = Diagnostics.text(true);
            assertTrue(pretty.contains("[JWT payload unavailable]"));
            assertTrue(pretty.contains("HTTP 400"));
            assertTrue(pretty.contains(JSON.writeValueAsString(broken)));
            assertFalse(pretty.contains(MARKER));
            Diagnostics.clear();
        }
        for (String raw :
                List.of(
                        "{\"broken\":",
                        "Gateway error",
                        "{\"a\":1,\"a\":2}",
                        "{} []",
                        "[".repeat(65) + "]".repeat(65))) {
            assertEquals(raw, TraceJson.format(raw, null));
        }
    }

    /** Checks that rendered claims escape terminal and text direction controls. */
    @Test
    void formattedClaimsEscapeTerminalAndDirectionControls() {
        capture();
        var jwt = "e30." + encode("{\"value\":\"\\u001b[0m\\u202e\"}") + ".c2ln";
        exchange(response(jwt));
        String pretty = Diagnostics.text(true);
        assertTrue(pretty.contains("[0m"));
        assertFalse(pretty.contains("\u001b"));
        assertFalse(pretty.contains("\u202e"));
    }

    /** Ensures clearing a log during formatting prevents publication of either representation. */
    @Test
    void clearingDuringRenderingCannotRestoreEitherView() {
        capture();
        Diagnostics.append(
                Diagnostics.capture(),
                "filtered",
                () -> {
                    Diagnostics.clear();
                    return new Diagnostics.Rendered("original", "formatted");
                });
        assertTrue(Diagnostics.text(false).isEmpty());
        assertTrue(Diagnostics.text(true).isEmpty());
    }

    /** Checks size fallback and simultaneous eviction of both views of each entry. */
    @Test
    void oversizedFormattingFallsBackToOriginalAndBothViewsEvictTogether() {
        capture();
        String large = "x".repeat(2 * 1024 * 1024);
        Diagnostics.append(
                Diagnostics.capture(),
                "filtered",
                () -> new Diagnostics.Rendered("first", large + large));
        assertEquals(Diagnostics.text(false), Diagnostics.text(true));
        assertTrue(Diagnostics.text(true).endsWith("first"));
        Diagnostics.append(
                Diagnostics.capture(), "filtered", () -> new Diagnostics.Rendered("second", large));
        Diagnostics.append(
                Diagnostics.capture(), "filtered", () -> new Diagnostics.Rendered("last", large));
        assertFalse(Diagnostics.text(false).contains("second"));
        assertTrue(Diagnostics.text(false).endsWith("last"));
        assertTrue(Diagnostics.text(true).endsWith(large));
    }

    /** Verifies that switching views preserves original spacing and decimal precision. */
    @Test
    void originalWhitespaceAndExactDecimalValuesSurviveViewChanges() {
        capture();
        String body = " { \"total\": 1234567890123456789.1200, \"items\":[{\"id\":\"xyz\"}]}  ";
        var trace = new HttpTrace(BASE + "/pa/v4/activation/create");
        trace.response(200, Map.of(), body, false);
        assertTrue(
                Diagnostics.text(true)
                        .endsWith(
                                """
                {
                  "total" : 1234567890123456789.1200,
                  "items" : [
                    {
                      "id" : "xyz"
                    }
                  ]
                }"""));
        assertTrue(Diagnostics.text().endsWith(body));
    }
}
