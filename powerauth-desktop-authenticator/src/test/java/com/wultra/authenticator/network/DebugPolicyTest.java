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

import static com.wultra.authenticator.diagnostics.BuildFeatures.DEBUG_ENABLED;

import static org.junit.jupiter.api.Assertions.*;

import static java.nio.charset.StandardCharsets.UTF_8;

import com.wultra.authenticator.Authenticator;
import com.wultra.authenticator.diagnostics.Diagnostics;
import com.wultra.authenticator.diagnostics.LinkTrace;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.URI;
import java.util.List;
import java.util.Map;

/**
 * Runs in both builds, even when the optional trace viewer tests do not apply.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class DebugPolicyTest {
    /** Verifies that launch flags cannot enable diagnostics in a build that excludes them. */
    @Test
    void launchFlagsCannotOverrideTheBuild() {
        assertFalse(Authenticator.Options.parse(new String[] {"--config", "test.json"}).debug());
        for (String[] args :
                List.of(new String[] {"--debug"}, new String[] {"--debug", "--unmasked"})) {
            if (DEBUG_ENABLED) assertTrue(Authenticator.Options.parse(args).debug());
            else
                assertThrows(
                        IllegalArgumentException.class, () -> Authenticator.Options.parse(args));
        }
    }

    /** Checks that runtime capture switches obey the compiled diagnostic policy. */
    @Test
    void explicitOptInCannotOverrideTheBuild() {
        var output = new ByteArrayOutputStream();
        PrintStream original = System.err;
        try (var console = new PrintStream(output, true, UTF_8)) {
            System.setErr(console);
            Diagnostics.start(true, true);
            Diagnostics.setEnabled(true);
            Diagnostics.setUnmasked(true);
            assertEquals(DEBUG_ENABLED, Diagnostics.enabled());
            assertEquals(DEBUG_ENABLED, Diagnostics.unmasked());
            assertEquals(DEBUG_ENABLED, Diagnostics.consoleUnmasked());
            assertEquals(DEBUG_ENABLED, Diagnostics.capture() != null);

            // A new ticket outside the current session must never trigger even lazy rendering.
            var forged = new Diagnostics.Capture(true);
            Diagnostics.append(forged, "forged", () -> fail("Unexpected diagnostic rendering"));
            Diagnostics.appendPlaintext(forged, new Diagnostics.Rendered("forged"));
            assertTrue(Diagnostics.text().isEmpty());

            var bodies = new HttpTrace.Bodies();
            assertEquals(DEBUG_ENABLED, bodies.enabled());
            bodies.beforeEncryption("Example", "plain-marker".getBytes(UTF_8));
            var trace = bodies.exchange("https://test.invalid/pa/v4/activation/create");
            trace.request(Map.of(), "request-marker".getBytes(UTF_8));
            bodies.emit(trace);
            trace.response(200, Map.of(), "response-marker", false);
            LinkTrace.received(
                            URI.create(
                                    "wultra-authenticator://operation?oid=link-marker&potp=000000"))
                    .accept("outcome-marker");
            for (String text :
                    List.of(Diagnostics.text(), Diagnostics.text(true), output.toString(UTF_8))) {
                if (!DEBUG_ENABLED) assertTrue(text.isEmpty());
                for (String value :
                        List.of(
                                "plain-marker",
                                "request-marker",
                                "response-marker",
                                "link-marker",
                                "outcome-marker")) {
                    assertEquals(DEBUG_ENABLED, text.contains(value), value);
                }
            }
        } finally {
            System.setErr(original);
            Diagnostics.start(false);
        }
    }
}
