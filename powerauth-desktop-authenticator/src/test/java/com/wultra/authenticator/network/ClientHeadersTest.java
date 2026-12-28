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

import com.wultra.security.powerauth.lib.cmd.steps.context.RequestContext;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.IllformedLocaleException;
import java.util.List;
import java.util.Map;

/**
 * Checks how the desktop identity and selected language reach outgoing requests.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class ClientHeadersTest {
    /** Restores the default English headers for subsequent tests. */
    @AfterEach
    void restore() {
        ClientHeaders.setLanguage("en");
    }

    /** Verifies that language changes leave prepared requests and protocol headers intact. */
    @Test
    void ordinaryRequestsUseOneCoherentSnapshotAndPreserveProtocolHeaders() throws Exception {
        String url = "https://local.invalid/api/auth/token/app/operation/list";
        var request =
                RequestContext.builder()
                        .uri(url)
                        .requestObject(new byte[] {1, 2})
                        .httpHeaders(
                                Map.of(
                                        "accept-language",
                                        "old",
                                        "USER-AGENT",
                                        "old",
                                        "X-Test",
                                        "unchanged"))
                        .build();
        var before = Transport.prepare(request, new HttpTrace(url));
        ClientHeaders.setLanguage("cs-cz");
        var after = Transport.prepare(request, new HttpTrace(url));
        assertEquals(List.of("en"), before.headers().allValues("Accept-Language"));
        assertEquals(List.of("cs-CZ"), after.headers().allValues("Accept-Language"));
        assertEquals(List.of("unchanged"), after.headers().allValues("X-Test"));
        var agent = after.headers().allValues("User-Agent");
        assertEquals(1, agent.size());
        assertTrue(
                agent.getFirst()
                        .startsWith(
                                "PowerAuthNetworking/2.0.0 (cs-CZ; unknown) com.wultra.authenticator/"));
        assertEquals(
                before.headers().firstValue("User-Agent").orElseThrow().replace("(en;", "(cs-CZ;"),
                agent.getFirst());
        if (System.getProperty("os.name").startsWith("Mac")) {
            assertTrue(
                    agent.getFirst()
                            .matches(".*\\(Apple; macOS/[0-9.]+; (Mac|[A-Za-z]+[0-9]+,[0-9]+)\\)"));
        }
    }

    /** Run against the Maven classpath, where no manifest is available. */
    @Test
    void userAgentUsesTheNumericDesktopVersion() {
        var requested = System.getProperty("expectedDesktopVersion");
        assertNotNull(requested);
        var expected = requested.split("-", 2)[0];
        assertEquals(expected, ClientHeaders.APP_VERSION);
        assertTrue(
                ClientHeaders.snapshot()
                        .get("User-Agent")
                        .contains("com.wultra.authenticator/" + expected + " ("));
    }

    /** Checks that the user agent includes the packaged application identity. */
    @Test
    void desktopIdentityFollowsThePackagedClient() {
        ClientHeaders.setLanguage("cs", "com.bank.key");
        assertTrue(
                ClientHeaders.snapshot().get("User-Agent").contains("(cs; unknown) com.bank.key/"));
    }

    /** Verifies that invalid language tags leave the active headers unchanged. */
    @Test
    void invalidLanguageCannotInjectHeadersOrChangeTheCurrentChoice() {
        var before = ClientHeaders.snapshot();
        assertThrows(
                IllformedLocaleException.class,
                () -> ClientHeaders.setLanguage("en\r\nX-Header: test"));
        assertSame(before, ClientHeaders.snapshot());
    }
}
