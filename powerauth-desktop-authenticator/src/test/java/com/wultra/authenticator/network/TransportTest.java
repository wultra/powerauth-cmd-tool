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

import com.wultra.authenticator.core.ActivationCode;
import com.wultra.authenticator.core.Failure;
import com.wultra.security.powerauth.lib.cmd.steps.context.RequestContext;

import org.junit.jupiter.api.Test;

/**
 * Checks request admission, server error classification and activation code validation.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
class TransportTest {
    /** Verifies that unsafe service URLs fail during local request preparation. */
    @Test
    void refusesUntrustedUrlsBeforeNetwork() {
        for (String invalid :
                new String[] {
                    "http://test.invalid",
                    "https://user@test.invalid",
                    "https://test.invalid?x=3",
                    "https://test.invalid#x",
                    "file:///tmp/anything"
                }) {
            var request = RequestContext.builder().uri(invalid).build();
            assertThrows(Failure.class, () -> Transport.prepare(request, new HttpTrace(invalid)));
        }
    }

    /** Requires an unambiguous success envelope and keeps server text out of failures. */
    @Test
    void rejectsAmbiguousSuccessAndRedactsErrorMessages() {
        assertDoesNotThrow(() -> Transport.success("{\"status\":\"OK\"}".getBytes(UTF_8)));
        for (String data :
                new String[] {
                    "",
                    "null",
                    "{\"status\":\"ERROR\",\"message\":\"secret\"}",
                    "{\"status\":\"ERROR\",\"status\":\"OK\"}",
                    "{\"status\":\"OK\"} {}"
                }) {
            var failure =
                    assertThrows(Failure.class, () -> Transport.success(data.getBytes(UTF_8)));
            assertFalse(failure.getMessage().contains("secret"));
        }
        assertTrue(Transport.responseError(503, new byte[0]).offline);
    }

    /**
     * Checks that recognized credential errors retain retry semantics without exposing server text.
     */
    @Test
    void explicitAuthenticationDenialsSurviveTransportWithoutExposingTheServerMessage() {
        for (String code :
                new String[] {
                    "ERR_AUTHENTICATION", "AUTHENTICATION_ERROR", "POWERAUTH_AUTH_FAIL"
                }) {
            byte[] body =
                    """
                    {"status":"ERROR","responseObject":{"code":"%s","message":"private"}}
                    """
                            .formatted(code)
                            .getBytes(UTF_8);
            assertTrue(
                    assertThrows(Failure.class, () -> Transport.success(body))
                            .authenticationDenied);
            for (int http : new int[] {400, 401, 403}) {
                var failure = Transport.responseError(http, body);
                assertTrue(failure.authenticationDenied);
                assertFalse(failure.offline);
                assertFalse(failure.getMessage().contains("private"));
                assertEquals(
                        http, assertInstanceOf(Transport.HttpFailure.class, failure).httpStatus);
            }
            for (int http : new int[] {302, 404, 408, 429, 500, 503}) {
                assertFalse(Transport.responseError(http, body).authenticationDenied);
            }
        }
    }

    /** Verifies that HTTP status or an ambiguous body alone cannot prompt a password retry. */
    @Test
    void statusAloneOrAmbiguousResponsesCannotTriggerPasswordRetry() {
        for (String body :
                new String[] {
                    "",
                    "null",
                    "Authentication failed",
                    "{\"status\":\"ERROR\",\"responseObject\":{\"code\":\"INVALID_OPERATION\"}}",
                    "{\"status\":\"ERROR\",\"responseObject\":{\"message\":\"ERR_AUTHENTICATION\"}}",
                    "{\"responseObject\":{\"code\":\"ERR_AUTHENTICATION\"}}",
                    "{\"status\":\"OK\",\"responseObject\":{\"code\":\"ERR_AUTHENTICATION\"}}",
                    "{\"status\":\"ERROR\",\"responseObject\":{\"code\":\"ERR_AUTHENTICATION\",\"code\":\"ERR_AUTHENTICATION\"}}"
                }) {
            for (int http : new int[] {400, 401, 403}) {
                assertFalse(
                        Transport.responseError(http, body.getBytes(UTF_8)).authenticationDenied);
            }
        }
        var generic = new Failure("error.auth.device");
        assertEquals("Authentication failed. Check your device status.", generic.getMessage());
        assertFalse(generic.authenticationDenied);
        assertFalse(new Failure("error.network.unavailable", true, true).authenticationDenied);
    }

    /** Checks normalization of known activation codes and rejection of corrupted input. */
    @Test
    void activationCodeVectorsAndCorruption() throws Exception {
        for (String code :
                new String[] {
                    "W65WE-3T7VI-7FBS2-A4OYA", "55555-55555-55555-55YMA", "X3TS3-TI35Z-JZDNT-TRPFA"
                }) {
            assertEquals(
                    code,
                    ActivationCode.validate(" " + code.toLowerCase(java.util.Locale.ROOT) + " "));
        }
        for (String bad :
                new String[] {
                    "",
                    "ABCDE-ABCDE-ABCDE-ABCDE",
                    "AAAAA-AAAAA-AAAAA-AAAAB",
                    "W65WE-3T7VI-7FBS2-A4O2A",
                    "W65WE-3T7V1-7FBS2-A4OYA"
                }) {
            assertThrows(Failure.class, () -> ActivationCode.validate(bad));
        }
    }
}
