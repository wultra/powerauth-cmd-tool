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

import static java.nio.charset.StandardCharsets.UTF_8;

import com.wultra.authenticator.core.Client;
import com.wultra.authenticator.core.Failure;
import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.ProximityProof;
import com.wultra.authenticator.core.RejectionReason;
import com.wultra.authenticator.network.Transport;
import com.wultra.security.powerauth.crypto.client.v4.activation.PowerAuthClientActivation;
import com.wultra.security.powerauth.crypto.lib.enums.EcCurve;
import com.wultra.security.powerauth.crypto.lib.generator.HashBasedCounter;
import com.wultra.security.powerauth.crypto.lib.sdk.SdkConfiguration;
import com.wultra.security.powerauth.crypto.lib.util.KeyConvertor;
import com.wultra.security.powerauth.crypto.lib.v4.model.context.SharedSecretAlgorithm;
import com.wultra.security.powerauth.crypto.server.v4.activation.PowerAuthServerActivation;
import com.wultra.security.powerauth.lib.cmd.steps.pojo.ResultStatusObject;
import com.wultra.security.powerauth.lib.cmd.util.KeyDerivationUtil;
import com.wultra.security.powerauth.rest.api.model.response.v4.ServerPublicKeys;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.security.Security;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import javax.crypto.spec.SecretKeySpec;

/**
 * Tests token recovery, proximity prerequisites and persistence before operation decisions.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
class OperationsClientTest {
    private static final String PASSWORD = "test-password";
    private static final String URL = "https://example.test";

    /** Registers Bouncy Castle for the offline authentication steps. */
    @BeforeAll
    static void init() {
        Security.addProvider(new BouncyCastleProvider());
    }

    /**
     * Distinguishes access denials from service errors and limits token eviction to one
     * per sequence of HTTP 401 responses.
     */
    @SuppressWarnings("unchecked")
    @ParameterizedTest
    @CsvSource({
        "401,, true",
        "403,, true",
        "401, ERR_AUTHENTICATION, true",
        "403, ERR_AUTHENTICATION, true",
        "400, INVALID_ACTIVATION, true",
        "500, INVALID_ACTIVATION, false",
        "429, INVALID_ACTIVATION, false",
        "400, INVALID_OPERATION,  false"
    })
    void listDistinguishesAccessDenialsAndEvictsOnlyOnceOn401(
            int status, String code, boolean denied) {
        var state = new ResultStatusObject();
        state.setVersion(4L);
        var values = state.getJsonObject();
        String secret = Base64.getEncoder().encodeToString(new byte[32]);
        values.put("inboxTokenId", "test-token");
        values.put("inboxTokenSecret", secret);
        var saved = new AtomicInteger();
        String body =
                code == null
                        ? ""
                        : """
                {"status":"ERROR","responseObject":{"code":"%s"}}
                """
                                .formatted(code);
        Transport.Post post =
                (request, http) -> {
                    assertEquals(URL + "/api/auth/token/app/operation/list", request.getUri());
                    assertTrue(
                            request.getAuthorizationHeader()
                                    .contains((String) values.get("inboxTokenId")));
                    return new Transport.Reply(status, body.getBytes(UTF_8), Map.of());
                };
        var client =
                new OperationsClient(
                        URL,
                        URL,
                        null,
                        () -> state,
                        () -> {
                            assertFalse(values.containsKey("inboxTokenId"));
                            assertFalse(values.containsKey("inboxTokenSecret"));
                            saved.incrementAndGet();
                        },
                        post);

        if (denied) {
            assertFalse(
                    assertThrows(Client.OperationsAccessDenied.class, client::list)
                            .authenticationDenied);
        } else {
            assertEquals(
                    status, assertThrows(Transport.HttpFailure.class, client::list).httpStatus);
        }
        if (status == 401) {
            assertEquals(1, saved.get());
            assertFalse(values.containsKey("inboxTokenId"));
            assertFalse(values.containsKey("inboxTokenSecret"));
            // Supply a replacement directly to keep the second rejection offline.
            values.put("inboxTokenId", "replacement");
            values.put("inboxTokenSecret", secret);
            assertFalse(
                    assertThrows(Client.OperationsAccessDenied.class, client::list)
                            .authenticationDenied);
        }
        assertEquals(status == 401 ? 1 : 0, saved.get());
        assertEquals(status == 401 ? "replacement" : "test-token", values.get("inboxTokenId"));
        assertEquals(secret, values.get("inboxTokenSecret"));
    }

    /** Verifies that an unusable proof or clock stops linked approval before key access. */
    @Test
    void unusableLinkOrServerTimeFailsBeforeAccessingActivationKeys() {
        var client =
                new OperationsClient(
                        URL,
                        URL,
                        null,
                        () -> fail("Should not sign"),
                        () -> fail("Should not save"),
                        (req, http) -> fail("Should not send"));
        var op =
                new Operation(
                        "a",
                        "data",
                        "Title",
                        "Message",
                        java.util.List.of(),
                        null,
                        false,
                        "link",
                        true);
        var password = PASSWORD.toCharArray();
        long issued = System.currentTimeMillis();
        var time = new CmdEvents.ServerTime(issued, System.nanoTime(), issued + 60_000);
        var stale =
                new CmdEvents.ServerTime(
                        issued, System.nanoTime() - 31_000_000_000L, issued + 60_000);
        try (var proof = new ProximityProof("a", "00123456");
                var wrong = new ProximityProof("b", "00123456")) {
            assertThrows(Failure.class, () -> client.approveLinked(op, password, wrong, time));
            assertThrows(Failure.class, () -> client.approveLinked(op, new char[0], proof, time));
            assertThrows(Failure.class, () -> client.approveLinked(op, password, proof, null));
            assertThrows(Failure.class, () -> client.approveLinked(op, password, proof, stale));
            assertThrows(Failure.class, () -> client.approve(op, password));
            proof.close();
            assertThrows(Failure.class, () -> client.approveLinked(op, password, proof, time));
        }
    }

    /**
     * Checks that polling reuses a stored token and decisions save counters before transmission.
     */
    @SuppressWarnings("unchecked")
    @Test
    void decisionsPersistBeforeSendingAndListUsesPreloadedToken() throws Exception {
        var client = new PowerAuthClientActivation();
        var server = new PowerAuthServerActivation();
        var suite = SharedSecretAlgorithm.EC_P384_ML_L5;
        var ecDevice = client.generateDeviceEcKeyPair();
        var mlDevice = client.generateDevicePqcKeyPair(suite);
        var ecServer = server.generateEcServerKeyPair();
        var mlServer = server.generatePqcServerKeyPair(suite);
        var encoder = Base64.getEncoder();
        var publicKeys = new ServerPublicKeys();
        publicKeys.setEcdsa(
                encoder.encodeToString(
                        new KeyConvertor()
                                .convertPublicKeyToBytes(EcCurve.P384, ecServer.getPublic())));
        publicKeys.setMldsa(encoder.encodeToString(mlServer.getPublic().getEncoded()));
        var state = new ResultStatusObject();
        state.setVersion(4L);
        state.setCounter(0L);
        state.setCtrData(encoder.encodeToString(new HashBasedCounter("4.0").init()));
        state.setActivationId("test-device");
        state.setSharedSecretAlgorithm(suite.name());
        KeyDerivationUtil.deriveKeysV4(
                new SecretKeySpec(new java.security.SecureRandom().generateSeed(32), "AES"),
                state,
                publicKeys,
                ecDevice,
                mlDevice,
                PASSWORD);

        var random = new java.security.SecureRandom();
        state.getJsonObject().put("inboxTokenId", "test-token");
        state.getJsonObject()
                .put("inboxTokenSecret", encoder.encodeToString(random.generateSeed(32)));
        var sdk =
                new SdkConfiguration(
                        encoder.encodeToString(random.generateSeed(16)),
                        encoder.encodeToString(random.generateSeed(16)),
                        null,
                        null,
                        null,
                        null);
        var saved = new AtomicInteger();
        var sent = new AtomicInteger();
        var op =
                new Operation(
                        "test-id",
                        "original",
                        "Title",
                        "Message",
                        java.util.List.of(),
                        null,
                        true,
                        "");
        var operationsClient =
                new OperationsClient(
                        URL,
                        URL,
                        sdk,
                        () -> state,
                        () -> saved.set(state.getCounter().intValue()),
                        (req, http) -> {
                            int index = sent.getAndIncrement();
                            assertEquals(index, saved.get());
                            assertEquals("POST", req.getHttpMethod().name());
                            String action =
                                    java.util.List.of("list", "authorize", "cancel").get(index);
                            assertEquals(
                                    URL + "/api/auth/token/app/operation/" + action, req.getUri());
                            var body = (byte[]) req.getRequestObject();
                            String auth = req.getAuthorizationHeader();
                            if (index == 0) {
                                assertEquals("{}", new String(body, UTF_8));
                                assertTrue(auth.contains("test-token"));
                                return new Transport.Reply(
                                        "{\"status\":\"OK\",\"responseObject\":[]}"
                                                .getBytes(UTF_8));
                            }
                            assertEquals("/operation/" + action, req.getAuthenticationRequestUri());
                            assertArrayEquals(
                                    index == 1
                                            ? OperationCodec.approve(op)
                                            : OperationCodec.reject(op, RejectionReason.UNKNOWN),
                                    body);
                            assertTrue(
                                    auth.contains(
                                            index == 1 ? "possession_knowledge" : "possession\""));
                            assertFalse(auth.contains(PASSWORD));
                            return new Transport.Reply("{\"status\":\"OK\"}".getBytes(UTF_8));
                        });
        assertTrue(operationsClient.list().isEmpty());
        operationsClient.approve(op, PASSWORD.toCharArray());
        operationsClient.reject(op, RejectionReason.UNKNOWN);
        assertEquals(3, sent.get());
        var failed =
                new OperationsClient(
                        URL,
                        URL,
                        sdk,
                        () -> state,
                        () -> {
                            throw new java.io.IOException();
                        },
                        (req, http) -> fail("Request sent after a failed save"));
        assertThrows(java.io.IOException.class, () -> failed.reject(op, RejectionReason.UNKNOWN));
    }
}
