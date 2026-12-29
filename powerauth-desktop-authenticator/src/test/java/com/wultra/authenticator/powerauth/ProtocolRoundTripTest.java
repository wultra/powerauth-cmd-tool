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
import com.wultra.authenticator.core.DeviceStatus;
import com.wultra.authenticator.core.Failure;
import com.wultra.authenticator.core.ProximityProof;
import com.wultra.authenticator.core.RejectionReason;
import com.wultra.authenticator.diagnostics.BuildFeatures;
import com.wultra.authenticator.diagnostics.Diagnostics;
import com.wultra.authenticator.network.HttpTrace;
import com.wultra.authenticator.network.TestHttp;
import com.wultra.authenticator.network.Transport;
import com.wultra.authenticator.storage.Vault;
import com.wultra.security.powerauth.crypto.lib.config.AuthenticationCodeConfiguration;
import com.wultra.security.powerauth.crypto.lib.encryptor.EncryptorFactory;
import com.wultra.security.powerauth.crypto.lib.encryptor.ServerEncryptor;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptorId;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptorParameters;
import com.wultra.security.powerauth.crypto.lib.enums.*;
import com.wultra.security.powerauth.crypto.lib.generator.HashBasedCounter;
import com.wultra.security.powerauth.crypto.lib.model.ActivationStatusBlobInfo;
import com.wultra.security.powerauth.crypto.lib.util.KeyConvertor;
import com.wultra.security.powerauth.crypto.lib.v4.encryptor.model.context.AeadSecrets;
import com.wultra.security.powerauth.crypto.lib.v4.encryptor.model.request.AeadEncryptedRequest;
import com.wultra.security.powerauth.crypto.lib.v4.encryptor.model.response.AeadEncryptedResponse;
import com.wultra.security.powerauth.crypto.lib.v4.model.context.SharedSecretAlgorithm;
import com.wultra.security.powerauth.crypto.server.v4.activation.PowerAuthServerActivation;
import com.wultra.security.powerauth.crypto.server.v4.authentication.PowerAuthServerAuthentication;
import com.wultra.security.powerauth.crypto.server.v4.keyfactory.PowerAuthServerKeyFactory;
import com.wultra.security.powerauth.crypto.server.v4.token.ServerTokenGenerator;
import com.wultra.security.powerauth.crypto.server.v4.token.ServerTokenVerifier;
import com.wultra.security.powerauth.http.PowerAuthAuthorizationHttpHeader;
import com.wultra.security.powerauth.http.PowerAuthHttpBody;
import com.wultra.security.powerauth.http.PowerAuthTokenHttpHeader;
import com.wultra.security.powerauth.lib.cmd.consts.StepLoggerType;
import com.wultra.security.powerauth.lib.cmd.header.PowerAuthHeaderFactory;
import com.wultra.security.powerauth.lib.cmd.logging.StepLoggerFactory;
import com.wultra.security.powerauth.lib.cmd.status.ResultStatusService;
import com.wultra.security.powerauth.lib.cmd.steps.PrepareActivationStep;
import com.wultra.security.powerauth.lib.cmd.steps.context.RequestContext;
import com.wultra.security.powerauth.lib.cmd.util.HttpUtil;
import com.wultra.security.powerauth.rest.api.model.entity.ActivationType;
import com.wultra.security.powerauth.rest.api.model.request.v4.*;
import com.wultra.security.powerauth.rest.api.model.response.v4.*;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import tools.jackson.databind.json.JsonMapper;

import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;

import javax.crypto.SecretKey;

/**
 * Synthetic server with real cryptographic steps. Neither HTTP nor OS credential services are used.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class ProtocolRoundTripTest {
    private static final String ACTIVATION = UUID.randomUUID().toString();
    private static final String CODE = "W65WE-3T7VI-7FBS2-A4OYA";
    private static final String PASSWORD = " a 9 Č🗝 ";
    private static final String NEW_PASSWORD = " nová 🗝 7 ";
    private static final String CHANGE_PATH = "/pa/v4/password/change";
    private static final String CHANGE_RESOURCE = "/pa/password/change";
    private static final byte[] OK = "{\"status\":\"OK\"}".getBytes(UTF_8);
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Base64.Encoder B64 = Base64.getEncoder();
    private static final Base64.Decoder DECODE = Base64.getDecoder();
    private final PowerAuthServerKeyFactory factory = new PowerAuthServerKeyFactory();
    private final PowerAuthServerActivation server = new PowerAuthServerActivation();
    private boolean denyRemoval;
    private final Vault.Keys deviceKeys =
            new Vault.Keys() {
                private byte[] key;

                /** Returns a copy of the device key retained across simulated restarts. */
                public Optional<byte[]> load() {
                    return Optional.ofNullable(key).map(byte[]::clone);
                }

                /** Stores a private copy of the new device key. */
                public void add(byte[] fresh) {
                    key = fresh.clone();
                }

                /** Deletes the device key or simulates a locked credential store. */
                public void remove() throws java.io.IOException {
                    if (denyRemoval) throw new java.io.IOException("Key store locked");
                    key = null;
                }
            };
    @TempDir Path home;
    private InMemoryKeyService keys;
    private SecretKey shared;
    private SecretKey changedKnowledge;
    private byte[] counter;
    private byte[] tokenSecret;
    private String tokenId;
    private boolean committed, confirmed, expectLinkedApproval, requireScan, showWarnings;
    private int tokenCalls, signedCalls;
    private final List<String> expectedTrace = new ArrayList<>();

    /** Records exact server plaintext for comparison without printing the trace on failure. */
    private void expectBody(String heading, byte[] body) {
        expectedTrace.add(heading + "\n" + new String(body, UTF_8));
    }

    /** Records the expected request and response lines for a simulated endpoint. */
    private void expectHttp(String path, int status) {
        var target = "POST " + keys.config().enrollmentUrl() + path;
        expectedTrace.add("REQUEST   " + target);
        expectedTrace.add("RESPONSE  HTTP " + status + "  " + target);
    }

    /** Checks that both views stay empty when the same protocol calls run without diagnostics. */
    private static boolean expectTrace() {
        if (BuildFeatures.DEBUG_ENABLED) return true;
        assertTrue(Diagnostics.text().isEmpty());
        assertTrue(Diagnostics.text(true).isEmpty());
        return false;
    }

    /** Checks the order, body boundaries and number of plaintext trace entries. */
    private void verifyTrace(String text) {
        int next = 0;
        for (String expected : expectedTrace) {
            int position = text.indexOf(expected, next);
            assertTrue(
                    position >= 0,
                    "Missing, changed or out of order: "
                            + expected.lines().findFirst().orElseThrow());
            next = position + expected.length();
            if (expected.contains("\n")) {
                assertTrue(
                        next == text.length() || text.charAt(next) == '\n',
                        "Unexpected data after JSON body");
            }
        }
        for (String heading : List.of("BEFORE ENCRYPTION", "AFTER DECRYPTION")) {
            assertEquals(
                    expectedTrace.stream().filter(entry -> entry.startsWith(heading)).count(),
                    text.lines().filter(line -> line.contains(heading)).count(),
                    heading);
        }
    }

    /** Adds distinctive whitespace to expose any reserialization of the server response. */
    private static byte[] responseJson(Object value) {
        String encoded = JSON.writeValueAsString(value);
        return ("{  " + encoded.substring(1)).getBytes(UTF_8);
    }

    /** Compares the desktop activation request with the standard CMD step for each hybrid suite. */
    @ParameterizedTest
    @EnumSource(
            value = SharedSecretAlgorithm.class,
            names = {"EC_P384_ML_L3", "EC_P384_ML_L5"})
    void tracingPreservesTheCmdActivationRequest(SharedSecretAlgorithm suite)
            throws Exception {
        try (var service = new InMemoryKeyService(suite)) {
            keys = service;
            try (var session = session()) {
                var factory = new PowerAuthHeaderFactory();
                var logs = new StepLoggerFactory(StepLoggerType.DISABLED);
                ResultStatusService noStore = ignored -> fail("Unexpected CMD persistence");
                var reference = new PrepareActivationStep(factory, noStore, logs);
                var expected = activationShape(reference, session);
                Diagnostics.setEnabled(true);
                try {
                    Diagnostics.setUnmasked(true);
                    var bodies = new HttpTrace.Bodies();
                    assertEquals(BuildFeatures.DEBUG_ENABLED, bodies.enabled());
                    var traced = EncryptedSteps.activation(factory, noStore, logs, bodies);
                    assertEquals(expected, activationShape(traced, session));
                } finally {
                    Diagnostics.setEnabled(false);
                }
            }
        }
    }

    /** Normalizes random key material to byte lengths before comparing decrypted requests. */
    private Object activationShape(PrepareActivationStep step, CmdSession session)
            throws Exception {
        var events = new CmdEvents(keys.config().enrollmentUrl());
        var context =
                events.prepare(
                        () ->
                                step.prepareStepContext(
                                        events, session.activationModel(CODE).toMap()));
        events.verify(context);
        var request = context.getRequestContext();
        var activation = decryptActivation(HttpUtil.toRequestBytes(request.getRequestObject()));
        var data = activation.data();
        // Keep all non-random fields. Compare the public key formats and sizes across independent
        // runs.
        var device = data.getDevicePublicKeys();
        device.setEcdsa(Integer.toString(DECODE.decode(device.getEcdsa()).length));
        device.setMldsa(Integer.toString(DECODE.decode(device.getMldsa()).length));
        var sharedRequest = data.getSharedSecretRequest();
        sharedRequest.setEncapsulationKeys(
                sharedRequest.getEncapsulationKeys().stream()
                        .map(key -> Integer.toString(DECODE.decode(key).length))
                        .toList());
        return List.of(request.getUri(), request.getHttpHeaders(), JSON.writeValueAsString(data));
    }

    /**
     * Verifies that a failed inner decryption leaves only the outer response plaintext in the log.
     */
    @Test
    void invalidInnerResponseEmitsOnlyTheSuccessfullyDecryptedOuterLayer() throws Exception {
        Diagnostics.setEnabled(true);
        Diagnostics.setUnmasked(true);
        try (var service = new InMemoryKeyService()) {
            keys = service;
            Transport.Post invalid =
                    (request, http) ->
                            assertDoesNotThrow(
                                    () -> {
                                        var activation =
                                                decryptActivation(TestHttp.publishedBody(http));
                                        var outer = new ActivationLayer1Response();
                                        outer.setActivationData(
                                                new AeadEncryptedResponse(
                                                        "AA==", System.currentTimeMillis()));
                                        byte[] plain1 = responseJson(outer);
                                        expectHttp("/pa/v4/activation/create", 200);
                                        expectBody("AFTER DECRYPTION  Activation layer 1", plain1);
                                        return new Transport.Reply(
                                                JSON.writeValueAsBytes(
                                                        activation
                                                                .outer()
                                                                .encryptResponse(plain1)));
                                    });
            var config = keys.config();
            try (var session =
                    new CmdSession(
                            config, Vault.open(home, config.profileId(), deviceKeys), invalid)) {
                assertThrows(Exception.class, () -> session.activate(CODE, PASSWORD.toCharArray()));
                assertEquals(DeviceStatus.UNACTIVATED, session.status());
                if (!expectTrace()) return;
                var log = Diagnostics.text();
                verifyTrace(log);
                assertTrue(log.contains("Response rejected by client"));
                assertFalse(log.contains("AFTER DECRYPTION  Activation layer 2"));
            }
        } finally {
            Diagnostics.setEnabled(false);
        }
    }

    /**
     * Exercises enrollment, external commit, confirmation, decisions and removal across restarts.
     */
    @ParameterizedTest
    @EnumSource(
            value = SharedSecretAlgorithm.class,
            names = {"EC_P384_ML_L3", "EC_P384_ML_L5"})
    void enrollRestartCommitConfirmPollDecideRestartAndRemove(SharedSecretAlgorithm suite)
            throws Exception {
        try (var service = new InMemoryKeyService(suite)) {
            keys = service;
            String fingerprint;
            try (var session = session()) {
                assertEquals(DeviceStatus.UNACTIVATED, session.status());
                session.activate(CODE, PASSWORD.toCharArray());
                assertEquals(DeviceStatus.PENDING, session.status());
                fingerprint = session.fingerprint();
                assertFalse(fingerprint.isBlank());
            }
            committed = true;
            try (var session = session()) {
                assertEquals(fingerprint, session.fingerprint());
                assertEquals(DeviceStatus.CONFIRMATION_REQUIRED, session.status());
                session.confirm(PASSWORD.toCharArray());
                assertEquals(DeviceStatus.ACTIVE, session.status());
                var operationsClient = operationsClient(session);
                var operation = operationsClient.list().getFirst();
                assertTrue(operation.canApprove());
                operationsClient.approve(operation, PASSWORD.toCharArray());
                assertEquals(1, tokenCalls);
            }
            try (var session = session()) {
                assertEquals(DeviceStatus.ACTIVE, session.status());
                var operationsClient = operationsClient(session);
                var operation = operationsClient.list().getFirst();
                assertEquals(1, tokenCalls, "The protected token should survive a restart");
                operationsClient.reject(operation, RejectionReason.UNEXPECTED_OPERATION);
                session.remove(PASSWORD.toCharArray());
                assertEquals(DeviceStatus.UNACTIVATED, session.status());
                assertTrue(deviceKeys.load().isEmpty());
                assertEquals(5, signedCalls);
                assertEquals(
                        4,
                        keys.requests(),
                        "One application key plus a new activation key per session");
            }
        }
    }

    /** Checks that failed code lookup leaves neither a registration nor decrypted response data. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void failedCodeLookupLeavesNoActivationAndNoDecryptedResponse(boolean unmasked)
            throws Exception {
        Diagnostics.setEnabled(true);
        Diagnostics.setUnmasked(unmasked);
        try (var service = new InMemoryKeyService(SharedSecretAlgorithm.EC_P384_ML_L3)) {
            keys = service;
            var config = keys.config();
            var calls = new ArrayList<String>();
            Transport.Post reject =
                    (request, http) -> {
                        calls.add(http.uri().getPath());
                        assertDoesNotThrow(() -> decryptActivation(TestHttp.publishedBody(http)));
                        expectHttp("/pa/v4/activation/create", 400);
                        return new Transport.Reply(
                                400,
                                """
                        {"status":"ERROR","responseObject":{"code":"ERR_ACTIVATION","message":"POWER_AUTH_ACTIVATION_INVALID"}}
                        """
                                        .getBytes(UTF_8),
                                Map.of());
                    };
            try (var session =
                    new CmdSession(
                            config, Vault.open(home, config.profileId(), deviceKeys), reject)) {
                var failure =
                        assertThrows(
                                Failure.class,
                                () ->
                                        session.activate(
                                                " " + CODE.toLowerCase(Locale.ROOT) + " ",
                                                PASSWORD.toCharArray()));
                assertEquals(
                        400, assertInstanceOf(Transport.HttpFailure.class, failure).httpStatus);
                assertFalse(failure.offline);
                assertTrue(failure.getMessage().contains("profile"));
                assertFalse(failure.getMessage().contains("POWER_AUTH"));
                assertEquals(DeviceStatus.UNACTIVATED, session.status());
            }
            try (var reopened = session()) {
                assertEquals(DeviceStatus.UNACTIVATED, reopened.status());
            }
            assertEquals(List.of("/pa/v4/activation/create"), calls);
            if (!expectTrace()) return;
            String log = Diagnostics.text();
            for (String part :
                    List.of("HTTP 400", "ERR_ACTIVATION", "POWER_AUTH_ACTIVATION_INVALID")) {
                assertTrue(log.contains(part));
            }
            assertFalse(log.contains(PASSWORD));
            assertFalse(log.contains(config.sdk().appSecret()));
            assertFalse(log.contains("AFTER DECRYPTION"));
            if (unmasked) {
                verifyTrace(log);
                assertTrue(log.contains(CODE));
            } else {
                for (String secret :
                        List.of(
                                CODE,
                                config.sdk().appKey(),
                                "encryptedData",
                                "BEFORE ENCRYPTION")) {
                    assertFalse(log.contains(secret));
                }
            }
        } finally {
            Diagnostics.setEnabled(false);
        }
    }

    /** Compares unmasked activation, status and token traces to the server's actual plaintext. */
    @ParameterizedTest
    @EnumSource(
            value = SharedSecretAlgorithm.class,
            names = {"EC_P384_ML_L3", "EC_P384_ML_L5"})
    void unmaskedTraceMatchesBothActivationLayersStatusAndToken(SharedSecretAlgorithm suite)
            throws Exception {
        Diagnostics.setEnabled(true);
        Diagnostics.setUnmasked(true);
        try (var service = new InMemoryKeyService(suite)) {
            keys = service;
            try (var session = session()) {
                session.activate(CODE, PASSWORD.toCharArray());
                assertEquals(DeviceStatus.PENDING, session.status());
                committed = true;
                assertEquals(DeviceStatus.CONFIRMATION_REQUIRED, session.status());
                session.confirm(PASSWORD.toCharArray());
                assertEquals(DeviceStatus.ACTIVE, session.status());
                var operationsClient = operationsClient(session);
                var operation = operationsClient.list().getFirst();
                operationsClient.approve(operation, PASSWORD.toCharArray());
                assertEquals(
                        2,
                        keys.requests(),
                        "The three status requests and token creation share one key");
                if (!expectTrace()) return;
                String text = Diagnostics.text();
                verifyTrace(text);
                String pretty = Diagnostics.text(true);
                long keystoreMessages =
                        text.lines()
                                .filter(
                                        line ->
                                                line.contains(
                                                        "POST "
                                                                + keys.config().enrollmentUrl()
                                                                + "/pa/v4/keystore/create"))
                                .count();
                assertEquals(4, keystoreMessages, "One request and response for each scope");
                assertEquals(
                        keystoreMessages,
                        pretty.lines().filter("Decoded JWT payload (unverified)"::equals).count());
                for (String section :
                        List.of(
                                "BEFORE ENCRYPTION  Activation layer 2",
                                "BEFORE ENCRYPTION  Activation layer 1",
                                "AFTER DECRYPTION  Activation layer 1",
                                "AFTER DECRYPTION  Activation layer 2")) {
                    assertTrue(pretty.contains(section + "\n{\n  \""), section);
                }
                for (String field :
                        List.of(
                                "sharedSecretRequest",
                                "sharedSecretResponse",
                                "iat_ms",
                                "exp_ms",
                                "challenge",
                                "applicationKey",
                                "sub",
                                "identityAttributes",
                                "activationData",
                                "devicePublicKeys")) {
                    assertTrue(pretty.contains("\"" + field + "\" : "), field);
                }
                assertTrue(pretty.contains("\"algorithm\" : \"" + suite.name() + "\""));
                assertTrue(pretty.contains(CODE));
                assertEquals(text, Diagnostics.text(false));
                int position = -1;
                for (String endpoint :
                        List.of(
                                "/pa/v4/keystore/create",
                                "/pa/v4/activation/create",
                                "/pa/v4/activation/status",
                                "/pa/v4/activation/confirm",
                                "/pa/v4/token/create",
                                "/api/auth/token/app/operation/list",
                                "/api/auth/token/app/operation/authorize")) {
                    int next =
                            text.indexOf(
                                    "REQUEST   POST " + keys.config().enrollmentUrl() + endpoint,
                                    position + 1);
                    assertTrue(next > position, endpoint);
                    position = next;
                }
                assertEquals(text.split("REQUEST   POST").length, text.split("RESPONSE  ").length);
                assertTrue(text.contains("Reconstructed from CMD response"));
                assertTrue(text.contains("jwt"));
                assertTrue(text.contains("encryptedData"));
                assertTrue(text.contains("possession_knowledge"));
                assertTrue(text.contains(operation.data()));
                assertTrue(text.contains(tokenId));
                assertTrue(text.contains(CODE));
                assertTrue(text.contains(B64.encodeToString(tokenSecret)));
                var state = session.state();
                for (String secret :
                        List.of(
                                PASSWORD.strip(),
                                keys.config().sdk().appSecret(),
                                state.getEncryptedEcDevicePrivateKey(),
                                state.getEncryptedPqcDevicePrivateKey(),
                                state.getKnowledgeFactorKeyEncrypted(),
                                state.getPossessionFactorKey(),
                                state.getStatusBlobMacKey(),
                                state.getSharedInfo2Key(),
                                state.getTemporaryKeyActSignRequestKey(),
                                B64.encodeToString(shared.getEncoded()),
                                B64.encodeToString(deviceKeys.load().orElseThrow()),
                                "PRIVATE KEY",
                                "PrivateKey")) {
                    assertFalse(
                            text.contains(secret) || pretty.contains(secret),
                            "Local secret exposed in HTTP trace");
                }
            }
        } finally {
            Diagnostics.setEnabled(false);
        }
    }

    /** Verifies that filtered and disabled capture keep activation and token data private. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void disabledAndFilteredModesKeepBothActivationLayersAndTokenPrivate(boolean filtered)
            throws Exception {
        Diagnostics.start(false);
        Diagnostics.setEnabled(filtered);
        try (var service = new InMemoryKeyService()) {
            keys = service;
            committed = true;
            try (var session = session()) {
                session.activate(CODE, PASSWORD.toCharArray());
                assertEquals(DeviceStatus.CONFIRMATION_REQUIRED, session.status());
                session.confirm(PASSWORD.toCharArray());
                assertEquals(DeviceStatus.ACTIVE, session.status());
                operationsClient(session).list();
                String text = Diagnostics.text();
                assertEquals(text, Diagnostics.text(true));
                assertFalse(text.contains("Decoded JWT payload"));
                assertEquals(filtered && BuildFeatures.DEBUG_ENABLED, text.contains("HTTP 200"));
                if (!filtered || !BuildFeatures.DEBUG_ENABLED) assertTrue(text.isEmpty());
                for (String secret :
                        List.of(
                                "BEFORE ENCRYPTION",
                                "AFTER DECRYPTION",
                                "devicePublicKeys",
                                "identityAttributes",
                                "serverPublicKeys",
                                "activationStatus",
                                "encryptedData",
                                PASSWORD.strip(),
                                CODE,
                                ACTIVATION,
                                tokenId,
                                B64.encodeToString(tokenSecret),
                                keys.config().sdk().appKey(),
                                keys.config().sdk().appSecret())) {
                    assertFalse(text.contains(secret), "Plaintext exposed outside unmasked mode");
                }
            }
        } finally {
            Diagnostics.setEnabled(false);
        }
    }

    /** Requires active status before authenticating a linked approval and its complete proof. */
    @ParameterizedTest
    @EnumSource(
            value = SharedSecretAlgorithm.class,
            names = {"EC_P384_ML_L3", "EC_P384_ML_L5"})
    void authenticatedLinkRequiresAnActivePreflightAndSignsTheCompleteBody(
            SharedSecretAlgorithm suite) throws Exception {
        verifyLinkedApproval(suite, true);
    }

    /** Checks that a supplied browser proof is signed even without a mandatory scan screen. */
    @ParameterizedTest
    @EnumSource(
            value = SharedSecretAlgorithm.class,
            names = {"EC_P384_ML_L3", "EC_P384_ML_L5"})
    void authenticatedLinkSignsTheProofWithoutAScanScreen(SharedSecretAlgorithm suite)
            throws Exception {
        verifyLinkedApproval(suite, false);
    }

    /** Exercises a linked approval with ordered warnings and reversed decision buttons. */
    @ParameterizedTest
    @EnumSource(
            value = SharedSecretAlgorithm.class,
            names = {"EC_P384_ML_L3", "EC_P384_ML_L5"})
    void signedLinkedApprovalWithWarningsAndFlippedButtons(SharedSecretAlgorithm suite)
            throws Exception {
        showWarnings = true;
        verifyLinkedApproval(suite, true);
    }

    /** Checks the proof, signed payload and status requirements for a linked payment. */
    private void verifyLinkedApproval(SharedSecretAlgorithm suite, boolean scanRequired)
            throws Exception {
        try (var service = new InMemoryKeyService(suite)) {
            keys = service;
            committed = true;
            expectLinkedApproval = true;
            // A key older than the 30-second proximity window must still allow a fresh status
            // clock.
            keys.issuedAgoMillis = 60_000;
            requireScan = scanRequired;
            try (var session = session()) {
                session.activate(CODE, PASSWORD.toCharArray());
                assertEquals(DeviceStatus.CONFIRMATION_REQUIRED, session.status());
                assertNull(session.takeStatusTime());
                session.confirm(PASSWORD.toCharArray());
                assertEquals(DeviceStatus.ACTIVE, session.status());
                var operationsClient = operationsClient(session);
                var operation = operationsClient.list().getFirst();
                assertEquals(showWarnings, operation.needsReview());
                assertEquals(!scanRequired, operation.canApprove());
                assertTrue(operation.linkEligible());
                try (var proof = new ProximityProof(operation.id(), "00123456")) {
                    assertEquals(DeviceStatus.ACTIVE, session.status());
                    assertEquals(operation, operationsClient.list().getFirst());
                    var time = session.takeStatusTime();
                    assertNotNull(time);
                    assertTrue(time.now().isAfter(Instant.now().minusSeconds(10)));
                    assertEquals(2, keys.requests());
                    assertNull(session.takeStatusTime());
                    operationsClient.approveLinked(operation, PASSWORD.toCharArray(), proof, time);
                    assertEquals(3, signedCalls, "Confirmation, token and linked approval");
                }

                // If the proof expires while the signed counter is saved, never dispatch the
                // request.
                try (var proof = new ProximityProof(operation.id(), "00123456")) {
                    assertEquals(DeviceStatus.ACTIVE, session.status());
                    var config = keys.config();
                    var canceled =
                            new OperationsClient(
                                    config.operationsUrl(),
                                    config.enrollmentUrl(),
                                    config.sdk(),
                                    session::state,
                                    () -> {
                                        session.save();
                                        proof.close();
                                    },
                                    (req, http) -> fail("Sent an expired proof"));
                    assertThrows(
                            Failure.class,
                            () ->
                                    canceled.approveLinked(
                                            operation,
                                            PASSWORD.toCharArray(),
                                            proof,
                                            session.takeStatusTime()));
                    assertFalse(proof.fresh());
                    assertEquals(3, signedCalls);
                }
            }
        }
    }

    /** Verifies key renewal near expiry and after reset while checking nonce independence. */
    @Test
    void renewsNearExpiryAndAfterResetWithIndependentRequestNonces() throws Exception {
        try (var service = new InMemoryKeyService()) {
            keys = service;
            var nonces = new HashSet<String>();
            var ids = new ArrayList<String>();
            var config = keys.config();
            Transport.Post post =
                    (request, http) -> {
                        if (request.getUri().endsWith("/activation/status")) {
                            var encrypted =
                                    JSON.readValue(
                                            TestHttp.publishedBody(http),
                                            AeadEncryptedRequest.class);
                            assertTrue(
                                    nonces.add(encrypted.getNonce()),
                                    "Reused a status request nonce");
                            ids.add(encrypted.getTemporaryKeyId());
                        }
                        return handle(request, http);
                    };
            try (var session =
                    new CmdSession(
                            config, Vault.open(home, config.profileId(), deviceKeys), post)) {
                session.activate(CODE, PASSWORD.toCharArray());
                keys.lifetimeMillis = 8_000;
                assertEquals(DeviceStatus.PENDING, session.status());
                keys.lifetimeMillis = 300_000;
                assertEquals(DeviceStatus.PENDING, session.status());
                assertEquals(DeviceStatus.PENDING, session.status());
                assertNotEquals(ids.get(0), ids.get(1), "Renew inside the safety margin");
                assertEquals(ids.get(1), ids.get(2), "Reuse the new key for polling");
                assertEquals(3, keys.requests());
                session.reset();
                session.activate(CODE, PASSWORD.toCharArray());
                assertEquals(DeviceStatus.PENDING, session.status());
                assertEquals(5, keys.requests(), "Reset must discard both key scopes");
                assertNotEquals(ids.get(1), ids.get(3));
            }
        }
    }

    /** Checks that a failed key deletion cannot restore an erased registration. */
    @Test
    void deniedKeyRemovalCannotResurrectAnErasedActivation() throws Exception {
        try (var service = new InMemoryKeyService()) {
            keys = service;
            try (var session = session()) {
                session.activate(CODE, PASSWORD.toCharArray());
                denyRemoval = true;
                assertThrows(java.io.IOException.class, session::reset);
                assertTrue(deviceKeys.load().isPresent());
                assertThrows(IllegalStateException.class, session::save);
                assertEquals(DeviceStatus.UNACTIVATED, session.status());
            }
            try (var session = session()) {
                assertEquals(DeviceStatus.UNACTIVATED, session.status());
            }
        }
    }

    /** Verifies that an invalid server signature prevents caching the temporary key. */
    @Test
    void invalidSignatureCannotSeedTheCache() throws Exception {
        try (var service = new InMemoryKeyService()) {
            keys = service;
            try (var session = session()) {
                session.activate(CODE, PASSWORD.toCharArray());
                keys.invalidSignature = true;
                assertThrows(Failure.class, session::status);
                assertNull(session.takeStatusTime());
                keys.invalidSignature = false;
                assertEquals(DeviceStatus.PENDING, session.status());
                assertEquals(3, keys.requests());
            }
        }
    }

    /** Ensures key rejection triggers renewal on the next request without replaying enrollment. */
    @Test
    void temporaryKeyRejectionInvalidatesOnlyForANewRequestWithoutReplayingActivation()
            throws Exception {
        try (var service = new InMemoryKeyService()) {
            keys = service;
            var calls = new ArrayList<String>();
            var config = keys.config();
            Transport.Post post =
                    (request, http) -> {
                        var encrypted =
                                JSON.readValue(
                                        TestHttp.publishedBody(http), AeadEncryptedRequest.class);
                        calls.add(encrypted.getTemporaryKeyId());
                        String message =
                                calls.size() == 1
                                        ? "POWER_AUTH_ACTIVATION_INVALID"
                                        : "POWER_AUTH_TEMPORARY_KEY_FAILURE";
                        return new Transport.Reply(
                                400,
                                """
                        {"status":"ERROR","responseObject":{"code":"ERR_ACTIVATION","message":"%s"}}
                        """
                                        .formatted(message)
                                        .getBytes(UTF_8),
                                Map.of());
                    };
            try (var session =
                    new CmdSession(
                            config, Vault.open(home, config.profileId(), deviceKeys), post)) {
                for (int i = 1; i <= 3; i++) {
                    assertThrows(
                            Transport.HttpFailure.class,
                            () -> session.activate(CODE, PASSWORD.toCharArray()));
                    assertEquals(i, calls.size(), "No automatic retry");
                }
                assertEquals(
                        calls.get(0),
                        calls.get(1),
                        "An invalid activation code does not expire the key");
                assertNotEquals(calls.get(1), calls.get(2), "A rejected key must be replaced");
                assertEquals(2, keys.requests());
            }
        }
    }

    /** Checks that a rejected status timestamp provides no clock sample and forces key renewal. */
    @Test
    void rejectsUnauthenticatedStatusTimestampBeforeProvidingClockAndRenewsOnNextPoll()
            throws Exception {
        try (var service = new InMemoryKeyService()) {
            keys = service;
            committed = confirmed = true;
            var config = keys.config();
            var statuses = new ArrayList<String>();
            Transport.Post post =
                    (request, http) -> {
                        var response = handle(request, http);
                        if (request.getUri().endsWith("/activation/status")) {
                            statuses.add(request.getUri());
                            if (statuses.size() == 2) {
                                var changed =
                                        JSON.readValue(
                                                response.body(), AeadEncryptedResponse.class);
                                changed.setTimestamp(changed.getTimestamp() + 10);
                                return new Transport.Reply(JSON.writeValueAsBytes(changed));
                            }
                        }
                        return response;
                    };
            try (var session =
                    new CmdSession(
                            config, Vault.open(home, config.profileId(), deviceKeys), post)) {
                session.activate(CODE, PASSWORD.toCharArray());
                assertEquals(DeviceStatus.ACTIVE, session.status());
                assertThrows(Exception.class, session::status);
                assertNull(session.takeStatusTime());
                assertEquals(2, statuses.size());
                assertEquals(2, keys.requests());
                assertEquals(DeviceStatus.ACTIVE, session.status());
                assertNotNull(session.takeStatusTime());
                assertEquals(3, keys.requests());
            }
        }
    }

    /** Exercises automatic commit and server rejection of an incorrect approval password. */
    @Test
    void automaticCommitAndIncorrectApprovalPassword() throws Exception {
        try (var service = new InMemoryKeyService()) {
            keys = service;
            committed = true;
            try (var session = session()) {
                session.activate(CODE, PASSWORD.toCharArray());
                assertEquals(DeviceStatus.CONFIRMATION_REQUIRED, session.status());
                session.confirm(PASSWORD.toCharArray());
                assertEquals(DeviceStatus.ACTIVE, session.status());
                var operation = operationsClient(session).list().getFirst();
                var config = keys.config();
                var decisions = new ArrayList<String>();
                var decisionClient =
                        new OperationsClient(
                                config.operationsUrl(),
                                config.enrollmentUrl(),
                                config.sdk(),
                                session::state,
                                session::save,
                                (request, http) -> {
                                    decisions.add(request.getUri());
                                    try {
                                        assertFalse(
                                                valid(
                                                        request,
                                                        "/operation/authorize",
                                                        PowerAuthCodeType.POSSESSION_KNOWLEDGE));
                                    } catch (Exception problem) {
                                        throw new AssertionError(problem);
                                    }
                                    return new Transport.Reply(
                                            """
                            {"status":"ERROR","responseObject":{"code":"ERR_AUTHENTICATION"}}
                            """
                                                    .getBytes(UTF_8));
                                });
                assertThrows(Failure.class, () -> decisionClient.approve(operation, new char[0]));
                assertTrue(decisions.isEmpty());
                Diagnostics.setEnabled(true);
                try {
                    Failure denial =
                            assertThrows(
                                    Failure.class,
                                    () ->
                                            decisionClient.approve(
                                                    operation, "incorrect".toCharArray()));
                    assertTrue(denial.getMessage().contains("Authentication failed"));
                    if (expectTrace()) {
                        String log = Diagnostics.text();
                        assertTrue(log.contains("HTTP 200"));
                        assertTrue(log.contains("/operation/authorize"));
                        assertTrue(log.contains("ERR_AUTHENTICATION"));
                        for (String value :
                                List.of(
                                        PASSWORD,
                                        "incorrect",
                                        ACTIVATION,
                                        CODE,
                                        operation.data(),
                                        tokenId)) {
                            assertFalse(log.contains(value));
                        }
                    }
                } finally {
                    Diagnostics.setEnabled(false);
                }
                assertEquals(
                        List.of(config.operationsUrl() + "/api/auth/token/app/operation/authorize"),
                        decisions);
            }
        }
    }

    /** Verifies that only the knowledge factor changes and the new password survives restart. */
    @ParameterizedTest
    @EnumSource(
            value = SharedSecretAlgorithm.class,
            names = {"EC_P384_ML_L3", "EC_P384_ML_L5"})
    void passwordChangeRotatesOnlyTheKnowledgeFactorAndSurvivesRestart(SharedSecretAlgorithm suite)
            throws Exception {
        Diagnostics.setEnabled(true);
        Diagnostics.setUnmasked(true);
        try (var service = new InMemoryKeyService(suite)) {
            keys = service;
            committed = confirmed = true;
            String fingerprint, newFactor, newSalt;
            try (var session = session()) {
                session.activate(CODE, PASSWORD.toCharArray());
                assertEquals(DeviceStatus.ACTIVE, session.status());
                fingerprint = session.fingerprint();
                operationsClient(session).list();
                var previous = session.state().getKnowledgeFactorKeyEncrypted();
                var salt = session.state().getKnowledgeFactorKeySalt();
                session.changePassword(PASSWORD.toCharArray(), NEW_PASSWORD.toCharArray());
                newFactor = session.state().getKnowledgeFactorKeyEncrypted();
                newSalt = session.state().getKnowledgeFactorKeySalt();
                assertNotEquals(previous, newFactor);
                assertNotEquals(salt, newSalt);
                assertEquals(
                        2, keys.requests(), "Reuse the verified activation-scope temporary key");
                assertEquals(2, signedCalls, "Token creation and one password change");
                if (expectTrace()) {
                    verifyTrace(Diagnostics.text());
                    for (String secret :
                            List.of(
                                    PASSWORD.strip(),
                                    NEW_PASSWORD.strip(),
                                    previous,
                                    newFactor,
                                    newSalt,
                                    B64.encodeToString(changedKnowledge.getEncoded()))) {
                        assertFalse(
                                Diagnostics.text().contains(secret)
                                        || Diagnostics.text(true).contains(secret));
                    }
                }
            }
            try (var reopened = session()) {
                assertEquals(fingerprint, reopened.fingerprint());
                assertEquals(newFactor, reopened.state().getKnowledgeFactorKeyEncrypted());
                assertEquals(newSalt, reopened.state().getKnowledgeFactorKeySalt());
                assertEquals(DeviceStatus.ACTIVE, reopened.status());
                var operationsClient = operationsClient(reopened);
                var operation = operationsClient.list().getFirst();
                assertEquals(1, tokenCalls, "The original possession token is still available");
                operationsClient.approve(operation, NEW_PASSWORD.toCharArray());
                assertEquals(3, signedCalls);
                var config = keys.config();
                var oldPassword =
                        new OperationsClient(
                                config.operationsUrl(),
                                config.enrollmentUrl(),
                                config.sdk(),
                                reopened::state,
                                reopened::save,
                                (request, http) -> {
                                    assertFalse(
                                            assertDoesNotThrow(
                                                    () ->
                                                            valid(
                                                                    request,
                                                                    "/operation/authorize",
                                                                    PowerAuthCodeType
                                                                            .POSSESSION_KNOWLEDGE)));
                                    return new Transport.Reply(
                                            401,
                                            """
                            {"status":"ERROR","responseObject":{"code":"ERR_AUTHENTICATION"}}
                            """
                                                    .getBytes(UTF_8),
                                            Map.of());
                                });
                assertTrue(
                        assertThrows(
                                        Failure.class,
                                        () ->
                                                oldPassword.approve(
                                                        operation, PASSWORD.toCharArray()))
                                .authenticationDenied);
            }
        } finally {
            Diagnostics.setEnabled(false);
        }
    }

    /** Checks that a wrong current password preserves the factor but consumes the saved counter. */
    @ParameterizedTest
    @ValueSource(ints = {200, 401})
    void wrongCurrentPasswordPreservesTheOldFactorAndPersistsTheCounterBeforeDispatch(
            int httpStatus) throws Exception {
        try (var service = new InMemoryKeyService()) {
            keys = service;
            committed = confirmed = true;
            String original, salt;
            long next;
            try (var session = session()) {
                session.activate(CODE, PASSWORD.toCharArray());
                original = session.state().getKnowledgeFactorKeyEncrypted();
                salt = session.state().getKnowledgeFactorKeySalt();
                next = session.state().getCounter() + 1;
            }
            var config = keys.config();
            var vault = Vault.open(home, config.profileId(), deviceKeys);
            var calls = new ArrayList<String>();
            Transport.Post denied =
                    (request, http) -> {
                        if (!request.getUri().endsWith(CHANGE_PATH)) return handle(request, http);
                        calls.add(request.getUri());
                        assertFalse(
                                assertDoesNotThrow(
                                        () ->
                                                valid(
                                                        request,
                                                        CHANGE_RESOURCE,
                                                        PowerAuthCodeType.POSSESSION_KNOWLEDGE)));
                        var saved =
                                JSON.readTree(assertDoesNotThrow(() -> vault.read().orElseThrow()));
                        assertEquals(next, saved.path("counter").longValue());
                        assertEquals(
                                original, saved.path("knowledgeFactorKeyEncrypted").stringValue());
                        return new Transport.Reply(
                                httpStatus,
                                """
                        {"status":"ERROR","responseObject":{"code":"ERR_AUTHENTICATION"}}
                        """
                                        .getBytes(UTF_8),
                                Map.of());
                    };
            try (var session = new CmdSession(config, vault, denied)) {
                assertEquals(DeviceStatus.ACTIVE, session.status());
                assertThrows(
                        Failure.class,
                        () -> session.changePassword(new char[0], NEW_PASSWORD.toCharArray()));
                assertThrows(
                        Failure.class,
                        () -> session.changePassword(PASSWORD.toCharArray(), new char[0]));
                assertTrue(calls.isEmpty());
                var failure =
                        assertThrows(
                                Failure.class,
                                () ->
                                        session.changePassword(
                                                "wrong".toCharArray(), NEW_PASSWORD.toCharArray()));
                assertTrue(failure.authenticationDenied);
                assertFalse(failure.offline);
                assertEquals(List.of(config.enrollmentUrl() + CHANGE_PATH), calls);
            }
            try (var reopened = session()) {
                assertEquals(next, reopened.state().getCounter());
                assertEquals(original, reopened.state().getKnowledgeFactorKeyEncrypted());
                assertEquals(salt, reopened.state().getKnowledgeFactorKeySalt());
            }
        }
    }

    /** Retain the single-use registration when storage recovers just before shutdown. */
    @Test
    void closePersistsNewActivationWithoutReusingCode() throws Exception {
        try (var service = new InMemoryKeyService()) {
            keys = service;
            committed = confirmed = true;
            var config = keys.config();
            var record = home.resolve(config.profileId()).resolve("activation.bin");
            var calls = new ArrayList<String>();
            Transport.Post disruptSave =
                    (request, http) -> {
                        calls.add(request.getUri());
                        var response = handle(request, http);
                        assertDoesNotThrow(() -> Files.createDirectory(record));
                        return response;
                    };
            try (var session =
                    new CmdSession(
                            config,
                            Vault.open(home, config.profileId(), deviceKeys),
                            disruptSave)) {
                var failure =
                        assertThrows(
                                Failure.class,
                                () -> session.activate(CODE, PASSWORD.toCharArray()));
                assertEquals("error.storage.save", failure.messageKey);
                Files.delete(record);
            }
            assertEquals(List.of(config.enrollmentUrl() + "/pa/v4/activation/create"), calls);
            try (var reopened = session()) {
                assertEquals(DeviceStatus.ACTIVE, reopened.status());
            }
        }
    }

    /** A denied replacement must trigger a status check without replaying token creation. */
    @ParameterizedTest
    @ValueSource(ints = {400, 401, 403})
    void deniedReplacementRequestsStatusWithoutReplayingTokenCreation(int status) throws Exception {
        try (var service = new InMemoryKeyService()) {
            keys = service;
            committed = confirmed = true;
            var config = keys.config();
            try (var session = session()) {
                session.activate(CODE, PASSWORD.toCharArray());
                assertEquals(DeviceStatus.ACTIVE, session.status());
                operationsClient(session).list(); // Provision and cache a valid token.

                var calls = new ArrayList<String>();
                Transport.Post reject =
                        (request, http) -> {
                            var uri = request.getUri();
                            calls.add(uri);
                            int response = uri.endsWith("/operation/list") ? 401 : status;
                            String body =
                                    response == 400
                                            ? """
                                              {"status":"ERROR","responseObject":{"code":"INVALID_ACTIVATION"}}
                                              """
                                            : "";
                            return new Transport.Reply(response, body.getBytes(UTF_8), Map.of());
                        };
                var operationsClient =
                        new OperationsClient(
                                config.operationsUrl(),
                                config.enrollmentUrl(),
                                config.sdk(),
                                session::state,
                                session::save,
                                reject,
                                session.temporaryKeys());

                assertThrows(Client.OperationsAccessDenied.class, operationsClient::list);
                assertEquals(DeviceStatus.ACTIVE, session.status());
                // The device is blocked between the status check and the replacement request.
                assertThrows(Client.OperationsAccessDenied.class, operationsClient::list);
                assertEquals(
                        "error.token.unavailable",
                        assertThrows(Failure.class, operationsClient::list).messageKey);
                assertEquals(
                        List.of(
                                config.operationsUrl() + "/api/auth/token/app/operation/list",
                                config.enrollmentUrl() + "/pa/v4/token/create"),
                        calls);
            }
        }
    }

    /** Ensures recovery retries only the local password save and preserves it across restart. */
    @ParameterizedTest(name = "Refresh before closing the session = {0}")
    @ValueSource(booleans = {true, false})
    void failedLocalPasswordCommitRetriesOnlyTheSaveAndSurvivesRestart(boolean refreshBeforeClose)
            throws Exception {
        try (var service = new InMemoryKeyService()) {
            keys = service;
            committed = confirmed = true;
            var config = keys.config();
            String newSalt;
            var record = home.resolve(config.profileId()).resolve("activation.bin");
            var saved = record.resolveSibling("before-change.bin");
            Transport.Post disruptSave =
                    (request, http) -> {
                        var reply = handle(request, http);
                        if (request.getUri().endsWith(CHANGE_PATH)) {
                            // Fail only the post-response write, even on a host running tests with
                            // elevated privileges.
                            assertDoesNotThrow(
                                    () -> {
                                        Files.move(record, saved);
                                        Files.createDirectory(record);
                                    });
                        }
                        return reply;
                    };
            try (var session =
                    new CmdSession(
                            config,
                            Vault.open(home, config.profileId(), deviceKeys),
                            disruptSave)) {
                session.activate(CODE, PASSWORD.toCharArray());
                assertEquals(DeviceStatus.ACTIVE, session.status());
                var failure =
                        assertThrows(
                                Failure.class,
                                () ->
                                        session.changePassword(
                                                PASSWORD.toCharArray(),
                                                NEW_PASSWORD.toCharArray()));
                assertEquals("error.storage.save", failure.messageKey);
                assertTrue(failure.offline);
                assertFalse(failure.authenticationDenied);
                newSalt = session.state().getKnowledgeFactorKeySalt();
                if (!refreshBeforeClose) {
                    assertThrows(Client.UnsavedChanges.class, session::close);
                    assertTrue(newSalt.equals(session.state().getKnowledgeFactorKeySalt()));
                }
                Files.delete(record);
                Files.move(saved, record);
                if (refreshBeforeClose) assertEquals(DeviceStatus.ACTIVE, session.status());
                assertEquals(1, signedCalls, "Only the local save should be retried");
            }
            try (var reopened = session()) {
                assertTrue(
                        newSalt.equals(reopened.state().getKnowledgeFactorKeySalt()),
                        "Closing before the next refresh must preserve the new credential");
                assertEquals(1, signedCalls, "Closing must not replay the password change");
                assertEquals(DeviceStatus.ACTIVE, reopened.status());
                reopened.remove(NEW_PASSWORD.toCharArray());
                assertEquals(DeviceStatus.UNACTIVATED, reopened.status());
            }
        }
    }

    /**
     * Treats an unusable password response as uncertain and verifies that the request is never
     * replayed.
     */
    @Test
    void unusablePasswordChangeResponseIsUncertainAndNeverReplayed() throws Exception {
        try (var service = new InMemoryKeyService()) {
            keys = service;
            committed = confirmed = true;
            var config = keys.config();
            Transport.Post tampered =
                    (request, http) -> {
                        var result = handle(request, http);
                        if (!request.getUri().endsWith(CHANGE_PATH)) return result;
                        var encrypted = JSON.readValue(result.body(), AeadEncryptedResponse.class);
                        encrypted.setTimestamp(encrypted.getTimestamp() + 1);
                        return new Transport.Reply(JSON.writeValueAsBytes(encrypted));
                    };
            try (var session =
                    new CmdSession(
                            config, Vault.open(home, config.profileId(), deviceKeys), tampered)) {
                session.activate(CODE, PASSWORD.toCharArray());
                assertEquals(DeviceStatus.ACTIVE, session.status());
                var original = session.state().getKnowledgeFactorKeyEncrypted();
                var failure =
                        assertThrows(
                                Failure.class,
                                () ->
                                        session.changePassword(
                                                PASSWORD.toCharArray(),
                                                NEW_PASSWORD.toCharArray()));
                assertTrue(failure.offline);
                assertFalse(failure.authenticationDenied);
                assertEquals("error.password.uncertain", failure.messageKey);
                assertEquals(original, session.state().getKnowledgeFactorKeyEncrypted());
                assertEquals(DeviceStatus.ACTIVE, session.status());
                assertEquals(1, signedCalls);
                assertEquals(
                        3,
                        keys.requests(),
                        "A failed response invalidates the cached temporary key");
            }
        }
    }

    /** Opens a session backed by the test vault and the in-memory enrollment server. */
    private CmdSession session() throws Exception {
        return new CmdSession(
                keys.config(),
                Vault.open(home, keys.config().profileId(), deviceKeys),
                this::handle);
    }

    /** Creates a client sharing the session's registration, persistence and temporary keys. */
    private OperationsClient operationsClient(CmdSession session) {
        var config = keys.config();
        return new OperationsClient(
                config.operationsUrl(),
                config.enrollmentUrl(),
                config.sdk(),
                session::state,
                session::save,
                this::handle,
                session.temporaryKeys());
    }

    /** Passes the bytes published by the JDK request to the simulated server. */
    private Transport.Reply handle(RequestContext request, java.net.http.HttpRequest http) {
        return new Transport.Reply(handle(request, TestHttp.publishedBody(http)));
    }

    /**
     * Routes desktop requests to fixture endpoints and verifies the expected factors and payloads.
     */
    private byte[] handle(RequestContext request, byte[] body) {
        try {
            var url = request.getUri();
            switch (url.substring(keys.config().enrollmentUrl().length())) {
                case "/pa/v4/activation/create":
                    return enroll(body);
                case "/pa/v4/activation/status":
                    return status(body);
                case "/pa/v4/activation/confirm":
                    assertTrue(committed);
                    verify(
                            request,
                            "/pa/activation/confirm",
                            PowerAuthCodeType.POSSESSION_KNOWLEDGE);
                    confirmed = true;
                    return OK;
                case "/pa/v4/token/create":
                    assertTrue(confirmed);
                    verify(request, "/pa/token/create", PowerAuthCodeType.POSSESSION);
                    return token(body);
                case CHANGE_PATH:
                    assertTrue(confirmed);
                    verify(request, CHANGE_RESOURCE, PowerAuthCodeType.POSSESSION_KNOWLEDGE);
                    assertArrayEquals(HttpUtil.toRequestBytes(request.getRequestObject()), body);
                    return changePassword(body);
                case "/api/auth/token/app/operation/list":
                    return operations(request);
                case "/api/auth/token/app/operation/authorize":
                    verify(request, "/operation/authorize", PowerAuthCodeType.POSSESSION_KNOWLEDGE);
                    assertTrue(
                            Arrays.equals(
                                    HttpUtil.toRequestBytes(request.getRequestObject()), body));
                    var authorization = JSON.readTree(body).path("requestObject");
                    assertEquals("request-1", authorization.path("id").stringValue());
                    assertEquals("PAYMENT-1", authorization.path("data").stringValue());
                    assertEquals(expectLinkedApproval, authorization.has("proximityCheck"));
                    if (expectLinkedApproval) {
                        var proof = authorization.path("proximityCheck");
                        assertEquals("DEEPLINK", proof.path("type").stringValue());
                        assertEquals("00123456", proof.path("otp").stringValue());
                        Instant received =
                                Instant.parse(proof.path("timestampReceived").stringValue());
                        Instant sent = Instant.parse(proof.path("timestampSent").stringValue());
                        assertFalse(received.isAfter(sent));
                        assertTrue(received.isAfter(sent.minusSeconds(30)));
                        assertTrue(sent.isAfter(Instant.now().minusSeconds(30)));
                    }
                    return OK;
                case "/api/auth/token/app/operation/cancel":
                    verify(request, "/operation/cancel", PowerAuthCodeType.POSSESSION);
                    assertEquals(
                            "UNEXPECTED_OPERATION",
                            JSON.readTree(HttpUtil.toRequestBytes(request.getRequestObject()))
                                    .at("/requestObject/reason")
                                    .asString());
                    return OK;
                case "/pa/v4/activation/remove":
                    verify(
                            request,
                            "/pa/activation/remove",
                            PowerAuthCodeType.POSSESSION_KNOWLEDGE);
                    return JSON.writeValueAsBytes(
                            Map.of(
                                    "status",
                                    "OK",
                                    "responseObject",
                                    Map.of("activationId", ACTIVATION)));
                default:
                    return fail("Unexpected request");
            }
        } catch (Exception problem) {
            throw new AssertionError(problem);
        }
    }

    /** Creates a server encryptor using the temporary key and scope named by the request. */
    private ServerEncryptor<AeadEncryptedRequest, AeadEncryptedResponse> encryptor(
            EncryptorId id, AeadEncryptedRequest request, boolean app) throws Exception {
        String temp = request.getTemporaryKeyId();
        var sdk = keys.config().sdk();
        var params = new EncryptorParameters("4.0", sdk.appKey(), app ? null : ACTIVATION, temp);
        var secret = keys.temporaryKey(temp).getEncoded();
        var secrets =
                app
                        ? new AeadSecrets(secret, sdk.appSecret())
                        : new AeadSecrets(
                                secret,
                                sdk.appSecret(),
                                factory.generateSharedInfo2Key(shared).getEncoded());
        return new EncryptorFactory().getServerEncryptor(id, params, secrets);
    }

    /**
     * Retains both layer encryptors and the decoded device data for the activation response.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private record ActivationRequest(
            ServerEncryptor<AeadEncryptedRequest, AeadEncryptedResponse> outer,
            ServerEncryptor<AeadEncryptedRequest, AeadEncryptedResponse> inner,
            ActivationLayer2Request data) {}

    /** Decrypts both activation layers and checks the code and device public key data. */
    private ActivationRequest decryptActivation(byte[] body) throws Exception {
        var outer = JSON.readValue(body, AeadEncryptedRequest.class);
        var encrypt1 = encryptor(EncryptorId.APPLICATION_SCOPE_GENERIC, outer, true);
        var plain1 = encrypt1.decryptRequest(outer);
        var layer1 = JSON.readValue(plain1, ActivationLayer1Request.class);
        assertEquals(ActivationType.CODE, layer1.getType());
        assertEquals(Map.of("code", CODE), layer1.getIdentityAttributes());
        var inner = layer1.getActivationData();
        var encrypt2 = encryptor(EncryptorId.ACTIVATION_LAYER_2, inner, true);
        var plain2 = encrypt2.decryptRequest(inner);
        var layer2 = JSON.readValue(plain2, ActivationLayer2Request.class);
        expectBody("BEFORE ENCRYPTION  Activation layer 2", plain2);
        expectBody("BEFORE ENCRYPTION  Activation layer 1", plain1);
        assertNotNull(layer2.getDevicePublicKeys().getMldsa());
        return new ActivationRequest(encrypt1, encrypt2, layer2);
    }

    /**
     * Establishes the server secret and counter and returns a nested encrypted activation reply.
     */
    private byte[] enroll(byte[] body) throws Exception {
        var activation = decryptActivation(body);
        expectHttp("/pa/v4/activation/create", 200);
        var exchange = keys.exchange(activation.data().getSharedSecretRequest());
        shared = exchange.secret();
        counter = new HashBasedCounter("4.0").init();
        var response2 = new ActivationLayer2Response();
        response2.setActivationId(ACTIVATION);
        response2.setCtrData(B64.encodeToString(counter));
        response2.setSharedSecretResponse(exchange.response());
        var pub = new ServerPublicKeys();
        pub.setEcdsa(
                B64.encodeToString(
                        new KeyConvertor()
                                .convertPublicKeyToBytes(
                                        EcCurve.P384, keys.serverEc().getPublic())));
        pub.setMldsa(B64.encodeToString(keys.serverMl().getPublic().getEncoded()));
        response2.setServerPublicKeys(pub);
        var response1 = new ActivationLayer1Response();
        byte[] plain2 = responseJson(response2);
        response1.setActivationData(activation.inner().encryptResponse(plain2));
        byte[] plain1 = responseJson(response1);
        expectBody("AFTER DECRYPTION  Activation layer 1", plain1);
        expectBody("AFTER DECRYPTION  Activation layer 2", plain2);
        return JSON.writeValueAsBytes(activation.outer().encryptResponse(plain1));
    }

    /** Produces an authenticated status blob reflecting commit, confirmation and counter state. */
    private byte[] status(byte[] body) throws Exception {
        var encrypted = JSON.readValue(body, AeadEncryptedRequest.class);
        var context = encryptor(EncryptorId.ACTIVATION_SCOPE_GENERIC, encrypted, false);
        byte[] plain = context.decryptRequest(encrypted);
        assertEquals("{}", new String(plain, UTF_8));
        expectBody("BEFORE ENCRYPTION  Activation status", plain);
        expectHttp("/pa/v4/activation/status", 200);
        var info = new ActivationStatusBlobInfo();
        info.setCurrentVersion((byte) 4);
        info.setUpgradeVersion((byte) 4);
        info.setActivationStatus((byte) (committed ? 3 : 2));
        info.setStatusFlags((byte) (confirmed ? 0 : 1));
        info.setMaxFailedAttempts((byte) 5);
        info.setCtrByte((byte) signedCalls);
        info.setCtrLookAhead((byte) 20);
        info.setCtrDataHash(
                server.calculateHashFromHashBasedCounter(
                        counter, factory.generateKeyMacCtrData(shared), ProtocolVersion.V40));
        var data = server.generateStatusBlob(info, ProtocolVersion.V40);
        var mac =
                server.calculateStatusMac(
                        data, factory.generateKeyMacStatus(shared), ProtocolVersion.V40);
        var blob = ByteBuffer.allocate(80).put(data).put(mac).array();
        var result =
                responseJson(
                        Map.of(
                                "activationStatus",
                                B64.encodeToString(blob),
                                "testExtension",
                                "Příliš"));
        expectBody("AFTER DECRYPTION  Activation status", result);
        return JSON.writeValueAsBytes(context.encryptResponse(result));
    }

    /** Negotiates a replacement knowledge factor and encrypts the server response. */
    private byte[] changePassword(byte[] body) throws Exception {
        var encrypted = JSON.readValue(body, AeadEncryptedRequest.class);
        var context = encryptor(EncryptorId.CHANGE_PASSWORD, encrypted, false);
        byte[] plain = context.decryptRequest(encrypted);
        expectBody("BEFORE ENCRYPTION  Password change", plain);
        expectHttp(CHANGE_PATH, 200);
        var exchange = keys.derive(JSON.readValue(plain, SharedSecretRequest.class));
        changedKnowledge = exchange.secret();
        byte[] response = responseJson(exchange.response());
        expectBody("AFTER DECRYPTION  Password change", response);
        return JSON.writeValueAsBytes(context.encryptResponse(response));
    }

    /** Issues a possession token and retains its secret for subsequent polling checks. */
    private byte[] token(byte[] body) throws Exception {
        var encrypted = JSON.readValue(body, AeadEncryptedRequest.class);
        var context = encryptor(EncryptorId.CREATE_TOKEN, encrypted, false);
        expectBody("BEFORE ENCRYPTION  Token creation", context.decryptRequest(encrypted));
        expectHttp("/pa/v4/token/create", 200);
        var token = new ServerTokenGenerator();
        tokenSecret = token.generateTokenSecret("4.0");
        tokenId = token.generateTokenId();
        tokenCalls++;
        byte[] result =
                responseJson(
                        Map.of("tokenId", tokenId, "tokenSecret", B64.encodeToString(tokenSecret)));
        expectBody("AFTER DECRYPTION  Token creation", result);
        return JSON.writeValueAsBytes(context.encryptResponse(result));
    }

    /** Validates the token digest before returning the configured pending payment. */
    private byte[] operations(RequestContext request) throws Exception {
        var header = new PowerAuthTokenHttpHeader().fromValue(request.getAuthorizationHeader());
        assertEquals(tokenId, header.getTokenId());
        assertEquals("4.0", header.getVersion());
        assertTrue(
                new ServerTokenVerifier()
                        .validateTokenDigest(
                                DECODE.decode(header.getNonce()),
                                header.getTimestamp().getBytes(UTF_8),
                                "4.0",
                                tokenSecret,
                                DECODE.decode(header.getTokenDigest())));
        if (showWarnings) {
            var item =
                    OperationCodecTest.warningOperation()
                            .put("id", "request-1")
                            .put("data", "PAYMENT-1");
            return ("{\"status\":\"OK\",\"responseObject\":[" + item + "]}").getBytes(UTF_8);
        }
        return """
                {"status":"OK","responseObject":[{"id":"request-1","status":"PENDING","data":"PAYMENT-1",
                "allowedSignatureType":{"type":"2FA","variants":["possession_knowledge"]},
                "ui":{"preApprovalScreens":%s},
                "formData":{"title":"Confirm payment","message":"Pay 100 EUR","attributes":[]}}]}
                """
                .formatted(requireScan ? "[{\"type\":\"QR_SCAN\"}]" : "[]")
                .getBytes(UTF_8);
    }

    /** Advances the server counter only after successful authentication of the request. */
    private void verify(RequestContext request, String resource, PowerAuthCodeType type)
            throws Exception {
        assertTrue(valid(request, resource, type));
        signedCalls++;
        counter = new HashBasedCounter("4.0").next(counter);
    }

    /** Checks the request factors and authentication code against the current server counter. */
    private boolean valid(RequestContext request, String resource, PowerAuthCodeType type)
            throws Exception {
        var auth =
                new PowerAuthAuthorizationHttpHeader().fromValue(request.getAuthorizationHeader());
        assertEquals("4.0", auth.getVersion());
        assertEquals(ACTIVATION, auth.getActivationId());
        assertEquals(type.toString(), auth.getAuthCodeType());
        byte[] body = HttpUtil.toRequestBytes(request.getRequestObject());
        var base =
                PowerAuthHttpBody.getAuthenticationBaseString(
                                "POST", resource, DECODE.decode(auth.getNonce()), body)
                        + "&"
                        + keys.config().sdk().appSecret();
        var format =
                AuthenticationCodeConfiguration.forFormat(
                        PowerAuthAuthenticationCodeFormat.getFormatForVersion("4.0"));
        var factors =
                changedKnowledge == null
                        ? factory.keysForAuthenticationCodeType(type, shared)
                        : factory.keysForAuthenticationCodeType(
                                type,
                                factory.generatePossessionFactorKey(shared),
                                changedKnowledge,
                                null);
        return new PowerAuthServerAuthentication()
                .validateAuthCode(
                        base.getBytes(UTF_8), auth.getAuthCode(), factors, counter, format);
    }
}
