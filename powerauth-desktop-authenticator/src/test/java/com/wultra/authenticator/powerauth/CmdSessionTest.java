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

import com.wultra.authenticator.core.DeviceStatus;
import com.wultra.authenticator.core.Failure;
import com.wultra.authenticator.network.Transport;
import com.wultra.authenticator.storage.Vault;
import com.wultra.security.powerauth.crypto.client.v4.activation.PowerAuthClientActivation;
import com.wultra.security.powerauth.crypto.lib.enums.EcCurve;
import com.wultra.security.powerauth.crypto.lib.enums.ProtocolVersion;
import com.wultra.security.powerauth.crypto.lib.generator.HashBasedCounter;
import com.wultra.security.powerauth.crypto.lib.model.ActivationStatusBlobInfo;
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
import org.junit.jupiter.api.io.TempDir;

import tools.jackson.databind.json.JsonMapper;

import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.security.Security;
import java.util.Base64;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import javax.crypto.spec.SecretKeySpec;

/**
 * Tests session state, activation prerequisites and counter persistence using local fixtures.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
class CmdSessionTest {
    private static final String PROFILE = "ac".repeat(32);
    private static final String PASSWORD = " have a nice day 🔒 ";
    private static final String APP = Base64.getEncoder().encodeToString(new byte[16]);
    private static final Config CONFIG =
            new Config(
                    "https://example.test",
                    "https://example.test",
                    "Test",
                    new SdkConfiguration(APP, APP, null, null, null, null),
                    "EC_P384_ML_L5",
                    PROFILE,
                    3,
                    30,
                    3,
                    15);
    private static final JsonMapper JSON = JsonMapper.builder().build();
    @TempDir Path home;
    private final Vault.Keys keys =
            new Vault.Keys() {
                private byte[] key;

                /** Returns a defensive copy of the stored test key. */
                public Optional<byte[]> load() {
                    return Optional.ofNullable(key).map(byte[]::clone);
                }

                /** Retains a key copy across simulated session restarts. */
                public void add(byte[] fresh) {
                    key = fresh.clone();
                }

                /** Clears the test vault key. */
                public void remove() {
                    key = null;
                }
            };

    /** Registers Bouncy Castle for the offline protocol tests. */
    @BeforeAll
    static void init() {
        Security.addProvider(new BouncyCastleProvider());
    }

    /** Checks that only an authenticated status blob can require client confirmation. */
    @Test
    void verifiesPowerAuthServerStatusIncludingConfirmationAndRejectsTampering() throws Exception {
        var server = new PowerAuthServerActivation();
        var state = new ResultStatusObject();
        state.setStatusBlobMacKeyObject(new SecretKeySpec(new byte[32], "AES"));
        var info = new ActivationStatusBlobInfo();
        info.setCurrentVersion((byte) 4);
        info.setUpgradeVersion((byte) 4);
        info.setActivationStatus((byte) 3);
        info.setStatusFlags((byte) 1);
        info.setCtrDataHash(new byte[32]);
        byte[] data = server.generateStatusBlob(info, ProtocolVersion.V40);
        byte[] mac =
                server.calculateStatusMac(
                        data, state.getStatusBlobMacKeyObject(), ProtocolVersion.V40);
        byte[] blob = ByteBuffer.allocate(80).put(data).put(mac).array();
        assertEquals(
                DeviceStatus.CONFIRMATION_REQUIRED,
                CmdSession.statusFor(CmdSession.verifiedStatus(blob, state)));
        blob[7] ^= 1;
        assertThrows(Failure.class, () -> CmdSession.verifiedStatus(blob, state));
        assertThrows(Failure.class, () -> CmdSession.verifiedStatus(data, state));
    }

    /** Verifies that blocked, removed and incompatible states cannot appear active. */
    @Test
    void neverTreatsBlockedOrRemovedAsUnconfirmedOrOldVersionsAsActive() throws Exception {
        var info = new ActivationStatusBlobInfo();
        info.setValid(true);
        info.setCurrentVersion((byte) 4);
        info.setStatusFlags((byte) 1);
        info.setActivationStatus((byte) 2);
        assertEquals(DeviceStatus.PENDING, CmdSession.statusFor(info));
        info.setActivationStatus((byte) 4);
        assertEquals(DeviceStatus.BLOCKED, CmdSession.statusFor(info));
        info.setActivationStatus((byte) 5);
        assertEquals(DeviceStatus.REMOVED, CmdSession.statusFor(info));
        info.setActivationStatus((byte) 3);
        info.setStatusFlags((byte) 4);
        assertThrows(Failure.class, () -> CmdSession.statusFor(info));
        info.setStatusFlags((byte) 0);
        assertEquals(DeviceStatus.ACTIVE, CmdSession.statusFor(info));
        info.setCurrentVersion((byte) 3);
        assertThrows(Failure.class, () -> CmdSession.statusFor(info));
    }

    /** Ensures a missing password or invalid activation code stops enrollment before dispatch. */
    @Test
    void noActivationOrNetworkWithMissingPasswordOrInvalidCode() throws Exception {
        try (var session =
                new CmdSession(
                        CONFIG, Vault.open(home, PROFILE, keys), (ignored, http) -> fail())) {
            assertEquals(DeviceStatus.UNACTIVATED, session.status());
            assertThrows(Failure.class, () -> session.activate(null, PASSWORD.toCharArray()));
            assertThrows(
                    Failure.class, () -> session.activate("AAAAA-AAAAA-AAAAA-AAAAA", new char[0]));
            assertThrows(
                    Failure.class,
                    () -> session.activate("AAAAA-AAAAA-AAAAA-AAAAB", PASSWORD.toCharArray()));
            assertTrue(keys.load().isEmpty());
        }
    }

    /** Checks that a locked vault prevents submission of the single-use activation code. */
    @Test
    void unavailableStorageStopsActivationBeforeTheCodeIsSent() throws Exception {
        var unavailable =
                new Vault.Keys() {
                    /** Simulates a device with no stored key. */
                    public Optional<byte[]> load() {
                        return Optional.empty();
                    }

                    /** Simulates locked device storage by refusing to save the key. */
                    public void add(byte[] fresh) throws java.io.IOException {
                        throw new java.io.IOException("locked");
                    }

                    /** Fails if the client attempts to remove a key that was never stored. */
                    public void remove() {
                        fail("Unexpected removal");
                    }
                };
        var vault = Vault.open(home, PROFILE, unavailable);
        try (var service = new InMemoryKeyService();
                var session =
                        new CmdSession(
                                service.config(),
                                vault,
                                (ignored, http) -> fail("Unexpected request"))) {
            var failure =
                    assertThrows(
                            Failure.class,
                            () ->
                                    session.activate(
                                            "AAAAA-AAAAA-AAAAA-AAAAA", PASSWORD.toCharArray()));
            assertTrue(failure.getMessage().contains("Your code has not been submitted."));
            assertEquals(0, service.requests());
            assertEquals(DeviceStatus.UNACTIVATED, session.status());
            assertTrue(vault.read().isEmpty());
        }
    }

    /**
     * Checks fingerprint stability across restart and counter persistence before signed requests.
     */
    @Test
    void hybridFingerprintSurvivesRestartAndSignedRequestsReserveTheCounterBeforeDispatch()
            throws Exception {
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
                new SecretKeySpec(new byte[32], "AES"),
                state,
                publicKeys,
                ecDevice,
                mlDevice,
                PASSWORD);
        String fingerprint =
                server.computeActivationHybridFingerprint(
                        suite,
                        ecDevice.getPublic(),
                        mlDevice.getPublic(),
                        ecServer.getPublic(),
                        mlServer.getPublic(),
                        state.getActivationId());
        var reserved = new AtomicInteger();
        var vault = Vault.open(home, PROFILE, keys);
        vault.write(JSON.writeValueAsBytes(state.getJsonObject()));
        try (var session =
                new CmdSession(
                        CONFIG,
                        vault,
                        (request, http) -> {
                            assertEquals(
                                    "https://example.test/pa/v4/activation/confirm",
                                    request.getUri());
                            assertTrue(
                                    request.getAuthorizationHeader()
                                            .contains("possession_knowledge"));
                            assertFalse(request.getAuthorizationHeader().contains(PASSWORD));
                            assertDoesNotThrow(
                                    () -> {
                                        var disk = JSON.readTree(vault.read().orElseThrow());
                                        assertEquals(1, disk.path("counter").intValue());
                                        assertFalse(disk.has("biometryFactorKey"));
                                        reserved.incrementAndGet();
                                    });
                            return new Transport.Reply("{\"status\":\"OK\"}".getBytes(UTF_8));
                        })) {
            assertEquals(fingerprint, session.fingerprint());
            assertEquals(0L, session.state().getCounter());
            session.confirm(PASSWORD.toCharArray());
        }
        assertEquals(1, reserved.get());
        var next = Vault.open(home, PROFILE, keys);
        try (var session =
                new CmdSession(
                        CONFIG,
                        next,
                        (request, http) -> {
                            assertEquals(
                                    "https://example.test/pa/v4/activation/remove",
                                    request.getUri());
                            assertTrue(
                                    request.getAuthorizationHeader()
                                            .contains("possession_knowledge"));
                            String id =
                                    reserved.incrementAndGet() == 2
                                            ? "another-device"
                                            : "test-device";
                            return new Transport.Reply(
                                    ("{\"status\":\"OK\",\"responseObject\":{\"activationId\":\""
                                                    + id
                                                    + "\"}}")
                                            .getBytes(UTF_8));
                        })) {
            assertEquals(1L, session.state().getCounter());
            assertEquals(fingerprint, session.fingerprint());
            assertThrows(Failure.class, () -> session.remove(PASSWORD.toCharArray()));
            assertTrue(next.read().isPresent());
            session.remove(PASSWORD.toCharArray());
            assertTrue(next.read().isEmpty());
            assertTrue(keys.load().isEmpty());
            assertEquals(DeviceStatus.UNACTIVATED, session.status());
        }
    }
}
