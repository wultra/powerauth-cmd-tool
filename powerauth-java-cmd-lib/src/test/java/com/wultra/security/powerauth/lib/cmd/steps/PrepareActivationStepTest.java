/*
 * PowerAuth Command-line utility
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
package com.wultra.security.powerauth.lib.cmd.steps;

import com.wultra.security.powerauth.crypto.lib.encryptor.EncryptorFactory;
import com.wultra.security.powerauth.crypto.lib.encryptor.ServerEncryptor;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptedResponse;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptorId;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptorParameters;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptorScope;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.v3.EciesEncryptedRequest;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.v3.EciesEncryptedResponse;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.v3.ServerEciesSecrets;
import com.wultra.security.powerauth.crypto.lib.enums.EcCurve;
import com.wultra.security.powerauth.crypto.lib.generator.KeyGenerator;
import com.wultra.security.powerauth.crypto.lib.util.KeyConvertor;
import com.wultra.security.powerauth.crypto.lib.v4.model.context.SharedSecretAlgorithm;
import com.wultra.security.powerauth.lib.cmd.consts.PowerAuthVersion;
import com.wultra.security.powerauth.lib.cmd.logging.DisabledStepLogger;
import com.wultra.security.powerauth.lib.cmd.steps.context.StepContext;
import com.wultra.security.powerauth.lib.cmd.steps.context.security.TemporaryKeyContext;
import com.wultra.security.powerauth.lib.cmd.steps.model.PrepareActivationStepModel;
import com.wultra.security.powerauth.lib.cmd.steps.pojo.ResultStatusObject;
import com.wultra.security.powerauth.lib.cmd.util.RestClientConfiguration;
import com.wultra.security.powerauth.rest.api.model.entity.ActivationType;
import com.wultra.security.powerauth.rest.api.model.request.v3.ActivationLayer1Request;
import com.wultra.security.powerauth.rest.api.model.request.v3.ActivationLayer2Request;
import com.wultra.security.powerauth.rest.api.model.response.v3.ActivationLayer1Response;
import com.wultra.security.powerauth.rest.api.model.response.v3.ActivationLayer2Response;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.security.Security;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * Exercises the original CMD activation path against in-memory PowerAuth server encryptors.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
class PrepareActivationStepTest {

    private static boolean addedProvider;

    /** Registers the same cryptography provider as the command-line application. */
    @BeforeAll
    static void registerProvider() {
        addedProvider = Security.addProvider(new BouncyCastleProvider()) != -1;
    }

    /** Leave an existing provider in place when running alongside other library tests. */
    @AfterAll
    static void restoreProviders() {
        if (addedProvider) {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME);
        }
    }

    /** Both layers must retain their own request encryptor for the corresponding response. */
    @ParameterizedTest
    @EnumSource(value = PowerAuthVersion.class, names = "V3_.*", mode = EnumSource.Mode.MATCH_ALL)
    void roundTripCodeActivation(PowerAuthVersion version) throws Exception {
        final var keys = new KeyGenerator();
        final var encoder = Base64.getEncoder();
        final var converter = new KeyConvertor();
        final var encryptionKey = keys.generateKeyPair(EcCurve.P256);
        final var model = new PrepareActivationStepModel();
        model.setVersion(version);
        model.setUriString("https://example.invalid");
        model.setActivationCode("W65WE-3T7VI-7FBS2-A4OYA");
        model.setActivationName("CMD test");
        model.setApplicationKey(encoder.encodeToString(keys.generateRandomBytes(16)));
        model.setApplicationSecret(encoder.encodeToString(keys.generateRandomBytes(16)));
        model.setPassword("test-password");
        model.setResultStatus(new ResultStatusObject());

        final String temporaryKeyId = version.useTemporaryKeys() ? "temporary-key" : null;
        final PrepareActivationStep step;
        if (version.useTemporaryKeys()) {
            final byte[] publicKey = converter.convertPublicKeyToBytes(EcCurve.P256, encryptionKey.getPublic());
            step = withTemporaryKey(temporaryKeyId, encoder.encodeToString(publicKey));
        } else {
            model.setMasterPublicKeyP256(encryptionKey.getPublic());
            step = new PrepareActivationStep();
        }
        final var context = step.prepareStepContext(DisabledStepLogger.INSTANCE, model.toMap());
        final var request = context.getRequestContext();
        assertEquals("https://example.invalid/pa/v3/activation/create", request.getUri());

        final var json = RestClientConfiguration.defaultMapper();
        final var factory = new EncryptorFactory();
        final var params = new EncryptorParameters(version.value(), model.getApplicationKey(), null, temporaryKeyId);
        final var secrets = new ServerEciesSecrets(encryptionKey.getPrivate(), model.getApplicationSecret());
        final ServerEncryptor<EciesEncryptedRequest, EciesEncryptedResponse> outer =
                factory.getServerEncryptor(EncryptorId.APPLICATION_SCOPE_GENERIC, params, secrets);
        final ServerEncryptor<EciesEncryptedRequest, EciesEncryptedResponse> inner =
                factory.getServerEncryptor(EncryptorId.ACTIVATION_LAYER_2, params, secrets);

        final var encrypted = assertInstanceOf(EciesEncryptedRequest.class, request.getRequestObject());
        final var layer1 = json.readValue(outer.decryptRequest(encrypted), ActivationLayer1Request.class);
        assertEquals(ActivationType.CODE, layer1.getType());
        assertEquals(model.getActivationCode(), layer1.getIdentityAttributes().get("code"));
        final var layer2 = json.readValue(inner.decryptRequest(layer1.getActivationData()),
                ActivationLayer2Request.class);
        assertEquals(model.getActivationName(), layer2.getActivationName());

        final var serverKey = keys.generateKeyPair(EcCurve.P256).getPublic();
        final var response2 = new ActivationLayer2Response();
        response2.setActivationId("test-activation");
        response2.setCtrData(encoder.encodeToString(keys.generateRandomBytes(16)));
        final byte[] serverPublicKey = converter.convertPublicKeyToBytes(EcCurve.P256, serverKey);
        response2.setServerPublicKey(encoder.encodeToString(serverPublicKey));
        final var response1 = new ActivationLayer1Response();
        response1.setActivationData(inner.encryptResponse(json.writeValueAsBytes(response2)));

        final var result = step.processResponse(outer.encryptResponse(json.writeValueAsBytes(response1)), context);
        assertEquals(3L, result.getVersion());
        assertEquals(response2.getActivationId(), result.getActivationId());
        assertEquals(response2.getCtrData(), result.getCtrData());
        assertEquals(response2.getServerPublicKey(), result.getEcServerPublicKey());
        assertEquals(layer2.getDevicePublicKey(), result.getEcDevicePublicKey());
    }

    /** Supply the protocol 3.3 temporary public key locally in place of a keystore call. */
    private static PrepareActivationStep withTemporaryKey(String id, String publicKey) {
        return new PrepareActivationStep() {
            @Override
            public boolean fetchTemporaryKey(StepContext<PrepareActivationStepModel, EncryptedResponse> context,
                                             EncryptorScope scope, SharedSecretAlgorithm algorithm) {
                context.setTemporaryKeyContext(TemporaryKeyContext.builder()
                        .temporaryKeyId(id)
                        .temporaryPublicKey(publicKey)
                        .build());
                return true;
            }
        };
    }
}
