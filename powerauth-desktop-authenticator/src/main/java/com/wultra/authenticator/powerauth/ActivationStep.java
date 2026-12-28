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

/*
 * V4 request assembly adapted from Wultra PowerAuth CMD 2.2.0 AbstractActivationStep.
 * Copyright 2021 Wultra s.r.o. Licensed under the Apache License, Version 2.0.
 * https://www.apache.org/licenses/LICENSE-2.0
 * Modified for desktop V4 hybrid activations with request-scoped plaintext observation.
 */
package com.wultra.authenticator.powerauth;

import com.wultra.authenticator.core.Failure;
import com.wultra.authenticator.network.HttpTrace;
import com.wultra.security.powerauth.crypto.client.v4.activation.PowerAuthClientActivation;
import com.wultra.security.powerauth.crypto.lib.encryptor.ClientEncryptor;
import com.wultra.security.powerauth.crypto.lib.encryptor.EncryptorFactory;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptedRequest;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptedResponse;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptorId;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptorParameters;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptorScope;
import com.wultra.security.powerauth.crypto.lib.enums.EcCurve;
import com.wultra.security.powerauth.crypto.lib.util.KeyConvertor;
import com.wultra.security.powerauth.crypto.lib.v4.encryptor.model.context.AeadSecrets;
import com.wultra.security.powerauth.crypto.lib.v4.ml.MlDsaKeyConvertor;
import com.wultra.security.powerauth.crypto.lib.v4.model.context.SharedSecretAlgorithm;
import com.wultra.security.powerauth.lib.cmd.consts.PowerAuthVersion;
import com.wultra.security.powerauth.lib.cmd.header.PowerAuthHeaderFactory;
import com.wultra.security.powerauth.lib.cmd.logging.StepLoggerFactory;
import com.wultra.security.powerauth.lib.cmd.status.ResultStatusService;
import com.wultra.security.powerauth.lib.cmd.steps.PrepareActivationStep;
import com.wultra.security.powerauth.lib.cmd.steps.context.StepContext;
import com.wultra.security.powerauth.lib.cmd.steps.context.security.ActivationSecurityContext;
import com.wultra.security.powerauth.lib.cmd.steps.model.PrepareActivationStepModel;
import com.wultra.security.powerauth.lib.cmd.util.SecurityUtil;
import com.wultra.security.powerauth.lib.cmd.util.SharedSecretUtil;
import com.wultra.security.powerauth.rest.api.model.request.v4.ActivationLayer2Request;
import com.wultra.security.powerauth.rest.api.model.request.v4.DevicePublicKeys;

import java.util.Base64;

/**
 * CMD constructs both encryptors inside addEncryptedRequest and exposes no L2 request event.
 * Supply the same v4 objects through this protected hook so that both modes run one path. CMD still
 * builds L1, serializes both layers, handles response processing and derives keys.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class ActivationStep extends PrepareActivationStep {
    private final HttpTrace.Bodies bodies;

    /**
     * Uses the same CMD collaborators as the standard step and one trace for both activation
     * layers.
     */
    ActivationStep(
            PowerAuthHeaderFactory headers,
            ResultStatusService store,
            StepLoggerFactory loggers,
            HttpTrace.Bodies bodies) {
        super(headers, store, loggers);
        this.bodies = bodies;
    }

    // TODO(review): On CMD upgrades, compare both layers with AbstractActivationStep and rerun
    // ProtocolRoundTripTest.
    /**
     * Builds a hybrid PowerAuth 4 activation request. The inner layer carries the device keys and
     * key agreement request. CMD wraps it in the outer layer before dispatch.
     */
    @Override
    protected void addEncryptedRequest(
            StepContext<PrepareActivationStepModel, EncryptedResponse> step) throws Exception {
        var model = step.getModel();
        var suite = model.getSharedSecretAlgorithm();
        if (model.getVersion() != PowerAuthVersion.V4_0
                || (suite != SharedSecretAlgorithm.EC_P384_ML_L3
                        && suite != SharedSecretAlgorithm.EC_P384_ML_L5)) {
            throw new Failure("error.activation.algorithm");
        }
        CmdEvents.restore(step, model.getApplicationKey(), EncryptorScope.APPLICATION_SCOPE);
        if (!fetchTemporaryKey(step, EncryptorScope.APPLICATION_SCOPE, suite)) return;
        var temp = step.getTemporaryKeyContext();
        if (temp.getTemporarySharedSecret() == null || temp.getTemporaryKeyId() == null) return;

        var outer = encryptor(step, EncryptorId.APPLICATION_SCOPE_GENERIC, "Activation layer 1");
        var inner = encryptor(step, EncryptorId.ACTIVATION_LAYER_2, "Activation layer 2");
        var client = new PowerAuthClientActivation();
        var ec = client.generateDeviceEcKeyPair();
        var ml = client.generateDevicePqcKeyPair(suite);
        var security =
                ActivationSecurityContext.builder()
                        .encryptorL1(outer)
                        .encryptorL2(inner)
                        .sharedSecretAlgorithm(suite)
                        .ecDeviceKeyPair(ec)
                        .pqcDeviceKeyPair(ml)
                        .build();
        var publicKeys = new DevicePublicKeys();
        var encoder = Base64.getEncoder();
        publicKeys.setEcdsa(
                encoder.encodeToString(
                        new KeyConvertor().convertPublicKeyToBytes(EcCurve.P384, ec.getPublic())));
        publicKeys.setMldsa(
                encoder.encodeToString(
                        new MlDsaKeyConvertor().convertPublicKeyToBytes(ml.getPublic())));

        var layer2 = new ActivationLayer2Request();
        layer2.setActivationName(model.getActivationName());
        layer2.setActivationOtp(model.getAdditionalActivationOtp());
        layer2.setSharedSecretRequest(
                SharedSecretUtil.buildSharedSecretRequest(
                        suite, security::setSharedSecretClientContext));
        layer2.setDevicePublicKeys(publicKeys);
        layer2.setPlatform(model.getPlatform());
        layer2.setDeviceInfo(model.getDeviceInfo());
        step.setSecurityContext(security);
        var layer1 = prepareLayer1Request(step, SecurityUtil.encryptObject(inner, layer2));
        step.getRequestContext().setRequestObject(SecurityUtil.encryptObject(outer, layer1));
    }

    /**
     * Creates the CMD encryptor for one layer using the application-scoped temporary key and the
     * layer's diagnostic label.
     */
    private ClientEncryptor<EncryptedRequest, EncryptedResponse> encryptor(
            StepContext<PrepareActivationStepModel, EncryptedResponse> step,
            EncryptorId id,
            String label)
            throws Exception {
        var model = step.getModel();
        var temp = step.getTemporaryKeyContext();
        var params =
                new EncryptorParameters(
                        model.getVersion().value(),
                        model.getApplicationKey(),
                        null,
                        temp.getTemporaryKeyId());
        var secrets =
                new AeadSecrets(
                        temp.getTemporarySharedSecret().getEncoded(), model.getApplicationSecret());
        return TracingEncryptor.observe(
                new EncryptorFactory().getClientEncryptor(id, params, secrets), bodies, label);
    }
}
