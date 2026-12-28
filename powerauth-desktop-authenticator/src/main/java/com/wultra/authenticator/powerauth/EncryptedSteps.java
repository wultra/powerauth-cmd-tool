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

import com.wultra.authenticator.core.Failure;
import com.wultra.authenticator.network.HttpTrace;
import com.wultra.security.powerauth.crypto.lib.encryptor.ClientEncryptor;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptedRequest;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptedResponse;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptorId;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptorScope;
import com.wultra.security.powerauth.lib.cmd.header.PowerAuthHeaderFactory;
import com.wultra.security.powerauth.lib.cmd.logging.StepLoggerFactory;
import com.wultra.security.powerauth.lib.cmd.status.ResultStatusService;
import com.wultra.security.powerauth.lib.cmd.steps.ChangePasswordStep;
import com.wultra.security.powerauth.lib.cmd.steps.CreateTokenStep;
import com.wultra.security.powerauth.lib.cmd.steps.GetStatusStep;
import com.wultra.security.powerauth.lib.cmd.steps.PrepareActivationStep;
import com.wultra.security.powerauth.lib.cmd.steps.context.StepContext;
import com.wultra.security.powerauth.lib.cmd.steps.context.security.SimpleSecurityContext;
import com.wultra.security.powerauth.lib.cmd.steps.model.ChangePasswordStepModel;
import com.wultra.security.powerauth.lib.cmd.steps.model.CreateTokenStepModel;
import com.wultra.security.powerauth.lib.cmd.steps.model.GetStatusStepModel;
import com.wultra.security.powerauth.lib.cmd.steps.model.PrepareActivationStepModel;

/**
 * CMD supplies the actual request bytes to these hooks. Avoid logging a guessed or rebuilt body.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class EncryptedSteps {
    /** Restricts creation of the instrumented steps to the factory methods. */
    private EncryptedSteps() {}

    /** Uses CMD for both activation layers, including key generation and response processing. */
    static PrepareActivationStep activation(
            PowerAuthHeaderFactory headers,
            ResultStatusService store,
            StepLoggerFactory logs,
            HttpTrace.Bodies bodies) {
        return new PrepareActivationStep(headers, store, logs) {
            /** Restore a cached application-scoped temporary key before CMD requests a new one. */
            @Override
            protected void addEncryptedRequest(
                    StepContext<PrepareActivationStepModel, EncryptedResponse> context)
                    throws Exception {
                CmdEvents.restore(
                        context,
                        context.getModel().getApplicationKey(),
                        EncryptorScope.APPLICATION_SCOPE);
                super.addEncryptedRequest(context);
            }

            /** Trace the original plaintext bytes only for an unmasked exchange. */
            @Override
            protected ClientEncryptor<EncryptedRequest, EncryptedResponse> decorateEncryptor(
                    ClientEncryptor<EncryptedRequest, EncryptedResponse> encryptor) {
                String label =
                        switch (encryptor.getEncryptorId()) {
                            case APPLICATION_SCOPE_GENERIC -> "Activation layer 1";
                            case ACTIVATION_LAYER_2 -> "Activation layer 2";
                            default -> throw new IllegalStateException("Unexpected activation layer");
                        };
                return TracingEncryptor.observe(encryptor, bodies, label);
            }
        };
    }

    /** Creates a CMD activation status step with temporary key reuse and optional body tracing. */
    @SuppressWarnings(
            "unchecked") // CMD GetStatusStep inherits a raw ParameterizedTypeReference override.
    static GetStatusStep status(
            ResultStatusService store,
            StepLoggerFactory logs,
            PowerAuthHeaderFactory headers,
            HttpTrace.Bodies bodies) {
        return new GetStatusStep(store, logs, headers) {
            /**
             * Restores a matching temporary key and traces the status exchange around CMD
             * encryption.
             */
            @Override
            public void addEncryptedRequest(
                    StepContext<GetStatusStepModel, Object> context,
                    String key,
                    String secret,
                    EncryptorId id,
                    byte[] data,
                    EncryptorScope scope)
                    throws Exception {
                bodies.beforeEncryption("Activation status", data);
                CmdEvents.restore(context, key, scope);
                super.addEncryptedRequest(context, key, secret, id, data, scope);
                observeResponse(context, bodies, "Activation status");
            }
        };
    }

    /** Creates a CMD token step with temporary key reuse and optional body tracing. */
    static CreateTokenStep token(
            PowerAuthHeaderFactory headers,
            ResultStatusService store,
            StepLoggerFactory logs,
            HttpTrace.Bodies bodies) {
        return new CreateTokenStep(headers, store, logs) {
            /**
             * Restores a matching temporary key and traces the token exchange around CMD
             * encryption.
             */
            @Override
            public void addEncryptedRequest(
                    StepContext<CreateTokenStepModel, EncryptedResponse> context,
                    String key,
                    String secret,
                    EncryptorId id,
                    byte[] data,
                    EncryptorScope scope)
                    throws Exception {
                bodies.beforeEncryption("Token creation", data);
                CmdEvents.restore(context, key, scope);
                super.addEncryptedRequest(context, key, secret, id, data, scope);
                observeResponse(context, bodies, "Token creation");
            }
        };
    }

    /** Creates a CMD password change step with temporary key reuse and optional body tracing. */
    static ChangePasswordStep changePassword(
            PowerAuthHeaderFactory headers,
            ResultStatusService store,
            StepLoggerFactory logs,
            HttpTrace.Bodies bodies) {
        return new ChangePasswordStep(headers, store, logs) {
            /**
             * Restores a matching temporary key and traces the password change around CMD
             * encryption.
             */
            @Override
            public void addEncryptedRequest(
                    StepContext<ChangePasswordStepModel, EncryptedResponse> context,
                    String key,
                    String secret,
                    EncryptorId id,
                    byte[] data,
                    EncryptorScope scope)
                    throws Exception {
                bodies.beforeEncryption("Password change", data);
                CmdEvents.restore(context, key, scope);
                super.addEncryptedRequest(context, key, secret, id, data, scope);
                observeResponse(context, bodies, "Password change");
            }
        };
    }

    /**
     * Stops the step if encryption produced no request. When tracing is enabled, wraps the CMD
     * encryptor to capture plaintext after successful decryption.
     */
    private static void observeResponse(
            StepContext<?, ?> context, HttpTrace.Bodies bodies, String label) throws Failure {
        // A rejected CMD key can return without encryption. Stop before CMD builds or signs a
        // header.
        if (!(context.getSecurityContext() instanceof SimpleSecurityContext security)
                || security.getEncryptor() == null
                || context.getRequestContext().getRequestObject() == null) {
            throw new Failure("error.network.secure", true);
        }
        if (bodies.enabled()) {
            security.setEncryptor(TracingEncryptor.observe(security.getEncryptor(), bodies, label));
        }
    }
}
