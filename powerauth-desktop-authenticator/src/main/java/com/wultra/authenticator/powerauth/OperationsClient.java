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

import com.wultra.authenticator.core.Client;
import com.wultra.authenticator.core.Failure;
import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.ProximityProof;
import com.wultra.authenticator.core.RejectionReason;
import com.wultra.authenticator.network.HttpTrace;
import com.wultra.authenticator.network.Transport;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptedResponse;
import com.wultra.security.powerauth.crypto.lib.enums.PowerAuthCodeType;
import com.wultra.security.powerauth.crypto.lib.sdk.SdkConfiguration;
import com.wultra.security.powerauth.crypto.lib.v4.encryptor.model.response.AeadEncryptedResponse;
import com.wultra.security.powerauth.lib.cmd.consts.PowerAuthVersion;
import com.wultra.security.powerauth.lib.cmd.consts.StepLoggerType;
import com.wultra.security.powerauth.lib.cmd.header.PowerAuthHeaderFactory;
import com.wultra.security.powerauth.lib.cmd.logging.DisabledStepLogger;
import com.wultra.security.powerauth.lib.cmd.logging.StepLoggerFactory;
import com.wultra.security.powerauth.lib.cmd.steps.VerifyAuthenticationStep;
import com.wultra.security.powerauth.lib.cmd.steps.VerifyTokenStep;
import com.wultra.security.powerauth.lib.cmd.steps.context.RequestContext;
import com.wultra.security.powerauth.lib.cmd.steps.context.ResponseContext;
import com.wultra.security.powerauth.lib.cmd.steps.model.BaseStepModel;
import com.wultra.security.powerauth.lib.cmd.steps.model.CreateTokenStepModel;
import com.wultra.security.powerauth.lib.cmd.steps.model.VerifyAuthenticationStepModel;
import com.wultra.security.powerauth.lib.cmd.steps.model.VerifyTokenStepModel;
import com.wultra.security.powerauth.lib.cmd.steps.pojo.ResultStatusObject;
import com.wultra.security.powerauth.lib.cmd.util.HttpUtil;
import com.wultra.security.powerauth.rest.api.model.entity.TokenResponsePayload;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.function.Supplier;

/**
 * Lists pending operations with a possession token and submits authenticated approvals and
 * rejections to the Mobile Token API.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class OperationsClient {
    /**
     * Saves changes to the registration shared by CMD and the operations client.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    @FunctionalInterface
    interface Save {
        /** Commits the current token or authentication counter to the activation vault. */
        void persist() throws IOException;
    }

    // Keep the original field names so existing activation records retain their possession token.
    private static final String TOKEN_ID = "inboxTokenId";
    private static final String TOKEN_SECRET = "inboxTokenSecret";
    private final String base;
    private final String enrollment;
    private final SdkConfiguration sdk;
    private final Supplier<ResultStatusObject> state;
    private final Save save;
    private final Transport.Post post;
    private final TemporaryKeys temporaryKeys;
    private final PowerAuthHeaderFactory headers = new PowerAuthHeaderFactory();
    private final StepLoggerFactory logs = new StepLoggerFactory(StepLoggerType.DISABLED);
    private boolean tokenRejected;
    private boolean provisioningUncertain;

    /** Allows another provisioning attempt after an earlier call had an uncertain outcome. */
    void manualRefresh() {
        provisioningUncertain = false;
    }

    /** Clears token rejection and provisioning history when the registration is discarded. */
    void reset() {
        provisioningUncertain = false;
        tokenRejected = false;
    }

    /** Creates an operations client with its own temporary key cache. */
    OperationsClient(
            String operations,
            String enrollment,
            SdkConfiguration sdk,
            Supplier<ResultStatusObject> state,
            Save save,
            Transport.Post post) {
        this(operations, enrollment, sdk, state, save, post, new TemporaryKeys());
    }

    /** Shares the session's activation state and temporary keys between polling and decisions. */
    OperationsClient(
            String operations,
            String enrollment,
            SdkConfiguration sdk,
            Supplier<ResultStatusObject> state,
            Save save,
            Transport.Post post,
            TemporaryKeys temporaryKeys) {
        this.temporaryKeys = temporaryKeys;
        this.base = operations + "/api/auth/token/app";
        this.enrollment = enrollment;
        this.sdk = sdk;
        this.state = state;
        this.save = save;
        this.post = post;
    }

    /** Binds a CMD request to the current PowerAuth 4 registration and the target endpoint. */
    private void configure(BaseStepModel model, String uri) throws Failure {
        var current = state.get();
        if (current == null || !Long.valueOf(4).equals(current.getVersion())) {
            throw new Failure("error.activation.required");
        }
        model.setResultStatus(current);
        model.setVersion(PowerAuthVersion.V4_0);
        model.setBaseUriString(enrollment);
        model.setUriString(uri);
    }

    /**
     * Obtains and saves a possession token. Once preparation starts, another attempt requires
     * successful completion, a manual refresh or a reset.
     */
    @SuppressWarnings("unchecked")
    private void provision() throws Exception {
        if (provisioningUncertain) {
            throw new Failure("error.token.unavailable", true);
        }
        var model = new CreateTokenStepModel();
        configure(model, enrollment);
        model.setApplicationKey(sdk.appKey());
        model.setApplicationSecret(sdk.appSecret());
        model.setAuthenticationCodeType(PowerAuthCodeType.POSSESSION);
        var bodies = new HttpTrace.Bodies();
        var step = EncryptedSteps.token(headers, ignored -> save.persist(), logs, bodies);
        var events = new CmdEvents(enrollment, temporaryKeys);
        // A failed provisioning call may consume a counter or leave an orphaned token.
        // Never allow a background poll to send another such request indefinitely.
        provisioningUncertain = true;
        var context = events.prepare(() -> step.prepareStepContext(events, model.toMap()));
        events.verify(context);
        if (context.getRequestContext().getRequestObject() == null
                || context.getSecurityContext() == null) {
            throw new Failure("error.token.session");
        }
        save.persist();
        var token =
                temporaryKeys.read(
                        post,
                        context.getRequestContext(),
                        bodies,
                        bytes -> {
                            var encrypted = HttpUtil.fromBytes(bytes, AeadEncryptedResponse.class);
                            context.setResponseContext(
                                    ResponseContext.<EncryptedResponse>builder()
                                            .responseBodyObject(encrypted)
                                            .build());
                            var payload = step.decryptResponse(context, TokenResponsePayload.class);
                            if (payload == null
                                    || payload.getTokenId() == null
                                    || payload.getTokenSecret() == null
                                    || !payload.getTokenId().matches("[A-Za-z0-9_-]{1,128}")
                                    || payload.getTokenSecret().isBlank()) {
                                throw new Failure("error.token.verify");
                            }
                            return payload;
                        });
        var values = state.get().getJsonObject();
        values.put(TOKEN_ID, token.getTokenId());
        values.put(TOKEN_SECRET, token.getTokenSecret());
        save.persist();
        provisioningUncertain = false;
    }

    /**
     * Polls with the saved possession token, provisioning one when absent. After the first HTTP
     * 401, a later poll may replace the token once. A successful list response resets this limit.
     *
     * @throws Client.OperationsAccessDenied if the controller should check the activation status
     */
    List<Operation> list() throws Exception {
        var model = new VerifyTokenStepModel();
        configure(model, base + "/operation/list");
        var values = state.get().getJsonObject();
        if (values.get(TOKEN_ID) == null || values.get(TOKEN_SECRET) == null) {
            try {
                provision();
            } catch (Transport.HttpFailure failure) {
                // Check the device without treating a failed creation as a rejected cached token.
                // Keep provisioning suspended until the user explicitly requests a refresh.
                if (accessDenied(failure)) throw new Client.OperationsAccessDenied();
                throw failure;
            }
        }
        model.setTokenId((String) values.get(TOKEN_ID));
        model.setTokenSecret((String) values.get(TOKEN_SECRET));
        model.setHttpMethod("POST");
        model.setData("{}".getBytes(StandardCharsets.UTF_8));
        var step = new VerifyTokenStep(headers, ignored -> save.persist(), logs);
        var context = step.prepareStepContext(DisabledStepLogger.INSTANCE, model.toMap());
        try {
            var result =
                    post.read(
                            context.getRequestContext(),
                            bytes -> {
                                Transport.success(bytes);
                                return OperationCodec.parse(bytes);
                            });
            tokenRejected = false;
            return result;
        } catch (Transport.HttpFailure e) {
            // At most one replacement following an explicit token rejection. Never loop minting
            // tokens.
            if (e.httpStatus == 401 && !tokenRejected) {
                tokenRejected = true;
                values.remove(TOKEN_ID);
                values.remove(TOKEN_SECRET);
                save.persist();
            }
            // A forbidden or disallowed activation also warrants a status check, without
            // discarding a potentially valid token or triggering a password retry.
            if (accessDenied(e)) throw new Client.OperationsAccessDenied();
            throw e;
        }
    }

    /** Both token provisioning and listing can reveal a blocked or removed registration. */
    private static boolean accessDenied(Transport.HttpFailure failure) {
        return failure.httpStatus == 401
                || failure.httpStatus == 403
                || failure.reason == Transport.HttpFailure.Reason.INVALID_ACTIVATION;
    }

    /**
     * Sends an approval with possession and knowledge for an operation eligible for direct
     * approval.
     */
    void approve(Operation op, char[] password) throws Exception {
        if (password == null || password.length == 0 || !op.canApprove()) {
            throw new Failure("error.approval.password");
        }
        decide(
                op,
                "/operation/authorize",
                OperationCodec.approve(op),
                PowerAuthCodeType.POSSESSION_KNOWLEDGE,
                password,
                post);
    }

    /**
     * Includes the browser proof in the authenticated body, checks freshness again before sending
     * and clears the serialized body afterwards.
     */
    void approveLinked(
            Operation op, char[] password, ProximityProof proof, CmdEvents.ServerTime clock)
            throws Exception {
        Instant sent = checkLink(op, password, proof, clock);
        byte[] body;
        try {
            body = OperationCodec.approveLinked(op, proof, sent);
        } catch (IllegalArgumentException | IllegalStateException expired) {
            throw new Failure("error.link.new");
        }
        try {
            // Preparing a signature, persisting its counter and writing a trace can all take time.
            Transport.Post guarded =
                    (request, http) -> {
                        checkLink(op, password, proof, clock);
                        return post.send(request, http);
                    };
            decide(
                    op,
                    "/operation/authorize",
                    body,
                    PowerAuthCodeType.POSSESSION_KNOWLEDGE,
                    password,
                    guarded);
        } finally {
            Arrays.fill(body, (byte) 0);
        }
    }

    /**
     * Checks that the proof still belongs to this operation and returns the server time used to
     * check expiry.
     */
    private static Instant checkLink(
            Operation op, char[] password, ProximityProof proof, CmdEvents.ServerTime clock)
            throws Failure {
        if (password == null || password.length == 0) throw new Failure("error.approval.password");
        if (!op.linkEligible()
                || proof == null
                || !op.id().equals(proof.operationId())
                || !proof.fresh()) {
            throw new Failure("error.link.newForOperation");
        }
        if (clock == null) throw new Failure("error.link.clock");
        Instant now = clock.now();
        if (op.expiredAt(now)) throw new Failure("error.operation.expired");
        return now;
    }

    /** Authenticates a rejection and its reason with possession alone. */
    void reject(Operation op, RejectionReason reason) throws Exception {
        decide(
                op,
                "/operation/cancel",
                OperationCodec.reject(op, reason),
                PowerAuthCodeType.POSSESSION,
                null,
                post);
    }

    /**
     * Uses CMD to authenticate the exact request bytes with the selected factors. Persists the
     * advanced counter before sending and aborts if the operation has expired.
     */
    private void decide(
            Operation op,
            String resource,
            byte[] body,
            PowerAuthCodeType factor,
            char[] password,
            Transport.Post sender)
            throws Exception {
        var model = new VerifyAuthenticationStepModel();
        configure(model, base + resource);
        model.setHttpMethod("POST");
        model.setResourceId(resource);
        model.setApplicationKey(sdk.appKey());
        model.setApplicationSecret(sdk.appSecret());
        model.setAuthenticationCodeType(factor);
        model.setData(body);
        RequestContext request;
        if (password != null) model.setPassword(new String(password)); // required by the CMD model
        try {
            var step = new VerifyAuthenticationStep(headers, ignored -> save.persist(), logs);
            var context = step.prepareStepContext(DisabledStepLogger.INSTANCE, model.toMap());
            context.getModel().setPassword(null);
            request = context.getRequestContext();
        } finally {
            model.setPassword(null);
        }
        // The library has advanced the hash counter. Save it before any bytes can leave the
        // process.
        save.persist();
        if (op.expiredAt(Instant.now())) throw new Failure("error.operation.expired");
        sender.requireSuccess(request);
    }
}
