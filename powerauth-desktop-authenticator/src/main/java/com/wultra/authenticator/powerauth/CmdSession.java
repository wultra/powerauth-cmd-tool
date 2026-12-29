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

import com.wultra.authenticator.core.ActivationCode;
import com.wultra.authenticator.core.Client;
import com.wultra.authenticator.core.DeviceStatus;
import com.wultra.authenticator.core.Failure;
import com.wultra.authenticator.core.KeyProtection;
import com.wultra.authenticator.network.HttpTrace;
import com.wultra.authenticator.network.Transport;
import com.wultra.authenticator.storage.Vault;
import com.wultra.security.powerauth.crypto.client.v4.activation.PowerAuthClientActivation;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.EncryptedResponse;
import com.wultra.security.powerauth.crypto.lib.enums.EcCurve;
import com.wultra.security.powerauth.crypto.lib.enums.PowerAuthCodeType;
import com.wultra.security.powerauth.crypto.lib.enums.ProtocolVersion;
import com.wultra.security.powerauth.crypto.lib.model.ActivationStatusBlobInfo;
import com.wultra.security.powerauth.crypto.lib.util.KeyConvertor;
import com.wultra.security.powerauth.crypto.lib.v4.encryptor.model.response.AeadEncryptedResponse;
import com.wultra.security.powerauth.crypto.lib.v4.ml.MlDsaKeyConvertor;
import com.wultra.security.powerauth.crypto.lib.v4.model.context.SharedSecretAlgorithm;
import com.wultra.security.powerauth.lib.cmd.consts.PowerAuthVersion;
import com.wultra.security.powerauth.lib.cmd.consts.StepLoggerType;
import com.wultra.security.powerauth.lib.cmd.header.PowerAuthHeaderFactory;
import com.wultra.security.powerauth.lib.cmd.logging.DisabledStepLogger;
import com.wultra.security.powerauth.lib.cmd.logging.StepLoggerFactory;
import com.wultra.security.powerauth.lib.cmd.status.ResultStatusService;
import com.wultra.security.powerauth.lib.cmd.steps.ConfirmActivationStep;
import com.wultra.security.powerauth.lib.cmd.steps.RemoveActivationStep;
import com.wultra.security.powerauth.lib.cmd.steps.context.RequestContext;
import com.wultra.security.powerauth.lib.cmd.steps.context.ResponseContext;
import com.wultra.security.powerauth.lib.cmd.steps.context.security.SimpleSecurityContext;
import com.wultra.security.powerauth.lib.cmd.steps.model.BaseStepModel;
import com.wultra.security.powerauth.lib.cmd.steps.model.ChangePasswordStepModel;
import com.wultra.security.powerauth.lib.cmd.steps.model.ConfirmActivationStepModel;
import com.wultra.security.powerauth.lib.cmd.steps.model.GetStatusStepModel;
import com.wultra.security.powerauth.lib.cmd.steps.model.PrepareActivationStepModel;
import com.wultra.security.powerauth.lib.cmd.steps.model.RemoveActivationStepModel;
import com.wultra.security.powerauth.lib.cmd.steps.pojo.ResultStatusObject;
import com.wultra.security.powerauth.lib.cmd.util.RestClientFactory;

import org.json.simple.JSONObject;

import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.util.Arrays;
import java.util.Base64;

/**
 * Owned by the serial PowerAuth worker. The CMD CLI, file store and diagnostic loggers are never
 * used.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class CmdSession implements AutoCloseable {
    private static final JsonMapper JSON =
            JsonMapper.builder()
                    .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                    .enable(
                            DeserializationFeature.FAIL_ON_TRAILING_TOKENS,
                            DeserializationFeature.USE_LONG_FOR_INTS)
                    .build();
    private static final Base64.Decoder BASE64 = Base64.getDecoder();
    private static final int CONFIRM_PENDING = 1, UPGRADE_PENDING = 2, ALGORITHM_UNSUPPORTED = 4;
    private static final int STATUS_LENGTH = 48, STATUS_MAC_LENGTH = 32;

    private final Transport.Post post;
    private final Config config;
    private final Vault vault;
    private final PowerAuthClientActivation client = new PowerAuthClientActivation();
    private final PowerAuthHeaderFactory headers = new PowerAuthHeaderFactory();
    private final StepLoggerFactory loggers = new StepLoggerFactory(StepLoggerType.DISABLED);
    // Only the explicit prepare/process API is used. Do not silently fall back to a CMD status
    // file.
    private final ResultStatusService noFileStore =
            ignored -> {
                throw new IOException("Unexpected CMD persistence.");
            };

    private ResultStatusObject current;
    private final TemporaryKeys temporaryKeys = new TemporaryKeys();
    private CmdEvents.ServerTime statusTime;
    private String fingerprint = "";
    private int attempts = -1;
    private boolean savePending;
    private boolean closed;

    /** Restores the session from the supplied vault and uses the desktop HTTP transport. */
    CmdSession(Config config, Vault vault) throws Exception {
        this(config, vault, Transport::post);
    }

    /**
     * Takes ownership of the vault and validates any saved activation before exposing it.
     * Construction closes the vault on failure.
     */
    CmdSession(Config config, Vault vault, Transport.Post post) throws Exception {
        this.post = post;
        this.config = config;
        this.vault = vault;
        try {
            if (RestClientFactory.isAcceptInvalidSslCertificate()) {
                throw new Failure("error.network.secureRequired");
            }
            var record = vault.read();
            if (record.isPresent()) {
                byte[] saved = record.get();
                try {
                    // CMD stores counters and the protocol version as Long values in a JSON map.
                    current =
                            ResultStatusObject.fromJsonObject(
                                    JSON.readValue(saved, JSONObject.class));
                    fingerprint = validateAndFingerprint(current);
                } finally {
                    Arrays.fill(saved, (byte) 0);
                }
            }
        } catch (Exception ex) {
            vault.close();
            if (ex instanceof Failure failure) throw failure;
            throw new Failure("error.storage.saved");
        }
    }

    /**
     * Returns the worker's mutable CMD record.
     *
     * @throws IllegalStateException if the session is closed or has no activation
     */
    ResultStatusObject state() {
        if (closed || current == null) throw new IllegalStateException("No open activation.");
        return current;
    }

    /** Returns the hybrid activation fingerprint or an empty string before activation. */
    String fingerprint() {
        return fingerprint;
    }

    /** Returns the remaining attempts from the last verified status, or {@code -1} if unknown. */
    int remainingAttempts() {
        return attempts;
    }

    /** Shares the session's temporary keys with operation requests for the same profile. */
    TemporaryKeys temporaryKeys() {
        return temporaryKeys;
    }

    /**
     * Binds a CMD model to the supplied status record, configured endpoint and protocol version 4.
     */
    private <T extends BaseStepModel> T prepare(T model, ResultStatusObject state) {
        model.setResultStatus(state);
        model.setVersion(PowerAuthVersion.V4_0);
        model.setUriString(config.enrollmentUrl());
        model.setBaseUriString(config.enrollmentUrl());
        return model;
    }

    /** Rejects an absent factor before constructing a CMD request. */
    private static void requirePassword(char[] password) throws Failure {
        if (password == null || password.length == 0) throw new Failure("error.password.empty");
    }

    /**
     * Loads the master public keys required by the configured hybrid suite into a fresh activation
     * model.
     */
    PrepareActivationStepModel activationModel(String code) throws Exception {
        var model = prepare(new PrepareActivationStepModel(), new ResultStatusObject());
        var sdk = config.sdk();
        var suite = SharedSecretAlgorithm.valueOf(config.algorithm());
        model.setSharedSecretAlgorithm(suite);
        model.setMasterPublicKeyP384(
                new KeyConvertor()
                        .convertBytesToPublicKey(
                                EcCurve.P384, BASE64.decode(sdk.masterPublicKeyP384())));
        var ml = new MlDsaKeyConvertor();
        switch (suite) {
            case EC_P384_ML_L3 ->
                    model.setMasterPublicKeyMlDsa65(
                            ml.convertBytesToPublicKey(
                                    BASE64.decode(sdk.masterPublicKeyMlDsa65())));
            case EC_P384_ML_L5 ->
                    model.setMasterPublicKeyMlDsa87(
                            ml.convertBytesToPublicKey(
                                    BASE64.decode(sdk.masterPublicKeyMlDsa87())));
            default -> throw new Failure("error.activation.unsupported");
        }
        model.setApplicationKey(sdk.appKey());
        model.setApplicationSecret(sdk.appSecret());
        model.setActivationName(config.applicationName());
        model.setPlatform("java");
        model.setDeviceInfo("Desktop");
        model.setActivationCode(code);
        return model;
    }

    /**
     * Prepares local key protection before submitting the single-use code, then validates and
     * persists the new activation.
     *
     * @param code activation code supplied by the user
     * @param password local knowledge factor used by CMD to protect the new key
     */
    void activate(String code, char[] password) throws Exception {
        requirePassword(password);
        if (closed || current != null) throw new Failure("error.activation.alreadyPresent");
        var model = activationModel(ActivationCode.validate(code));

        // Verify local key protection before sending the single-use code.
        try {
            vault.prepare();
        } catch (Failure failure) {
            throw failure;
        } catch (IOException unavailable) {
            throw new Failure("error.storage.unlock");
        }
        var bodies = new HttpTrace.Bodies();
        var step = EncryptedSteps.activation(headers, noFileStore, loggers, bodies);
        var events = new CmdEvents(config.enrollmentUrl(), temporaryKeys);
        var context = events.prepare(() -> step.prepareStepContext(events, model.toMap()));
        events.verify(context);
        context.getModel().setActivationCode(null);
        model.setActivationCode(null);
        current =
                temporaryKeys.read(
                        post,
                        context.getRequestContext(),
                        bodies,
                        bytes -> {
                            var response = JSON.readValue(bytes, AeadEncryptedResponse.class);
                            // CMD requires a String here. Create it only for deriving the
                            // password-protected key.
                            context.getModel().setPassword(new String(password));
                            try {
                                var created = step.processResponse(response, context);
                                fingerprint = validateAndFingerprint(created);
                                return created;
                            } finally {
                                context.getModel().setPassword(null);
                            }
                        });
        temporaryKeys.clear(); // The application-scope key cannot be used with the new activation.
        save();
    }

    /**
     * Rejects incomplete records and incompatible algorithms before computing the fingerprint from
     * both parties' public keys and the activation ID.
     */
    private String validateAndFingerprint(ResultStatusObject record) throws Exception {
        if (record == null
                || record.getVersion() != 4L
                || record.getActivationId() == null
                || record.getActivationId().isBlank()
                || record.getCounter() == null
                || record.getCounter() < 0
                || !config.algorithm().equals(record.getSharedSecretAlgorithm())
                || record.getCtrData() == null
                || record.getCtrData().isBlank()
                || record.getKnowledgeFactorKeyEncrypted() == null
                || record.getKnowledgeFactorKeySalt() == null
                || record.getPossessionFactorKey() == null
                || record.getTemporaryKeyActSignRequestKey() == null
                || record.getStatusBlobMacKey() == null
                || record.getSharedInfo2Key() == null) {
            throw new Failure("error.activation.incompatible");
        }
        return client.computeActivationHybridFingerprint(
                SharedSecretAlgorithm.valueOf(config.algorithm()),
                record.getEcDevicePublicKeyObject(),
                record.getPqcDevicePublicKeyObject(),
                record.getEcServerPublicKeyObject(),
                record.getPqcServerPublicKeyObject(),
                record.getActivationId());
    }

    /** One active status preflight may supply the clock for one linked approval. */
    CmdEvents.ServerTime takeStatusTime() {
        var time = statusTime;
        statusTime = null;
        return time;
    }

    /** Both status and list requests can be the first call after a failed local write. */
    void flushPendingSave() throws IOException {
        if (savePending) save();
    }

    /**
     * Refreshes the device state and retry count from an authenticated status blob. An active
     * response may also establish a fresh server clock sample for one approval.
     */
    DeviceStatus status() throws Exception {
        statusTime = null;
        if (closed) throw new Failure("error.session.closed");
        if (current == null) return DeviceStatus.UNACTIVATED;
        flushPendingSave();
        var model = prepare(new GetStatusStepModel(), current);
        model.setApplicationKey(config.sdk().appKey());
        model.setApplicationSecret(config.sdk().appSecret());
        var events = new CmdEvents(config.enrollmentUrl(), temporaryKeys);
        var bodies = new HttpTrace.Bodies();
        var step = EncryptedSteps.status(noFileStore, loggers, headers, bodies);
        var context = events.prepare(() -> step.prepareStepContext(events, model.toMap()));
        events.verify(context);
        long started = System.nanoTime();
        return temporaryKeys.read(
                post,
                context.getRequestContext(),
                bodies,
                bytes -> {
                    long received = System.nanoTime();
                    var encrypted = JSON.readValue(bytes, AeadEncryptedResponse.class);
                    var security = (SimpleSecurityContext) context.getSecurityContext();
                    byte[] body = security.getEncryptor().decryptResponse(encrypted);
                    try {
                        String encoded =
                                JSON.readTree(body).path("activationStatus").stringValue("");
                        var info = verifiedStatus(BASE64.decode(encoded), current);
                        DeviceStatus page = statusFor(info);
                        int max = Byte.toUnsignedInt(info.getMaxFailedAttempts());
                        attempts =
                                max == 0
                                        ? -1
                                        : Math.max(
                                                0,
                                                max - Byte.toUnsignedInt(info.getFailedAttempts()));
                        if (page == DeviceStatus.ACTIVE)
                            statusTime =
                                    events.statusTime(encrypted.getTimestamp(), started, received);
                        if (page == DeviceStatus.REMOVED) temporaryKeys.clear();
                        return page;
                    } finally {
                        Arrays.fill(body, (byte) 0);
                    }
                });
    }

    // TODO(review): On CMD upgrades, check whether its status response now exposes the verified
    // flags.
    /**
     * Verifies the size and MAC of the PowerAuth 4 status blob before reading the flags that
     * distinguish a pending client confirmation from an active device.
     */
    static ActivationStatusBlobInfo verifiedStatus(byte[] blob, ResultStatusObject state)
            throws Exception {
        if (blob.length != STATUS_LENGTH + STATUS_MAC_LENGTH)
            throw new Failure("error.activation.invalid");
        var client = new PowerAuthClientActivation();
        byte[] data = Arrays.copyOf(blob, STATUS_LENGTH);
        byte[] mac = Arrays.copyOfRange(blob, STATUS_LENGTH, blob.length);
        if (!client.verifyStatusMac(
                data, mac, state.getStatusBlobMacKeyObject(), ProtocolVersion.V40)) {
            throw new Failure("error.activation.authenticate");
        }
        return client.getStatusFromBlob(data);
    }

    /**
     * Maps a verified status and its flags to the desktop workflow. Unsupported algorithm or
     * upgrade states stop the flow.
     */
    static DeviceStatus statusFor(ActivationStatusBlobInfo info) throws Failure {
        if (!info.isValid() || info.getCurrentVersion() != 4)
            throw new Failure("error.activation.protocolStatus");
        return switch (info.getActivationStatus()) {
            case 2 -> DeviceStatus.PENDING;
            case 3 -> {
                if ((info.getStatusFlags() & (UPGRADE_PENDING | ALGORITHM_UNSUPPORTED)) != 0) {
                    throw new Failure("error.activation.upgrade");
                }
                yield (info.getStatusFlags() & CONFIRM_PENDING) != 0
                        ? DeviceStatus.CONFIRMATION_REQUIRED
                        : DeviceStatus.ACTIVE;
            }
            case 4 -> DeviceStatus.BLOCKED;
            case 5 -> DeviceStatus.REMOVED;
            default -> throw new Failure("error.activation.unknown");
        };
    }

    /** Signs client confirmation and persists the advanced counter before sending the request. */
    void confirm(char[] password) throws Exception {
        requirePassword(password);
        var model = prepare(new ConfirmActivationStepModel(), state());
        model.setApplicationKey(config.sdk().appKey());
        model.setApplicationSecret(config.sdk().appSecret());
        model.setEnableBiometry(false);
        var step = new ConfirmActivationStep(headers, noFileStore, loggers);
        RequestContext request;
        model.setPassword(new String(password));
        try {
            var context = step.prepareStepContext(DisabledStepLogger.INSTANCE, model.toMap());
            context.getModel().setPassword(null);
            request = context.getRequestContext();
        } finally {
            model.setPassword(null);
        }
        save(); // Persist the advanced counter before emitting the signed request.
        post.requireSuccess(request);
    }

    /**
     * Authenticates with the current password and saves the advanced counter before dispatch. CMD
     * installs the replacement locally after response validation. Never replay a request with an
     * uncertain outcome.
     *
     * @param password current knowledge factor
     * @param replacement new password used only for local key protection
     */
    void changePassword(char[] password, char[] replacement) throws Exception {
        requirePassword(password);
        requirePassword(replacement);
        flushPendingSave();
        var model = prepare(new ChangePasswordStepModel(), state());
        model.setApplicationKey(config.sdk().appKey());
        model.setApplicationSecret(config.sdk().appSecret());
        model.setAuthenticationCodeType(PowerAuthCodeType.POSSESSION_KNOWLEDGE);
        var bodies = new HttpTrace.Bodies();
        // CMD calls this store after installing the new encrypted knowledge factor and salt.
        var step = EncryptedSteps.changePassword(headers, ignored -> save(), loggers, bodies);
        var events = new CmdEvents(config.enrollmentUrl(), temporaryKeys);
        var context =
                events.prepare(
                        () -> {
                            model.setPassword(new String(password));
                            try {
                                return step.prepareStepContext(events, model.toMap());
                            } finally {
                                model.setPassword(null);
                            }
                        });
        context.getModel().setPassword(null);
        events.verify(context);
        save(); // Commit the signed counter with the original factor before dispatch.
        try {
            temporaryKeys.read(
                    post,
                    context.getRequestContext(),
                    bodies,
                    bytes -> {
                        var response = JSON.readTree(bytes);
                        if ("ERROR".equals(response.path("status").stringValue("")))
                            Transport.success(bytes);
                        var encrypted = JSON.treeToValue(response, AeadEncryptedResponse.class);
                        context.setResponseContext(
                                ResponseContext.<EncryptedResponse>builder()
                                        .responseBodyObject(encrypted)
                                        .build());
                        // Only CMD's local storage step needs the replacement. It never enters the
                        // request model.
                        context.getModel().setPasswordNew(new String(replacement));
                        try {
                            step.processResponse(context);
                        } finally {
                            context.getModel().setPasswordNew(null);
                        }
                        return null;
                    });
        } catch (Transport.HttpFailure rejection) {
            if (rejection.httpStatus < 500) throw rejection;
            throw new Failure("error.password.uncertain", true);
        } catch (Exception failure) {
            // A failed local commit is retried by flushPendingSave(). Never replay the signed
            // request.
            if (savePending) throw failure;
            throw new Failure("error.password.uncertain", true);
        }
    }

    /** Clears local state only after the server confirms removal of this exact activation. */
    void remove(char[] password) throws Exception {
        requirePassword(password);
        var model = prepare(new RemoveActivationStepModel(), state());
        model.setApplicationKey(config.sdk().appKey());
        model.setApplicationSecret(config.sdk().appSecret());
        model.setAuthenticationCodeType(PowerAuthCodeType.POSSESSION_KNOWLEDGE);
        var step = new RemoveActivationStep(headers, noFileStore, loggers);
        RequestContext request;
        model.setPassword(new String(password));
        try {
            var context = step.prepareStepContext(DisabledStepLogger.INSTANCE, model.toMap());
            context.getModel().setPassword(null);
            request = context.getRequestContext();
        } finally {
            model.setPassword(null);
        }
        save();
        post.read(
                request,
                body -> {
                    Transport.success(body);
                    String removedId =
                            JSON.readTree(body)
                                    .path("responseObject")
                                    .path("activationId")
                                    .stringValue();
                    if (!state().getActivationId().equals(removedId)) {
                        throw new Failure("error.removal.verify");
                    }
                    return null;
                });
        reset();
    }

    /**
     * Writes the current counter and activation keys to the vault, excluding transient response
     * data and the unused biometric factor. A failed write remains pending.
     */
    void save() throws IOException {
        var data = state().getJsonObject();
        data.remove("biometryFactorKey");
        data.remove("responseData");
        savePending = true;
        byte[] encoded = JSON.writeValueAsBytes(data);
        try {
            vault.write(encoded);
            savePending = false;
        } catch (IOException unavailable) {
            throw new Failure("error.storage.save", true);
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
    }

    /**
     * Deletes the local activation and forgets its state once the record is gone, even if the
     * native provider fails to delete its key.
     */
    void reset() throws IOException {
        try {
            vault.clear();
        } finally {
            // Once the encrypted record is gone, never let a poll or decision recreate it,
            // even if the native provider refused to delete its key.
            if (vault.protection() == KeyProtection.NONE) forget();
        }
    }

    /** Drops worker-owned activation state and cached credentials without writing to storage. */
    private void forget() {
        temporaryKeys.clear();
        if (current != null) current.getJsonObject().clear();
        current = null;
        statusTime = null;
        savePending = false;
        fingerprint = "";
        attempts = -1;
    }

    /** Retry only the local write. A failed save must leave both the record and vault usable. */
    @Override
    public void close() throws IOException {
        try {
            flushPendingSave();
        } catch (IOException | RuntimeException unavailable) {
            throw new Client.UnsavedChanges();
        }
        closeWithoutSaving();
    }

    /** Releases the session after a successful save or explicit confirmation of data loss. */
    void closeWithoutSaving() throws IOException {
        closed = true;
        forget();
        vault.close();
    }
}
