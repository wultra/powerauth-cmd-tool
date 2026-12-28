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

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObjectJSON;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.wultra.authenticator.core.Failure;
import com.wultra.core.rest.model.base.request.ObjectRequest;
import com.wultra.core.rest.model.base.response.ObjectResponse;
import com.wultra.security.powerauth.lib.cmd.steps.context.StepContext;
import com.wultra.security.powerauth.lib.cmd.steps.context.security.SimpleSecurityContext;
import com.wultra.security.powerauth.lib.cmd.steps.context.security.TemporaryKeyContext;
import com.wultra.security.powerauth.rest.api.model.request.TemporaryKeyRequest;
import com.wultra.security.powerauth.rest.api.model.response.TemporaryKeyResponse;

import org.junit.jupiter.api.Test;

import javax.crypto.spec.SecretKeySpec;

/**
 * Exercise the binding check in isolation. CMD separately authenticates the server signatures.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
class CmdEventsTest {
    /**
     * Feeds a fixed request and configurable response claims through a single CMD observation
     * scope.
     */
    private static CmdEvents exchange(String challenge, String app, String activation, long expires)
            throws Exception {
        var trace = new CmdEvents("https://offline.invalid");
        var header = new JWSHeader(JWSAlgorithm.HS384);
        var signer = new MACSigner(new byte[48]);
        var outgoing =
                new SignedJWT(
                        header,
                        new JWTClaimsSet.Builder()
                                .claim("challenge", "nonce")
                                .claim("applicationKey", "app")
                                .claim("activationId", "device")
                                .build());
        outgoing.sign(signer);
        var request = new TemporaryKeyRequest();
        request.setJwt(outgoing.serialize());
        var incoming =
                new JWSObjectJSON(
                        new JWTClaimsSet.Builder()
                                .claim("challenge", challenge)
                                .claim("applicationKey", app)
                                .claim("activationId", activation)
                                .claim("exp_ms", expires)
                                .subject("key")
                                .build()
                                .toPayload());
        incoming.sign(header, signer);
        var response = new TemporaryKeyResponse();
        response.setJwt(incoming.serializeGeneral());
        // Match CmdSession's scope so the shared HTTP observer is released even on a failed
        // exchange.
        return trace.prepare(
                () -> {
                    trace.writeItem(
                            "status-temporary-key-request-sent",
                            "",
                            "",
                            "OK",
                            new ObjectRequest<>(request));
                    trace.writeItem(
                            "status-temporary-key-fetched",
                            "",
                            "",
                            "OK",
                            new ObjectResponse<>(response));
                    return trace;
                });
    }

    /**
     * Requires a fresh response matching the challenge, application, activation and verified key
     * ID.
     */
    @Test
    void requiresFreshTemporaryKeyBoundToRequestAndVerifiedKeyId() throws Exception {
        long expiry = System.currentTimeMillis() + 60_000;
        var ctx = new StepContext<>();
        ctx.setSecurityContext(SimpleSecurityContext.builder().build());
        ctx.setTemporaryKeyContext(
                TemporaryKeyContext.builder()
                        .temporaryKeyId("key")
                        .temporarySharedSecret(new SecretKeySpec(new byte[32], "AES"))
                        .build());
        var valid = exchange("nonce", "app", "device", expiry);
        valid.verify(ctx);
        assertThrows(IllegalStateException.class, () -> exchange("wrong", "app", "device", expiry));
        assertThrows(
                IllegalStateException.class, () -> exchange("nonce", "other", "device", expiry));
        assertThrows(IllegalStateException.class, () -> exchange("nonce", "app", null, expiry));
        assertThrows(Failure.class, () -> exchange("nonce", "app", "device", 1L).verify(ctx));
        ctx.getTemporaryKeyContext().setTemporaryKeyId("other");
        assertThrows(Failure.class, () -> valid.verify(ctx));
        assertThrows(Failure.class, () -> new CmdEvents("https://offline.invalid").verify(ctx));
    }
}
