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

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObjectJSON;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.impl.BaseJWSProvider;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.wultra.core.rest.client.base.RestClient;
import com.wultra.core.rest.model.base.request.ObjectRequest;
import com.wultra.core.rest.model.base.response.ObjectResponse;
import com.wultra.security.powerauth.crypto.lib.enums.EcCurve;
import com.wultra.security.powerauth.crypto.lib.generator.KeyGenerator;
import com.wultra.security.powerauth.crypto.lib.sdk.SdkConfiguration;
import com.wultra.security.powerauth.crypto.lib.util.HMACHashUtilities;
import com.wultra.security.powerauth.crypto.lib.util.KeyConvertor;
import com.wultra.security.powerauth.crypto.lib.v4.ml.MlDsa;
import com.wultra.security.powerauth.crypto.lib.v4.model.context.SharedSecretAlgorithm;
import com.wultra.security.powerauth.crypto.lib.v4.model.request.DefaultSharedSecretRequest;
import com.wultra.security.powerauth.crypto.lib.v4.model.response.DefaultSharedSecretResponse;
import com.wultra.security.powerauth.crypto.lib.v4.sharedsecret.SharedSecretFactory;
import com.wultra.security.powerauth.crypto.server.v4.activation.PowerAuthServerActivation;
import com.wultra.security.powerauth.crypto.server.v4.keyfactory.PowerAuthServerKeyFactory;
import com.wultra.security.powerauth.lib.cmd.util.RestClientConfiguration;
import com.wultra.security.powerauth.lib.cmd.util.RestClientFactory;
import com.wultra.security.powerauth.rest.api.model.request.TemporaryKeyRequest;
import com.wultra.security.powerauth.rest.api.model.request.v4.SharedSecretRequest;
import com.wultra.security.powerauth.rest.api.model.response.TemporaryKeyResponse;
import com.wultra.security.powerauth.rest.api.model.response.v4.SharedSecretResponse;

import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.Security;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import javax.crypto.SecretKey;

/**
 * Synthetic v4 keystore. Scope the CMD singleton replacement with try-with-resources.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class InMemoryKeyService implements AutoCloseable {
    private static final String URL = "https://example.test";
    private final SharedSecretAlgorithm suite;
    private final JWSAlgorithm mlAlgorithm;
    private final MLDSAParameterSpec mlParameters;

    private final Map<String, SecretKey> temporary = new HashMap<>();
    private final KeyPair masterEc, masterMl, serverEc, serverMl;
    private final SecretKey appSigningKey;
    private final Config config;
    private final Field client;
    private final Object original;
    private SecretKey activationSigningKey;
    long lifetimeMillis = 300_000;
    long issuedAgoMillis;
    boolean invalidSignature;

    /** Returns the number of temporary keys issued by this fixture. */
    int requests() {
        return temporary.size();
    }

    /** Creates the offline keystore with the default level 5 hybrid suite. */
    InMemoryKeyService() throws Exception {
        this(SharedSecretAlgorithm.EC_P384_ML_L5);
    }

    /**
     * Generates a matching SDK configuration and replaces the CMD client with an in-memory
     * keystore.
     */
    InMemoryKeyService(SharedSecretAlgorithm suite) throws Exception {
        this.suite = suite;
        boolean l3 = suite == SharedSecretAlgorithm.EC_P384_ML_L3;
        mlAlgorithm = new JWSAlgorithm(l3 ? "ML-DSA-65" : "ML-DSA-87");
        mlParameters = l3 ? MLDSAParameterSpec.ml_dsa_65 : MLDSAParameterSpec.ml_dsa_87;
        Security.addProvider(new BouncyCastleProvider());
        var server = new PowerAuthServerActivation();
        masterEc = server.generateEcServerKeyPair();
        masterMl = server.generatePqcServerKeyPair(suite);
        serverEc = server.generateEcServerKeyPair();
        serverMl = server.generatePqcServerKeyPair(suite);
        var converter = new KeyConvertor();
        var random = new KeyGenerator();
        var encoder = Base64.getEncoder();
        byte[] appSecret = random.generateRandomBytes(16);
        appSigningKey =
                new PowerAuthServerKeyFactory()
                        .generateKeyMacGetAppTempKey(
                                converter.convertBytesToSharedSecretKey(appSecret));
        String publicKey = encoder.encodeToString(masterMl.getPublic().getEncoded());
        var sdk =
                new SdkConfiguration(
                        encoder.encodeToString(random.generateRandomBytes(16)),
                        encoder.encodeToString(appSecret),
                        null,
                        encoder.encodeToString(
                                converter.convertPublicKeyToBytes(
                                        EcCurve.P384, masterEc.getPublic())),
                        l3 ? publicKey : null,
                        l3 ? null : publicKey);
        config = new Config(URL, URL, "Test", sdk, suite.name(), "ab".repeat(32), 3, 30, 3, 15);

        // CMD fetches temporary keys via a static client even when preparing a step.
        client = RestClientFactory.class.getDeclaredField("restClient");
        client.setAccessible(true);
        original = client.get(null);
        client.set(
                null,
                Proxy.newProxyInstance(
                        RestClient.class.getClassLoader(),
                        new Class<?>[] {RestClient.class},
                        (proxy, method, args) -> {
                            assertEquals("postObject", method.getName());
                            assertEquals(URL + "/pa/v4/keystore/create", args[0]);
                            assertEquals(TemporaryKeyResponse.class, args[4]);
                            var request =
                                    (TemporaryKeyRequest)
                                            ((ObjectRequest<?>) args[1]).getRequestObject();
                            return handle(request);
                        }));
    }

    /** Returns the deployment profile corresponding to the fixture's master keys. */
    Config config() {
        return config;
    }

    /** Supplies the activation server's elliptic curve key pair. */
    KeyPair serverEc() {
        return serverEc;
    }

    /** Supplies the activation server's ML-DSA key pair for the selected suite. */
    KeyPair serverMl() {
        return serverMl;
    }

    /** Looks up a previously issued temporary secret and fails on an unknown identifier. */
    SecretKey temporaryKey(String id) {
        return Objects.requireNonNull(temporary.get(id), "Unknown temporary key");
    }

    /**
     * Pairs the public key agreement response with the secret retained by the test server.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    record Exchange(SharedSecretResponse response, SecretKey secret) {}

    /** Use the permanent shared secret only after the nested activation exchange. */
    Exchange exchange(SharedSecretRequest request) throws Exception {
        Exchange result = derive(request);
        activationSigningKey =
                new PowerAuthServerKeyFactory().generateKeyMacGetActTempKey(result.secret());
        return result;
    }

    /**
     * A password change negotiates a new knowledge factor without replacing the activation signing
     * key.
     */
    Exchange derive(SharedSecretRequest request) throws Exception {
        assertEquals(suite.name(), request.getAlgorithm());
        var result =
                SharedSecretFactory.forAlgorithm(suite)
                        .generateResponseCryptogram(
                                new DefaultSharedSecretRequest(
                                        suite, request.getEncapsulationKeys()));
        var keys = (DefaultSharedSecretResponse) result.getSharedSecretResponse();
        var response = new SharedSecretResponse();
        response.setSalt(keys.getSalt());
        response.setEncapsulatedKeys(keys.getEncapsulatedKeys());
        return new Exchange(response, result.getSecretKey());
    }

    /**
     * Verifies the request MAC and issues a temporary key response signed for the requested scope.
     */
    private ObjectResponse<TemporaryKeyResponse> handle(TemporaryKeyRequest request)
            throws Exception {
        var jwt = SignedJWT.parse(request.getJwt());
        var claims = jwt.getJWTClaimsSet();
        String activationId = claims.getStringClaim("activationId");
        boolean app = activationId == null;
        assertEquals(config.sdk().appKey(), claims.getStringClaim("applicationKey"));
        assertEquals(JWSAlgorithm.HS384, jwt.getHeader().getAlgorithm());
        var key = app ? appSigningKey : Objects.requireNonNull(activationSigningKey);
        byte[] expected = new HMACHashUtilities().hash384(key.getEncoded(), jwt.getSigningInput());
        assertTrue(
                MessageDigest.isEqual(expected, jwt.getSignature().decode()),
                "Invalid temporary key request MAC");

        var exchange =
                derive(
                        RestClientConfiguration.defaultMapper()
                                .convertValue(
                                        claims.getClaim("sharedSecretRequest"),
                                        SharedSecretRequest.class));
        String id = UUID.randomUUID().toString();
        temporary.put(id, exchange.secret());
        long now = System.currentTimeMillis() - issuedAgoMillis;
        var result =
                new JWTClaimsSet.Builder()
                        .subject(id)
                        .issueTime(new Date(now))
                        .expirationTime(new Date(now + lifetimeMillis))
                        .claim("iat_ms", now)
                        .claim("exp_ms", now + lifetimeMillis)
                        .claim("applicationKey", config.sdk().appKey())
                        .claim("activationId", activationId)
                        .claim("challenge", claims.getStringClaim("challenge"))
                        .claim("sharedSecretResponse", exchange.response())
                        .build();
        var jws = new JWSObjectJSON(result.toPayload());
        jws.sign(
                new JWSHeader(JWSAlgorithm.ES384),
                new ECDSASigner(
                        (app != invalidSignature ? masterEc : serverEc).getPrivate(), Curve.P_384));

        /**
         * Adapts the selected PowerAuth ML-DSA variant to the Nimbus signing interface.
         *
         * @author Petr Dvorak, petr@wultra.com
         */
        class MlSigner extends BaseJWSProvider implements JWSSigner {
            /** Advertises the ML-DSA algorithm configured for this test server. */
            MlSigner() {
                super(Set.of(mlAlgorithm));
            }

            /** Signs the JWS input with the application or activation key for this request. */
            @Override
            public Base64URL sign(JWSHeader header, byte[] input) throws JOSEException {
                try {
                    var signer = new MlDsa(mlParameters);
                    return Base64URL.encode(
                            signer.sign((app ? masterMl : serverMl).getPrivate(), input));
                } catch (Exception e) {
                    throw new JOSEException("Test signing failed", e);
                }
            }
        }
        jws.sign(new JWSHeader(mlAlgorithm), new MlSigner());
        var response = new TemporaryKeyResponse();
        response.setJwt(jws.serializeGeneral());
        return new ObjectResponse<>(response);
    }

    /** Restores the original CMD client and discards all issued temporary keys. */
    @Override
    public void close() throws IllegalAccessException {
        client.set(null, original);
        temporary.clear();
    }
}
