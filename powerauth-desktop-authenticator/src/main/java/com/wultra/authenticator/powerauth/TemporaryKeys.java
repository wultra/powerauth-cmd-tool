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

import com.wultra.authenticator.network.HttpTrace;
import com.wultra.authenticator.network.Transport;
import com.wultra.security.powerauth.crypto.lib.v4.model.context.SharedSecretAlgorithm;
import com.wultra.security.powerauth.lib.cmd.steps.context.RequestContext;
import com.wultra.security.powerauth.lib.cmd.steps.context.security.TemporaryKeyContext;

import java.util.concurrent.TimeUnit;

import javax.crypto.SecretKey;

/**
 * One in-memory entry for a single CMD session, used only by its serialized worker.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class TemporaryKeys {
    private static final long RENEW_EARLY_MS = 10_000;
    private Entry current;

    /**
     * Identifies an application or activation at one enrollment endpoint using one shared secret
     * algorithm. A {@code null} activation ID denotes application scope.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    record Scope(
            String enrollment,
            String applicationKey,
            String activationId,
            SharedSecretAlgorithm algorithm) {
        /** Keeps application and activation identifiers out of diagnostics. */
        @Override
        public String toString() {
            return "Scope[redacted]";
        }
    }

    /**
     * Caches the verified ID and secret while CMD constructs a fresh encryptor per request. Issue
     * and expiry times use epoch milliseconds. The issue time defaults to the local send time if
     * the server omits it. The monotonic send time is in nanoseconds.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    record Entry(Scope scope, String id, SecretKey secret, long expires, long issued, long sentAt) {
        /** Builds a fresh CMD context from the cached key identifier and secret. */
        TemporaryKeyContext context() {
            return TemporaryKeyContext.builder()
                    .temporaryKeyId(id)
                    .temporarySharedSecret(secret)
                    .build();
        }

        /**
         * Requires the key to outlive the renewal margin on both the wall clock and the monotonic
         * clock.
         *
         * @param wallMillis current epoch time in milliseconds
         * @param nanos current monotonic time in nanoseconds
         * @param margin required remaining lifetime in milliseconds
         */
        boolean valid(long wallMillis, long nanos, long margin) {
            // Check both clocks. A backwards wall-clock change must never extend the signed
            // lifetime.
            long elapsed = nanos - sentAt;
            return issued > 0
                    && expires > issued
                    && elapsed >= 0
                    && expires - margin > wallMillis
                    && expires - margin - issued > TimeUnit.NANOSECONDS.toMillis(elapsed);
        }

        /** Keeps the temporary secret and identifiers out of diagnostics. */
        @Override
        public String toString() {
            return "TemporaryKey[redacted]";
        }
    }

    /**
     * Returns the matching key, dropping any entry with a different scope or less than the required
     * lifetime remaining.
     */
    Entry lookup(Scope scope) {
        if (current != null
                && (!scope.equals(current.scope())
                        || !current.valid(
                                System.currentTimeMillis(), System.nanoTime(), RENEW_EARLY_MS)))
            clear();
        return current;
    }

    /** Replaces the session's single cached entry after CMD verifies the key exchange. */
    void remember(Entry entry) {
        current = entry;
    }

    /** Releases the cached entry so the next encrypted step requests a fresh key. */
    void clear() {
        current = null;
    }

    /**
     * An unusable response or server rejection invalidates the key for the next independent
     * request. Never replay the failed request, which may have consumed an activation code or
     * counter.
     */
    <T> T read(
            Transport.Post post,
            RequestContext request,
            HttpTrace.Bodies bodies,
            Transport.Decoder<T> decoder)
            throws Exception {
        try {
            return post.read(
                    request,
                    bodies,
                    bytes -> {
                        try {
                            return decoder.decode(bytes);
                        } catch (Exception malformed) {
                            clear();
                            throw malformed;
                        }
                    });
        } catch (Transport.HttpFailure failure) {
            if (failure.reason == Transport.HttpFailure.Reason.TEMPORARY_KEY) clear();
            throw failure;
        }
    }
}
