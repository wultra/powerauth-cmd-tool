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

import com.wultra.security.powerauth.crypto.lib.v4.model.context.SharedSecretAlgorithm;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.TimeUnit;

import javax.crypto.spec.SecretKeySpec;

/**
 * Tests temporary key isolation and expiration against both clocks.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class TemporaryKeysTest {
    private static final SharedSecretAlgorithm L3 = SharedSecretAlgorithm.EC_P384_ML_L3;
    private static final SharedSecretAlgorithm L5 = SharedSecretAlgorithm.EC_P384_ML_L5;
    private static final TemporaryKeys.Scope SCOPE =
            new TemporaryKeys.Scope("https://one.test", "app", "device", L3);

    /** Checks that a verified key can be reused only within its original session and scope. */
    @Test
    void reusesOnlyTheVerifiedSecretAndIdInTheSameSessionAndScope() {
        var cache = new TemporaryKeys();
        var key =
                new TemporaryKeys.Entry(
                        SCOPE,
                        "temporary",
                        new SecretKeySpec(new byte[32], "AES"),
                        System.currentTimeMillis() + 300_000,
                        System.currentTimeMillis(),
                        System.nanoTime());
        cache.remember(key);
        assertSame(key, cache.lookup(SCOPE));
        assertNull(new TemporaryKeys().lookup(SCOPE));
        var first = key.context();
        var second = key.context();
        assertNotSame(first, second);
        assertSame(first.getTemporarySharedSecret(), second.getTemporarySharedSecret());
        assertNull(second.getSharedSecretClientContext());
        first.setTemporaryKeyId("changed");
        assertEquals("temporary", second.getTemporaryKeyId());
        for (var different :
                List.of(
                        new TemporaryKeys.Scope("https://two.test", "app", "device", L3),
                        new TemporaryKeys.Scope("https://one.test", "other", "device", L3),
                        new TemporaryKeys.Scope("https://one.test", "app", null, L3),
                        new TemporaryKeys.Scope("https://one.test", "app", "other", L3),
                        new TemporaryKeys.Scope("https://one.test", "app", "device", L5))) {
            cache.remember(key);
            assertNull(cache.lookup(different));
            assertNull(cache.lookup(SCOPE));
        }
    }

    /** Ensures moving the wall clock backwards cannot postpone renewal or extend key validity. */
    @Test
    void wallClockRollbackCannotExtendLifetimeOrMoveTheRenewalWindow() {
        long issued = 1_000_000;
        long expires = issued + 300_000;
        long started = 10;
        var key =
                new TemporaryKeys.Entry(
                        SCOPE,
                        "id",
                        new SecretKeySpec(new byte[32], "AES"),
                        expires,
                        issued,
                        started);
        assertTrue(key.valid(issued, started, 10_000));
        assertFalse(key.valid(expires, started, 0));
        assertFalse(key.valid(issued, started - 1, 0));
        assertFalse(key.valid(issued - 120_000, started + TimeUnit.SECONDS.toNanos(300), 0));
        assertFalse(key.valid(issued - 120_000, started + TimeUnit.SECONDS.toNanos(290), 10_000));
        assertFalse(key.valid(expires - 10_000, started, 10_000));
    }
}
