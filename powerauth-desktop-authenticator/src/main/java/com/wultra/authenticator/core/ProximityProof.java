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

package com.wultra.authenticator.core;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;

/**
 * Untrusted input, never a decision. Ownership moves from the desktop handler to the serialized
 * workflow. Only the server can decide whether the code is valid.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class ProximityProof implements AutoCloseable {
    private static final Duration LIFETIME = Duration.ofSeconds(30);
    private final String operationId;
    private final char[] digits;
    private final Instant received;
    private final long started;
    private boolean closed;

    /** Starts the local lifetime at receipt using both wall time and a monotonic clock. */
    public ProximityProof(String operationId, String otp) {
        this(operationId, otp, Instant.now(), System.nanoTime());
    }

    /**
     * Validates the operation identifier and code format, recording receipt time and the starting
     * nanosecond tick.
     */
    ProximityProof(String operationId, String otp, Instant received, long started) {
        if (operationId == null
                || !operationId.matches("[A-Za-z0-9._~-]{1,512}")
                || otp == null
                || !otp.matches("[0-9]{6,8}")) {
            throw new IllegalArgumentException("Invalid browser link.");
        }
        this.operationId = operationId;
        this.received = Objects.requireNonNull(received);
        this.started = started;
        this.digits = otp.toCharArray();
    }

    /** Returns the untrusted identifier to match against pending operations. */
    public String operationId() {
        return operationId;
    }

    /** Returns the wall-clock deadline for showing the browser link as usable. */
    public Instant expires() {
        return received.plus(LIFETIME);
    }

    /** Measures elapsed time since receipt independently of wall-clock changes. */
    public Duration age() {
        return Duration.ofNanos(System.nanoTime() - started);
    }

    /** Requires an open proof with time remaining on both clocks. */
    public boolean fresh() {
        Duration elapsed = age();
        return !closed
                && !elapsed.isNegative()
                && elapsed.compareTo(LIFETIME) < 0
                && Instant.now().isBefore(expires());
    }

    /**
     * Returns a copy of the digits for the request, throwing if the proof has expired or been
     * closed.
     */
    public String otp() {
        if (!fresh()) throw new IllegalStateException("The browser link expired.");
        return new String(digits);
    }

    /**
     * Compares the target and digits to detect duplicate deliveries independently of arrival time.
     */
    public boolean sameCode(ProximityProof other) {
        return operationId.equals(other.operationId) && Arrays.equals(digits, other.digits);
    }

    /** Invalidates the proof and overwrites its stored digits. */
    @Override
    public void close() {
        closed = true;
        Arrays.fill(digits, '\0');
    }

    /** Keeps the operation identifier and code out of diagnostic output. */
    @Override
    public String toString() {
        return "ProximityProof[redacted]";
    }
}
