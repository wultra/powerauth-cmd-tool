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

import java.io.IOException;

/**
 * A user-safe error with no server text, request parameters or nested exception messages.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public class Failure extends IOException {
    public final boolean offline;

    /** An explicit authentication denial. It does not by itself identify the failing factor. */
    public final boolean authenticationDenied;

    /**
     * The view renders this key in the selected language. Exception messages stay in English for
     * diagnostics.
     */
    public final String messageKey;

    /** Reports a localized failure without marking the client offline or authentication denied. */
    public Failure(String messageKey) {
        this(messageKey, false);
    }

    /** Indicates whether the workflow must suspend online actions until a successful refresh. */
    public Failure(String messageKey, boolean offline) {
        this(messageKey, offline, false);
    }

    /**
     * Records a denial only for an online response. A connection failure leaves the outcome
     * unknown.
     */
    public Failure(String messageKey, boolean offline, boolean authenticationDenied) {
        super(Language.ENGLISH.text(messageKey));
        this.messageKey = messageKey;
        this.offline = offline;
        this.authenticationDenied = !offline && authenticationDenied;
    }
}
