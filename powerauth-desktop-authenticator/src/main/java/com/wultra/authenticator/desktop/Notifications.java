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

package com.wultra.authenticator.desktop;

/**
 * Optional native notifications. Invoked on the event thread with application-owned text only.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
interface Notifications {
    /** Performs one-time permission or initialization work when pending operations first load. */
    default void prepare() {}

    /** Displays application-owned text without disclosing operation details. */
    void show(String title, String message);

    /** Withdraws outstanding alerts when the platform supports it. */
    default void clear() {}

    /** Releases resources owned by the notification adapter. */
    default void close() {}
}
