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

/**
 * Coordinates activation, polling and operation decisions. {@link
 * com.wultra.authenticator.core.Controller} calls a {@link com.wultra.authenticator.core.Client}
 * and publishes immutable snapshots to {@link com.wultra.authenticator.core.Ui}. The caller
 * supplies the dispatch mechanism.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
package com.wultra.authenticator.core;
