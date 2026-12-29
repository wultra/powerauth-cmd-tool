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

package com.wultra.authenticator.branding;

import java.util.Map;
import java.util.Objects;

/**
 * Effective product name and theme overrides. Omitted colors use the built-in palette.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public record Branding(String displayName, Map<String, String> light, Map<String, String> dark) {
    public static final Branding DEFAULT = new Branding("Wultra Authenticator", Map.of(), Map.of());

    /** Captures the required product name and takes an immutable copy of each theme's overrides. */
    public Branding {
        Objects.requireNonNull(displayName);
        light = Map.copyOf(light);
        dark = Map.copyOf(dark);
    }
}
