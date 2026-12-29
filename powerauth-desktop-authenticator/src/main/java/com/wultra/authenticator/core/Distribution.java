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

import java.util.List;

/**
 * Application identity and restrictions supplied by the packager, independent of server selection.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public record Distribution(
        String publisher,
        String packageId,
        String storageNamespace,
        String linkScheme,
        List<String> verifiedDomains,
        String appleTeamId,
        String distributionMode,
        String updateChannel,
        String updateUrl,
        boolean lockedProfile,
        Features features) {
    public static final String DEFAULT_PACKAGE_ID = "com.wultra.authenticator";
    public static final String DEFAULT_SCHEME = "wultra-authenticator";
    public static final Distribution DEFAULT =
            new Distribution(
                    "Wultra",
                    DEFAULT_PACKAGE_ID,
                    DEFAULT_PACKAGE_ID,
                    DEFAULT_SCHEME,
                    List.of(),
                    null,
                    "managed",
                    "stable",
                    null,
                    false,
                    Features.ALL);

    /** Takes an immutable copy of the domains associated with this build. */
    public Distribution {
        verifiedDomains = List.copyOf(verifiedDomains);
    }

    /** Requires both an enabled browser-link feature and at least one configured link route. */
    public boolean supportsLinks() {
        return features.browserLinks() && (!linkScheme.isEmpty() || !verifiedDomains.isEmpty());
    }
}
