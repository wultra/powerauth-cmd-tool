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

/**
 * A deployment can only narrow the capabilities included in its package.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public record Features(
        boolean changePassword,
        boolean removeActivation,
        boolean notifications,
        boolean badges,
        boolean browserLinks) {
    public static final Features ALL = new Features(true, true, true, true, true);

    /** Intersects the profile's requested features with those allowed by the build. */
    public Features limitedBy(Features build) {
        return new Features(
                changePassword && build.changePassword,
                removeActivation && build.removeActivation,
                notifications && build.notifications,
                badges && build.badges,
                browserLinks && build.browserLinks);
    }
}
