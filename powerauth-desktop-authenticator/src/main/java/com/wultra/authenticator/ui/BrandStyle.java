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

package com.wultra.authenticator.ui;

import com.wultra.authenticator.branding.Branding;

/**
 * One product identity per session, installed on the Swing event thread before creating views.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class BrandStyle {
    private static String displayName = Branding.DEFAULT.displayName();

    /** All views share one product name and palette for the session. */
    private BrandStyle() {}

    /** Applies both palettes and the display name before the first view is constructed. */
    public static void install(Branding branding) {
        Tone.configure(branding.light(), branding.dark());
        displayName = branding.displayName();
    }

    /** Returns the product name for window titles and the application header. */
    static String name() {
        return displayName;
    }

    /**
     * Substitute into a local message as data. Never rewrite operation text received from the
     * server.
     */
    static String text(String key) {
        return I18n.tr(key, displayName);
    }
}
