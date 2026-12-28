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

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.awt.GraphicsEnvironment;

/**
 * Checks the saved startup theme and native AppKit integration.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class MacAppearanceTest {
    /**
     * Checks platform-specific startup settings and restores the original Apple appearance
     * property.
     */
    @Test
    void startupMatchesTheSavedThemeOnlyOnMac() {
        String key = "apple.awt.application.appearance";
        String original = System.getProperty(key);
        boolean mac = System.getProperty("os.name", "").startsWith("Mac");
        try {
            System.setProperty(key, "system");
            MacAppearance.beforeToolkit(true);
            assertEquals(mac ? "NSAppearanceNameDarkAqua" : "system", System.getProperty(key));
            MacAppearance.beforeToolkit(false);
            assertEquals(mac ? "NSAppearanceNameAqua" : "system", System.getProperty(key));
        } finally {
            if (original == null) System.clearProperty(key);
            else System.setProperty(key, original);
        }
    }

    /** A headless launch skips live changes to native windows. */
    @Test
    void noLiveAppearanceChangeWithoutADesktop() {
        if (GraphicsEnvironment.isHeadless()) {
            assertFalse(MacAppearance.change(true));
            assertFalse(MacAppearance.change(false));
        }
    }

    /** Checks that AppKit resolves distinct light and dark appearances without showing a window. */
    @Test
    @EnabledOnOs(OS.MAC)
    void nativeBridgeResolvesBothAppearancesWithoutOpeningAnyWindows() {
        // NSApp itself may be nil in a headless JVM. Its exported symbol must still resolve.
        assertDoesNotThrow(
                () -> {
                    MacAppearance.AppKit.application();
                });
        var light = MacAppearance.AppKit.appearance(false);
        var dark = MacAppearance.AppKit.appearance(true);
        assertNotNull(light);
        assertNotNull(dark);
        assertNotEquals(light, dark);
    }
}
