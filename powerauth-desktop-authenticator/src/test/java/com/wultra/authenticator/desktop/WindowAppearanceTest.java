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

import com.sun.jna.Pointer;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

/**
 * Verifies the target of native title bar hints on Windows and X11.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class WindowAppearanceTest {
    /** Both theme choices must apply only to the specified Windows handle. */
    @Test
    void windowsRequestsLightAndDarkDecorationsOnTheSpecifiedWindowOnly() {
        var calls = new ArrayList<Integer>();
        var window = Pointer.createConstant(42);
        WindowAppearance.Dwm api =
                (handle, attribute, value, size) -> {
                    assertSame(window, handle);
                    assertEquals(20, attribute);
                    assertEquals(4, size);
                    calls.add(value.getValue());
                    return 0;
                };
        assertTrue(WindowAppearance.windows(api, window, true));
        assertTrue(WindowAppearance.windows(api, window, false));
        assertFalse(WindowAppearance.windows(api, null, false));
        assertEquals(List.of(1, 0), calls);
        assertFalse(WindowAppearance.windows((h, a, v, s) -> 0x80070057, window, true));
    }

    /** Unavailable or remote X11 displays are left untouched. */
    @Test
    void x11SkipsRemoteOrUnavailableDisplays() {
        assertTrue(X11Appearance.local(":0"));
        assertTrue(X11Appearance.local(":1.0"));
        assertTrue(X11Appearance.local("unix:2"));
        assertFalse(X11Appearance.local(null));
        assertFalse(X11Appearance.local(""));
        assertFalse(X11Appearance.local("localhost:10.0"));
        assertFalse(X11Appearance.local("other-host:0"));
    }

    /** Limits X11 updates to the application window and its directly owned parent. */
    @Test
    void x11TargetsOnlyTheOwnTopLevelOrItsDirectlyOwnedParent() {
        assertEquals(
                8, X11Appearance.frameId(8, id -> id == 8, id -> fail("Already at top level")));
        assertEquals(9, X11Appearance.frameId(8, id -> id == 9, id -> id + 1));
        assertEquals(0, X11Appearance.frameId(8, id -> id == 10, id -> id + 1));
        assertEquals(0, X11Appearance.frameId(8, id -> false, id -> 0));
    }
}
