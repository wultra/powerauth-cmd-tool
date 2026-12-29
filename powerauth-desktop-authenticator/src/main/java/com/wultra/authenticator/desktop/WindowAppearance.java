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

import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.win32.StdCallLibrary;

import java.awt.AWTEvent;
import java.awt.GraphicsEnvironment;
import java.awt.Toolkit;
import java.awt.Window;
import java.awt.event.HierarchyEvent;

import javax.swing.JDialog;
import javax.swing.JFrame;

/**
 * Per-window hints for desktops that do not have an application-wide appearance setting.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class WindowAppearance {
    private static final String OS = System.getProperty("os.name", "");
    private static final boolean WINDOWS = OS.startsWith("Windows");
    private static boolean installed;
    private static boolean dark;

    /** Keeps native window registration scoped to the process. */
    private WindowAppearance() {}

    /**
     * Installs the initial theme before Swing creates its first native window.
     *
     * @param initialDark whether to request dark window decorations at startup
     */
    public static void beforeToolkit(boolean initialDark) {
        if (OS.startsWith("Mac")) {
            MacAppearance.beforeToolkit(initialDark);
            return;
        }
        if (installed || GraphicsEnvironment.isHeadless()) return;
        try {
            if (!WINDOWS
                    && !(OS.startsWith("Linux") && X11Appearance.local(System.getenv("DISPLAY"))))
                return;
            dark = initialDark;
            Toolkit.getDefaultToolkit()
                    .addAWTEventListener(
                            event -> {
                                // pack() creates the native handle before the window is shown.
                                // WINDOW_OPENED
                                // would leave the default title bar visible until after the first
                                // frame.
                                if (event instanceof HierarchyEvent change
                                        && change.getSource() instanceof Window window
                                        && (change.getChangeFlags()
                                                        & HierarchyEvent.DISPLAYABILITY_CHANGED)
                                                != 0) {
                                    apply(window);
                                }
                            },
                            AWTEvent.HIERARCHY_EVENT_MASK);
            installed = true;
        } catch (SecurityException unavailable) {
            // Restricted desktops keep their default title bars.
        }
    }

    /**
     * Applies a theme change to the running application or its existing windows.
     *
     * @param enabled whether dark appearance is requested
     * @return whether the platform accepted at least one update
     */
    public static boolean change(boolean enabled) {
        if (OS.startsWith("Mac")) return MacAppearance.change(enabled);
        if (!installed) return false;
        dark = enabled;
        boolean updated = false;
        for (Window window : Window.getWindows()) updated |= apply(window);
        return updated;
    }

    /** Updates a displayable Swing frame or dialog, leaving native file panels alone. */
    private static boolean apply(Window window) {
        // Native file pickers own their entire appearance. Only style Swing windows with a live
        // peer.
        if (!(window instanceof JFrame || window instanceof JDialog) || !window.isDisplayable())
            return false;
        try {
            if (WINDOWS) return windows(DwmHolder.API, Native.getWindowPointer(window), dark);
            return X11Appearance.apply(Native.getWindowID(window), dark);
        } catch (LinkageError | RuntimeException unavailable) {
            return false; // Decoration support is optional and must never prevent opening a dialog.
        }
    }

    /**
     * Windows Desktop Window Manager binding for setting a window attribute.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    interface Dwm extends StdCallLibrary {
        /** Writes a window attribute and returns the native HRESULT. */
        int DwmSetWindowAttribute(Pointer window, int attribute, IntByReference value, int size);
    }

    /**
     * Loads the Desktop Window Manager only when a Windows peer needs styling.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class DwmHolder {
        private static final Dwm API = Native.load("dwmapi", Dwm.class);
    }

    /**
     * Sets the immersive dark mode attribute and treats unsupported Windows builds as a fallback.
     */
    static boolean windows(Dwm api, Pointer handle, boolean dark) {
        if (Pointer.nativeValue(handle) == 0) return false;
        final int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
        return api.DwmSetWindowAttribute(
                        handle,
                        DWMWA_USE_IMMERSIVE_DARK_MODE,
                        new IntByReference(dark ? 1 : 0),
                        Integer.BYTES)
                == 0;
    }
}
