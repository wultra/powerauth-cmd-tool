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

import com.sun.jna.Memory;
import com.sun.jna.NativeLong;
import com.sun.jna.platform.unix.X11;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.NativeLongByReference;
import com.sun.jna.ptr.PointerByReference;

import java.nio.charset.StandardCharsets;
import java.util.function.LongPredicate;
import java.util.function.LongUnaryOperator;

/**
 * GTK theme hints for compatible X11 and XWayland window managers.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class X11Appearance {
    /** Keeps X11 access behind the static window adapter. */
    private X11Appearance() {}

    /** Accepts only local display names with an optional screen number. */
    static boolean local(String display) {
        return display != null && display.matches("(?:unix)?:[0-9]+(?:[.][0-9]+)?");
    }

    /** Sets the GTK theme hint on an application-owned X11 window through a separate connection. */
    static boolean apply(long handle, boolean dark) {
        if (handle == 0) return false;
        // Use a separate local connection. Never change AWT's connection or global X error handler.
        var x = X11.INSTANCE;
        var display = x.XOpenDisplay(null);
        if (display == null) return false;
        try {
            var pid = x.XInternAtom(display, "_NET_WM_PID", true);
            if (pid == null) return false;
            long frame =
                    frameId(handle, id -> owned(x, display, id, pid), id -> parent(x, display, id));
            if (frame == 0) return false;
            var property = x.XInternAtom(display, "_GTK_THEME_VARIANT", false);
            var utf8 = x.XInternAtom(display, "UTF8_STRING", false);
            if (property == null || utf8 == null) return false;
            byte[] value = (dark ? "dark" : "light").getBytes(StandardCharsets.UTF_8);
            try (var data = new Memory(value.length)) {
                data.write(0, value, 0, value.length);
                return x.XChangeProperty(
                                display,
                                new X11.Window(frame),
                                property,
                                utf8,
                                8,
                                X11.PropModeReplace,
                                data,
                                value.length)
                        != 0;
            }
        } finally {
            x.XCloseDisplay(display);
        }
    }

    /**
     * AWT may expose the content drawable instead of the decorated window. Checks the drawable and
     * its immediate parent, returning zero if neither belongs to this process.
     */
    static long frameId(long handle, LongPredicate owned, LongUnaryOperator parent) {
        if (owned.test(handle)) return handle;
        long candidate = parent.applyAsLong(handle);
        return candidate != 0 && owned.test(candidate) ? candidate : 0;
    }

    /** Queries the immediate parent and frees the child list allocated by Xlib. */
    private static long parent(X11 x, X11.Display display, long id) {
        var parent = new X11.WindowByReference();
        var children = new PointerByReference();
        try {
            if (x.XQueryTree(
                            display,
                            new X11.Window(id),
                            new X11.WindowByReference(),
                            parent,
                            children,
                            new IntByReference())
                    == 0) return 0;
            var window = parent.getValue();
            return window == null ? 0 : window.longValue();
        } finally {
            if (children.getValue() != null) x.XFree(children.getValue());
        }
    }

    /** Checks that the window's process ID property identifies the current JVM. */
    private static boolean owned(X11 x, X11.Display display, long id, X11.Atom pid) {
        var data = new PointerByReference();
        var count = new NativeLongByReference();
        var format = new IntByReference();
        try {
            int status =
                    x.XGetWindowProperty(
                            display,
                            new X11.Window(id),
                            pid,
                            new NativeLong(0),
                            new NativeLong(1),
                            false,
                            X11.XA_CARDINAL,
                            new X11.AtomByReference(),
                            format,
                            count,
                            new NativeLongByReference(),
                            data);
            // Xlib represents each CARDINAL as a native long, including on 64-bit desktops.
            return status == X11.Success
                    && format.getValue() == 32
                    && count.getValue().longValue() == 1
                    && data.getValue() != null
                    && data.getValue().getNativeLong(0).longValue()
                            == ProcessHandle.current().pid();
        } finally {
            if (data.getValue() != null) x.XFree(data.getValue());
        }
    }
}
