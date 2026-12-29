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

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.NativeLibrary;
import com.sun.jna.Pointer;

import java.awt.GraphicsEnvironment;
import java.util.Objects;

/**
 * Select the native appearance of this process, including its standard window decorations.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class MacAppearance {
    private static final boolean MAC = System.getProperty("os.name", "").startsWith("Mac");

    /** Prevents instantiation of the macOS appearance adapter. */
    private MacAppearance() {}

    /** Returns the AppKit appearance constant for the selected theme. */
    private static String name(boolean dark) {
        return dark ? "NSAppearanceNameDarkAqua" : "NSAppearanceNameAqua";
    }

    /** AWT reads this once, when it initializes AppKit. */
    static void beforeToolkit(boolean dark) {
        if (MAC) System.setProperty("apple.awt.application.appearance", name(dark));
    }

    /** Called on the Swing event thread after AWT startup. Never block it waiting on AppKit. */
    static boolean change(boolean dark) {
        if (!MAC || GraphicsEnvironment.isHeadless()) return false;
        try {
            AppKit.apply(AppKit.application(), dark);
            return true;
        } catch (LinkageError | RuntimeException unavailable) {
            System.err.println(
                    "Could not switch the macOS title bar. Restart to apply the saved theme.");
            return false;
        }
    }

    /**
     * Objective-C calls for setting the appearance on the AppKit main thread. The bindings use
     * fixed signatures for arm64 and load only after the macOS toolkit is running.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private interface ObjC extends Library {
        /** Resolves an Objective-C class by its runtime name. */
        Pointer objc_getClass(String name);

        /** Resolves the selector used by an Objective-C message. */
        Pointer sel_registerName(String name);

        /** Sends a single-argument message and returns the resulting object pointer. */
        Pointer objc_msgSend(Pointer target, Pointer selector, Pointer argument);

        /** Schedules a selector on the AppKit main thread with an explicit wait flag. */
        void objc_msgSend(
                Pointer target, Pointer selector, Pointer action, Pointer argument, byte wait);
    }

    /**
     * Resolves AppKit symbols lazily so other operating systems never load the framework.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    static final class AppKit {
        private static final NativeLibrary KIT =
                NativeLibrary.getInstance("/System/Library/Frameworks/AppKit.framework/AppKit");
        private static final ObjC OBJC = Native.load("/usr/lib/libobjc.A.dylib", ObjC.class);

        /** Reads the running application's NSApp pointer. */
        static Pointer application() {
            return KIT.getGlobalVariableAddress("NSApp").getPointer(0);
        }

        /** Looks up the native appearance corresponding to the selected theme. */
        static Pointer appearance(boolean dark) {
            Pointer identifier = KIT.getGlobalVariableAddress(name(dark)).getPointer(0);
            return Objects.requireNonNull(
                    OBJC.objc_msgSend(
                            OBJC.objc_getClass("NSAppearance"),
                            OBJC.sel_registerName("appearanceNamed:"),
                            Objects.requireNonNull(identifier)));
        }

        /** Asks AppKit to update the application appearance without blocking the Swing thread. */
        static void apply(Pointer app, boolean dark) {
            // AppKit retains the argument until the selector runs on its main thread.
            OBJC.objc_msgSend(
                    Objects.requireNonNull(app),
                    OBJC.sel_registerName("performSelectorOnMainThread:withObject:waitUntilDone:"),
                    OBJC.sel_registerName("setAppearance:"),
                    appearance(dark),
                    (byte) 0);
        }
    }
}
