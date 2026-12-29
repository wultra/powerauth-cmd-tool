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

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;

/**
 * Local notifications belong to the packaged app, never to the user's Java launcher.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class MacNotifications implements Notifications {
    /**
     * JNA entry points exported by the bundled notification library.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private interface Bridge extends Library {
        /** Requests notification permission through the host application's identity. */
        void wultraPrepareAlerts();

        /** Posts the localized alert, replacing the previous pending-operation alert. */
        void wultraShowAlert(String title, String message);

        /** Removes pending and delivered alerts owned by the application. */
        void wultraClearAlert();
    }

    /**
     * Loads the native library off the event thread and keeps the Objective-C delegate available
     * for the lifetime of the process.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class Bundle {
        static final Bridge BRIDGE = load();

        /**
         * Resolves the library only inside the expected application bundle and returns null if
         * unavailable.
         */
        private static Bridge load() {
            try {
                String executable = ProcessHandle.current().info().command().orElse("");
                String name = System.getProperty("apple.awt.application.name", "");
                if (name.isBlank() || !executable.endsWith("/Contents/MacOS/" + name)) return null;
                Path library =
                        Path.of(executable)
                                .getParent()
                                .resolveSibling("Frameworks/libWultraNotifications.dylib");
                return Native.load(
                        library.toString(),
                        Bridge.class,
                        Map.of(Library.OPTION_STRING_ENCODING, StandardCharsets.UTF_8.name()));
            } catch (RuntimeException | LinkageError unavailable) {
                return null;
            }
        }
    }

    // Preserve event order, including a clear while the bridge is still loading.
    private CompletableFuture<Void> delivery;

    /** Requests permission once after the first successful operation poll. */
    @Override
    public void prepare() {
        if (delivery != null) return;
        delivery = CompletableFuture.completedFuture(null);
        enqueue(Bridge::wultraPrepareAlerts);
    }

    /** Queues a generic localized notification on the bridge. */
    @Override
    public void show(String title, String message) {
        enqueue(bridge -> bridge.wultraShowAlert(title, message));
    }

    /** Queues removal of the outstanding notification after any pending delivery. */
    @Override
    public void clear() {
        enqueue(Bridge::wultraClearAlert);
    }

    /** Clears the app's outstanding alert on shutdown. */
    @Override
    public void close() {
        clear();
    }

    /** Serializes work off the event thread so a slow library load cannot reorder alerts. */
    private void enqueue(Consumer<Bridge> action) {
        if (delivery == null) return;
        delivery =
                delivery.thenRunAsync(
                        () -> {
                            if (Bundle.BRIDGE != null) action.accept(Bundle.BRIDGE);
                        });
    }
}
