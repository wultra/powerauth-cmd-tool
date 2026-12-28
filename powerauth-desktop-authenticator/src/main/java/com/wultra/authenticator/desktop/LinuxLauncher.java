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
import com.sun.jna.Pointer;
import com.wultra.authenticator.core.Distribution;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Supplier;

/**
 * Publish an application count to compatible Linux launchers over the user's local session bus.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class LinuxLauncher implements AutoCloseable {
    private final String appUri;
    private static final int AUTHENTICATION_CLIENT = 1;
    private static final int MESSAGE_BUS_CONNECTION = 8;

    private final String address;
    private final Supplier<Gio> library;
    private final ExecutorService worker =
            Executors.newSingleThreadExecutor(
                    Thread.ofPlatform().daemon().name("linux-launcher").factory());
    private int count;

    // Only the worker touches GIO. Some docks remove the badge as soon as its sender disconnects.
    private Gio gio;
    private Pointer connection;

    /** Uses the desktop session bus and the packaged application identifier. */
    LinuxLauncher(String packageId) {
        this(
                packageId,
                System.getenv("DBUS_SESSION_BUS_ADDRESS"),
                () ->
                        Native.load(
                                "libgio-2.0.so.0",
                                Gio.class,
                                Map.of(
                                        Library.OPTION_STRING_ENCODING,
                                        StandardCharsets.UTF_8.name())));
    }

    /** Injects a session bus and native binding for the default application identity. */
    LinuxLauncher(String address, Supplier<Gio> library) {
        this(Distribution.DEFAULT_PACKAGE_ID, address, library);
    }

    /**
     * Binds count updates to a desktop entry and defers loading GIO until the first nonzero count.
     */
    LinuxLauncher(String packageId, String address, Supplier<Gio> library) {
        this.appUri = "application://" + packageId + ".desktop";
        this.address = address;
        this.library = library;
    }

    /** Called on the event thread. Do not autostart a bus or connect to a remote address. */
    void setCount(int pending) {
        if (worker.isShutdown()
                || count == pending
                || address == null
                || !address.startsWith("unix:")
                || address.contains(";")) return;
        count = pending;
        worker.execute(
                () -> {
                    try {
                        publish(pending);
                    } catch (RuntimeException | LinkageError unavailable) {
                        // GIO is optional. The window icon and title still carry the count.
                    }
                });
    }

    /**
     * Publishes the count on the worker thread and reconnects on the next change if delivery fails.
     */
    private void publish(int pending) {
        if (connection == null) {
            if (pending == 0) return;
            gio = library.get();
            // A private connection avoids the shared bus connection's exit-on-disconnect behavior.
            connection =
                    gio.g_dbus_connection_new_for_address_sync(
                            address,
                            AUTHENTICATION_CLIENT | MESSAGE_BUS_CONNECTION,
                            null,
                            null,
                            null);
            if (connection == null) return;
        }

        // The package ID is restricted to ASCII letters, digits, dots and hyphens at build time.
        String payload =
                "('"
                        + appUri
                        + "', {'count': <int64 "
                        + pending
                        + ">, 'count-visible': <"
                        + (pending > 0)
                        + ">})";
        Pointer parameters = gio.g_variant_parse(null, payload, null, null, null);
        if (parameters == null) return;
        try {
            int sent =
                    gio.g_dbus_connection_emit_signal(
                            connection,
                            null,
                            "/com/canonical/unity/launcherentry",
                            "com.canonical.Unity.LauncherEntry",
                            "Update",
                            parameters,
                            null);
            if (sent == 0) disconnect();
        } finally {
            gio.g_variant_unref(parameters);
        }
    }

    /** Queues a final zero count and disconnects after earlier updates have completed. */
    @Override
    public void close() {
        if (worker.isShutdown()) return;
        setCount(0);
        worker.execute(this::disconnect);
        worker.shutdown();
    }

    /** Flushes pending messages and releases the private connection even if closing it fails. */
    private void disconnect() {
        if (connection == null) return;
        try {
            gio.g_dbus_connection_flush_sync(connection, null, null);
            gio.g_dbus_connection_close_sync(connection, null, null);
        } finally {
            gio.g_object_unref(connection);
            connection = null;
        }
    }

    /**
     * Minimal GIO bindings for updating a freedesktop launcher through the session bus.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    interface Gio extends Library {
        /** Opens a private message bus connection for the supplied local address. */
        Pointer g_dbus_connection_new_for_address_sync(
                String address, int flags, Pointer observer, Pointer cancellable, Pointer error);

        /** Parses the launcher update into a native variant owned by the caller. */
        Pointer g_variant_parse(
                Pointer type, String text, Pointer limit, Pointer end, Pointer error);

        /** Emits a launcher update and returns a nonzero result when GIO accepts it. */
        int g_dbus_connection_emit_signal(
                Pointer connection,
                String destination,
                String path,
                String name,
                String signal,
                Pointer parameters,
                Pointer error);

        /** Releases the native variant after the update has been submitted. */
        void g_variant_unref(Pointer variant);

        /** Waits for queued messages to leave the connection. */
        int g_dbus_connection_flush_sync(Pointer connection, Pointer cancellable, Pointer error);

        /** Closes the private connection to the desktop session bus. */
        int g_dbus_connection_close_sync(Pointer connection, Pointer cancellable, Pointer error);

        /** Drops the caller's reference to a GObject. */
        void g_object_unref(Pointer object);
    }
}
