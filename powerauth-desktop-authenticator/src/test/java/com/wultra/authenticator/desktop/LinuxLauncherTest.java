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
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Verifies Linux badge updates without a live desktop session.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class LinuxLauncherTest {
    private static final String ADDRESS = "unix:path=/run/user/1000/bus";

    /** One D-Bus connection carries count changes and clears the badge before shutdown. */
    @Test
    void reusesOneSenderAndClearsTheCountBeforeDisconnecting() throws Exception {
        var gio = new RecordingGio();
        var launcher = new LinuxLauncher(ADDRESS, () -> gio);
        launcher.setCount(0);
        launcher.setCount(3);
        launcher.setCount(3);
        launcher.setCount(1);
        launcher.close();
        launcher.close();
        launcher.setCount(5);

        assertTrue(gio.released.await(5, TimeUnit.SECONDS));
        assertNotSame(Thread.currentThread(), gio.worker);
        assertEquals(
                List.of(
                        "open " + ADDRESS + " 9",
                        "('application://com.wultra.authenticator.desktop', {'count': <int64 3>, 'count-visible': <true>})",
                        "('application://com.wultra.authenticator.desktop', {'count': <int64 1>, 'count-visible': <true>})",
                        "('application://com.wultra.authenticator.desktop', {'count': <int64 0>, 'count-visible': <false>})",
                        "flush",
                        "close",
                        "release"),
                gio.events);
        assertEquals(3, gio.unrefs);
    }

    /** A temporary GIO load failure does not prevent a later update from reaching the launcher. */
    @Test
    void missingLibraryIsOptionalAndTheNextChangeCanRecover() throws Exception {
        var gio = new RecordingGio();
        var loads = new AtomicInteger();
        try (var launcher =
                new LinuxLauncher(
                        ADDRESS,
                        () -> {
                            if (loads.incrementAndGet() == 1)
                                throw new UnsatisfiedLinkError("GIO unavailable");
                            return gio;
                        })) {
            launcher.setCount(3);
            launcher.setCount(1);
            launcher.setCount(0);
        }
        assertTrue(gio.released.await(5, TimeUnit.SECONDS));
        assertEquals(2, loads.get());
        assertEquals(2, gio.unrefs);
    }

    /**
     * Records GIO calls and simulates reference ownership using opaque handles.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class RecordingGio implements LinuxLauncher.Gio {
        private final CountDownLatch released = new CountDownLatch(1);
        private final List<String> events = new ArrayList<>();
        private final Pointer handle = Pointer.createConstant(1);
        private Thread worker;
        private String payload;
        private int unrefs;

        /** Captures the bus address, flags and thread that owns the connection. */
        @Override
        public Pointer g_dbus_connection_new_for_address_sync(
                String address, int flags, Pointer observer, Pointer cancellable, Pointer error) {
            worker = Thread.currentThread();
            events.add("open " + address + " " + flags);
            return handle;
        }

        /** Remembers the serialized badge properties until signal emission. */
        @Override
        public Pointer g_variant_parse(
                Pointer type, String text, Pointer limit, Pointer end, Pointer error) {
            payload = text;
            return handle;
        }

        /** Records a payload only for a broadcast on the expected launcher path and interface. */
        @Override
        public int g_dbus_connection_emit_signal(
                Pointer connection,
                String destination,
                String path,
                String name,
                String signal,
                Pointer parameters,
                Pointer error) {
            if (destination == null
                    && "/com/canonical/unity/launcherentry".equals(path)
                    && "com.canonical.Unity.LauncherEntry".equals(name)
                    && "Update".equals(signal)) {
                events.add(payload);
            }
            return 1;
        }

        /** Counts released variants to check that each update frees its payload. */
        @Override
        public void g_variant_unref(Pointer variant) {
            unrefs++;
        }

        /** Records the flush so its order relative to close can be checked. */
        @Override
        public int g_dbus_connection_flush_sync(
                Pointer connection, Pointer cancellable, Pointer error) {
            events.add("flush");
            return 1;
        }

        /** Marks the connection as closed in the event sequence. */
        @Override
        public int g_dbus_connection_close_sync(
                Pointer connection, Pointer cancellable, Pointer error) {
            events.add("close");
            return 1;
        }

        /** Releases the waiting test after the worker drops its final reference. */
        @Override
        public void g_object_unref(Pointer object) {
            events.add("release");
            released.countDown();
        }
    }
}
