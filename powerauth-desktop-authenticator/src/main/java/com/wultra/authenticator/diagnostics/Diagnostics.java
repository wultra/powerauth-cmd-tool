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

package com.wultra.authenticator.diagnostics;

import static com.wultra.authenticator.diagnostics.BuildFeatures.DEBUG_ENABLED;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayDeque;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/**
 * A single desktop session. Every mode change or clear invalidates in-flight trace tickets.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class Diagnostics {
    private static final int CAPACITY = 100;
    private static final int MAX_CHARS = 4 * 1024 * 1024;
    private static final ArrayDeque<Rendered> entries = new ArrayDeque<>();
    private static int characters;
    private static String snapshot;
    private static boolean formatted;
    private static boolean console, rawConsole;
    private static volatile Capture current;

    /**
     * Identifies one capture interval. Callers must compare tickets by identity because clearing
     * the log can issue a new ticket with the same mode.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    public record Capture(boolean unmasked) {}

    /**
     * Both views refer to the same captured bytes. Never put their contents in diagnostic toString
     * output.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    public record Rendered(String raw, String pretty) {
        /** Shares one representation when there is no separate formatted view. */
        public Rendered(String text) {
            this(text, text);
        }

        /** Prepends a timestamp or exchange label to both views. */
        public Rendered withPrefix(String prefix) {
            String original = prefix + raw;
            return new Rendered(original, raw == pretty ? original : prefix + pretty);
        }

        /** Counts the longer view against the session character budget. */
        private int size() {
            return Math.max(raw.length(), pretty.length());
        }

        /** Keeps captured content out of incidental log messages. */
        @Override
        public String toString() {
            return "[diagnostic entry]";
        }
    }

    /** Restricts capture state to the shared desktop session. */
    private Diagnostics() {}

    /**
     * Returns the current ticket, or {@code null} if tracing is disabled. Save it before starting
     * asynchronous work.
     */
    public static Capture capture() {
        return DEBUG_ENABLED ? current : null;
    }

    /** Reports whether the session accepts diagnostic entries. */
    public static boolean enabled() {
        return capture() != null;
    }

    /** Reports whether the current session allows sensitive content. */
    public static boolean unmasked() {
        var mode = capture();
        return mode != null && mode.unmasked();
    }

    /** Requires explicit permission for raw terminal output as well as an unmasked session. */
    public static synchronized boolean consoleUnmasked() {
        return rawConsole && unmasked();
    }

    /** Starts a fresh session with filtered terminal output when debugging is enabled. */
    public static void start(boolean debug) {
        start(debug, false);
    }

    /**
     * Applies launch options and discards any previous session.
     *
     * @param debug enables capture and terminal output
     * @param raw permits sensitive content in both the viewer and terminal
     * @throws IllegalArgumentException if raw output is requested without debugging in a
     *     diagnostics build
     */
    public static synchronized void start(boolean debug, boolean raw) {
        if (!DEBUG_ENABLED) return;
        if (raw && !debug)
            throw new IllegalArgumentException("Unmasked logging requires debug logging.");
        console = debug;
        rawConsole = raw;
        current = debug ? new Capture(raw) : null;
        clear();
    }

    /** Starts filtered capture or revokes the current ticket and clears all entries. */
    public static synchronized void setEnabled(boolean value) {
        if (!DEBUG_ENABLED) return;
        if (!value) {
            current = null;
            clear();
        } else if (!enabled()) {
            current = new Capture(false);
        }
    }

    /**
     * Changes disclosure mode for future events. Returning to filtered mode removes sensitive
     * history.
     */
    public static synchronized void setUnmasked(boolean value) {
        if (!DEBUG_ENABLED) return;
        if (!enabled() || value == unmasked()) return;
        current = new Capture(value);
        if (!value) clear();
    }

    /** Records an already filtered message under the current ticket. */
    public static void append(String filtered) {
        append(capture(), filtered, null);
    }

    /**
     * Records an event only while the original ticket is current. The optional supplier renders
     * sensitive content lazily, outside the viewer lock.
     *
     * @param ticket ticket obtained when the event began
     * @param filtered message suitable for filtered display and terminal output
     * @param full unmasked representation, or {@code null} for filtered text only
     */
    public static void append(Capture ticket, String filtered, Supplier<Rendered> full) {
        if (!DEBUG_ENABLED || ticket == null || ticket != current) return;
        String stamp = timestamp();
        Rendered shown = new Rendered(filtered);
        // Keep parsing and formatting off the viewer lock. Check the ticket again before
        // publishing.
        if (ticket.unmasked() && full != null) {
            try {
                shown = full.get();
            } catch (RuntimeException ignored) {
                shown = new Rendered(filtered + "\nHTTP content unavailable.");
            }
        }
        store(ticket, stamp, shown, filtered);
    }

    /** Formats the event time in UTC with millisecond precision. */
    private static String timestamp() {
        return Instant.now().truncatedTo(ChronoUnit.MILLIS) + "  ";
    }

    /** Plaintext has no filtered equivalent. Never mirror a GUI opt-in to a filtered terminal. */
    public static void appendPlaintext(Capture ticket, Rendered entry) {
        if (DEBUG_ENABLED && ticket != null && ticket.unmasked())
            store(ticket, timestamp(), entry, null);
    }

    /**
     * Rechecks the ticket, enforces both history limits and mirrors only the permitted view to the
     * terminal.
     */
    private static synchronized void store(
            Capture ticket, String stamp, Rendered shown, String filtered) {
        if (!DEBUG_ENABLED || ticket != current) return;
        if (shown.raw().length() > MAX_CHARS - stamp.length()) {
            shown =
                    new Rendered(
                            (filtered == null ? "Plaintext" : filtered)
                                    + "\nEntry exceeds the log size limit.");
        } else if (shown.pretty().length() > MAX_CHARS - stamp.length()) {
            shown = new Rendered(shown.raw());
        }
        Rendered line = shown.withPrefix(stamp);
        while (!entries.isEmpty()
                && (entries.size() >= CAPACITY || characters + line.size() > MAX_CHARS)) {
            characters -= entries.removeFirst().size();
        }
        entries.addLast(line);
        characters += line.size();
        snapshot = null;
        if (console && (rawConsole || filtered != null))
            System.err.println(rawConsole ? line.pretty() : stamp + filtered);
    }

    /** Returns the captured history without JSON pretty printing. */
    public static String text() {
        return text(false);
    }

    /**
     * Returns the raw or formatted history, reusing the last snapshot until the contents or
     * requested view change.
     */
    public static synchronized String text(boolean pretty) {
        if (!DEBUG_ENABLED) return "";
        if (snapshot == null || formatted != pretty) {
            snapshot =
                    entries.stream()
                            .map(pretty ? Rendered::pretty : Rendered::raw)
                            .collect(Collectors.joining("\n\n"));
            formatted = pretty;
        }
        return snapshot;
    }

    /** Drops retained entries and invalidates outstanding tickets without changing capture mode. */
    public static synchronized void clear() {
        if (!DEBUG_ENABLED) return;
        entries.clear();
        snapshot = null;
        characters = 0;
        if (current != null) current = new Capture(current.unmasked());
    }
}
