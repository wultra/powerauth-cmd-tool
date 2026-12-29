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

import java.net.URI;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * Correlate a desktop open event with its asynchronous outcome in the same unmasked session.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class LinkTrace {
    private static final AtomicLong SEQUENCE = new AtomicLong();

    /** Shares the link sequence across all desktop open events. */
    private LinkTrace() {}

    /**
     * Logs the incoming URI only during unmasked capture and returns a callback for the matching
     * outcome. The callback becomes inert when the ticket expires.
     */
    public static Consumer<String> received(URI uri) {
        var ticket = Diagnostics.capture();
        if (ticket == null || !ticket.unmasked()) return ignored -> {};
        String prefix = "#L" + SEQUENCE.incrementAndGet() + "  DEEPLINK  ";
        // The callback retains neither the URI nor the code. Clearing the log revokes its ticket.
        Consumer<String> trace =
                event ->
                        Diagnostics.appendPlaintext(
                                ticket, new Diagnostics.Rendered(prefix + event));
        // Valid links are under 600 ASCII characters. Bound malformed input and keep it on one
        // line.
        String raw =
                uri == null
                        ? "[missing URI]"
                        : uri.toString().length() > 2048
                                ? "[oversized URI omitted]"
                                : uri.toASCIIString();
        trace.accept("RECEIVED  " + raw);
        return trace;
    }
}
