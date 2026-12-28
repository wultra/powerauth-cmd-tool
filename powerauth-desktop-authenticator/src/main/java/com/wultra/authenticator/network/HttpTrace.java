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

package com.wultra.authenticator.network;

import com.wultra.authenticator.diagnostics.Diagnostics;
import com.wultra.authenticator.diagnostics.Diagnostics.Rendered;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Correlated HTTP-layer messages. The filtered path never sees the full URL or request contents.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class HttpTrace {
    private static final AtomicLong SEQUENCE = new AtomicLong();
    private final Diagnostics.Capture ticket;
    private final String url;
    private final String id;

    /** Creates an exchange under the current diagnostic settings. */
    HttpTrace(String url) {
        this(url, Diagnostics.capture());
    }

    /** Associates the HTTP exchange with the ticket captured when the request began. */
    private HttpTrace(String url, Diagnostics.Capture ticket) {
        this.url = url;
        this.ticket = ticket;
        id = ticket == null ? "" : "#" + SEQUENCE.incrementAndGet() + "  ";
    }

    /** Checks that the original unmasked session still owns this exchange. */
    boolean unmasked() {
        return ticket != null && ticket.unmasked() && ticket == Diagnostics.capture();
    }

    /**
     * A single encrypted exchange, created before CMD prepares the request. Capture the original
     * bytes at the protocol boundary, then emit them next to the corresponding HTTP entry. Neither
     * a mode change nor a clear can opt an in-flight call into a different session.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    public static final class Bodies {
        private final Diagnostics.Capture ticket = Diagnostics.capture();
        private final List<Rendered> pending = new ArrayList<>(2);

        /** Checks whether the original ticket still permits collecting plaintext. */
        public boolean enabled() {
            return ticket != null && ticket.unmasked() && ticket == Diagnostics.capture();
        }

        /** Queues the plaintext for the named encryption layer just before encryption. */
        public void beforeEncryption(String layer, byte[] raw) {
            capture("BEFORE ENCRYPTION", layer, raw);
        }

        /** Queues the bytes returned by the named layer after successful decryption. */
        public void afterDecryption(String layer, byte[] raw) {
            capture("AFTER DECRYPTION", layer, raw);
        }

        /** Labels a plaintext body with its phase and protocol layer while capture is permitted. */
        private void capture(String phase, String layer, byte[] raw) {
            if (!enabled() || raw == null) return;
            pending.add(body(raw, null).withPrefix(phase + "  " + layer + "\n"));
        }

        /** Reuses the original ticket when the encrypted request reaches the transport. */
        HttpTrace exchange(String url) {
            return new HttpTrace(url, ticket);
        }

        /**
         * Emits queued bodies under the HTTP correlation ID and clears the queue even if the
         * session changed.
         */
        void emit(HttpTrace trace) {
            if (enabled()) {
                for (Rendered entry : pending)
                    Diagnostics.appendPlaintext(ticket, entry.withPrefix(trace.id));
            }
            pending.clear();
        }
    }

    /** Records the POST using the disclosure mode selected at the start of the exchange. */
    void request(Map<String, ?> headers, byte[] body) {
        request(headers, body, "");
    }

    /** Includes the optional source note only in the detailed request view. */
    void request(Map<String, ?> headers, byte[] body, String note) {
        if (ticket == null) return;
        String prefix = id + "REQUEST   ";
        Diagnostics.append(
                ticket,
                prefix + ServerDiagnostics.endpoint(url),
                () ->
                        content(headers, body, "requestObject")
                                .withPrefix(prefix + "POST " + printable(url, false) + note));
    }

    /** Records a response with its HTTP status and the client's acceptance decision. */
    void response(int status, Map<String, ?> headers, Object body, boolean rejected) {
        response(status, headers, body, rejected, "");
    }

    /**
     * Keeps client-side rejections distinguishable from server errors, including when a rejected
     * response arrived with HTTP 200.
     */
    void response(int status, Map<String, ?> headers, Object body, boolean rejected, String note) {
        if (ticket == null || ticket != Diagnostics.capture()) return;
        String prefix = id + "RESPONSE  ";
        String http = ServerDiagnostics.httpStatus(status);
        String filtered =
                rejected
                        ? ServerDiagnostics.filteredResponse(url, status, body, headers)
                        : ServerDiagnostics.endpoint(url) + "  " + http;
        Diagnostics.append(
                ticket,
                prefix + filtered,
                () ->
                        content(headers, body, "responseObject")
                                .withPrefix(
                                        prefix
                                                + http
                                                + "  POST "
                                                + printable(url, false)
                                                + note
                                                + (rejected && status == 200
                                                        ? "\nResponse rejected by client"
                                                        : "")));
    }

    /**
     * Renders all HTTP header values and enables JWT payload formatting only on the keystore route.
     */
    private Rendered content(Map<String, ?> headers, Object body, String envelope) {
        var text = new StringBuilder();
        if (headers != null)
            headers.forEach(
                    (name, values) -> {
                        if (values instanceof Iterable<?> all) {
                            for (Object value : all) header(text, name, value);
                        } else header(text, name, values);
                    });
        return body(body, url.endsWith(CmdHttpTrace.ROUTE) ? envelope : null)
                .withPrefix(text.append("\n\n").toString());
    }

    /**
     * Produces the raw and formatted body views, using a short explanation for missing, empty or
     * oversized content.
     */
    private static Rendered body(Object source, String envelope) {
        if (source instanceof byte[] data && data.length > Transport.MAX_BODY_BYTES) {
            return new Rendered("[body exceeds 2 MiB]");
        }
        String content =
                source instanceof byte[] bytes
                        ? new String(bytes, StandardCharsets.UTF_8)
                        : source instanceof String raw ? raw : null;
        if (content == null) return new Rendered("[body unavailable]");
        if (content.isEmpty()) return new Rendered("[empty body]");
        String original = printable(content, true);
        String formatted = TraceJson.format(content, envelope);
        return new Rendered(
                original, formatted.equals(content) ? original : printable(formatted, true));
    }

    /** Appends one escaped header value, preserving repeated fields as separate lines. */
    private static void header(StringBuilder text, String name, Object value) {
        if (value instanceof String v)
            text.append('\n')
                    .append(printable(name, false))
                    .append(": ")
                    .append(printable(v, false));
    }

    /**
     * Escapes terminal controls and invisible formatting characters. Multiline bodies may retain
     * line feeds and tabs.
     */
    private static String printable(String value, boolean multiline) {
        StringBuilder escaped = null;
        int from = 0;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (multiline && (c == '\n' || c == '\t')) continue;
            if (!Character.isISOControl(c)
                    && Character.getType(c) != Character.FORMAT
                    && c != '\u2028'
                    && c != '\u2029') continue;
            if (escaped == null) escaped = new StringBuilder();
            escaped.append(value, from, i)
                    .append("\\u")
                    .append(java.util.HexFormat.of().toHexDigits(c));
            from = i + 1;
        }
        return escaped == null ? value : escaped.append(value, from, value.length()).toString();
    }
}
