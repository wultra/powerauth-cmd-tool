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

package com.wultra.authenticator.links;

import static java.nio.charset.StandardCharsets.US_ASCII;

import com.wultra.authenticator.core.Distribution;

import java.awt.Dialog;
import java.awt.Frame;
import java.awt.Window;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

import javax.swing.SwingUtilities;

/**
 * Windows and Linux launch a short-lived second process for each custom-scheme open.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class PortableLinks {
    private static final String STDIN = "--browser-link-stdin";

    /** Keeps launcher coordination in static entry points. */
    private PortableLinks() {}

    /**
     * Indicates that an existing instance owns the endpoint but did not accept the request.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    public static final class DeliveryFailed extends IOException {
        /** Reports a failed handoff without including the URI or its one-time code. */
        DeliveryFailed() {
            super("Another instance could not accept this request.");
        }
    }

    /** Checks both the distribution settings and the native launcher's link support. */
    public static boolean supported(Distribution build, String os, boolean enabled) {
        return enabled
                && build.features().browserLinks()
                && !build.linkScheme().isEmpty()
                && (os.startsWith("Windows") || os.equals("Linux"));
    }

    /** Recognizes the single stdin handoff flag only when no other options are present. */
    public static boolean fromBrowser(String[] args) {
        // This is a separate entry mode. A link can never provide --config or debug flags.
        return args.length == 1 && STDIN.equals(args[0]);
    }

    /**
     * Starts the receiver for this distribution or passes the request to its running instance.
     *
     * @param build package identity and browser scheme selected at build time
     * @param input launcher pipe for a browser request, or null for a regular launch
     * @return the new receiver, or null if the running instance accepted the request
     * @throws DeliveryFailed if another process owns the endpoint but cannot accept delivery
     * @throws IOException if the input or local endpoint is unavailable
     */
    public static OperationLinks launch(Distribution build, InputStream input) throws IOException {
        return launch(LocalHandoff.directory(build), build.linkScheme(), input);
    }

    /** Null means the request was delivered to the existing process. */
    static OperationLinks launch(Path directory, String scheme, InputStream input)
            throws IOException {
        byte[] bytes = input == null ? new byte[0] : input.readNBytes(LocalHandoff.LIMIT + 1);
        try {
            URI first = input == null ? null : decode(bytes, scheme);
            if (input != null && first == null) throw new IOException("Invalid browser link.");
            var endpoint = LocalHandoff.claim(directory);
            if (endpoint == null) {
                try {
                    if (LocalHandoff.forward(directory, bytes)) return null;
                } catch (IOException unavailable) {
                    // Another process owns the registration. Do not start a second profile picker.
                }
                throw new DeliveryFailed();
            }
            try {
                Runtime.getRuntime()
                        .addShutdownHook(new Thread(endpoint::close, "Close desktop handoff"));
                var links = start(scheme, first, endpoint::close);
                endpoint.listen(payload -> deliver(links, scheme, payload));
                return links;
            } catch (RuntimeException failure) {
                endpoint.close();
                throw failure;
            }
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /**
     * Posts the initial link to the Swing thread. Portable launchers accept only the custom scheme.
     * Verified HTTPS domains require native delivery.
     */
    static OperationLinks start(String scheme, URI first, Runnable close) {
        var links = new OperationLinks(scheme, List.of(), close);
        if (first != null) SwingUtilities.invokeLater(() -> links.open(first));
        return links;
    }

    /** Acknowledges a valid handoff once it has been queued for the event thread. */
    static boolean deliver(OperationLinks links, String scheme, byte[] payload) {
        URI uri = payload.length == 0 ? null : decode(payload, scheme);
        if (payload.length != 0 && (uri == null || links.disabled())) return false;
        SwingUtilities.invokeLater(
                () -> {
                    if (uri != null && links.disabled()) return;
                    foreground();
                    if (uri != null) links.open(uri);
                });
        return true;
    }

    /**
     * Reads a bounded printable ASCII URI and accepts only the configured custom scheme and route.
     */
    static URI decode(byte[] bytes, String scheme) {
        if (bytes.length == 0 || bytes.length > LocalHandoff.LIMIT || scheme.isEmpty()) return null;
        for (byte b : bytes) if (b < 0x21 || b > 0x7e) return null;
        try {
            URI uri = new URI(new String(bytes, US_ASCII));
            return OperationLinks.accepts(uri, scheme, List.of()) ? uri : null;
        } catch (URISyntaxException invalid) {
            // The exception's message contains the input. Never propagate or log it.
            return null;
        }
    }

    /** A browser open must not dismiss a PIN prompt, warning or the profile picker. */
    private static void foreground() {
        Window target = null;
        for (Window window : Window.getWindows()) {
            if (!window.isShowing()) continue;
            if (window instanceof Frame frame) {
                frame.setExtendedState(frame.getExtendedState() & ~Frame.ICONIFIED);
                if (target == null) target = frame;
            } else if (window instanceof Dialog dialog && dialog.isModal()) {
                target = dialog;
            }
        }
        if (target != null) target.toFront();
    }
}
