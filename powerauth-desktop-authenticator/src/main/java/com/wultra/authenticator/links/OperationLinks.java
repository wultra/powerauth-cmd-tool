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

import static com.wultra.authenticator.core.Distribution.DEFAULT_SCHEME;

import com.wultra.authenticator.core.ProximityProof;
import com.wultra.authenticator.diagnostics.LinkTrace;

import java.awt.Desktop;
import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;

import javax.swing.Timer;

/**
 * Common validation and short-lived startup queue for desktop open events. All callbacks run on the
 * EDT. A link cannot select a deployment, launch a URL or authorize an operation.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class OperationLinks implements AutoCloseable {
    /**
     * Receives validated links and a callback for reporting the outcome of operation matching.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    @FunctionalInterface
    public interface Handler {
        /** Takes ownership of the proof, which is null when the link did not pass validation. */
        void receive(ProximityProof proof, Consumer<String> trace);
    }

    /**
     * A single startup event and its associated diagnostic callback.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private record Delivery(ProximityProof proof, Consumer<String> trace) {}

    private final String scheme;
    private final List<String> domains;
    private final Runnable release;
    private Handler receiver;
    private Delivery pending;
    private volatile boolean disabled;
    private final Timer expiry = new Timer(30_000, event -> forget("Expired during startup"));

    /** Uses the standard custom scheme without any associated HTTPS domains. */
    OperationLinks() {
        this(DEFAULT_SCHEME, List.of());
    }

    /** Creates a receiver with no process-local endpoint to release. */
    OperationLinks(String scheme, List<String> domains) {
        this(scheme, domains, () -> {});
    }

    /** Ties the receiver's lifetime to the supplied platform cleanup action. */
    OperationLinks(String scheme, List<String> domains, Runnable release) {
        this.release = release;
        this.scheme = scheme;
        this.domains = List.copyOf(domains);
        expiry.setRepeats(false);
    }

    /**
     * Installs the macOS URI handler before profile selection when the bundle enables browser
     * links.
     *
     * @param scheme configured custom scheme, possibly empty
     * @param domains HTTPS hosts associated with this application
     * @return the receiver or null if URI delivery is unavailable
     */
    public static OperationLinks installMac(String scheme, List<String> domains) {
        if (!Boolean.getBoolean("wultra.browserLinks")
                || (scheme.isEmpty() && domains.isEmpty())
                || !System.getProperty("os.name", "").startsWith("Mac")
                || !Desktop.isDesktopSupported()) return null;
        Desktop desktop = Desktop.getDesktop();
        if (!desktop.isSupported(Desktop.Action.APP_OPEN_URI)) return null;
        var adapter = new OperationLinks(scheme, domains);
        // TODO(review): Validate the signed app’s associated domains and cold-start delivery on
        // macOS.
        desktop.setOpenURIHandler(event -> adapter.open(event.getURI()));
        return adapter;
    }

    /** Parses a link for the standard custom scheme with no associated HTTPS domains. */
    static ProximityProof parse(URI uri) {
        return parse(uri, DEFAULT_SCHEME, List.of());
    }

    /**
     * Match the literal authority and path. Domain association must be established separately by
     * the OS.
     */
    static boolean accepts(URI uri, String scheme, List<String> domains) {
        if (uri == null
                || uri.getRawFragment() != null
                || uri.getHost() == null
                || !uri.getHost().equals(uri.getRawAuthority())) return false;
        if ("https".equalsIgnoreCase(uri.getScheme())) {
            return "/operation".equals(uri.getRawPath())
                    && domains.contains(uri.getHost().toLowerCase(Locale.ROOT));
        }
        return !scheme.isEmpty()
                && scheme.equalsIgnoreCase(uri.getScheme())
                && "operation".equalsIgnoreCase(uri.getHost())
                && ("".equals(uri.getRawPath()) || "/".equals(uri.getRawPath()));
    }

    /**
     * Only unreserved ASCII is accepted. Do not normalize paths, decode twice or accept extra
     * parameters.
     */
    static ProximityProof parse(URI uri, String scheme, List<String> domains) {
        if (!accepts(uri, scheme, domains)) return null;
        String query = uri.getRawQuery();
        if (query == null || query.length() > 540) return null;
        String id = null;
        String otp = null;
        for (String pair : query.split("&", 3)) {
            if (pair.startsWith("oid=") && id == null) id = pair.substring(4);
            else if (pair.startsWith("potp=") && otp == null) otp = pair.substring(5);
            else return null;
        }
        try {
            return new ProximityProof(id, otp);
        } catch (IllegalArgumentException invalid) {
            return null;
        }
    }

    /** Delivers a link on the event thread or retains the latest startup event for a short time. */
    void open(URI uri) {
        if (disabled) return;
        Consumer<String> trace = LinkTrace.received(uri);
        ProximityProof proof = parse(uri, scheme, domains);
        trace.accept(
                proof == null
                        ? "INVALID  Expected an operation link with oid and a 6–8 digit potp."
                        : "PARSED  oid=" + proof.operationId());
        if (receiver != null) {
            receiver.receive(proof, trace);
            return;
        }
        // A cold launch can deliver the URI while the user is still choosing the profile.
        if (proof != null
                && pending != null
                && pending.proof() != null
                && pending.proof().sameCode(proof)) {
            proof.close();
            trace.accept("IGNORED  Duplicate during startup");
            return;
        }
        forget("Replaced during startup");
        pending = new Delivery(proof, trace);
        trace.accept("QUEUED  Waiting for profile selection");
        if (proof != null) expiry.restart();
    }

    /** Attaches the controller on the Swing event thread and passes it any queued event. */
    public void connect(Handler target) {
        if (disabled) return;
        receiver = target;
        if (pending == null) return;
        expiry.stop();
        Delivery saved = pending;
        pending = null;
        receiver.receive(saved.proof(), saved.trace());
    }

    /** Returns whether deployment policy or shutdown has disabled further link delivery. */
    public boolean disabled() {
        return disabled;
    }

    /** Discards any pending proof and releases the platform handoff endpoint. */
    @Override
    public void close() {
        disable();
        release.run();
    }

    /** Discards the queued link when the user cancels profile selection. */
    void forget() {
        forget("Profile selection cancelled");
    }

    /** The selected deployment can disable the handler even after an early open event. */
    public void disable() {
        disabled = true;
        receiver = null;
        forget("Browser links disabled by deployment");
    }

    /** Stops the expiry timer, clears any proof and records the reason when tracing is enabled. */
    private void forget(String reason) {
        expiry.stop();
        if (pending == null) return;
        if (pending.proof() != null) pending.proof().close();
        pending.trace().accept("DISCARDED  " + reason);
        pending = null;
    }
}
