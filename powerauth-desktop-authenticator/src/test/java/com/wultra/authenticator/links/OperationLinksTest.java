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

import static org.junit.jupiter.api.Assertions.*;

import static java.nio.charset.StandardCharsets.UTF_8;

import com.wultra.authenticator.Authenticator;
import com.wultra.authenticator.DebugBuildOnly;
import com.wultra.authenticator.core.Client;
import com.wultra.authenticator.core.Controller;
import com.wultra.authenticator.core.DeviceStatus;
import com.wultra.authenticator.core.KeyProtection;
import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.ProximityProof;
import com.wultra.authenticator.core.Ui;
import com.wultra.authenticator.diagnostics.BuildFeatures;
import com.wultra.authenticator.diagnostics.Diagnostics;
import com.wultra.authenticator.powerauth.WarningFixture;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.regex.Pattern;

import javax.swing.SwingUtilities;

/**
 * Checks how incoming browser links become temporary proofs and diagnostic events.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class OperationLinksTest {
    private static final String BASE = "wultra-authenticator://operation";
    private static final String ID = "5b753d0d-d59a-49b7-bec4-eae258566dbb";
    private static final String QUERY = "?oid=" + ID + "&potp=00123456";
    private static final URI LINK = URI.create(BASE + QUERY);

    /** Clears capture state between tests to prevent one scenario from exposing another's data. */
    @BeforeEach
    @AfterEach
    void resetDiagnostics() {
        Diagnostics.start(false);
    }

    /** Link parsing stays silent and the ordinary command line rejects raw URIs. */
    @Test
    void parsingAloneDoesNotLogAndCommandLineRejectsLinks() {
        Diagnostics.setEnabled(true);
        Diagnostics.setUnmasked(true);
        for (URI uri : List.of(LINK, URI.create(BASE + "/?potp=00123456&oid=" + ID))) {
            try (ProximityProof proof = OperationLinks.parse(uri)) {
                assertNotNull(proof);
                assertEquals(ID, proof.operationId());
                assertEquals("00123456", proof.otp());
                assertFalse(proof.toString().contains("00123456"));
                assertFalse(proof.toString().contains(ID));
            }
        }
        assertThrows(
                IllegalArgumentException.class,
                () -> Authenticator.Options.parse(new String[] {LINK.toString()}));
        assertTrue(Diagnostics.text(true).isEmpty());
    }

    /** Rejects ambiguous fields and malformed encodings before creating a proof. */
    @Test
    void malformedAndAmbiguousLinksCannotSupplyAProof() {
        assertNull(OperationLinks.parse(null));
        for (String bad :
                List.of(
                        "https://operation" + QUERY,
                        "wultra-authenticator:operation" + QUERY,
                        "wultra-authenticator://user@operation" + QUERY,
                        BASE + ":80" + QUERY,
                        BASE + "." + QUERY,
                        BASE + "/authorize" + QUERY,
                        BASE + "/./" + QUERY,
                        BASE + QUERY + "#",
                        BASE + QUERY + "&",
                        BASE + QUERY + "&oid=other",
                        BASE + QUERY + "&potp=111111",
                        BASE + QUERY + "&redirect=https://example.test",
                        BASE + "?oid=foo&totp=12345678",
                        BASE + "?oid=x&potp=%301234567",
                        BASE + "?oid=%2F&potp=01234567",
                        BASE + "?oid=foo+bar&potp=123456",
                        BASE + "?oid=&potp=123456",
                        BASE + "?potp=123456",
                        BASE + "?oid=foo&potp=123456789",
                        BASE + "?oid=foo&potp=12345",
                        BASE + "?oid=x&potp=٠١٢٣٤٥",
                        BASE + "?oid=" + "a".repeat(513) + "&potp=01234567",
                        BASE,
                        BASE + "?",
                        BASE + "?oid=foo")) {
            assertNull(OperationLinks.parse(URI.create(bad)));
        }
    }

    /** Only the configured scheme or an exact associated-domain route may carry a proof. */
    @Test
    void onlyConfiguredSchemesAndExactDomainRoutesSupplyAProof() {
        String scheme = "example-bank-key";
        var domains = List.of("links.bank.example", "login.bank.example");
        for (String base :
                List.of(
                        "example-bank-key://operation",
                        "EXAMPLE-BANK-KEY://OPERATION/",
                        "https://links.bank.example/operation",
                        "HTTPS://Login.BANK.example/operation")) {
            try (var proof = OperationLinks.parse(URI.create(base + QUERY), scheme, domains)) {
                assertNotNull(proof, base);
                assertEquals(ID, proof.operationId());
                assertEquals("00123456", proof.otp());
            }
        }
        for (String base :
                List.of(
                        BASE,
                        "example-bank-key://links.bank.example/operation",
                        "http://links.bank.example/operation",
                        "https://bank.example/operation",
                        "https://a.links.bank.example/operation",
                        "https://links.bank.example.attacker.example/operation",
                        "https://links.bank.example./operation",
                        "https://links.bank.example:443/operation",
                        "https://links.bank.example:/operation",
                        "https://@links.bank.example/operation",
                        "https://user@links.bank.example/operation",
                        "https://l%69nks.bank.example/operation",
                        "https://links.bank.example",
                        "https://links.bank.example/operation/",
                        "https://links.bank.example/%6fperation",
                        "https://links.bank.example/./operation")) {
            assertNull(OperationLinks.parse(URI.create(base + QUERY), scheme, domains), base);
        }
        var webLink = URI.create("https://links.bank.example/operation" + QUERY);
        assertNull(OperationLinks.parse(webLink));
        assertNull(OperationLinks.parse(URI.create(webLink + "#"), scheme, domains));
        assertNull(OperationLinks.parse(URI.create(webLink + "&oid=extra"), scheme, domains));
        assertNull(OperationLinks.parse(LINK, "", domains));
    }

    /** A disabled domain-only deployment drops both queued and subsequent requests. */
    @Test
    void domainOnlyDeploymentCanDiscardStartupAndFutureDeliveries() throws Exception {
        var uri = URI.create("https://links.bank.example/operation" + QUERY);
        SwingUtilities.invokeAndWait(
                () -> {
                    var links = new OperationLinks("", List.of("links.bank.example"));
                    links.open(uri);
                    links.connect(
                            (proof, trace) -> {
                                try (proof) {
                                    assertEquals(ID, proof.operationId());
                                }
                            });
                    links.disable();
                    links.open(LINK);
                    var queued = new OperationLinks("", List.of("links.bank.example"));
                    queued.open(uri);
                    queued.disable();
                    Diagnostics.setEnabled(true);
                    Diagnostics.setUnmasked(true);
                    queued.connect((proof, trace) -> fail("Links are disabled"));
                    queued.open(uri);
                    assertTrue(Diagnostics.text().isEmpty());
                });
    }

    /** Startup keeps a single pending link until the consumer attaches. */
    @Test
    void coldLaunchKeepsOnlyTheLatestEventThenForwardsNewLinksImmediately() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var links = new OperationLinks();
                    var received = new ArrayList<ProximityProof>();
                    links.open(URI.create(BASE + "?oid=first&potp=12345678"));
                    links.open(LINK);
                    links.open(LINK);
                    links.connect((proof, trace) -> received.add(proof));
                    assertEquals(1, received.size());
                    assertEquals(ID, received.getFirst().operationId());
                    links.open(URI.create(BASE + "?oid=next&potp=12345678"));
                    assertEquals(2, received.size());
                    assertEquals("next", received.getLast().operationId());
                    received.forEach(ProximityProof::close);
                    links.open(URI.create(BASE + "?invalid"));
                    assertNull(received.getLast());
                    var cancelled = new OperationLinks();
                    cancelled.open(LINK);
                    cancelled.forget();
                    cancelled.connect(
                            (proof, trace) -> fail("A cancelled startup must discard the link"));
                });
    }

    /** Matches the linked payment without skipping its three warnings or initiating approval. */
    @Test
    void incomingLinkIsCorrelatedToTheExactPendingPaymentWithThreeWarnings() throws Exception {
        var payment = WarningFixture.payment(true);
        var other =
                new Operation(
                        "another",
                        "reference",
                        "Confirm payment",
                        "Check",
                        List.of(),
                        null,
                        true,
                        "");
        var service =
                (Client)
                        Proxy.newProxyInstance(
                                Client.class.getClassLoader(),
                                new Class<?>[] {Client.class},
                                (proxy, method, args) ->
                                        switch (method.getName()) {
                                            case "status" -> DeviceStatus.ACTIVE;
                                            case "fingerprint" -> "";
                                            case "remainingAttempts" -> 3;
                                            case "keyProtection" -> KeyProtection.OPERATING_SYSTEM;
                                            case "list" -> List.of(other, payment);
                                            case "close" -> null;
                                            default ->
                                                    throw new AssertionError(
                                                            "Unexpected action "
                                                                    + method.getName());
                                        });
        var result = new LinkedBlockingQueue<Ui.State>();
        var controller =
                new Controller(
                        () -> service,
                        new Controller.Intervals(60, 60, 60, 60),
                        Runnable::run,
                        actions ->
                                new Ui() {
                                    /**
                                     * Captures rendered state so the test can check the selected
                                     * operation and proof reference.
                                     */
                                    public void render(State state) {
                                        if (!state.busy()
                                                && state.link() != null
                                                && state.link().reference() != 0) result.add(state);
                                    }

                                    /**
                                     * Leaves cleanup to the test because there is no native window.
                                     */
                                    public void dispose() {}
                                },
                        true);
        try {
            var uri = URI.create(BASE + "?oid=test-payment&potp=00001234");
            Diagnostics.setEnabled(true);
            Diagnostics.setUnmasked(true);
            SwingUtilities.invokeAndWait(
                    () -> {
                        var links = new OperationLinks();
                        links.open(uri);
                        controller.start();
                        links.connect(controller::receiveLink);
                    });
            var selected = result.poll(5, TimeUnit.SECONDS);
            assertNotNull(selected);
            assertEquals(KeyProtection.OPERATING_SYSTEM, selected.keyProtection());
            assertTrue(selected.linked(payment));
            assertFalse(selected.linked(other));
            String log = Diagnostics.text(true);
            if (!BuildFeatures.DEBUG_ENABLED) {
                assertTrue(log.isEmpty());
                return;
            }
            var arrival =
                    Pattern.compile(
                                    "(#L\\d+  DEEPLINK  )RECEIVED  "
                                            + Pattern.quote(uri.toString()))
                            .matcher(log);
            assertTrue(arrival.find());
            String prefix = arrival.group(1);
            assertTrue(
                    log.contains(
                            prefix
                                    + "MATCHED  operationId=test-payment status=PENDING pendingCount=2 warnings=3 flipButtons=true"));
            assertTrue(
                    log.contains(
                            prefix
                                    + "READY  reference="
                                    + selected.link().reference()
                                    + " proximityStep=required"));
            assertFalse(log.contains("APPROVING"));
            assertFalse(log.contains(other.id()));
            assertFalse(log.contains(payment.data()));
            assertEquals(log, Diagnostics.text());
        } finally {
            controller.close();
        }
    }

    /** Closes each proof and retains its deferred outcome callback for capture-lifetime tests. */
    private static List<Consumer<String>> deferOutcomes(OperationLinks links) {
        var outcomes = new ArrayList<Consumer<String>>();
        links.connect(
                (proof, trace) -> {
                    proof.close();
                    outcomes.add(trace);
                });
        return outcomes;
    }

    /** Switching to unmasked capture cannot reveal links received before the switch. */
    @Test
    void enablingUnmaskedLoggingCannotExposeEarlierLinks() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var links = new OperationLinks();
                    links.open(LINK);
                    Diagnostics.setEnabled(true);
                    var outcomes = deferOutcomes(links);
                    links.open(LINK);
                    assertEquals(2, outcomes.size());
                    Diagnostics.setUnmasked(true);
                    outcomes.forEach(trace -> trace.accept("MATCHED  oid=" + ID));
                    assertTrue(Diagnostics.text().isEmpty());
                });
    }

    /** Correlates a startup URI with its outcome while keeping both out of the filtered console. */
    @DebugBuildOnly
    @Test
    void unmaskedViewerCorrelatesRawStartupLinkAndOutcomeWithoutLeakingToFilteredConsole()
            throws Exception {
        var buffer = new ByteArrayOutputStream();
        PrintStream original = System.err;
        try (var console = new PrintStream(buffer, true, UTF_8)) {
            System.setErr(console);
            Diagnostics.start(true);
            var raw = URI.create(BASE + "/?potp=00123456&oid=" + ID);
            SwingUtilities.invokeAndWait(
                    () -> {
                        var links = new OperationLinks();
                        links.open(LINK);
                        links.forget();
                        assertTrue(Diagnostics.text().isEmpty());
                        Diagnostics.setUnmasked(true);
                        links.open(URI.create(BASE + "?invalid"));
                        links.open(raw);
                        links.connect(
                                (proof, trace) -> {
                                    try (proof) {
                                        trace.accept("MATCHED  oid=" + proof.operationId());
                                    }
                                });
                    });
            String log = Diagnostics.text();
            var receipt =
                    Pattern.compile(
                                    "(#L\\d+  DEEPLINK  )RECEIVED  "
                                            + Pattern.quote(raw.toString()))
                            .matcher(log);
            assertTrue(receipt.find());
            String prefix = receipt.group(1);
            assertTrue(log.contains("DEEPLINK  INVALID"));
            assertFalse(log.contains(prefix + "INVALID"));
            assertTrue(log.contains(prefix + "PARSED  oid=" + ID));
            assertTrue(log.contains(prefix + "QUEUED"));
            assertTrue(log.contains(prefix + "MATCHED  oid=" + ID));
            assertEquals(0, buffer.size());
        } finally {
            System.setErr(original);
        }
    }

    /** Clearing or changing the capture mode invalidates callbacks for earlier requests. */
    @DebugBuildOnly
    @Test
    void clearingDuringStartupAndChangingModesWhileMatchingRevokeOutstandingTraces()
            throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    Diagnostics.setEnabled(true);
                    Diagnostics.setUnmasked(true);
                    var links = new OperationLinks();
                    links.open(LINK);
                    assertTrue(Diagnostics.text().contains("QUEUED"));
                    Diagnostics.clear();
                    var outcomes = deferOutcomes(links);
                    outcomes.getFirst().accept("MATCHED  oid=" + ID);
                    assertTrue(Diagnostics.text().isEmpty());

                    links.open(LINK);
                    assertEquals(2, outcomes.size());
                    assertTrue(Diagnostics.text().contains(LINK.toString()));
                    Diagnostics.setUnmasked(false);
                    Diagnostics.setUnmasked(true);
                    outcomes.getLast().accept("MATCHED  oid=" + ID);
                    assertTrue(Diagnostics.text().isEmpty());
                });
    }
}
