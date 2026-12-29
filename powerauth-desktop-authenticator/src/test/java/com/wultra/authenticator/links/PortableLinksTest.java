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

import static java.nio.charset.StandardCharsets.US_ASCII;

import com.wultra.authenticator.Authenticator;
import com.wultra.authenticator.core.Distribution;
import com.wultra.authenticator.core.Features;
import com.wultra.authenticator.storage.PrivateDirectory;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.Channels;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import javax.swing.SwingUtilities;

/**
 * Exercises local handoff for cold and running instances on Windows and Linux.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class PortableLinksTest {
    private static final String SCHEME = Distribution.DEFAULT_SCHEME;
    private static final String URL = SCHEME + "://operation?oid=payment-1&potp=00012345";
    private static final String OPEN = "--browser-link-stdin";

    /**
     * Checks that browser delivery requires an enabled distribution and a dedicated launch mode.
     */
    @Test
    void launchRequiresAnEnabledBuildAndAnIsolatedInputMode() {
        for (String os : List.of("Windows 11", "Linux")) {
            assertTrue(PortableLinks.supported(Distribution.DEFAULT, os, true));
            assertFalse(PortableLinks.supported(Distribution.DEFAULT, os, false));
            assertFalse(PortableLinks.supported(other("", true), os, true));
            assertFalse(PortableLinks.supported(other("bank-key", false), os, true));
        }
        assertFalse(PortableLinks.supported(Distribution.DEFAULT, "Mac OS X", true));
        assertTrue(PortableLinks.fromBrowser(new String[] {OPEN}));
        for (String[] argv :
                List.of(
                        new String[] {URL},
                        new String[] {OPEN, URL},
                        new String[] {OPEN, "--debug"},
                        new String[] {"--config", "my.json", OPEN},
                        new String[] {"--unmasked", OPEN})) {
            assertFalse(PortableLinks.fromBrowser(argv));
            assertThrows(IllegalArgumentException.class, () -> Authenticator.Options.parse(argv));
        }
    }

    /** Builds a second distribution with an independently configured scheme and feature flag. */
    private static Distribution other(String scheme, boolean enabled) {
        return new Distribution(
                "Example Bank",
                "com.example.bank",
                "com.example.bank",
                scheme,
                List.of("links.bank.example"),
                null,
                "direct",
                "stable",
                null,
                false,
                new Features(true, true, true, true, enabled));
    }

    /** Accepts a single bounded URI for the launcher's literal custom scheme. */
    @Test
    void portableTransportOnlyAcceptsItsLiteralSchemeAndOneBoundedUri() {
        for (String bad :
                List.of(
                        "",
                        URL + "\n",
                        URL + "\0",
                        URL + "é",
                        " " + URL,
                        URL + "#fragment",
                        URL + "%",
                        URL + "a".repeat(1024),
                        "--config file.json",
                        URL.replace("operation", "user@operation"),
                        URL.replace("operation", "operation:10"),
                        "https://links.bank.example/operation?oid=test&potp=123456")) {
            assertNull(
                    PortableLinks.decode(
                            bad.getBytes(java.nio.charset.StandardCharsets.UTF_8), SCHEME));
        }
        assertNull(PortableLinks.decode(URL.getBytes(US_ASCII), "bank-key"));
        var uri = PortableLinks.decode(URL.getBytes(US_ASCII), SCHEME);
        assertEquals(URL, uri.toString());
        try (var proof = OperationLinks.parse(uri)) {
            assertEquals("00012345", proof.otp());
        }
        var invalid = PortableLinks.decode((URL + "&oid=extra").getBytes(US_ASCII), SCHEME);
        assertNull(OperationLinks.parse(invalid));
    }

    /** Checks endpoint permissions and isolation between package and scheme identities. */
    @Test
    void endpointIsPrivateAndIsolatedByPackageAndScheme(@TempDir Path temp) throws Exception {
        String key = LocalHandoff.key(Distribution.DEFAULT);
        assertNotEquals(key, LocalHandoff.key(other(SCHEME, true)));
        assertNotEquals(
                LocalHandoff.key(other("bank-key", true)),
                LocalHandoff.key(other("bank-app", true)));
        Path dir = PrivateDirectory.handoff(temp, key);
        assertEquals(dir, PrivateDirectory.handoff(temp, key));
        assertThrows(IOException.class, () -> PrivateDirectory.handoff(temp, "../other"));
        if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            assertEquals(
                    "rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(dir)));
            Files.delete(dir);
            Files.createSymbolicLink(dir, temp);
            assertThrows(IOException.class, () -> PrivateDirectory.handoff(temp, key));
        }
    }

    /** Invalid message framing must fail before the handler receives a payload. */
    @Test
    void malformedFramesAreRejectedBeforeDispatch() {
        for (byte[] bytes : List.of(new byte[0], new byte[] {0, 5, 65}, new byte[] {4, 1})) {
            assertThrows(
                    IOException.class,
                    () ->
                            LocalHandoff.exchange(
                                    new ByteArrayInputStream(bytes),
                                    new ByteArrayOutputStream(),
                                    ignored -> fail("Incomplete or oversized frame")));
        }
    }

    /** Disabling links through the selected profile closes the receiving endpoint. */
    @Test
    void desktopDeliveryRespectsProfileDisableAndClosesTheListener() throws Exception {
        var released = new AtomicInteger();
        var links =
                PortableLinks.start(
                        SCHEME,
                        PortableLinks.decode(URL.getBytes(US_ASCII), SCHEME),
                        released::incrementAndGet);
        SwingUtilities.invokeAndWait(
                () -> {
                    links.disable();
                    links.connect((proof, trace) -> fail("No delivery to disabled profile"));
                });
        assertFalse(PortableLinks.deliver(links, SCHEME, URL.getBytes(US_ASCII)));
        assertEquals(0, released.get());
        SwingUtilities.invokeAndWait(links::close);
        assertEquals(1, released.get());
    }

    /** Exercises the initial delivery, a wrong scheme and a later valid link through JVM pipes. */
    @Test
    @Timeout(25)
    void anonymousPipesExerciseColdAndWarmDeliveryInSeparateJvms() throws Exception {
        var java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        var child =
                new ProcessBuilder(
                                java,
                                "-Djava.awt.headless=true",
                                "-cp",
                                System.getProperty("java.class.path"),
                                PipeReceiver.class.getName())
                        .start();
        try {
            var in = child.getInputStream();
            var out = child.getOutputStream();
            assertTrue(LocalHandoff.send(in, out, URL.getBytes(US_ASCII)));
            assertFalse(
                    LocalHandoff.send(
                            in, out, URL.replace(SCHEME, "another-app").getBytes(US_ASCII)));
            assertTrue(
                    LocalHandoff.send(
                            in, out, URL.replace("payment-1", "login-2").getBytes(US_ASCII)));
            assertTrue(child.waitFor(10, TimeUnit.SECONDS));
            assertEquals(0, child.exitValue());
            assertEquals(-1, in.read());
            assertEquals(-1, child.getErrorStream().read());
        } finally {
            child.destroyForcibly();
        }
    }

    /**
     * Child process that simulates startup and later deliveries over anonymous pipes.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    public static final class PipeReceiver {
        /**
         * Consumes three framed requests and checks the order of the two accepted operation IDs.
         */
        public static void main(String[] args) throws Exception {
            var received = new LinkedBlockingQueue<String>();
            var handler = new java.util.concurrent.atomic.AtomicReference<OperationLinks>();
            LocalHandoff.exchange(
                    System.in,
                    System.out,
                    bytes -> {
                        handler.set(
                                PortableLinks.start(
                                        SCHEME, PortableLinks.decode(bytes, SCHEME), () -> {}));
                        return true;
                    });
            var links = handler.get();
            SwingUtilities.invokeAndWait(
                    () ->
                            links.connect(
                                    (proof, trace) -> {
                                        try (proof) {
                                            if (proof != null && proof.otp().equals("00012345"))
                                                received.add(proof.operationId());
                                        }
                                    }));
            for (int i = 0; i < 2; i++) {
                LocalHandoff.exchange(
                        System.in,
                        System.out,
                        bytes -> PortableLinks.deliver(links, SCHEME, bytes));
            }
            if (!"payment-1".equals(received.poll(3, TimeUnit.SECONDS))
                    || !"login-2".equals(received.poll(3, TimeUnit.SECONDS))) System.exit(2);
            SwingUtilities.invokeAndWait(links::close);
            System.exit(0);
        }
    }

    /** Malformed or stalled connections must leave the listener available to later senders. */
    @EnabledOnOs({OS.LINUX, OS.WINDOWS})
    @Test
    void invalidAndStalledSendersDoNotBreakFutureOpens(@TempDir Path dir) throws Exception {
        var count = new AtomicInteger();
        try (var server = LocalHandoff.claim(dir)) {
            assertNotNull(server);
            server.listen(bytes -> count.incrementAndGet() > 1);
            try (var stalled = SocketChannel.open(StandardProtocolFamily.UNIX)) {
                stalled.connect(UnixDomainSocketAddress.of(dir.resolve("open")));
                new DataOutputStream(Channels.newOutputStream(stalled)).writeShort(50);
                stalled.configureBlocking(false);
                var buffer = java.nio.ByteBuffer.allocate(1);
                long limit = System.nanoTime() + TimeUnit.SECONDS.toNanos(6);
                while (stalled.read(buffer) == 0) {
                    assertTrue(System.nanoTime() < limit, "Stalled sender was not disconnected");
                    Thread.sleep(25);
                }
            }
            assertFalse(LocalHandoff.forward(dir, new byte[LocalHandoff.LIMIT + 1]));
            assertFalse(LocalHandoff.forward(dir, new byte[0]));
            assertTrue(LocalHandoff.forward(dir, URL.getBytes(US_ASCII)));
            assertEquals(2, count.get());
        }
        assertFalse(Files.exists(dir.resolve("open")));
        try (var reopened = LocalHandoff.claim(dir)) {
            assertNotNull(reopened);
        }
    }

    /** Checks cross-process delivery and verifies that the endpoint leaves no codes on disk. */
    @EnabledOnOs({OS.LINUX, OS.WINDOWS})
    @Test
    @Timeout(25)
    void twoJvmsDeliverColdAndWarmLinksWithoutWritingCodes(@TempDir Path dir) throws Exception {
        var java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        var primary =
                new ProcessBuilder(
                                java,
                                "-Djava.awt.headless=true",
                                "-cp",
                                System.getProperty("java.class.path"),
                                Receiver.class.getName(),
                                dir.toString())
                        .redirectErrorStream(true)
                        .start();
        try {
            var in = primary.inputReader();
            var out = primary.getOutputStream();
            out.write(URL.getBytes(US_ASCII));
            out.close();
            // The child consumes the initial open only after attaching its profile.
            assertEquals("payment-1", in.readLine());
            assertFalse(
                    LocalHandoff.forward(
                            dir, URL.replace(SCHEME, "another-app").getBytes(US_ASCII)));
            var warm = URL.replace("payment-1", "login-2");
            assertNull(
                    PortableLinks.launch(
                            dir, SCHEME, new ByteArrayInputStream(warm.getBytes(US_ASCII))));
            assertEquals("login-2", in.readLine());
            assertTrue(primary.waitFor(10, TimeUnit.SECONDS));
            assertEquals(0, primary.exitValue());
            assertNull(in.readLine());
            assertFalse(Files.exists(dir.resolve("open")));
            assertEquals(0, Files.size(dir.resolve("lock")));
        } finally {
            primary.destroyForcibly();
        }
    }

    /**
     * Primary application process used by the local endpoint integration test.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    public static final class Receiver {
        /** Prints only accepted operation IDs and exits if the expected handoff does not arrive. */
        public static void main(String[] args) throws Exception {
            var received = new LinkedBlockingQueue<String>();
            var links = PortableLinks.launch(Path.of(args[0]), SCHEME, System.in);
            SwingUtilities.invokeAndWait(
                    () ->
                            links.connect(
                                    (proof, trace) -> {
                                        try (proof) {
                                            if (proof != null && proof.otp().equals("00012345"))
                                                received.add(proof.operationId());
                                        }
                                    }));
            for (int i = 0; i < 2; i++) {
                String id = received.poll(10, TimeUnit.SECONDS);
                if (id == null) System.exit(2);
                System.out.println(id);
            }
            System.exit(0);
        }
    }
}
