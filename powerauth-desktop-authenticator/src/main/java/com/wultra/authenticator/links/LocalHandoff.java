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
import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.file.StandardOpenOption.CREATE;
import static java.nio.file.StandardOpenOption.WRITE;

import com.wultra.authenticator.core.Distribution;
import com.wultra.authenticator.storage.PrivateDirectory;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.AsynchronousCloseException;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

/**
 * One local receiver per OS account and packaged URI handler. The file lock elects the receiver
 * even during simultaneous cold starts. Only the lock and socket names reach disk. Neither a TCP
 * listener nor a callback supplied by the browser is involved.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class LocalHandoff implements AutoCloseable {
    static final int LIMIT = 1024;
    private static final int TIMEOUT_MS = 2000;
    private static final ScheduledThreadPoolExecutor DEADLINES =
            new ScheduledThreadPoolExecutor(
                    1, Thread.ofPlatform().daemon().name("Link timeout").factory());

    static {
        DEADLINES.setRemoveOnCancelPolicy(true);
    }

    private final Path socket;
    private final FileChannel lock;
    private final ServerSocketChannel server;

    /** Retains the endpoint and exclusive file lock for the lifetime of the local receiver. */
    private LocalHandoff(Path socket, FileChannel lock, ServerSocketChannel server) {
        this.socket = socket;
        this.lock = lock;
        this.server = server;
    }

    /** Resolves a private, per-user socket directory for the installed distribution. */
    static Path directory(Distribution build) throws IOException {
        boolean windows = System.getProperty("os.name", "").startsWith("Windows");
        String path = System.getenv(windows ? "LOCALAPPDATA" : "XDG_RUNTIME_DIR");
        if (path == null || path.isBlank() || !Path.of(path).isAbsolute()) {
            if (windows) throw new IOException("Missing local application directory.");
            path = System.getProperty("user.home");
        }
        return PrivateDirectory.handoff(Path.of(path), key(build));
    }

    /**
     * Derives a short directory name from the package, storage namespace and link scheme so the
     * socket path can include the user directory within the operating system's length limit.
     */
    static String key(Distribution build) {
        String identity =
                String.join("/", build.packageId(), build.storageNamespace(), build.linkScheme());
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(identity.getBytes(US_ASCII));
            return HexFormat.of().formatHex(hash, 0, 12);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    /** Null means an existing process owns the endpoint. Never unlink another process's socket. */
    static LocalHandoff claim(Path directory) throws IOException {
        Path socket = directory.resolve("open");
        FileChannel lock =
                FileChannel.open(directory.resolve("lock"), CREATE, WRITE, NOFOLLOW_LINKS);
        try {
            if (lock.tryLock() == null) {
                lock.close();
                return null;
            }
            Files.deleteIfExists(socket); // recover after abnormal termination
            ServerSocketChannel listener = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
            try {
                listener.bind(UnixDomainSocketAddress.of(socket), 8);
                return new LocalHandoff(socket, lock, listener);
            } catch (IOException | RuntimeException e) {
                listener.close();
                throw e;
            }
        } catch (IOException | RuntimeException e) {
            lock.close();
            throw e;
        }
    }

    /** Accepts local requests on a daemon thread until the receiver is closed. */
    void listen(Predicate<byte[]> receive) {
        Thread.ofPlatform()
                .name("Desktop operation links")
                .daemon()
                .start(
                        () -> {
                            while (server.isOpen()) {
                                SocketChannel client;
                                try {
                                    client = server.accept();
                                } catch (IOException failed) {
                                    if (!server.isOpen()) return;
                                    // A transient accept error must not strand the receiver behind
                                    // a held lock.
                                    try {
                                        Thread.sleep(100);
                                    } catch (InterruptedException stopped) {
                                        Thread.currentThread().interrupt();
                                        close();
                                        return;
                                    }
                                    continue;
                                }
                                try (client) {
                                    var timeout = deadline(client);
                                    try {
                                        exchange(
                                                Channels.newInputStream(client),
                                                Channels.newOutputStream(client),
                                                receive);
                                    } finally {
                                        timeout.cancel(false);
                                    }
                                } catch (IOException | RuntimeException ignored) {
                                    // A broken or malformed delivery must not stop subsequent opens
                                    // or log its data.
                                }
                            }
                        });
    }

    /**
     * Reads one bounded frame and acknowledges delivery. An empty frame requests window activation
     * only.
     */
    static void exchange(InputStream incoming, OutputStream reply, Predicate<byte[]> receive)
            throws IOException {
        var input = new DataInputStream(incoming);
        int length = input.readUnsignedShort();
        if (length > LIMIT) throw new IOException("Handoff is too large.");
        byte[] bytes = new byte[length];
        try {
            input.readFully(bytes);
            // Zero length asks only to raise the existing window.
            reply.write(receive.test(bytes) ? 1 : 0);
            reply.flush();
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /** Sends a length-prefixed payload and waits for an explicit acknowledgement. */
    static boolean send(InputStream reply, OutputStream outgoing, byte[] bytes) throws IOException {
        if (bytes.length > LIMIT) return false;
        var output = new DataOutputStream(outgoing);
        output.writeShort(bytes.length);
        output.write(bytes);
        output.flush();
        return reply.read() == 1;
    }

    /**
     * Retries connection during startup without resending a request that may already have arrived.
     */
    static boolean forward(Path directory, byte[] bytes) throws IOException {
        if (bytes.length > LIMIT) return false;
        var address = UnixDomainSocketAddress.of(directory.resolve("open"));
        // The winner can still be binding its socket. Only retry connect, never a sent message.
        for (int attempt = 0; ; attempt++) {
            try (var client = SocketChannel.open(StandardProtocolFamily.UNIX)) {
                var timeout = deadline(client);
                try {
                    try {
                        client.connect(address);
                    } catch (IOException binding) {
                        if (attempt >= 12 || binding instanceof AsynchronousCloseException) {
                            throw binding;
                        }
                        try {
                            Thread.sleep(40);
                        } catch (InterruptedException stopped) {
                            Thread.currentThread().interrupt();
                            throw new IOException("Handoff interrupted.");
                        }
                        continue;
                    }
                    return send(
                            Channels.newInputStream(client),
                            Channels.newOutputStream(client),
                            bytes);
                } finally {
                    timeout.cancel(false);
                }
            }
        }
    }

    /** Schedules socket closure to bound the time a stalled peer can hold the connection. */
    private static ScheduledFuture<?> deadline(SocketChannel channel) {
        return DEADLINES.schedule(
                () -> {
                    try {
                        channel.close();
                    } catch (IOException ignored) {
                    }
                },
                TIMEOUT_MS,
                TimeUnit.MILLISECONDS);
    }

    /** Stops the receiver and removes the socket before releasing the ownership lock. */
    @Override
    public synchronized void close() {
        if (!lock.isOpen()) return;
        try {
            server.close();
        } catch (IOException ignored) {
        }
        try {
            Files.deleteIfExists(socket);
        } catch (IOException ignored) {
        }
        try {
            lock.close();
        } catch (IOException ignored) {
        }
    }
}
