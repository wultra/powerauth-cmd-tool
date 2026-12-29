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

package com.wultra.authenticator.storage;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING;
import static java.nio.file.StandardOpenOption.*;

import com.sun.jna.Platform;
import com.wultra.authenticator.core.Distribution;
import com.wultra.authenticator.core.Failure;
import com.wultra.authenticator.core.KeyProtection;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;

/**
 * One authenticated, atomically replaced activation record per profile.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class Vault implements AutoCloseable {
    /**
     * OS credential store scoped to a single deployment and distribution.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    public interface Keys {
        /** Returns an independent copy. The caller wipes it after use. */
        Optional<byte[]> load() throws IOException;

        /** Stores the supplied key. The caller retains the buffer and will erase it after use. */
        void add(byte[] key) throws IOException;

        /** Deletes the profile's OS credential if present. */
        void remove() throws IOException;
    }

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int IV_SIZE = 12;
    private static final int TAG_SIZE = 16;
    private static final int MAX_BYTES = 4 * 1024 * 1024;
    // Closing a second descriptor for an already locked file can release a POSIX process lock.
    private static final Set<Path> OPEN = ConcurrentHashMap.newKeySet();

    private final Path directory;
    private final Path record;
    private final byte[] binding;
    private final Keys keys;
    private final FileChannel lock;
    private final HardwareWrapping hardware;
    private RecordKey key;

    /** Selects the distribution's per-user data directory for the current operating system. */
    private static Path userDirectory(VaultIdentity identity) throws IOException {
        if (Platform.isMac()) {
            return Path.of(
                    System.getProperty("user.home"),
                    "Library",
                    "Application Support",
                    identity.directoryName());
        }
        if (Platform.isLinux()) {
            return linuxDirectory(
                    System.getenv("XDG_DATA_HOME"), System.getProperty("user.home"), identity);
        }
        if (Platform.isWindows()) {
            String base = System.getenv("LOCALAPPDATA");
            if (base != null && Path.of(base).isAbsolute())
                return Path.of(base, identity.directoryName());
        }
        throw new Failure("error.storage.platform");
    }

    /**
     * Uses an absolute XDG data home or falls back to the user's {@code .local/share} directory.
     */
    static Path linuxDirectory(String dataHome, String home, VaultIdentity identity) {
        Path base =
                dataHome != null && Path.of(dataHome).isAbsolute()
                        ? Path.of(dataHome)
                        : Path.of(home, ".local", "share");
        return base.resolve(identity.linuxDirectoryName());
    }

    /** Only the build namespace and deployment fingerprint identify the vault. */
    public static Vault open(String profileId, String displayName, String namespace)
            throws IOException {
        var identity = new VaultIdentity(namespace, profileId);
        return open(userDirectory(identity), identity, null, null, displayName);
    }

    /** Opens a default-distribution vault in a supplied directory with a test credential store. */
    public static Vault open(Path userDirectory, String profileId, Keys testKeys)
            throws IOException {
        return open(userDirectory, profileId, testKeys, null);
    }

    /**
     * Allows storage tests to provide both the OS credential store and a hardware wrapping
     * provider.
     */
    static Vault open(
            Path userDirectory, String profileId, Keys testKeys, HardwareWrapping hardware)
            throws IOException {
        VaultIdentity identity;
        try {
            identity = new VaultIdentity(Distribution.DEFAULT_PACKAGE_ID, profileId);
        } catch (IllegalArgumentException invalid) {
            throw new IOException(invalid);
        }
        return open(userDirectory, identity, testKeys, hardware, "Wultra Authenticator");
    }

    /**
     * Opens a private profile directory under an exclusive lock, selecting native providers unless
     * test keys are supplied.
     */
    static Vault open(
            Path userDirectory,
            VaultIdentity identity,
            Keys testKeys,
            HardwareWrapping hardware,
            String displayName)
            throws IOException {
        if (testKeys == null && !Platform.isMac() && !Platform.isWindows() && !Platform.isLinux()) {
            throw new IOException("Secure storage requires macOS, Windows or Linux.");
        }
        Path path = userDirectory.resolve(identity.profileId());
        Files.createDirectories(path, permissions("rwx------"));
        if (!Files.isDirectory(path, NOFOLLOW_LINKS)) {
            throw new IOException("The activation directory must be a private directory.");
        }
        Path directory = path.toRealPath();
        if (!OPEN.add(directory)) throw busy();
        FileChannel channel = null;
        try {
            PrivateDirectory.restrict(directory);
            channel =
                    FileChannel.open(
                            directory.resolve("activation.lock"),
                            Set.of(CREATE, WRITE, NOFOLLOW_LINKS),
                            permissions("rw-------"));
            if (channel.tryLock() == null) throw busy();
            if (testKeys != null)
                return new Vault(directory, identity, testKeys, hardware, channel);
            if (Platform.isMac()) {
                return new Vault(
                        directory,
                        identity,
                        new MacKeychain(identity, displayName),
                        new MacSecureEnclave(identity),
                        channel);
            }
            if (Platform.isWindows()) {
                return new Vault(
                        directory,
                        identity,
                        new WindowsDpapi(directory, identity, displayName),
                        new WindowsTpm(identity),
                        channel);
            }
            return new Vault(
                    directory,
                    identity,
                    new LinuxSecretService(identity, displayName),
                    new LinuxTpm(identity),
                    channel);
        } catch (IOException | RuntimeException | LinkageError error) {
            try {
                if (channel != null) channel.close();
            } catch (IOException closeError) {
                error.addSuppressed(closeError);
            } finally {
                OPEN.remove(directory);
            }
            if (error instanceof OverlappingFileLockException) throw busy();
            if (error instanceof IOException io) throw io;
            throw new IOException("Secure device storage is unavailable.", error);
        }
    }

    /** Reports another owner of this profile's lock without disclosing the path. */
    private static IOException busy() {
        return new IOException(
                "This activation is already open. Close the other window and try again.");
    }

    /**
     * Associates the locked directory with its record binding and key providers for this session.
     */
    private Vault(
            Path directory,
            VaultIdentity identity,
            Keys keys,
            HardwareWrapping hardware,
            FileChannel lock) {
        this.directory = directory;
        this.record = directory.resolve("activation.bin");
        this.binding = identity.binding();
        this.keys = keys;
        this.hardware = hardware;
        this.lock = lock;
    }

    /**
     * Reports the current provider, or {@link KeyProtection#NONE} until a key has been opened or
     * prepared.
     */
    public synchronized KeyProtection protection() {
        return key == null ? KeyProtection.NONE : key.protection();
    }

    /**
     * Authenticates the record before caching its key. An absent record returns empty. The caller
     * must wipe the plaintext.
     */
    public synchronized Optional<byte[]> read() throws IOException {
        ensureOpen();
        Optional<byte[]> file = readFile(record);
        if (file.isEmpty()) return Optional.empty();
        byte[] bytes = file.get();
        byte[] header = RecordKey.header(bytes, IV_SIZE + TAG_SIZE);
        if (key != null && !Arrays.equals(key.header, header)) {
            throw new IOException("Activation key changed while open.");
        }
        RecordKey candidate = key != null ? key : RecordKey.open(header, keys, hardware);
        try {
            var parameters = new GCMParameterSpec(TAG_SIZE * 8, bytes, header.length, IV_SIZE);
            Cipher cipher = candidate.cipher(Cipher.DECRYPT_MODE, parameters, binding);
            int offset = header.length + IV_SIZE;
            byte[] state = cipher.doFinal(bytes, offset, bytes.length - offset);
            key = candidate; // Only cache an authenticated record's key.
            return Optional.of(state);
        } catch (GeneralSecurityException error) {
            throw new IOException(
                    "Cannot authenticate the saved activation. Its data has been preserved.",
                    error);
        } finally {
            if (candidate != key) candidate.close();
        }
    }

    /** Verify local storage before consuming a single-use activation code. */
    public synchronized void prepare() throws IOException {
        ensureOpen();
        if (key != null) return;
        if (Files.notExists(record, NOFOLLOW_LINKS)) {
            try {
                key = RecordKey.provision(keys, hardware);
            } catch (IOException unavailable) {
                if (keys instanceof LinuxSecretService && !Thread.currentThread().isInterrupted()) {
                    throw new Failure("error.storage.keyring");
                }
                throw unavailable;
            }
        } else {
            // Never replace an inaccessible key by provisioning another provider.
            byte[] state = read().orElseThrow(() -> new IOException("Missing activation file."));
            Arrays.fill(state, (byte) 0);
        }
    }

    /**
     * Encrypts the supplied state with a fresh nonce and atomically replaces the record. The caller
     * owns the plaintext.
     */
    public synchronized void write(byte[] state) throws IOException {
        prepare();
        if (state.length > MAX_BYTES - key.header.length - IV_SIZE - TAG_SIZE) {
            throw new IOException("Activation data is too large.");
        }
        byte[] iv = new byte[IV_SIZE];
        RANDOM.nextBytes(iv);
        try {
            Cipher cipher =
                    key.cipher(
                            Cipher.ENCRYPT_MODE, new GCMParameterSpec(TAG_SIZE * 8, iv), binding);
            byte[] encrypted = cipher.doFinal(state);
            byte[] bytes =
                    ByteBuffer.allocate(key.header.length + iv.length + encrypted.length)
                            .put(key.header)
                            .put(iv)
                            .put(encrypted)
                            .array();
            replaceFile(record, bytes);
        } catch (GeneralSecurityException error) {
            throw new IOException("Failed to protect activation data.", error);
        }
    }

    /**
     * Deletes the local record, wipes the cached key and asks the selected provider to remove its
     * credential.
     */
    public synchronized void clear() throws IOException {
        ensureOpen();
        if (key == null && Files.exists(record, NOFOLLOW_LINKS)) prepare();
        KeyProtection previous = protection();
        Files.deleteIfExists(record);
        forgetKey();
        // TODO(review): Define recovery if the OS refuses key removal after the record is deleted.
        if (previous == KeyProtection.HARDWARE) hardware.destroy();
        if (previous == KeyProtection.OPERATING_SYSTEM) keys.remove();
    }

    /** Rejects operations once the vault's lock channel has closed. */
    private void ensureOpen() throws IOException {
        if (!lock.isOpen()) throw new IOException("Secure storage is closed.");
    }

    /** Erases the cached key without deleting the persistent credential. */
    private void forgetKey() {
        if (key != null) key.close();
        key = null;
    }

    /** Wipes the session key and releases both locks, leaving the shared lock file in place. */
    @Override
    public synchronized void close() throws IOException {
        if (!lock.isOpen()) return;
        forgetKey();
        try {
            lock.close(); // Also releases the OS lock. Never unlink the shared lock file.
        } finally {
            OPEN.remove(directory);
        }
    }

    /**
     * Supplies POSIX creation permissions or lets Windows inherit the private directory's access
     * rules.
     */
    private static FileAttribute<?>[] permissions(String mode) {
        if (Platform.isWindows())
            return new FileAttribute<?>[0]; // Inherit the private directory's ACL.
        return new FileAttribute<?>[] {
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(mode))
        };
    }

    /**
     * Reads at most 4 MiB without following a final symbolic link. Only a missing file yields an
     * empty result.
     */
    static Optional<byte[]> readFile(Path file) throws IOException {
        try (var in = Files.newInputStream(file, READ, NOFOLLOW_LINKS)) {
            byte[] data = in.readNBytes(MAX_BYTES + 1);
            if (data.length > MAX_BYTES) throw new IOException("Invalid activation file size.");
            return Optional.of(data);
        } catch (NoSuchFileException absent) {
            return Optional.empty();
        }
    }

    /**
     * Flushes a private temporary file in the same directory before atomically replacing the
     * destination.
     */
    static void replaceFile(Path file, byte[] data) throws IOException {
        Path tmp =
                Files.createTempFile(file.getParent(), ".save-", ".tmp", permissions("rw-------"));
        try {
            try (FileChannel out = FileChannel.open(tmp, WRITE, NOFOLLOW_LINKS)) {
                ByteBuffer buffer = ByteBuffer.wrap(data);
                while (buffer.hasRemaining()) out.write(buffer);
                out.force(true);
            }
            Files.move(tmp, file, ATOMIC_MOVE, REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }
}
