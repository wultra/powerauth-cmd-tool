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

import static com.sun.jna.platform.win32.WinCrypt.CRYPTPROTECT_UI_FORBIDDEN;
import static com.sun.jna.platform.win32.WinNT.*;

import com.sun.jna.platform.win32.AccCtrl;
import com.sun.jna.platform.win32.Advapi32;
import com.sun.jna.platform.win32.Advapi32Util;
import com.sun.jna.platform.win32.Crypt32Util;
import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.Win32Exception;
import com.sun.jna.platform.win32.WinNT;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Optional;

/**
 * Only the current Windows user can unwrap the activation key.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class WindowsDpapi implements Vault.Keys {
    private final Path file;
    private final byte[] entropy;
    private final String description;

    /**
     * Selects the profile's encrypted key file and uses the vault binding as additional DPAPI
     * entropy.
     */
    WindowsDpapi(Path directory, VaultIdentity identity, String displayName) {
        description = displayName;
        file = directory.resolve("key.dpapi");
        entropy = identity.binding();
    }

    /**
     * Unprotects an existing key for the current Windows user without displaying a system prompt.
     */
    @Override
    public Optional<byte[]> load() throws IOException {
        var wrapped = Vault.readFile(file);
        if (wrapped.isEmpty()) return Optional.empty();
        try {
            return Optional.of(
                    Crypt32Util.cryptUnprotectData(
                            wrapped.get(), entropy, CRYPTPROTECT_UI_FORBIDDEN, null));
        } catch (Win32Exception | LinkageError error) {
            throw new IOException("Windows could not unlock the activation.", error);
        }
    }

    /** Protects the key with user-scoped DPAPI and atomically replaces the encrypted file. */
    @Override
    public void add(byte[] key) throws IOException {
        try {
            byte[] wrapped =
                    Crypt32Util.cryptProtectData(
                            key, entropy, CRYPTPROTECT_UI_FORBIDDEN, description, null);
            Vault.replaceFile(file, wrapped);
        } catch (Win32Exception | LinkageError error) {
            throw new IOException("Windows could not protect the activation.", error);
        }
    }

    /** Deletes the profile's DPAPI file if present. */
    @Override
    public void remove() throws IOException {
        Files.deleteIfExists(file);
    }

    /** Block inherited access from parent folders before creating any files. */
    static void restrictDirectory(Path directory) throws IOException {
        var kernel = Kernel32.INSTANCE;
        var security = Advapi32.INSTANCE;
        WinNT.HANDLEByReference token = new WinNT.HANDLEByReference();
        if (!security.OpenProcessToken(kernel.GetCurrentProcess(), TOKEN_QUERY, token)) {
            throw new IOException("Windows could not determine the current account.");
        }
        try {
            byte[] user = Advapi32Util.getTokenAccount(token.getValue()).sid;
            byte[] owner =
                    Advapi32Util.getFileSecurityDescriptor(directory.toFile(), false)
                            .getOwner()
                            .getBytes();
            if (!Arrays.equals(user, owner))
                throw new IOException("Activation directory belongs to another user.");
            int size = 1024;
            WinNT.ACL acl = new WinNT.ACL(size);
            if (!security.InitializeAcl(acl, size, ACL_REVISION)
                    || !security.AddAccessAllowedAceEx(
                            acl,
                            ACL_REVISION,
                            OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
                            FILE_ALL_ACCESS,
                            new WinNT.PSID(user))) {
                throw new IOException("Windows could not create a private access list.");
            }
            int status =
                    security.SetNamedSecurityInfo(
                            directory.toString(),
                            AccCtrl.SE_OBJECT_TYPE.SE_FILE_OBJECT,
                            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                            null,
                            null,
                            acl.getPointer(),
                            null);
            if (status != 0)
                throw new IOException("Windows could not make the activation directory private.");
        } finally {
            kernel.CloseHandle(token.getValue());
        }
    }
}
