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

import com.sun.jna.Platform;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * Current-user access for the activation vault and the separate desktop handoff directory.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class PrivateDirectory {
    /** Prevents construction of this collection of directory access checks. */
    private PrivateDirectory() {}

    /** Restricts a directory to its owner using Windows access control or POSIX permissions. */
    static void restrict(Path directory) throws IOException {
        if (Platform.isWindows()) {
            WindowsDpapi.restrictDirectory(directory);
        } else {
            var currentUser =
                    directory
                            .getFileSystem()
                            .getUserPrincipalLookupService()
                            .lookupPrincipalByName(System.getProperty("user.name"));
            if (!Files.getOwner(directory, NOFOLLOW_LINKS).equals(currentUser)) {
                throw new IOException("Directory belongs to another user.");
            }
            Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"));
        }
    }

    /** Use a short socket path. Do not follow a link at the endpoint or change the parent ACL. */
    public static Path handoff(Path parent, String key) throws IOException {
        if (!parent.isAbsolute() || !key.matches("[a-f0-9]{24}"))
            throw new IOException("Invalid handoff path.");
        Path dir = parent.resolve("pa-" + key);
        if (Platform.isWindows()) {
            Files.createDirectories(dir);
        } else {
            var mode = PosixFilePermissions.fromString("rwx------");
            Files.createDirectories(dir, PosixFilePermissions.asFileAttribute(mode));
        }
        if (!Files.isDirectory(dir, NOFOLLOW_LINKS))
            throw new IOException("Invalid handoff directory.");
        restrict(dir);
        return dir;
    }
}
