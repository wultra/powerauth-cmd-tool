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

package com.wultra.authenticator.ui;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;

import javax.imageio.ImageIO;

/**
 * Export the same bundled artwork for macOS, Linux and Windows packages.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public class ExportIcon {
    /** Renders the application icon in the format selected by the native packaging script. */
    public static void main(String[] args) throws IOException {
        if (args.length == 1 && !args[0].startsWith("--")) {
            writeIcns(Path.of(args[0]));
        } else if (args.length == 2 && args[0].equals("--png")) {
            Files.write(Path.of(args[1]), png(512));
        } else if (args.length == 2 && args[0].equals("--ico")) {
            writeIco(Path.of(args[1]));
        } else {
            throw new IllegalArgumentException("Usage: ExportIcon [--png | --ico] output-path");
        }
    }

    /** Produces a square PNG at the requested pixel size. */
    private static byte[] png(int size) throws IOException {
        var bytes = new ByteArrayOutputStream();
        if (!ImageIO.write(BrandIcons.appIcon(size), "png", bytes)) {
            throw new IOException("PNG writer unavailable");
        }
        return bytes.toByteArray();
    }

    /** Writes a Windows icon directory and the image data for each supported resolution. */
    private static void writeIco(Path path) throws IOException {
        int[] sizes = {16, 20, 24, 32, 40, 48, 64, 96, 128, 256};
        // ICO has one 6-byte header followed by a 16-byte directory entry per PNG.
        var directory = ByteBuffer.allocate(6 + 16 * sizes.length).order(ByteOrder.LITTLE_ENDIAN);
        directory.putShort((short) 0).putShort((short) 1).putShort((short) sizes.length);
        var images = new ByteArrayOutputStream();
        for (int size : sizes) {
            byte[] image = png(size);
            byte dimension = (byte) size; // A zero dimension in ICO represents 256 pixels.
            directory.put(dimension).put(dimension).put((byte) 0).put((byte) 0);
            directory.putShort((short) 1).putShort((short) 32);
            directory.putInt(image.length).putInt(directory.capacity() + images.size());
            images.writeBytes(image);
        }
        try (var file = Files.newOutputStream(path)) {
            file.write(directory.array());
            images.writeTo(file);
        }
    }

    /**
     * Builds an Apple icon container with the image representations used by Finder and the Dock.
     */
    private static void writeIcns(Path path) throws IOException {
        var chunks = new ByteArrayOutputStream();
        var icons = new DataOutputStream(chunks);
        int[] sizes = {16, 32, 64, 128, 256, 512, 1024};
        String[] tags = {"icp4", "icp5", "icp6", "ic07", "ic08", "ic09", "ic10"};
        for (int i = 0; i < sizes.length; ++i) {
            byte[] image = png(sizes[i]);
            icons.writeBytes(tags[i]);
            icons.writeInt(image.length + 8);
            icons.write(image);
        }
        try (var file = new DataOutputStream(Files.newOutputStream(path))) {
            file.writeBytes("icns");
            file.writeInt(chunks.size() + 8);
            chunks.writeTo(file);
        }
    }
}
