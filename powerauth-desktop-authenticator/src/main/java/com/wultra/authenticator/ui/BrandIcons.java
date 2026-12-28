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

import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;

import javax.imageio.ImageIO;
import javax.imageio.stream.MemoryCacheImageInputStream;

/**
 * Only the build can supply artwork. Profiles cannot point the image loader at files or URLs.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class BrandIcons {
    private static final int MAX_BYTES = 4 * 1024 * 1024;
    private static final int MAX_SIDE = 2048;
    private static Artwork bundled;

    /** The artwork cache belongs to the application and outlives individual windows. */
    private BrandIcons() {}

    /** Decode once, including when validating a customer build before it is packaged. */
    private static synchronized Artwork artwork() {
        if (bundled == null) {
            bundled =
                    new Artwork(
                            load("app-icon.png"), load("logo-light.png"), load("logo-dark.png"));
        }
        return bundled;
    }

    /**
     * Checks all bundled artwork before the first window opens.
     *
     * @throws IllegalArgumentException if a supplied image cannot be used
     */
    public static void validate() {
        artwork();
    }

    /** Renders a square desktop icon with the requested edge length in pixels. */
    public static BufferedImage appIcon(int size) {
        return artwork().icon(size);
    }

    /** Paints the header logo in a 32-unit square, tinting the built-in symbol when needed. */
    static void paint(Graphics2D g, Color color, boolean dark) {
        BufferedImage logo = artwork().logo(dark);
        if (logo == null) WultraSymbol.paint(g, color);
        else fit(g, logo, 0, 32);
    }

    /** Returns the named classpath image, or {@code null} if the build omitted it. */
    private static BufferedImage load(String name) {
        try (InputStream input = BrandIcons.class.getResourceAsStream("/branding/" + name)) {
            return input == null ? null : decode(input);
        } catch (IOException | RuntimeException invalid) {
            throw new IllegalArgumentException(
                    "Invalid branding image "
                            + name
                            + ". Expected a PNG up to 2048 × 2048 and 4 MiB.",
                    invalid);
        }
    }

    /**
     * Checks the byte limit and dimensions before decoding a PNG in memory. The caller owns the
     * stream.
     */
    static BufferedImage decode(InputStream input) throws IOException {
        byte[] bytes = input.readNBytes(MAX_BYTES + 1);
        if (bytes.length > MAX_BYTES) throw new IOException("Image exceeds the file size limit");
        // Use the PNG reader alone and check dimensions before allocating the raster.
        var reader = ImageIO.getImageReadersByFormatName("png").next();
        try (var stream = new MemoryCacheImageInputStream(new ByteArrayInputStream(bytes))) {
            reader.setInput(stream, true, true);
            int width = reader.getWidth(0), height = reader.getHeight(0);
            if (width < 1 || height < 1 || width > MAX_SIDE || height > MAX_SIDE) {
                throw new IOException("Invalid image dimensions");
            }
            return reader.read(0);
        } finally {
            reader.dispose();
        }
    }

    /**
     * Bundles the optional desktop icon and the header logos for the two themes.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    record Artwork(BufferedImage app, BufferedImage light, BufferedImage dark) {
        /** Requires a square desktop icon while allowing rectangular header logos. */
        Artwork {
            if (app != null && app.getWidth() != app.getHeight()) {
                throw new IllegalArgumentException("app-icon.png must be square.");
            }
        }

        /** Prefers the current theme's logo, then the other logo, then the desktop icon. */
        BufferedImage logo(boolean darkMode) {
            if (darkMode && dark != null) return dark;
            if (light != null) return light;
            return dark != null ? dark : app;
        }

        /** Renders a theme-independent icon, framing the logo if no dedicated icon was supplied. */
        BufferedImage icon(int size) {
            if (app == null && light == null && dark == null) return WultraSymbol.appIcon(size);
            var image = new BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB);
            var g = image.createGraphics();
            try {
                if (app != null) {
                    fit(g, app, 0, size);
                } else {
                    // A header-only brand still gets its own stable desktop icon in both themes.
                    g.setRenderingHint(
                            RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    g.setColor(light != null ? Color.WHITE : new Color(0x021b28));
                    int pad = size / 11, side = size - 2 * pad, round = size * 38 / 100;
                    g.fillRoundRect(pad, pad, side, side, round, round);
                    int inset = size / 4;
                    fit(g, logo(false), inset, size - 2 * inset);
                }
            } finally {
                g.dispose();
            }
            return image;
        }
    }

    /** Centers an image in the inset square while preserving its aspect ratio. */
    private static void fit(Graphics2D g, BufferedImage image, int inset, int size) {
        double scale = (double) size / Math.max(image.getWidth(), image.getHeight());
        int width = Math.max(1, (int) Math.round(image.getWidth() * scale));
        int height = Math.max(1, (int) Math.round(image.getHeight() * scale));
        g.setRenderingHint(
                RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BICUBIC);
        g.drawImage(
                image,
                inset + (size - width) / 2,
                inset + (size - height) / 2,
                width,
                height,
                null);
    }
}
