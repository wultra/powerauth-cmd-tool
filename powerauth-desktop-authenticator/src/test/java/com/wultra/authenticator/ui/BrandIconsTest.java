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

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

import java.awt.Color;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;

import javax.imageio.ImageIO;

/**
 * Tests how bundled artwork is validated and scaled for the header and desktop.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class BrandIconsTest {
    /** Creates a solid image with known dimensions for pixel and aspect ratio checks. */
    private static BufferedImage solid(Color color, int width, int height) {
        var image = new BufferedImage(width, height, BufferedImage.TYPE_INT_ARGB);
        var g = image.createGraphics();
        try {
            g.setColor(color);
            g.fillRect(0, 0, width, height);
        } finally {
            g.dispose();
        }
        return image;
    }

    /** Encodes a test image as an in-memory PNG for the production decoder. */
    private static ByteArrayInputStream png(BufferedImage image) throws IOException {
        var buffer = new ByteArrayOutputStream();
        assertTrue(ImageIO.write(image, "png", buffer));
        return new ByteArrayInputStream(buffer.toByteArray());
    }

    /** Compares the fallback tile pixel by pixel with the built-in Wultra symbol. */
    @Test
    void noArtworkPreservesTheOriginalVectorTile() {
        var standard = new BrandIcons.Artwork(null, null, null);
        assertNull(standard.logo(false));
        assertNull(standard.logo(true));
        assertArrayEquals(
                WultraSymbol.appIcon(32).getRGB(0, 0, 32, 32, null, 0, 32),
                standard.icon(32).getRGB(0, 0, 32, 32, null, 0, 32));
    }

    /** Checks that a square desktop icon takes priority over both theme logos. */
    @Test
    void separateLogosNeverChangeTheDesktopIcon() throws IOException {
        var app = BrandIcons.decode(png(solid(Color.BLUE, 64, 64)));
        var light = solid(Color.RED, 64, 32);
        var dark = solid(Color.YELLOW, 32, 64);
        var brand = new BrandIcons.Artwork(app, light, dark);
        assertSame(light, brand.logo(false));
        assertSame(dark, brand.logo(true));
        assertEquals(Color.BLUE.getRGB(), brand.icon(16).getRGB(8, 8));
        assertEquals(Color.BLUE.getRGB(), brand.icon(128).getRGB(0, 0));
        assertThrows(
                IllegalArgumentException.class, () -> new BrandIcons.Artwork(light, null, null));

        var onlyApp = new BrandIcons.Artwork(app, null, null);
        assertSame(app, onlyApp.logo(true));
        assertSame(app, onlyApp.logo(false));
    }

    /** Checks that either logo alone fits both themes and keeps its proportions on the tile. */
    @Test
    void oneLogoServesBothModesAndFitsTheDesktopTileWithoutStretching() {
        var logo = solid(Color.RED, 64, 32);
        var light = new BrandIcons.Artwork(null, logo, null);
        var dark = new BrandIcons.Artwork(null, null, logo);
        assertSame(logo, light.logo(true));
        assertSame(logo, dark.logo(false));
        var icon = light.icon(128);
        assertEquals(0, icon.getRGB(0, 0));
        assertEquals(Color.WHITE.getRGB(), icon.getRGB(64, 36));
        assertEquals(Color.RED.getRGB(), icon.getRGB(36, 64));
        assertEquals(Color.RED.getRGB(), dark.icon(32).getRGB(16, 16));
    }

    /**
     * Checks that malformed data and PNGs exceeding the width or encoded byte limit are rejected.
     */
    @Test
    void rejectsInvalidInputAndBoundsBothCompressedAndDecodedSize() throws IOException {
        assertThrows(
                IOException.class, () -> BrandIcons.decode(new ByteArrayInputStream(new byte[64])));
        var tooWide = png(solid(Color.BLUE, 2049, 1));
        assertThrows(IOException.class, () -> BrandIcons.decode(tooWide));
        var bytes = png(solid(Color.BLUE, 1, 2048)).readAllBytes();
        byte[] oversized = java.util.Arrays.copyOf(bytes, 4 * 1024 * 1024 + 1);
        assertThrows(
                IOException.class, () -> BrandIcons.decode(new ByteArrayInputStream(oversized)));
    }
}
