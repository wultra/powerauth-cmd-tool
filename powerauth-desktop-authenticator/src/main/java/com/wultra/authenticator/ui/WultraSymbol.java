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
import java.awt.Shape;
import java.awt.geom.AffineTransform;
import java.awt.geom.Path2D;
import java.awt.image.BufferedImage;

/**
 * Scalable rendering of the square symbol from https://www.wultra.com/brand-guidelines.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class WultraSymbol {
    private static final Shape MARK = outline();

    /** All built-in icons share one vector outline. */
    private WultraSymbol() {}

    /** Fills the symbol in the requested color on the 32-unit drawing grid. */
    static void paint(Graphics2D g, Color color) {
        g.setColor(color);
        g.fill(MARK);
    }

    /** Use the same high-contrast tile for desktop windows and the macOS bundle. */
    static BufferedImage appIcon(int width) {
        var image = new BufferedImage(width, width, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = image.createGraphics();
        try {
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int pad = width / 11, rounding = width * 38 / 100;
            g.setColor(new Color(0x021b28));
            g.fillRoundRect(pad, pad, width - 2 * pad, width - 2 * pad, rounding, rounding);
            double size = (width - 2 * pad) * 0.60, offset = (width - size) / 2;
            g.translate(offset, offset);
            g.scale(size / 32, size / 32);
            paint(g, Color.WHITE);
        } finally {
            g.dispose();
        }
        return image;
    }

    /**
     * Scales the traced brand outline to the icon grid while preserving the original proportions.
     */
    private static Shape outline() {
        // Trace of the official 600 px wultra-white-square.png, retaining its asymmetric details.
        var p = new Path2D.Double();
        p.moveTo(143.5, 135);
        p.curveTo(130.5, 173.8, 123, 195.3, 123, 235.5);
        p.curveTo(123, 337.7, 190.2, 434.5, 301, 462);
        p.curveTo(411.5, 434.5, 480, 337.9, 480, 235.5);
        p.curveTo(480, 197.7, 472.3, 173.3, 459.2, 135);
        p.lineTo(339, 174.4);
        p.lineTo(430.75, 174.4);
        p.curveTo(438, 196.4, 440.6, 218.7, 440.6, 235.5);
        p.curveTo(440.6, 312.7, 394.2, 382.2, 324, 412.8);
        p.lineTo(324, 277);
        p.lineTo(300, 228);
        p.lineTo(273, 277);
        p.lineTo(273, 410);
        p.curveTo(212.2, 381.2, 162.6, 316.9, 162.6, 235.5);
        p.curveTo(162.6, 216.7, 165, 196.7, 172.3, 174.65);
        p.lineTo(258.5, 174.65);
        p.closePath();

        // Fit the unpadded symbol into the 32-unit icon canvas, keeping its aspect ratio.
        var fit = AffineTransform.getScaleInstance(32.0 / 357, 32.0 / 357);
        fit.translate(-123, -120);
        return fit.createTransformedShape(p);
    }
}
