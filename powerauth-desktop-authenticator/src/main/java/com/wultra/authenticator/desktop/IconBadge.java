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

package com.wultra.authenticator.desktop;

import static java.awt.Taskbar.Feature.ICON_BADGE_IMAGE_WINDOW;
import static java.awt.Taskbar.Feature.ICON_BADGE_NUMBER;

import com.wultra.authenticator.branding.Branding;
import com.wultra.authenticator.branding.Palette;

import java.awt.Color;
import java.awt.Font;
import java.awt.Frame;
import java.awt.Image;
import java.awt.RenderingHints;
import java.awt.Taskbar;
import java.awt.image.BufferedImage;

/**
 * A zero count removes the badge. All window and taskbar calls run on the Swing event thread.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
interface IconBadge {
    /** Displays the pending count or removes the badge when the count reaches zero. */
    void setCount(int count);

    /** Releases platform resources owned by this badge, if any. */
    default void close() {}

    /**
     * Selects the native taskbar badge when supported and otherwise uses the window title and icon.
     */
    static IconBadge forWindow(Frame frame, Branding brand, String packageId) {
        if (System.getProperty("os.name", "").startsWith("Linux")) {
            return new WindowBadge(frame, new LinuxLauncher(packageId), brand);
        }
        try {
            if (Taskbar.isTaskbarSupported()) {
                Taskbar taskbar = Taskbar.getTaskbar();
                if (taskbar.isSupported(ICON_BADGE_NUMBER)) {
                    return count ->
                            taskbar.setIconBadge(count > 0 ? Integer.toString(count) : null);
                }
                if (taskbar.isSupported(ICON_BADGE_IMAGE_WINDOW)) {
                    return count ->
                            taskbar.setWindowIconBadge(
                                    frame, count > 0 ? overlay(count, brand) : null);
                }
            }
        } catch (RuntimeException | LinkageError unavailable) {
            // A desktop policy may disable taskbar integrations.
        }
        return new WindowBadge(frame, null, brand);
    }

    /** The Windows taskbar scales this square to a small overlay, so keep the label short. */
    static BufferedImage overlay(int count, Branding brand) {
        int size = 64;
        var image = new BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB);
        var g = image.createGraphics();
        try {
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setRenderingHint(
                    RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            // The desktop icon has one stable palette, independent of the window's current theme.
            Color text = new Color(Palette.ACTION_TEXT.rgb(brand.light(), false));
            g.setColor(text);
            g.fillOval(0, 0, size, size);
            g.setColor(new Color(Palette.PRIMARY_FILL.rgb(brand.light(), false)));
            g.fillOval(2, 2, size - 4, size - 4);
            String label = count > 99 ? "99+" : Integer.toString(count);
            var font = new Font(Font.SANS_SERIF, Font.BOLD, 48);
            var glyphs = font.createGlyphVector(g.getFontRenderContext(), label);
            var bounds = glyphs.getVisualBounds();
            // Fit every digit inside the circle, including the corners of a double "1".
            double scale = Math.min(1, 53 / Math.hypot(bounds.getWidth(), bounds.getHeight()));
            g.translate(size / 2, size / 2);
            g.scale(scale, scale);
            g.translate(-bounds.getCenterX(), -bounds.getCenterY());
            g.setColor(text);
            g.fill(glyphs.getOutline());
        } finally {
            g.dispose();
        }
        return image;
    }

    /**
     * Some Linux desktops use only a fixed launcher image, others use the live window icon.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    final class WindowBadge implements IconBadge {
        private final Branding brand;
        private final Frame frame;
        private final Image icon;
        private final String title;
        private final LinuxLauncher launcher;

        /** Keeps the original title and icon for restoration when the inbox empties. */
        WindowBadge(Frame frame, LinuxLauncher launcher, Branding brand) {
            this.brand = brand;
            this.frame = frame;
            this.title = frame.getTitle();
            this.icon = frame.getIconImage();
            this.launcher = launcher;
        }

        /** Publishes the count to a compatible launcher and updates the window itself. */
        @Override
        public void setCount(int count) {
            if (launcher != null) launcher.setCount(count);
            frame.setTitle(count > 0 ? title + " (" + count + ")" : title);
            frame.setIconImage(count > 0 ? badged(icon, count, brand) : icon);
        }

        /** Composites a small count marker over the lower-right corner of a copy of the icon. */
        static BufferedImage badged(Image icon, int count, Branding brand) {
            var image = new BufferedImage(128, 128, BufferedImage.TYPE_INT_ARGB);
            var g = image.createGraphics();
            try {
                g.drawImage(icon, 0, 0, 128, 128, null);
                g.drawImage(overlay(count, brand), 64, 0, null);
            } finally {
                g.dispose();
            }
            return image;
        }

        /** Releases the optional Linux session bus connection. */
        @Override
        public void close() {
            if (launcher != null) launcher.close();
        }
    }
}
