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

import static com.wultra.authenticator.ui.DesktopStyle.*;
import static com.wultra.authenticator.ui.Tone.*;

import java.awt.*;
import java.awt.event.HierarchyEvent;

import javax.swing.*;

/**
 * A lightweight indeterminate progress indicator. Animate only while showing.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class Spinner extends JComponent {
    private final Timer timer = new Timer(32, e -> repaint());

    /**
     * Creates a square indicator of the requested size and starts repainting only when it becomes
     * visible.
     */
    Spinner(int size) {
        setPreferredSize(new Dimension(size, size));
        setOpaque(false);
        addHierarchyListener(
                e -> {
                    if ((e.getChangeFlags() & HierarchyEvent.SHOWING_CHANGED) == 0) return;
                    if (isShowing()) timer.start();
                    else timer.stop();
                });
    }

    /** Uses elapsed time for the rotation angle so missed frames do not slow the spinner. */
    @Override
    protected void paintComponent(Graphics g) {
        var gg = smooth(g);
        try {
            int side = Math.min(getWidth(), getHeight());
            float width = Math.max(2f, side / 10f);
            int pad = (int) Math.ceil(width);
            int d = side - pad * 2;
            if (d <= 0) return;
            gg.translate((getWidth() - d) / 2, (getHeight() - d) / 2);
            gg.setStroke(new BasicStroke(width, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            gg.setColor(EDGE.color());
            gg.drawOval(0, 0, d, d);
            gg.setColor(ACCENT.color());
            gg.drawArc(0, 0, d, d, (int) (-(System.nanoTime() / 2_500_000L) % 360), 104);
        } finally {
            gg.dispose();
        }
    }
}
