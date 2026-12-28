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

import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.Ui;

import org.junit.jupiter.api.Test;

import java.awt.BorderLayout;
import java.awt.image.BufferedImage;
import java.util.List;

import javax.swing.*;

/**
 * Checks the colors of pending operation cards independently of the primary action.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class OperationSelectionTest {
    /**
     * Verifies the blue selection in light mode, the unchanged primary color and the dark
     * selection.
     */
    @Test
    void onlyTheSelectedOperationUsesBlueInLightMode() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    boolean original = Tone.dark();
                    try {
                        var pane = new OperationsPane((decision, op, review, phone) -> fail());
                        var op =
                                new Operation(
                                        "op", "data", "Payment", "", List.of(), null, true, "");
                        pane.render(
                                new Ui.State(
                                        Ui.Page.ACTIVE,
                                        "",
                                        List.of(op),
                                        null,
                                        false,
                                        false,
                                        "",
                                        false));
                        var list = (JList<?>) pane.focusTarget();
                        Tone.setDark(false);
                        checkCell(list, true, 0x1353af, 0xe8f4ff);
                        checkCell(list, false, 0x192139, 0xffffff);
                        assertEquals(0xc61660, Tone.PRIMARY_FILL.color().getRGB() & 0xffffff);
                        Tone.setDark(true);
                        checkCell(list, true, 0x39b8ff, 0x073751);
                    } finally {
                        Tone.setDark(original);
                    }
                });
    }

    /** Renders the first row offscreen and checks the title, fill and selected border colors. */
    private static <T> void checkCell(JList<T> list, boolean selected, int title, int fill) {
        var row =
                (JPanel)
                        list.getCellRenderer()
                                .getListCellRendererComponent(
                                        list, list.getModel().getElementAt(0), 0, selected, false);
        var heading = ((BorderLayout) row.getLayout()).getLayoutComponent(BorderLayout.NORTH);
        assertEquals(title, heading.getForeground().getRGB() & 0xffffff);
        row.setSize(280, list.getFixedCellHeight());
        var image = new BufferedImage(row.getWidth(), row.getHeight(), BufferedImage.TYPE_INT_ARGB);
        var g = image.createGraphics();
        try {
            row.paint(g);
        } finally {
            g.dispose();
        }
        assertEquals(fill, image.getRGB(8, 50) & 0xffffff);
        if (selected) assertEquals(title, image.getRGB(0, 50) & 0xffffff);
    }
}
