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

import com.wultra.authenticator.branding.Support;
import com.wultra.authenticator.core.Language;

import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.swing.*;

/**
 * Tests localized support content and browser handoff without opening a browser.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class HelpDialogTest {
    /** Checks that only clicked HTTPS links open and match the addresses users can copy. */
    @Test
    void onlyExplicitClicksHandTheDisplayedAddressesToTheBrowser() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    Language saved = I18n.current();
                    try {
                        I18n.use(Language.CZECH);
                        var contact =
                                new Support(
                                        "help@bank.example",
                                        null,
                                        "https://bank.example/help",
                                        "https://bank.example/privacy",
                                        null,
                                        "Právní informace");
                        var opened = new ArrayList<URI>();
                        String updates = "https://bank.example/updates";
                        var body =
                                HelpDialog.information(
                                        contact,
                                        "Example Bank",
                                        "stable",
                                        updates,
                                        "1.0",
                                        opened::add);
                        assertTrue(opened.isEmpty());
                        var buttons =
                                Arrays.stream(body.getComponents())
                                        .filter(JButton.class::isInstance)
                                        .map(JButton.class::cast)
                                        .toList();
                        assertEquals(3, buttons.size());
                        assertTrue(buttons.getFirst().getText().startsWith("Centrum nápovědy"));
                        var selectable =
                                Arrays.stream(body.getComponents())
                                        .filter(JTextArea.class::isInstance)
                                        .map(JTextArea.class::cast)
                                        .filter(JTextArea::isFocusable)
                                        .map(JTextArea::getText)
                                        .toList();
                        assertEquals(
                                List.of(
                                        contact.email(),
                                        contact.helpUrl(),
                                        contact.privacyUrl(),
                                        updates,
                                        contact.legalText()),
                                selectable);
                        buttons.forEach(button -> button.doClick(0));
                        assertEquals(
                                List.of(
                                        URI.create(contact.helpUrl()),
                                        URI.create(contact.privacyUrl()),
                                        URI.create(updates)),
                                opened);
                        assertThrows(
                                IllegalArgumentException.class,
                                () ->
                                        HelpDialog.information(
                                                contact,
                                                "Example Bank",
                                                "stable",
                                                "file:///tmp",
                                                "1.0",
                                                opened::add));
                    } finally {
                        I18n.use(saved);
                    }
                });
    }
}
