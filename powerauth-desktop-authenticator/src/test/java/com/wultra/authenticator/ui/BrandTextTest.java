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

import java.io.IOException;
import java.io.StringReader;
import java.util.List;

/**
 * Checks the limits on customer overrides to the bundled translations.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class BrandTextTest {
    /** Verifies Czech text survives parsing and omitted messages remain available for fallback. */
    @Test
    void sparseMessagesArePlainTextAndCanIncludeCzech() throws IOException {
        var values =
                BrandText.read(
                        new StringReader(
                                "activation.welcome=Vítejte!\nactivation.blockedInfo=Kontaktujte banku."));
        assertEquals("Vítejte!", values.getProperty("activation.welcome"));
        assertNull(values.getProperty("activation.pendingInfo"));
    }

    /** Rejects reserved keys, duplicates, blank values, markup, line breaks and overlong text. */
    @Test
    void rejectsUnsupportedOrAmbiguousCopy() {
        for (String line :
                List.of(
                        "action.approve=Continue",
                        "activation.welcome=Hi\nactivation.welcome=Hello",
                        "activation.welcome=",
                        "activation.setupInfo=<html>Hi",
                        "activation.blockedInfo=first\\nsecond",
                        "activation.welcome=" + "X".repeat(33),
                        "operations.emptyHint=" + "X".repeat(241))) {
            assertThrows(
                    IllegalArgumentException.class, () -> BrandText.read(new StringReader(line)));
        }
    }
}
