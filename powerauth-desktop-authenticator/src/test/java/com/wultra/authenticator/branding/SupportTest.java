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

package com.wultra.authenticator.branding;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Checks the bundled support resource format, translation fallback and permitted web destinations.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class SupportTest {
    /** Encodes a properties fixture exactly as the bundled UTF-8 resources would be read. */
    private static ByteArrayInputStream utf8(String value) {
        return new ByteArrayInputStream(value.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Verifies that a partial Czech translation preserves the default contact details and privacy
     * link.
     */
    @Test
    void sparseLanguageOverridesInheritContactsAndLegalLinks() throws IOException {
        var base =
                utf8(
                        """
                email=support@bank.example
                phone=+1 202 555 0147
                privacyUrl=https://bank.example/privacy
                helpUrl=https://bank.example/help
                legalText=Example Bank
                """);
        var translated = utf8("helpUrl=https://bank.example/cs/help\nlegalText=Český text");
        Support support = Support.read(base, translated);
        assertFalse(support.isEmpty());
        assertEquals("Český text", support.legalText());
        assertEquals("https://bank.example/cs/help", support.helpUrl());
        assertEquals("https://bank.example/privacy", support.privacyUrl());
        assertEquals("support@bank.example", support.email());
        assertEquals("+1 202 555 0147", support.phone());
        assertNull(support.legalUrl());
        assertTrue(Support.read(null, null).isEmpty());
    }

    /**
     * Accepts an absolute HTTPS link and rejects credentials, invalid authorities and unsupported
     * URL forms.
     */
    @Test
    void explicitWebLinksRequireAnAbsoluteHttpsDestinationWithoutCredentials() {
        assertEquals(
                "bank.example",
                Support.https("https://bank.example:8443/help?language=cs#otp").getHost());
        for (String url :
                List.of(
                        "file:///tmp/test",
                        "http://example.test",
                        "https:invalid",
                        "//example.test",
                        "https://bank.example@other.test",
                        "https://host:99999/",
                        "https://host:/",
                        "https://host:0/",
                        "javascript:alert(1)",
                        "https://x/\ninvalid",
                        "https://x/ž",
                        "https://host/" + "x".repeat(2048))) {
            assertThrows(IllegalArgumentException.class, () -> Support.https(url));
        }
    }

    /**
     * Rejects invalid base or translated entries independently, including oversized and malformed
     * UTF-8 input.
     */
    @Test
    void malformedOrAmbiguousResourcesFailEvenWhenOverridden() {
        for (String line :
                List.of(
                        "unknown=value",
                        "email=test",
                        "phone=not a phone",
                        "legalText=",
                        "legalText=<html>Hi",
                        "email=a@b\nemail=b@c",
                        "phone=123\\n456",
                        "legalText=x\u202Ey",
                        "privacyUrl=mailto:user@test",
                        "legalUrl=app://operation",
                        "helpUrl=http://bank.example")) {
            assertThrows(
                    IllegalArgumentException.class,
                    () -> Support.read(utf8(line), utf8("helpUrl=https://bank.example")));
            assertThrows(IllegalArgumentException.class, () -> Support.read(null, utf8(line)));
        }
        assertThrows(IOException.class, () -> Support.read(utf8("#".repeat(16385)), null));
        assertThrows(
                IOException.class,
                () -> Support.read(null, new ByteArrayInputStream(new byte[] {(byte) 0xc3})));
    }
}
