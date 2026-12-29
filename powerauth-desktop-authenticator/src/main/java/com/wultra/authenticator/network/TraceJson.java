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

package com.wultra.authenticator.network;

import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.core.util.DefaultIndenter;
import tools.jackson.core.util.DefaultPrettyPrinter;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectWriter;
import tools.jackson.databind.cfg.JsonNodeFeature;
import tools.jackson.databind.json.JsonMapper;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Display-only rendering for explicitly unmasked traffic. No values flow back to the protocol.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class TraceJson {
    private static final JsonMapper JSON =
            JsonMapper.builder(
                            JsonFactory.builder()
                                    .streamReadConstraints(
                                            StreamReadConstraints.builder()
                                                    .maxNestingDepth(48)
                                                    .maxTokenCount(32_768)
                                                    .maxDocumentLength(2 * 1024 * 1024)
                                                    .build())
                                    .build())
                    .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                    .enable(
                            DeserializationFeature.FAIL_ON_TRAILING_TOKENS,
                            DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS)
                    .disable(JsonNodeFeature.STRIP_TRAILING_BIGDECIMAL_ZEROES)
                    .build();
    private static final DefaultIndenter INDENT = new DefaultIndenter("  ", "\n");
    private static final ObjectWriter PRETTY =
            JSON.writer()
                    .with(
                            new DefaultPrettyPrinter()
                                    .withObjectIndenter(INDENT)
                                    .withArrayIndenter(INDENT));

    /** Shares one bounded parser and writer across diagnostic entries. */
    private TraceJson() {}

    /**
     * Pretty-prints JSON objects and arrays, preserving the original text if parsing fails.
     *
     * @param body captured body for display
     * @param envelope name of the JSON field containing the JWT, or {@code null} for other bodies
     * @return the display text with unverified claims above the keystore envelope when present
     */
    static String format(String body, String envelope) {
        try {
            JsonNode root = JSON.readTree(body);
            if (!root.isObject() && !root.isArray()) return body;
            String rendered = PRETTY.writeValueAsString(root);
            if (envelope == null) return rendered;
            JsonNode jwt = root.path(envelope).path("jwt");
            if (jwt.isMissingNode() || jwt.isNull()) return rendered;
            // Put the claims first so they are visible even with large hybrid signatures.
            return payloadSection(jwt) + "\n\nHTTP body\n" + rendered;
        } catch (RuntimeException invalid) {
            // Invalid, ambiguous and over-limit input must remain available for troubleshooting.
            return body;
        }
    }

    /** Displays an unverified UTF-8 claims object or a placeholder when decoding fails. */
    private static String payloadSection(JsonNode jwt) {
        try {
            String encoded = encodedPayload(jwt);
            byte[] bytes = Base64.getUrlDecoder().decode(encoded);
            var text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes));
            JsonNode payload = JSON.readTree(text.toString());
            if (payload.isObject()) {
                return "Decoded JWT payload (unverified)\n" + PRETTY.writeValueAsString(payload);
            }
        } catch (RuntimeException | CharacterCodingException invalid) {
            // Avoid logging parser exceptions, which can include snippets of untrusted data.
        }
        return "[JWT payload unavailable]";
    }

    /**
     * Extracts the payload segment of a compact JWS or the payload field of a General JWS object,
     * including one embedded in a JSON string.
     */
    private static String encodedPayload(JsonNode jwt) {
        if (jwt.isString()) {
            String token = jwt.stringValue().strip();
            if (!token.startsWith("{")) {
                // Compact JWS (request). An encrypted or detached token has no displayable payload.
                String[] parts = token.split("[.]", 4);
                return parts.length == 3 && !parts[0].isEmpty() ? parts[1] : "";
            }
            // PowerAuth 4 sends General JWS JSON inside a JSON string on the response.
            jwt = JSON.readTree(token);
        }
        return jwt.path("payload").stringValue("");
    }
}
