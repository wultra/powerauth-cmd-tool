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

package com.wultra.authenticator.powerauth;

import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.Operation.Field.Kind;
import com.wultra.authenticator.core.PreApproval;
import com.wultra.authenticator.core.ProximityProof;
import com.wultra.authenticator.core.RejectionReason;

import tools.jackson.core.JacksonException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.cfg.JsonNodeFeature;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;

/**
 * Decodes the Mobile Token operation list and encodes approval and rejection requests.
 * Display fields are never used to reconstruct signed data.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class OperationCodec {
    private static final JsonMapper JSON =
            JsonMapper.builder()
                    .enable(
                            DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY,
                            DeserializationFeature.FAIL_ON_TRAILING_TOKENS,
                            DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS)
                    .disable(JsonNodeFeature.STRIP_TRAILING_BIGDECIMAL_ZEROES)
                    .build();

    private static final DateTimeFormatter TIMESTAMP =
            new DateTimeFormatterBuilder().appendInstant(3).toFormatter();
    private static final String PROXIMITY = "restriction.proximity.required";

    /**
     * Collects the approval restriction, browser proof requirement and warning sequence for an
     * operation.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private record Approval(String restriction, boolean requiresLink, PreApproval preApproval) {
        /**
         * Keeps rejection available and records the message key explaining why approval is
         * unavailable.
         */
        static Approval blocked(String reason) {
            return new Approval(reason, false, PreApproval.NONE);
        }
    }

    /** Prevents instantiation of the wire format helpers. */
    private OperationCodec() {}

    /**
     * Decodes pending operations in server order. Incomplete details disable approval for that
     * item. Duplicate pending IDs or malformed required fields invalidate the whole response.
     *
     * @throws IOException if the envelope or its contents exceed limits or cannot be decoded safely
     */
    static List<Operation> parse(byte[] successEnvelope) throws IOException {
        if (successEnvelope == null || successEnvelope.length > 4_194_304) throw invalid();
        try {
            JsonNode root = JSON.readTree(successEnvelope);
            JsonNode items = root.path("responseObject");
            if (!"OK".equals(root.path("status").stringValue(""))
                    || !items.isArray()
                    || items.size() > 1000) {
                throw invalid();
            }
            List<Operation> pending = new ArrayList<>();
            var seen = new HashSet<String>();
            for (JsonNode item : items) {
                String status = required(item, "status", 64);
                if (!"PENDING".equals(status)) continue;
                String id = required(item, "id", 512);
                if (!seen.add(id)) throw invalid();
                String data = required(item, "data", 65_536);
                Instant expiry = expiry(item.path("operationExpires"));
                JsonNode form = item.path("formData");
                String title = display(form, "title");
                String message = display(form, "message");
                List<Operation.Field> fields = new ArrayList<>();
                JsonNode attributes = form.path("attributes");
                boolean incomplete =
                        title.isBlank()
                                || message.isBlank()
                                || (!attributes.isMissingNode() && !attributes.isArray());
                if (attributes.size() > 128) throw invalid();
                if (attributes.isArray()) {
                    for (JsonNode attr : attributes) {
                        Operation.Field field = field(attr);
                        if (field == null) incomplete = true;
                        else fields.add(field);
                    }
                }
                Approval policy;
                if (incomplete) {
                    fields.add(new Operation.Field("", "", true, Kind.INCOMPLETE));
                    policy = Approval.blocked("restriction.details.incomplete");
                } else {
                    policy = approval(item, fields);
                }
                pending.add(
                        new Operation(
                                id,
                                data,
                                title,
                                message,
                                fields,
                                expiry,
                                policy.restriction().isEmpty(),
                                policy.restriction(),
                                policy.requiresLink(),
                                policy.preApproval()));
            }
            return List.copyOf(pending);
        } catch (JacksonException | DateTimeException | ArithmeticException e) {
            // Jackson and date parsing errors can include sensitive response fragments.
            throw invalid();
        }
    }

    /**
     * Requires all supplied authentication policies to permit possession and knowledge. Appends any
     * server instructions for the browser step to the displayed fields.
     */
    private static Approval approval(JsonNode item, List<Operation.Field> fields) {
        // Accept the original Mobile Token name and the authentication-code equivalents.
        // If a server includes multiple policies they must all permit the password factor.
        boolean permitted = false;
        for (String key :
                List.of(
                        "allowedSignatureType",
                        "allowedAuthenticationCodeType",
                        "allowedAuthCodeType")) {
            if (!item.hasNonNull(key)) continue;
            JsonNode policy = item.path(key);
            JsonNode variants = policy.path("variants");
            permitted =
                    "2FA".equals(policy.path("type").stringValue(""))
                            && variants.isArray()
                            && variants.values().stream()
                                    .anyMatch(
                                            v ->
                                                    "possession_knowledge"
                                                            .equalsIgnoreCase(v.stringValue("")));
            if (!permitted) break;
        }
        if (!permitted) return Approval.blocked("restriction.password.disallowed");

        try {
            var review = PreApprovalParser.parse(item.path("ui"));
            if (item.hasNonNull("proximityCheck") || item.path("ui").hasNonNull("proximityCheck")) {
                return Approval.blocked("restriction.proximity.unrecognized");
            }
            if (review.scanField() != null) fields.add(review.scanField());
            return new Approval(
                    review.requiresLink() ? PROXIMITY : "",
                    review.requiresLink(),
                    review.preApproval());
        } catch (PreApprovalParser.Unsupported e) {
            // Keep the item available for rejection. Only fixed client-side reasons can reach the
            // UI.
            return Approval.blocked(e.messageKey);
        }
    }

    /**
     * Converts one supported attribute to display text. A {@code null} result marks the operation
     * details as incomplete.
     */
    private static Operation.Field field(JsonNode attr) {
        String label = display(attr, "label");
        if (label.isBlank()) return null;
        String type = attr.path("type").stringValue("");
        if ("HEADING".equals(type)) return new Operation.Field("", label, false, Kind.SECTION);
        Kind kind = Kind.SERVER;
        String value =
                switch (type) {
                    case "KEY_VALUE" -> display(attr, "value");
                    case "NOTE" -> display(attr, "note");
                    case "AMOUNT" -> amount(attr, "amount", "currency");
                    case "AMOUNT_CONVERSION" -> {
                        String source = amount(attr, "sourceAmount", "sourceCurrency");
                        String target = amount(attr, "targetAmount", "targetCurrency");
                        if (source.isBlank() || target.isBlank()) yield "";
                        if (attr.path("dynamic").booleanValue(false)) kind = Kind.VARIABLE_RATE;
                        yield source + " → " + target;
                    }
                    case "ALERT" -> join(attr, "title", "message");
                    case "PARTY_INFO" -> {
                        JsonNode party = attr.path("partyInfo");
                        yield display(party, "name").isBlank()
                                ? ""
                                : join(party, "name", "description", "websiteUrl");
                    }
                    default -> ""; // Includes images. Never fetch a URL supplied in an operation.
                };
        if (value.isBlank()) return null;
        return new Operation.Field(label, value, "ALERT".equals(type), kind);
    }

    /**
     * Joins the supplied non-null fields on separate lines. One unusable value invalidates the
     * combined text.
     */
    private static String join(JsonNode obj, String... names) {
        List<String> values = new ArrayList<>();
        for (String name : names) {
            if (!obj.hasNonNull(name)) continue;
            String value = display(obj, name);
            if (value.isBlank()) return "";
            values.add(value);
        }
        return String.join("\n", values);
    }

    /** Formats a bounded decimal and its currency without rounding or using exponent notation. */
    private static String amount(JsonNode obj, String amountKey, String currencyKey) {
        String currency = display(obj, currencyKey);
        JsonNode raw = obj.path(amountKey);
        if (!raw.isNumber() || currency.isBlank()) return "";
        BigDecimal value = raw.decimalValue();
        // Bound expansion before rendering exponent notation as a decimal.
        if (value.scale() < -64 || value.scale() > 64 || value.precision() > 64) return "";
        return value.toPlainString() + " " + currency;
    }

    /**
     * Normalizes line endings and returns an empty string for missing, oversized or unsafe display
     * text. Invisible formatting characters invalidate the entire value.
     */
    static String display(JsonNode obj, String name) {
        String value = obj.path(name).stringValue("");
        if (value.length() > 4096 || value.isBlank()) return "";
        value = value.replace("\r\n", "\n");
        // Do not silently remove invisible overrides from information a user must review.
        if (value.codePoints()
                .anyMatch(
                        c ->
                                c != '\n'
                                        && (Character.isISOControl(c)
                                                || Character.getType(c) == Character.FORMAT
                                                || Character.getType(c) == Character.SURROGATE))) {
            return "";
        }
        return value;
    }

    /** Requires a nonblank UTF-8 encodable string within the limit in UTF-16 code units. */
    private static String required(JsonNode item, String key, int limit) throws IOException {
        String value = item.path(key).stringValue("");
        if (value.isBlank()
                || value.length() > limit
                || !StandardCharsets.UTF_8.newEncoder().canEncode(value)) {
            throw invalid();
        }
        return value;
    }

    /**
     * Parses epoch milliseconds or a timestamp with a UTC offset. Missing expiry is represented by
     * {@code null}.
     */
    private static Instant expiry(JsonNode value) throws IOException {
        if (value.isMissingNode() || value.isNull()) return null;
        if (value.isIntegralNumber() && value.canConvertToLong())
            return Instant.ofEpochMilli(value.longValue());
        String timestamp = value.stringValue("");
        if (timestamp.length() > 64 || timestamp.isBlank()) throw invalid();
        // Older versions use +0000, newer versions use +00:00 or Z.
        return OffsetDateTime.parse(timestamp.replaceFirst("([+-][0-9]{2})([0-9]{2})$", "$1:$2"))
                .toInstant();
    }

    /** Creates an error that cannot expose server data through a parser message. */
    private static IOException invalid() {
        return new IOException("Invalid Mobile Token operation list.");
    }

    /** Serializes the original operation data for direct approval. */
    static byte[] approve(Operation operation) {
        if (!operation.canApprove()) {
            throw new IllegalArgumentException("Approval is unavailable for this operation.");
        }
        return request(operation.id(), "data", operation.data());
    }

    /**
     * Adds a matching proximity OTP to the original operation data. Derives the receipt timestamp
     * from proof age so both timestamps use the same server clock.
     *
     * @param sent estimated server time when preparing the approval
     */
    static byte[] approveLinked(Operation operation, ProximityProof proof, Instant sent) {
        if (!operation.linkEligible()
                || proof == null
                || !proof.fresh()
                || !operation.id().equals(proof.operationId())) {
            throw new IllegalArgumentException("A fresh matching operation link is required.");
        }
        var envelope = JSON.createObjectNode();
        var body =
                envelope.putObject("requestObject")
                        .put("id", operation.id())
                        .put("data", operation.data());
        body.putObject("proximityCheck")
                .put("otp", proof.otp())
                .put("type", "DEEPLINK")
                .put("timestampReceived", TIMESTAMP.format(sent.minus(proof.age())))
                .put("timestampSent", TIMESTAMP.format(sent));
        return JSON.writeValueAsBytes(envelope);
    }

    /** Encodes the rejection reason using its protocol name. */
    static byte[] reject(Operation operation, RejectionReason reason) {
        return request(operation.id(), "reason", reason.name());
    }

    /** Wraps an operation ID and a single decision field in a Mobile Token request. */
    private static byte[] request(String id, String key, String value) {
        var envelope = JSON.createObjectNode();
        envelope.putObject("requestObject").put("id", id).put(key, value);
        return JSON.writeValueAsBytes(envelope);
    }
}
