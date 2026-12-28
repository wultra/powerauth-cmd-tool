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

import com.wultra.authenticator.diagnostics.Diagnostics;

import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.net.http.HttpTimeoutException;
import java.nio.channels.UnresolvedAddressException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;

import javax.net.ssl.SSLException;

/**
 * Only filtered error information may leave this class. Never stringify arbitrary response objects.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class ServerDiagnostics {
    private static final JsonMapper JSON =
            JsonMapper.builder()
                    .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                    .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .build();
    private static final int MAX_ERROR_SIZE = 64 * 1024;
    private static final List<String> ROUTES =
            List.of(
                    CmdHttpTrace.ROUTE,
                    "/pa/v4/activation/create",
                    "/pa/v4/activation/status",
                    "/pa/v4/activation/confirm",
                    "/pa/v4/activation/remove",
                    "/pa/v4/password/change",
                    "/pa/v4/token/create",
                    "/api/auth/token/app/operation/list",
                    "/api/auth/token/app/operation/authorize",
                    "/api/auth/token/app/operation/cancel");
    private static final Pattern CODE = Pattern.compile("[a-zA-Z][a-zA-Z0-9._-]{0,62}");
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_-]{2,63}");
    private static final Pattern ACTIVATION = Pattern.compile("(?i)[a-z2-7]{5}(?:-[a-z2-7]{5}){3}");
    // PowerAuth RESTful Integration uses fixed identifiers in responseObject.message.
    // Do not admit arbitrary underscore-delimited text or values with an appended secret.
    private static final Set<String> POWER_AUTH_MESSAGES =
            Set.of(
                    "POWER_AUTH_ACTIVATION_INVALID",
                    "POWER_AUTH_ENCRYPTION_FAILED",
                    "POWER_AUTH_TEMPORARY_KEY_FAILURE",
                    "POWER_AUTH_CODE_INVALID",
                    "POWER_AUTH_CODE_ERROR",
                    "POWER_AUTH_CODE_TYPE_INVALID",
                    "POWER_AUTH_TOKEN_INVALID",
                    "POWER_AUTH_TOKEN_ERROR",
                    "POWER_AUTH_REQUEST_INVALID",
                    "POWER_AUTH_HTTP_HEADER_MISSING",
                    "POWER_AUTH_REQUEST_FILTER_MISSING",
                    "POWER_AUTH_STATUS_ERROR",
                    "POWER_AUTH_SECURE_VAULT_INVALID",
                    "POWER_AUTH_UPGRADE_FAILED",
                    "POWER_AUTH_PASSWORD_CHANGE_FAILURE",
                    "POWER_AUTH_BIOMETRY_FAILURE",
                    "POWER_AUTH_CONFIG_FAILURE",
                    "POWER_AUTH_USER_INFO_ERROR");
    // A server can echo inputs in free text. Allow short plain-language messages only.
    // TODO(review): Check each deployment's error messages for personal data before enabling
    // filtered diagnostics.
    private static final Pattern PLAIN_TEXT = Pattern.compile("[\\p{L}\\p{M} .,!?'()\\-]{1,256}");
    private static final Pattern SUSPECT =
            Pattern.compile(
                    "(?iu)\\b(?:bearer|basic|cookie|secret|jwt|iban|otp|api[ -]?key)\\b"
                            + "|\\b(?:password|passphrase|pin|token|activation code|authorization|signature|nonce) +(?:(?:is|was) +)?+"
                            + "(?!(?:is|invalid|missing|incorrect|expired|required|rejected|failed|verification|error|has|was|does|cannot)\\b)\\p{L}"
                            + "|[\\p{L}\\p{M}]{25}");
    private static final List<String> IDS =
            List.of("X-Request-ID", "X-Correlation-ID", "X-Trace-ID");

    /** Keeps the filtering rules independent of per-request state. */
    private ServerDiagnostics() {}

    /** Returns only the recognized POST route, omitting deployment and URL details. */
    static String endpoint(String uri) {
        if (uri != null) {
            for (var route : ROUTES) if (uri.endsWith(route)) return "POST " + route;
        }
        return "POST [unrecognized endpoint]";
    }

    /** Formats a valid HTTP status or marks it unavailable when CMD provides no status. */
    static String httpStatus(int status) {
        return status >= 100 && status <= 599 ? "HTTP " + status : "HTTP status unavailable";
    }

    /**
     * Builds a filtered summary of a rejected exchange. A parsing failure leaves the route and HTTP
     * status available for diagnosis.
     */
    static String filteredResponse(String route, int status, Object body, Map<String, ?> headers) {
        String heading = endpoint(route) + "  " + httpStatus(status);
        try {
            var out = new StringBuilder(heading);
            if (headers != null) {
                for (String id : IDS) {
                    String value = header(headers, id);
                    if (value != null
                            && ID.matcher(value).matches()
                            && !ACTIVATION.matcher(value).find()) {
                        out.append("\n").append(id).append(": ").append(value);
                    }
                }
            }
            if (status == 200) out.append("\nThe client could not accept this response.");
            out.append("\n").append(describe(body, status));
            return out.toString();
        } catch (RuntimeException ignored) {
            // Diagnostics must never replace a protocol error or include parser exception text.
            return heading + "\nResponse details unavailable.";
        }
    }

    /** Looks up the first string value of a header, matching its name case-insensitively. */
    private static String header(Map<String, ?> headers, String name) {
        for (var entry : headers.entrySet()) {
            if (!name.equalsIgnoreCase(entry.getKey())) continue;
            Object value = entry.getValue();
            if (value instanceof List<?> values && !values.isEmpty()) value = values.getFirst();
            if (value instanceof String text) return text;
        }
        return null;
    }

    /**
     * Extracts recognized error fields from a size-limited JSON envelope. Successful responses and
     * encrypted or malformed bodies yield fixed descriptions.
     */
    private static String describe(Object body, int http) {
        JsonNode root;
        try {
            if (body instanceof byte[] bytes) {
                if (bytes.length == 0) return "Empty response body.";
                if (bytes.length > MAX_ERROR_SIZE)
                    return "Large response body omitted (" + bytes.length + " bytes).";
                root = JSON.readTree(bytes);
            } else if (body instanceof String text) {
                if (text.isEmpty()) return "Empty response body.";
                if (text.length() > MAX_ERROR_SIZE) return "Large response body omitted.";
                root = JSON.readTree(text);
            } else {
                return body == null
                        ? "No response body available."
                        : "Unsupported response body omitted.";
            }
        } catch (RuntimeException invalid) {
            return "Non-JSON or malformed response body omitted.";
        }
        if (root == null || !root.isObject()) return "Unexpected response format. Body omitted.";
        if (root.has("encryptedData") || root.has("jwt"))
            return "Encrypted or signed response omitted.";
        String status = root.path("status").stringValue("");
        if ("OK".equals(status))
            return "Server status OK. Response content failed validation and was omitted.";
        if (http == 200
                && !"ERROR".equals(status)
                && !"FAILURE".equals(status)
                && !root.has("error")
                && !root.has("code")
                && !root.path("responseObject").has("code")) {
            return "Unexpected response format. Body omitted.";
        }
        var result = JSON.createObjectNode();
        if ("ERROR".equals(status) || "FAILURE".equals(status)) result.put("status", status);
        copyError(root, result);
        JsonNode detail = root.path("responseObject");
        if (detail.isObject()) {
            var nested = JSON.createObjectNode();
            copyError(detail, nested);
            if (!nested.isEmpty()) result.set("responseObject", nested);
        }
        if (result.isEmpty()) return "No recognized error fields. Body omitted.";
        return "Server error (filtered)\n"
                + JSON.writerWithDefaultPrettyPrinter().writeValueAsString(result);
    }

    /** Copies only recognized error fields and replaces suspect text with a fixed placeholder. */
    private static void copyError(JsonNode input, ObjectNode output) {
        String code = input.path("code").stringValue("");
        if (CODE.matcher(code).matches() && !ACTIVATION.matcher(code).find())
            output.put("code", code);
        else if (input.path("code").isIntegralNumber() && input.path("code").canConvertToInt()) {
            output.put("code", input.path("code").intValue());
        }
        for (String key : List.of("message", "error", "title", "detail", "error_description")) {
            String text = input.path(key).stringValue("").strip();
            if (text.isEmpty()) continue;
            boolean knownMessage = "message".equals(key) && POWER_AUTH_MESSAGES.contains(text);
            boolean plain =
                    PLAIN_TEXT.matcher(text).matches()
                            && !SUSPECT.matcher(text).find()
                            && !ACTIVATION.matcher(text).find();
            output.put(key, knownMessage || plain ? text : "[omitted]");
        }
    }

    /**
     * Reports a local validation failure for the route. Callers must supply a fixed reason free of
     * request or response data.
     */
    public static void invalid(String route, String fixedReason) {
        if (Diagnostics.enabled()) Diagnostics.append(endpoint(route) + "\n" + fixedReason);
    }

    /** Classifies a bounded chain of causes without exposing exception messages to the viewer. */
    static void network(String route, Throwable cause) {
        if (!Diagnostics.enabled()) return;
        String reason = "Connection or response unavailable";
        for (int i = 0; cause != null && i < 10; i++, cause = cause.getCause()) {
            if (cause instanceof UnknownHostException
                    || cause instanceof UnresolvedAddressException) {
                reason = "DNS lookup failed";
                break;
            }
            if (cause instanceof SSLException) {
                reason = "TLS connection failed";
                break;
            }
            if (cause instanceof HttpTimeoutException
                    || cause instanceof TimeoutException
                    || cause instanceof SocketTimeoutException) {
                reason = "Request timed out";
                break;
            }
            if (cause instanceof InterruptedException) {
                reason = "Request interrupted";
                break;
            }
            if (cause instanceof ConnectException) reason = "Connection failed";
        }
        Diagnostics.append(
                endpoint(route) + "\n" + reason + ". No complete HTTP response available.");
    }
}
