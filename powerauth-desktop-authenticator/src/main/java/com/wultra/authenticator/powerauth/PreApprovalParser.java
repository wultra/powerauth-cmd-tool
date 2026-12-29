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

import static com.wultra.authenticator.powerauth.OperationCodec.display;

import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.PreApproval;
import com.wultra.authenticator.core.PreApproval.Controls;
import com.wultra.authenticator.core.PreApproval.Element;
import com.wultra.authenticator.core.PreApproval.Kind;
import com.wultra.authenticator.core.PreApproval.Screen;

import tools.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Only accept a sequence if every interaction has a desktop implementation.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class PreApprovalParser {
    /**
     * Ordered warnings, whether a browser proof is required and optional server instructions to
     * show alongside the operation.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    record Result(PreApproval preApproval, boolean requiresLink, Operation.Field scanField) {}

    /**
     * Carries a local reason for disabling approval while keeping rejection available.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    static final class Unsupported extends Exception {
        final String messageKey;

        /** Identifies the client translation explaining the unsupported requirement. */
        Unsupported(String messageKey) {
            this.messageKey = messageKey;
        }
    }

    private static final Set<String> UI =
            Set.of(
                    "flipButtons",
                    "blockApprovalOnCall",
                    "preApprovalScreen",
                    "preApprovalScreens",
                    "proximityCheck");
    private static final Set<String> SCAN =
            Set.of(
                    "type",
                    "id",
                    "heading",
                    "message",
                    "backButton",
                    "image",
                    "items",
                    "elements",
                    "approvalType",
                    "controls");
    private static final Set<String> WARNING =
            Set.of(
                    "type",
                    "id",
                    "heading",
                    "message",
                    "image",
                    "backButton",
                    "elements",
                    "controls");
    private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z0-9_-]{1,128}");
    private static final Pattern PHONE = Pattern.compile("\\+[1-9][0-9]{5,14}");
    private static final String UNSUPPORTED_SCREEN = "restriction.warning.screen";
    private static final String UNSUPPORTED_CONTROL = "restriction.warning.controls";
    private static final String UNSUPPORTED_CONTENT = "restriction.warning.content";
    private static final String UNSUPPORTED_SCAN = "restriction.proximity.unsupported";

    /** Prevents instantiation of this stateless parser. */
    private PreApprovalParser() {}

    /**
     * Reads the ordered warning sequence and maps a final scan screen to a browser proof. A legacy
     * warning may accompany modern warnings but cannot replace them.
     *
     * @throws Unsupported if a required interaction cannot be represented or scan instructions
     *     conflict
     */
    static Result parse(JsonNode ui) throws Unsupported {
        if (ui.isMissingNode() || ui.isNull()) return new Result(PreApproval.NONE, false, null);
        if (!ui.isObject() || !UI.containsAll(ui.propertyNames()))
            throw new Unsupported(UNSUPPORTED_SCREEN);
        if (flag(ui, "blockApprovalOnCall")) {
            throw new Unsupported("restriction.call.detection");
        }
        boolean flip = flag(ui, "flipButtons");
        JsonNode screens = ui.path("preApprovalScreens");
        if (ui.hasNonNull("preApprovalScreens") && (!screens.isArray() || screens.size() > 16)) {
            throw new Unsupported(UNSUPPORTED_SCREEN);
        }
        var warnings = new ArrayList<Screen>();
        var ids = new HashSet<String>();
        JsonNode scan = null;
        for (int i = 0; i < screens.size(); i++) {
            JsonNode screen = screens.get(i);
            String id = identifier(screen, "id");
            if (!id.isEmpty() && !ids.add(id))
                throw new Unsupported("restriction.warning.duplicate");
            switch (screen.path("type").stringValue("")) {
                case "WARNING" -> warnings.add(warning(screen, id));
                case "QR_SCAN" -> {
                    if (i != screens.size() - 1)
                        throw new Unsupported("restriction.proximity.order");
                    scan = screen;
                }
                default -> throw new Unsupported(UNSUPPORTED_SCREEN);
            }
        }

        // Current servers can supply a different, simplified WARNING for older clients.
        // Never duplicate it or let it replace a non-empty modern sequence.
        if (ui.hasNonNull("preApprovalScreen")) {
            JsonNode legacy = ui.get("preApprovalScreen");
            String type = legacy.path("type").stringValue("");
            if ("QR_SCAN".equals(type)) {
                if (screens.size() == 0) scan = legacy;
                else {
                    validateScan(legacy);
                    if (scan == null
                            || !Objects.equals(legacy.get("heading"), scan.get("heading"))
                            || !Objects.equals(legacy.get("message"), scan.get("message"))
                            || legacy.hasNonNull("id")
                                    && scan.hasNonNull("id")
                                    && !legacy.get("id").equals(scan.get("id"))) {
                        throw new Unsupported("restriction.proximity.conflict");
                    }
                }
            } else if (warnings.isEmpty() || !"WARNING".equals(type)) {
                throw new Unsupported(UNSUPPORTED_SCREEN);
            }
        }
        if (scan != null) validateScan(scan);
        return new Result(
                new PreApproval(flip, warnings),
                scan != null,
                scan == null ? null : scanField(scan));
    }

    /**
     * Accepts a scan step with optional text only. Extra controls or content would be lost in the
     * browser flow.
     */
    private static void validateScan(JsonNode scan) throws Unsupported {
        identifier(scan, "id");
        if (!SCAN.containsAll(scan.propertyNames())
                || scan.hasNonNull("controls")
                || scan.hasNonNull("approvalType")
                || scan.hasNonNull("image")
                || flag(scan, "backButton")) throw new Unsupported(UNSUPPORTED_SCAN);
        for (String key : List.of("items", "elements")) {
            if (scan.hasNonNull(key) && (!scan.path(key).isArray() || !scan.path(key).isEmpty())) {
                throw new Unsupported(UNSUPPORTED_SCAN);
            }
        }
        for (String key : List.of("heading", "message")) {
            if (scan.hasNonNull(key) && display(scan, key).isEmpty())
                throw new Unsupported(UNSUPPORTED_SCAN);
        }
    }

    /**
     * Preserves the server's proximity instructions, returning {@code null} when no text was
     * provided.
     */
    private static Operation.Field scanField(JsonNode scan) {
        String heading = display(scan, "heading");
        String message = display(scan, "message");
        if (heading.isEmpty() && message.isEmpty()) return null;
        if (heading.isEmpty() || message.isEmpty()) {
            return new Operation.Field(
                    "",
                    message.isEmpty() ? heading : message,
                    true,
                    Operation.Field.Kind.PROXIMITY);
        }
        return new Operation.Field(heading, message, true);
    }

    /**
     * Builds a complete warning with its navigation controls. An empty message requires structured
     * content.
     */
    private static Screen warning(JsonNode node, String id) throws Unsupported {
        if (!WARNING.containsAll(node.propertyNames())) throw new Unsupported(UNSUPPORTED_SCREEN);
        String heading = display(node, "heading");
        String message = display(node, "message");
        var elements = node.path("elements");
        // An empty message is valid when the screen contains structured elements. Do not lose
        // unsafe text.
        if (message.isEmpty()
                && node.hasNonNull("message")
                && !"".equals(node.get("message").stringValue(null))) {
            throw new Unsupported(UNSUPPORTED_CONTENT);
        }
        if (node.hasNonNull("elements") && (!elements.isArray() || elements.size() > 32)) {
            throw new Unsupported(UNSUPPORTED_CONTENT);
        }
        if (heading.isEmpty() || message.isEmpty() && elements.isEmpty())
            throw new Unsupported(UNSUPPORTED_CONTENT);
        var content = new ArrayList<Element>();
        for (var child : elements) content.add(element(child));
        return new Screen(
                id,
                heading,
                message,
                identifier(node, "image"),
                flag(node, "backButton"),
                content,
                controls(node.path("controls")));
    }

    /**
     * Accepts list items, alerts and phone buttons that require rejection. Other actions disable
     * approval.
     */
    private static Element element(JsonNode node) throws Unsupported {
        String text = display(node, "text");
        if (text.isEmpty()) throw new Unsupported(UNSUPPORTED_CONTENT);
        var keys = node.propertyNames();
        return switch (node.path("type").stringValue("")) {
            case "LIST_ITEM" -> {
                if (!Set.of("type", "text", "icon").containsAll(keys))
                    throw new Unsupported(UNSUPPORTED_CONTENT);
                yield new Element(Kind.LIST_ITEM, text, identifier(node, "icon"), "");
            }
            case "ALERT" -> {
                if (!Set.of("type", "text", "style").containsAll(keys))
                    throw new Unsupported(UNSUPPORTED_CONTENT);
                Kind kind =
                        switch (node.path("style").stringValue("")) {
                            case "WARNING" -> Kind.WARNING;
                            case "DANGER" -> Kind.DANGER;
                            default -> throw new Unsupported(UNSUPPORTED_CONTENT);
                        };
                yield new Element(kind, text, "", "");
            }
            case "BUTTON" -> {
                String phone = node.path("href").stringValue("");
                if (!Set.of("type", "text", "action", "actionSettings", "href").containsAll(keys)
                        || !"PHONE".equals(node.path("action").stringValue(""))
                        || !"REJECT".equals(node.path("actionSettings").stringValue(""))
                        || !PHONE.matcher(phone).matches()) {
                    throw new Unsupported("restriction.warning.action");
                }
                yield new Element(Kind.PHONE, caption(node), "", phone);
            }
            default -> throw new Unsupported(UNSUPPORTED_CONTENT);
        };
    }

    /**
     * Validates the reject and continue controls, their order and orientation, and any delay of up
     * to one hour in whole seconds.
     */
    private static Controls controls(JsonNode node) throws Unsupported {
        JsonNode decline = node.path("decline");
        JsonNode approve = node.path("approve");
        String axis = node.path("axis").stringValue("");
        String action = approve.path("type").stringValue("");
        if (!Set.of("decline", "approve", "flip", "axis").containsAll(node.propertyNames())
                || !Set.of("type", "text").containsAll(decline.propertyNames())
                || !Set.of("type", "text", "counter").containsAll(approve.propertyNames())
                || !Set.of("HORIZONTAL", "VERTICAL").contains(axis)
                || !"REJECT".equals(decline.path("type").stringValue(""))
                || !Set.of("BUTTON", "SLIDER").contains(action))
            throw new Unsupported(UNSUPPORTED_CONTROL);
        int seconds = 0;
        if (approve.hasNonNull("counter")) {
            JsonNode value = approve.get("counter");
            if (!value.isIntegralNumber()
                    || !value.canConvertToInt()
                    || value.intValue() < 0
                    || value.intValue() > 3600) {
                throw new Unsupported("restriction.warning.countdown");
            }
            seconds = value.intValue();
        }
        return new Controls(
                "VERTICAL".equals(axis),
                flag(node, "flip"),
                caption(decline),
                caption(approve),
                "SLIDER".equals(action),
                seconds);
    }

    /** Requires a short single-line control label that cannot trigger Swing HTML rendering. */
    private static String caption(JsonNode button) throws Unsupported {
        String text = display(button, "text");
        if (text.isEmpty()
                || text.length() > 24
                || text.contains("\n")
                || text.contains("<")
                || text.contains("\u2028")
                || text.contains("\u2029")) throw new Unsupported(UNSUPPORTED_CONTROL);
        return text;
    }

    /**
     * Reads an optional screen, image or icon identifier, returning an empty string when absent.
     */
    private static String identifier(JsonNode node, String key) throws Unsupported {
        if (!node.hasNonNull(key)) return "";
        String value = node.get(key).stringValue("");
        if (!IDENTIFIER.matcher(value).matches()) throw new Unsupported(UNSUPPORTED_CONTENT);
        return value;
    }

    /** Defaults missing or null flags to false and rejects non-boolean values. */
    private static boolean flag(JsonNode node, String key) throws Unsupported {
        if (!node.hasNonNull(key)) return false;
        if (!node.get(key).isBoolean()) throw new Unsupported(UNSUPPORTED_CONTROL);
        return node.get(key).booleanValue();
    }
}
