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

import static org.junit.jupiter.api.Assertions.*;

import static java.nio.charset.StandardCharsets.UTF_8;

import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.Operation.Field;
import com.wultra.authenticator.core.PreApproval;
import com.wultra.authenticator.core.ProximityProof;
import com.wultra.authenticator.core.RejectionReason;

import org.junit.jupiter.api.Test;

import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.time.Instant;
import java.util.List;

/**
 * Exercises operation decoding, approval restrictions and decision payloads.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
class OperationCodecTest {
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String DATA = " A1*A100EUR*Q123/0100**NČeská \"test\"\n ";
    private static final String TEMPLATE =
            """
            {
              "id": "op-1", "status": "PENDING", "operationExpires":"2026-12-24T11:00:00+0100",
              "allowedSignatureType": {"type":"2FA","variants":["possession_knowledge","possession_biometry"]},
              "formData": {
                "title":"Confirm payment", "message":"Please check the following payment.",
                "attributes":[
                  {"type":"AMOUNT","label":"Amount","amount":100.00,"currency":"EUR"},
                  {"type":"KEY_VALUE","label":"Account","value":"123/0100"},
                  {"type":"ALERT","label":"Warning","title":"Verify this address","message":"Review the payee."},
                  {"type":"NOTE","label":"Note","note":"Online order"}
                ]
              }
            }
            """;

    /** Builds a fresh editable payment with its original authentication data. */
    private static ObjectNode operation() {
        return ((ObjectNode) JSON.readTree(TEMPLATE)).put("data", DATA);
    }

    /** Decodes one payment through the production operation list parser. */
    private static Operation parse(ObjectNode op) throws IOException {
        return OperationCodec.parse(envelope(op.toString())).getFirst();
    }

    /** Wraps supplied operation JSON in a successful Mobile Token list response. */
    private static byte[] envelope(String items) {
        return ("{\"status\":\"OK\",\"responseObject\":[" + items + "]}").getBytes(UTF_8);
    }

    /** Checks that only pending items appear and approval preserves their original data. */
    @Test
    void parsesPendingAndSendsUnmodifiedOriginalData() throws Exception {
        var items =
                OperationCodec.parse(
                        envelope(
                                TEMPLATE.replace("\"id\":", "\"data\":\"fixture\",\"id\":")
                                        + ",{\"status\":\"APPROVED\"}"));
        assertEquals(1, items.size());
        var op = items.getFirst();
        assertTrue(op.canApprove());
        assertEquals("100.00 EUR", op.fields().getFirst().value());
        assertEquals("123/0100", op.fields().get(1).value());
        assertTrue(op.fields().get(2).warning());
        assertEquals(Instant.parse("2026-12-24T10:00:00Z"), op.expires());
        var exact = parse(operation());
        assertEquals(DATA, exact.data());
        var authorization = JSON.readTree(OperationCodec.approve(exact)).path("requestObject");
        assertEquals(2, authorization.size());
        assertEquals("op-1", authorization.path("id").stringValue());
        assertEquals(DATA, authorization.path("data").stringValue());
        assertEquals(
                "{\"requestObject\":{\"id\":\"op-1\",\"reason\":\"UNEXPECTED_OPERATION\"}}",
                new String(
                        OperationCodec.reject(exact, RejectionReason.UNEXPECTED_OPERATION), UTF_8));
    }

    /** Verifies that server labels resembling local translations retain their origin. */
    @Test
    void serverTextThatResemblesLocalCopyRemainsServerText() throws Exception {
        var item = operation();
        var form = (ObjectNode) item.path("formData");
        form.put("title", "Pending operation").put("message", "restriction.warning.content");
        var attributes = form.putArray("attributes");
        attributes
                .addObject()
                .put("type", "KEY_VALUE")
                .put("label", "Incomplete details")
                .put("value", "Some operation details cannot be displayed.");
        attributes.addObject().put("type", "HEADING").put("label", "Proximity check");
        var op = parse(item);
        assertTrue(op.canApprove());
        assertEquals("Pending operation", op.title());
        assertEquals("restriction.warning.content", op.message());
        assertEquals(
                List.of(
                        new Field(
                                "Incomplete details",
                                "Some operation details cannot be displayed.",
                                false,
                                Field.Kind.SERVER),
                        new Field("", "Proximity check", false, Field.Kind.SECTION)),
                op.fields());

        form.remove("title");
        var incomplete = parse(item);
        assertEquals("", incomplete.title());
        assertEquals(new Field("", "", true, Field.Kind.INCOMPLETE), incomplete.fields().getLast());
        assertEquals("restriction.details.incomplete", incomplete.restriction());
        assertFalse(incomplete.linkEligible());
    }

    /**
     * Checks that a variable rate changes the reviewed snapshot even when the amount is unchanged.
     */
    @Test
    void exchangeRateFlagChangesTheSnapshotWithoutChangingTheAmountText() throws Exception {
        var item = operation();
        var conversion =
                ((ObjectNode) item.path("formData"))
                        .putArray("attributes")
                        .addObject()
                        .put("type", "AMOUNT_CONVERSION")
                        .put("label", "Exchange")
                        .put("sourceAmount", 1)
                        .put("sourceCurrency", "EUR")
                        .put("targetAmount", 25)
                        .put("targetCurrency", "CZK");
        var fixed = parse(item);
        conversion.put("dynamic", true);
        var variable = parse(item);
        assertEquals(new Field("Exchange", "1 EUR → 25 CZK", false), fixed.fields().getFirst());
        assertEquals(
                new Field("Exchange", "1 EUR → 25 CZK", false, Field.Kind.VARIABLE_RATE),
                variable.fields().getFirst());
        assertNotEquals(fixed, variable);
        assertArrayEquals(OperationCodec.approve(fixed), OperationCodec.approve(variable));
    }

    /** Checks when incomplete proximity instructions need a locally supplied label. */
    @Test
    void partialScanTextGetsALocalLabelOnlyWhenNeeded() throws Exception {
        var item = operation();
        var scan = item.putObject("ui").putObject("preApprovalScreen").put("type", "QR_SCAN");
        for (String part : List.of("heading", "message")) {
            scan.put(part, "Scan the code");
            var op = parse(item);
            assertEquals(
                    new Field("", "Scan the code", true, Field.Kind.PROXIMITY),
                    op.fields().getLast());
            assertEquals("restriction.proximity.required", op.restriction());
            scan.remove(part);
        }
        scan.put("heading", "Proximity check").put("message", "Scan the code");
        assertEquals(
                new Field("Proximity check", "Scan the code", true),
                parse(item).fields().getLast());
    }

    /** Requires explicit possession and knowledge permission under each supported policy name. */
    @Test
    void requiresExplicitPossessionAndKnowledgeAndAcceptsCurrentNames() throws Exception {
        var item = operation();
        var policy = item.remove("allowedSignatureType");
        assertFalse(parse(item).canApprove());
        item.set("allowedAuthenticationCodeType", policy);
        assertTrue(parse(item).canApprove());
        item.putObject("allowedSignatureType")
                .put("type", "2FA")
                .putArray("variants")
                .add("possession_biometry");
        var restricted = parse(item);
        assertFalse(restricted.canApprove());
        assertFalse(restricted.linkEligible());
        assertThrows(IllegalArgumentException.class, () -> OperationCodec.approve(restricted));
        assertDoesNotThrow(() -> OperationCodec.reject(restricted, RejectionReason.UNKNOWN));
        item.putObject("allowedSignatureType")
                .put("type", "1FA")
                .putArray("variants")
                .add("possession_knowledge");
        assertFalse(parse(item).canApprove());
    }

    /** Ensures proximity requirements prevent direct approval while preserving rejection. */
    @Test
    void proximityRequestsBlockPasswordOnlyFallbackAndKeepRejectionAvailable() throws Exception {
        var single = operation();
        single.putObject("ui").putObject("preApprovalScreen").put("type", "QR_SCAN");
        var multiple = operation();
        var screens = multiple.putObject("ui").putArray("preApprovalScreens");
        screens.addObject().put("type", "WARNING");
        screens.addObject().put("type", "QR_SCAN");
        var explicit = operation();
        explicit.putObject("proximityCheck");
        var uiFlag = operation();
        uiFlag.putObject("ui").putObject("proximityCheck");
        for (var item : List.of(single, multiple, explicit, uiFlag)) {
            var op = parse(item);
            assertEquals(item == single, op.linkEligible());
            assertTrue(op.restriction().contains(item == multiple ? "warning" : "proximity"));
            assertFalse(op.canApprove());
            assertThrows(IllegalArgumentException.class, () -> OperationCodec.approve(op));
            assertDoesNotThrow(
                    () -> OperationCodec.reject(op, RejectionReason.UNEXPECTED_OPERATION));
        }
    }

    /** Checks which server scan requirements a browser proof can fulfill. */
    @Test
    void onlySupportedScanScreensCanBeSatisfiedByADeepLink() throws Exception {
        var item = operation();
        var ui = item.putObject("ui");
        var scan =
                ui.putArray("preApprovalScreens")
                        .addObject()
                        .put("type", "QR_SCAN")
                        .put("id", "qr1")
                        .put("heading", "Read carefully")
                        .put("message", "Check the recipient");
        var op = parse(item);
        assertTrue(op.linkEligible());
        assertFalse(op.canApprove());
        assertEquals(
                new Operation.Field("Read carefully", "Check the recipient", true),
                op.fields().getLast());
        var legacy =
                ui.putObject("preApprovalScreen")
                        .put("type", "QR_SCAN")
                        .put("heading", "Read carefully")
                        .put("message", "Check the recipient");
        assertEquals(op, parse(item));
        legacy.put("message", "Different information");
        assertFalse(parse(item).linkEligible());
        ui.remove("preApprovalScreen");
        scan.putArray("elements");
        assertTrue(parse(item).linkEligible());
        for (String property :
                List.of(
                        "controls",
                        "elements",
                        "approvalType",
                        "image",
                        "backButton",
                        "unrecognized")) {
            scan.put(property, true);
            assertFalse(parse(item).linkEligible(), property);
            scan.remove(property);
        }
        scan.put("heading", "Misleading\u202etext");
        assertFalse(parse(item).linkEligible());
        scan.remove("heading");
        ui.put("blockApprovalOnCall", true);
        assertFalse(parse(item).linkEligible());
        ui.put("blockApprovalOnCall", false).put("flipButtons", "true");
        assertFalse(parse(item).linkEligible());
        ui.put("flipButtons", true);
        assertTrue(parse(item).linkEligible());
        assertTrue(parse(item).preApproval().flipButtons());
        var policy = item.remove("allowedSignatureType");
        assertFalse(parse(item).linkEligible());
        item.set("allowedSignatureType", policy);
        item.remove("formData");
        assertFalse(parse(item).linkEligible());
    }

    /** Synthetic payment with a legacy warning fallback and the modern four-step sequence. */
    static ObjectNode warningOperation() {
        var item =
                operation()
                        .put("id", "test-payment")
                        .put("data", "A1*A123.45EUR*IEXAMPLE")
                        .put("operationExpires", "2100-01-01T10:00:00+0000");
        var form = (ObjectNode) item.path("formData");
        var fields = form.putArray("attributes");
        fields.addObject()
                .put("type", "AMOUNT")
                .put("label", "Amount")
                .put("amount", 123.45)
                .put("amountFormatted", "123.45")
                .put("currency", "EUR")
                .put("currencyFormatted", "€")
                .put("valueFormatted", "€123.45")
                .put("id", "operation.amount");
        fields.addObject()
                .put("type", "KEY_VALUE")
                .put("id", "operation.account")
                .put("label", "To Account")
                .put("value", "EXAMPLE");
        item.set(
                "ui",
                JSON.readTree(
                        """
                {
                  "blockApprovalOnCall":false, "flipButtons":true,
                  "preApprovalScreen":{"type":"WARNING","approvalType":"SLIDER","heading":"Legacy",
                    "items":["Legacy detail"],"message":"Earlier app versions only"},
                  "preApprovalScreens":[
                    {"type":"WARNING","id":"intro","heading":"Unusual payment","message":"Review the transfer.",
                     "backButton":true,"image":"danger_in_security",
                     "elements":[{"type":"ALERT","style":"WARNING","text":"Consider declining."}],
                     "controls":{"flip":false,"axis":"HORIZONTAL",
                       "decline":{"type":"REJECT","text":"Decline payment"},
                       "approve":{"type":"BUTTON","text":"Continue"}}},
                    {"type":"WARNING","id":"reasons","heading":"Decline if…","message":"",
                     "elements":[
                       {"type":"LIST_ITEM","icon":"first_investment","text":"… you found an offer online."},
                       {"type":"LIST_ITEM","icon":"cryptocurrency","text":"… anyone requested a processing fee."},
                       {"type":"LIST_ITEM","icon":"person_block","text":"… you do not know the recipient."},
                       {"type":"LIST_ITEM","icon":"remove_person","text":"… someone is directing this transfer."},
                       {"type":"ALERT","style":"DANGER","text":"Beware of pressure to act immediately."}],
                     "controls":{"flip":false,"axis":"HORIZONTAL",
                       "decline":{"type":"REJECT","text":"Decline payment"},
                       "approve":{"type":"BUTTON","text":"Continue anyway","counter":5}}},
                    {"type":"WARNING","id":"contact","heading":"Are you sure?","message":"Contact the bank if unsure.",
                     "backButton":false,"elements":[
                       {"type":"BUTTON","action":"PHONE","actionSettings":"REJECT","href":"+12025550123","text":"Call"},
                       {"type":"LIST_ITEM","icon":"money_bag_outgoing_blue","text":"Immediate transfer."},
                       {"type":"LIST_ITEM","icon":"docs_blue","text":"You may need to file a claim."},
                       {"type":"LIST_ITEM","icon":"warning_tr_orange","text":"Recovery can be difficult."},
                       {"type":"ALERT","style":"DANGER","text":"Be careful on the phone."}],
                     "controls":{"flip":false,"axis":"VERTICAL",
                       "decline":{"type":"REJECT","text":"Decline payment"},
                       "approve":{"type":"SLIDER","text":"Confirm","counter":5}}},
                    {"type":"QR_SCAN","id":"scan","heading":"Scan the code","message":"Verify proximity."}
                  ]
                }
                """));
        return item;
    }

    /**
     * Requires both warning review and a matching browser proof for a sequence ending in a scan.
     */
    @Test
    void modernWarningsAndFinalScanRequireReviewAndAMatchingLink() throws Exception {
        var item = warningOperation();
        var op = parse(item);
        assertTrue(op.requiresLink());
        assertTrue(op.linkEligible());
        assertFalse(op.canApprove());
        assertTrue(op.needsReview());
        assertTrue(op.preApproval().flipButtons());
        var screens = op.preApproval().screens();
        assertEquals(
                List.of("intro", "reasons", "contact"),
                screens.stream().map(PreApproval.Screen::id).toList());
        assertTrue(screens.getFirst().backButton());
        assertEquals("danger_in_security", screens.getFirst().image());
        assertEquals(PreApproval.Kind.WARNING, screens.getFirst().elements().getFirst().kind());
        assertEquals(
                new PreApproval.Controls(false, false, "Decline payment", "Continue", false, 0),
                screens.getFirst().controls());
        assertEquals("", screens.get(1).message());
        assertEquals(5, screens.get(1).elements().size());
        assertEquals("first_investment", screens.get(1).elements().getFirst().icon());
        assertEquals(PreApproval.Kind.DANGER, screens.get(1).elements().getLast().kind());
        assertEquals(
                new PreApproval.Controls(
                        false, false, "Decline payment", "Continue anyway", false, 5),
                screens.get(1).controls());
        assertEquals(
                new PreApproval.Element(PreApproval.Kind.PHONE, "Call", "", "+12025550123"),
                screens.getLast().elements().getFirst());
        assertEquals(
                new PreApproval.Controls(true, false, "Decline payment", "Confirm", true, 5),
                screens.getLast().controls());
        assertEquals("123.45 EUR", op.fields().getFirst().value());
        assertEquals(
                new Operation.Field("Scan the code", "Verify proximity.", true),
                op.fields().getLast());
        assertThrows(IllegalArgumentException.class, () -> OperationCodec.approve(op));
        try (var proof = new ProximityProof(op.id(), "00123456")) {
            var body =
                    JSON.readTree(OperationCodec.approveLinked(op, proof, Instant.now()))
                            .path("requestObject");
            assertEquals("A1*A123.45EUR*IEXAMPLE", body.path("data").stringValue());
            assertEquals("00123456", body.at("/proximityCheck/otp").stringValue());
            assertFalse(body.has("ui"));
        }
        ((ObjectNode) item.path("ui")).remove("preApprovalScreen");
        assertEquals(op, parse(item));
        ((ObjectNode) item.at("/ui/preApprovalScreens/1/controls/approve")).put("counter", 7);
        assertNotEquals(
                op, parse(item), "A changed safeguard must invalidate the reviewed snapshot");
    }

    /** Checks warning review without a scan and independent button ordering on each screen. */
    @Test
    void warningsWithoutScanStillRequireReviewAndHonorIndependentButtonOrder() throws Exception {
        var item = warningOperation();
        ((ArrayNode) item.at("/ui/preApprovalScreens")).remove(3);
        ((ObjectNode) item.at("/ui/preApprovalScreens/0/controls")).put("flip", true);
        var op = parse(item);
        assertTrue(op.needsReview());
        assertTrue(op.canApprove());
        assertTrue(op.linkEligible());
        assertFalse(op.requiresLink());
        assertTrue(op.preApproval().flipButtons());
        assertTrue(op.preApproval().screens().getFirst().controls().flip());
        assertFalse(op.preApproval().screens().getLast().controls().flip());
    }

    /** Ensures unsupported safeguards cannot be bypassed by legacy screens or direct approval. */
    @Test
    void unsupportedOrMalformedSafeguardsNeverFallBackToLegacyOrDirectApproval() throws Exception {
        for (var entry :
                List.of(
                        List.of("0", "type", "QR_SCAN"),
                        List.of("0", "heading", "hidden\u202etext"),
                        List.of("0", "image", "https://example.test/"),
                        List.of("0", "backButton", "true"),
                        List.of("0/elements/0", "style", "UNKNOWN"),
                        List.of("1", "id", "intro"),
                        List.of("1", "message", "\u202eforged"),
                        List.of("1/controls", "axis", "UNKNOWN"),
                        List.of("1/controls/decline", "type", "BACK"),
                        List.of("1/controls/approve", "counter", "0"),
                        List.of("1/controls/approve", "text", "<html>action"),
                        List.of("1/controls/approve", "text", "x".repeat(25)),
                        List.of("2/elements/0", "href", "tel:+12025550123"),
                        List.of("2/elements/0", "href", "+12025550123;123"),
                        List.of("2/elements/0", "action", "LINK"),
                        List.of("2/elements/0", "actionSettings", "APPROVE"),
                        List.of("2/controls/approve", "type", "UNKNOWN"),
                        List.of("2/controls", "additional", "unsupported"),
                        List.of("3", "type", "UNKNOWN"))) {
            var item = warningOperation();
            ((ObjectNode) item.at("/ui/preApprovalScreens/" + entry.get(0)))
                    .put(entry.get(1), entry.get(2));
            assertBlocked(item);
        }
        var item = warningOperation();
        var approve = (ObjectNode) item.at("/ui/preApprovalScreens/2/controls/approve");
        approve.put("counter", -1);
        assertBlocked(item);
        approve.put("counter", 1.5);
        assertBlocked(item);
        approve.put("counter", Long.MAX_VALUE);
        assertBlocked(item);
        item = warningOperation();
        ((ObjectNode) item.at("/ui/preApprovalScreens/0")).remove("controls");
        assertBlocked(item);
        item = warningOperation();
        ((ObjectNode) item.path("ui")).put("blockApprovalOnCall", true);
        assertBlocked(item);
    }

    /** Verifies that an unsupported item remains visible with approval disabled. */
    private static void assertBlocked(ObjectNode item) throws Exception {
        var op = parse(item);
        assertFalse(op.canApprove());
        assertFalse(op.linkEligible());
        assertTrue(op.restriction().startsWith("restriction."));
        assertDoesNotThrow(() -> OperationCodec.reject(op, RejectionReason.UNKNOWN));
    }

    /**
     * Checks that operations without review screens support direct and matching linked approval.
     */
    @Test
    void noPreApprovalScreenAllowsEitherDirectOrMatchingLinkedApproval() throws Exception {
        var emptyScreens = operation();
        emptyScreens.putObject("ui").putArray("preApprovalScreens");
        for (var item : List.of(operation(), emptyScreens)) {
            var op = parse(item);
            assertTrue(op.canApprove());
            assertTrue(op.linkEligible());
            assertFalse(
                    JSON.readTree(OperationCodec.approve(op))
                            .path("requestObject")
                            .has("proximityCheck"));
            try (var proof = new ProximityProof("op-1", "00123456");
                    var wrong = new ProximityProof("op-2", "00123456")) {
                var now = Instant.now();
                var body =
                        JSON.readTree(OperationCodec.approveLinked(op, proof, now))
                                .path("requestObject");
                assertEquals("op-1", body.path("id").stringValue());
                assertEquals(DATA, body.path("data").stringValue());
                assertEquals("DEEPLINK", body.at("/proximityCheck/type").stringValue());
                assertEquals("00123456", body.at("/proximityCheck/otp").stringValue());
                assertThrows(
                        IllegalArgumentException.class,
                        () -> OperationCodec.approveLinked(op, wrong, now));
            }
        }
    }

    /**
     * Verifies that linked approval preserves the original operation data and leading OTP zeros.
     */
    @Test
    void linkedApprovalUsesOriginalDataAndPreservesLeadingZeros() throws Exception {
        var item = operation();
        item.putObject("ui").putObject("preApprovalScreen").put("type", "QR_SCAN");
        var linked = parse(item);
        item.putObject("ui").putObject("preApprovalScreen").put("type", "WARNING");
        var blocked = parse(item);
        assertFalse(blocked.linkEligible());
        Instant now = Instant.parse("2026-12-23T12:00:00Z");
        try (var proof = new ProximityProof("op-1", "00123456");
                var wrong = new ProximityProof("op-2", "00123456")) {
            var body =
                    JSON.readTree(OperationCodec.approveLinked(linked, proof, now))
                            .path("requestObject");
            assertEquals(DATA, body.path("data").stringValue());
            assertEquals("op-1", body.path("id").stringValue());
            var check = body.path("proximityCheck");
            assertEquals("00123456", check.path("otp").stringValue());
            assertEquals("DEEPLINK", check.path("type").stringValue());
            assertEquals("2026-12-23T12:00:00.000Z", check.path("timestampSent").stringValue());
            assertFalse(Instant.parse(check.path("timestampReceived").stringValue()).isAfter(now));
            assertThrows(
                    IllegalArgumentException.class,
                    () -> OperationCodec.approveLinked(blocked, proof, now));
            assertThrows(
                    IllegalArgumentException.class,
                    () -> OperationCodec.approveLinked(linked, wrong, now));
            assertFalse(
                    JSON.readTree(OperationCodec.reject(linked, RejectionReason.UNKNOWN))
                            .path("requestObject")
                            .has("proximityCheck"));
        }
    }

    /** Checks that undisplayable details or unsupported safeguards prevent approval. */
    @Test
    void disablesApprovalWhenContentOrSafeguardsCannotBeShown() throws Exception {
        var item = operation();
        item.putObject("ui").putObject("preApprovalScreen").put("type", "WARNING");
        assertFalse(parse(item).canApprove());
        item.remove("ui");
        var form = (ObjectNode) item.path("formData");
        form.putArray("attributes").addObject().put("type", "IMAGE").put("label", "Check");
        assertFalse(parse(item).canApprove());
        form.putArray("attributes").addObject().put("type", "KEY_VALUE").put("label", "Account");
        assertFalse(parse(item).canApprove());
        form.putArray("attributes");
        form.put("message", "Invisible override\u202e1234");
        var hidden = parse(item);
        assertFalse(hidden.canApprove());
        assertFalse(hidden.message().contains("\u202e"));
        item.remove("formData");
        assertFalse(parse(item).canApprove());
    }

    /** Rejects malformed envelopes, ambiguous fields and duplicate pending operations. */
    @Test
    void rejectsMalformedAmbiguousOrDuplicateResponses() throws Exception {
        assertTrue(OperationCodec.parse(envelope("")).isEmpty());
        String item = operation().toString();
        assertThrows(IOException.class, () -> OperationCodec.parse(envelope(item + "," + item)));
        assertThrows(
                IOException.class,
                () -> OperationCodec.parse(envelope("{\"id\":\"x\",\"id\":\"y\"}")));
        assertThrows(IOException.class, () -> OperationCodec.parse("{}".getBytes(UTF_8)));
        assertThrows(IOException.class, () -> OperationCodec.parse(new byte[0]));
        assertThrows(IOException.class, () -> OperationCodec.parse("invalid".getBytes(UTF_8)));
        assertThrows(IOException.class, () -> parse(operation().put("data", 42)));
        assertThrows(IOException.class, () -> parse(operation().put("id", "")));
        assertThrows(
                IOException.class, () -> parse(operation().put("operationExpires", "tomorrow")));
    }
}
