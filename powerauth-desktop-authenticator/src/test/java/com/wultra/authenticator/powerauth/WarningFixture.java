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

import tools.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Exercise the real Mobile Token mapping in desktop tests, without a network or wall-clock sleeps.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class WarningFixture {
    /** Decodes a payment with review screens, optionally removing approval countdowns. */
    public static Operation payment(boolean countdowns) throws IOException {
        var item = OperationCodecTest.warningOperation();
        if (!countdowns) {
            for (var screen : item.at("/ui/preApprovalScreens")) {
                if (screen.at("/controls/approve") instanceof ObjectNode control)
                    control.remove("counter");
            }
        }
        var json = "{\"status\":\"OK\",\"responseObject\":[" + item + "]}";
        return OperationCodec.parse(json.getBytes(StandardCharsets.UTF_8)).getFirst();
    }
}
