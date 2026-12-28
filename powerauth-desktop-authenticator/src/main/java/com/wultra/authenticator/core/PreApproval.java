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

package com.wultra.authenticator.core;

import java.util.List;

/**
 * Display and interaction requirements are part of the immutable operation snapshot.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public record PreApproval(boolean flipButtons, List<Screen> screens) {
    public static final PreApproval NONE = new PreApproval(false, List.of());

    /** Preserves the required screen order independently of the caller's list. */
    public PreApproval {
        screens = List.copyOf(screens);
    }

    /**
     * Chooses how a warning element is presented and whether it offers a phone action.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    public enum Kind {
        LIST_ITEM,
        WARNING,
        DANGER,
        PHONE
    }

    /**
     * Describes one warning item with its text and optional icon or phone destination.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    public record Element(Kind kind, String text, String icon, String phone) {
        /** Identifies the kind of element without exposing the message or phone number. */
        @Override
        public String toString() {
            return "Element[" + kind + "]";
        }
    }

    /**
     * Defines button order and labels, the required confirmation gesture and the delay in seconds.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    public record Controls(
            boolean vertical,
            boolean flip,
            String decline,
            String approve,
            boolean slider,
            int counter) {}

    /**
     * Groups one warning's content, navigation policy and confirmation requirements.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    public record Screen(
            String id,
            String heading,
            String message,
            String image,
            boolean backButton,
            List<Element> elements,
            Controls controls) {
        /** Keeps the elements in the exact order presented for review. */
        public Screen {
            elements = List.copyOf(elements);
        }

        /** Omits the warning text and contact details from diagnostic output. */
        @Override
        public String toString() {
            return "Screen[redacted]";
        }
    }
}
