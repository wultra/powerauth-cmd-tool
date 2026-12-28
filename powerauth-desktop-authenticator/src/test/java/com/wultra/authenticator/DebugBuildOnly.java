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

package com.wultra.authenticator;

import com.wultra.authenticator.diagnostics.BuildFeatures;

import org.junit.jupiter.api.extension.ConditionEvaluationResult;
import org.junit.jupiter.api.extension.ExecutionCondition;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.extension.ExtensionContext;

import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;

/**
 * Use only for tests that exercise the optional diagnostic viewer or its output.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
@Retention(RetentionPolicy.RUNTIME)
@ExtendWith(DebugBuildOnly.Condition.class)
public @interface DebugBuildOnly {
    /**
     * Enables tests against the diagnostic viewer only in builds that include it.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    final class Condition implements ExecutionCondition {
        /**
         * Reports the build setting to JUnit so skipped diagnostics tests have a visible reason.
         */
        @Override
        public ConditionEvaluationResult evaluateExecutionCondition(ExtensionContext context) {
            return BuildFeatures.DEBUG_ENABLED
                    ? ConditionEvaluationResult.enabled("Debug feature included")
                    : ConditionEvaluationResult.disabled("Debug feature excluded at build time");
        }
    }
}
