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

import static org.junit.jupiter.api.Assertions.*;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.LoggerContext;

import org.junit.jupiter.api.Test;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.spi.SLF4JServiceProvider;

import java.util.ServiceLoader;

/**
 * The app's diagnostic window is the only intended place for opt-in protocol traces.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class FrameworkLoggingTest {
    /**
     * Checks that Logback is the only SLF4J provider and that framework logging starts disabled.
     */
    @Test
    void logbackIsTheOnlyProviderAndFrameworkLoggingIsOff() {
        assertEquals(1, ServiceLoader.load(SLF4JServiceProvider.class).stream().count());
        var context = assertInstanceOf(LoggerContext.class, LoggerFactory.getILoggerFactory());
        assertEquals(Level.OFF, context.getLogger(Logger.ROOT_LOGGER_NAME).getLevel());
        assertFalse(context.getLogger("com.wultra.security.powerauth.lib.cmd").isErrorEnabled());
    }
}
