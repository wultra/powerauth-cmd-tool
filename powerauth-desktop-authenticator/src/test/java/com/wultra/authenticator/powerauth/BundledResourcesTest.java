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

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.wultra.authenticator.ui.BrandIcons;
import com.wultra.authenticator.ui.BrandText;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Path;
import java.security.Security;
import java.util.List;

/**
 * Checks the resources selected by Maven without opening a window, vault or network connection.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class BundledResourcesTest {
    /** Rejects missing or invalid brand and distribution files before packaging a customer build. */
    @Test
    void brandAndDistributionAreUsable() throws IOException {
        assertNotNull(Config.class.getResource("/distribution.json"));
        assertNotNull(Config.class.getResource("/branding/branding.json"));
        Config.bundledDistribution();
        Config.bundledBranding();
        BrandIcons.validate();
        BrandText.load();
    }

    /** Keep the application license and supplemental notices available in plain JAR builds. */
    @Test
    void includesRuntimeNotices() throws IOException {
        for (String resource :
                List.of(
                        "LICENSE.txt",
                        "third-party/THIRD-PARTY.md",
                        "third-party/EPL-2.0.md",
                        "third-party/NettyHttpAuthenticator-LICENSE.txt",
                        "third-party/JNA-LICENSE.txt",
                        "third-party/libffi-LICENSE.txt",
                        "third-party/BouncyCastle-LICENSE.txt",
                        "third-party/ReactiveStreams-LICENSE.txt",
                        "third-party/SLF4J-LICENSE.txt")) {
            try (var stream = Config.class.getResourceAsStream("/META-INF/" + resource)) {
                assertNotNull(stream, resource);
                assertTrue(stream.read() != -1, resource);
            }
        }
    }

    /** Only the standard, unlocked template may defer profile selection to the file chooser. */
    @Test
    void embeddedDeploymentIsValid() throws IOException {
        Path defaults = Path.of("src/main/resources").toAbsolutePath();
        Path selected = Path.of(System.getProperty("config.dir", defaults.toString()));
        try (var input = Config.class.getResourceAsStream("/authenticator.json")) {
            assertNotNull(input, "Expected authenticator.json in the configuration directory");
            if (selected.toAbsolutePath().normalize().equals(defaults)
                    && !Config.bundledDistribution().lockedProfile()
                    && "REPLACE_WITH_MOBILE_SDK_CONFIG"
                            .equals(Config.readJson(input).path("mobileSdkConfig").asString(""))) {
                return;
            }
        }
        Security.addProvider(new BouncyCastleProvider());
        Config.load(null);
    }
}
