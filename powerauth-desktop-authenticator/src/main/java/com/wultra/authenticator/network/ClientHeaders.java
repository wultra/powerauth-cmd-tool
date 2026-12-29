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

import com.sun.jna.Memory;
import com.sun.jna.platform.mac.SystemB;
import com.sun.jna.platform.unix.LibCAPI.size_t;
import com.wultra.authenticator.core.Distribution;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Desktop identity in the PowerAuthNetworking header format. No host name, account or serial
 * number.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class ClientHeaders {
    private static final Pattern VERSION = Pattern.compile("^\\d{1,5}(?:\\.\\d{1,5}){0,3}");
    public static final String APP_VERSION = applicationVersion();
    private static final String DEVICE = device();
    private static volatile Map<String, String> headers =
            forLanguage("en", Distribution.DEFAULT_PACKAGE_ID);

    /** Keeps one header snapshot for all transports. */
    private ClientHeaders() {}

    /** Classpath launches have no JAR manifest. Maven supplies the same version as a resource. */
    private static String applicationVersion() {
        var packaged = ClientHeaders.class.getPackage().getImplementationVersion();
        if (packaged != null) return version(packaged, "unknown");
        try (var input = ClientHeaders.class.getResourceAsStream("/desktop-version.txt")) {
            if (input == null) return "unknown";
            var value = new String(input.readAllBytes(), StandardCharsets.US_ASCII);
            return version(value.strip(), "unknown");
        } catch (IOException unavailable) {
            return "unknown";
        }
    }

    /** Publish both values at once, so an in-flight request never mixes languages. */
    public static void setLanguage(String bcp47) {
        setLanguage(bcp47, Distribution.DEFAULT_PACKAGE_ID);
    }

    /**
     * Validates the BCP 47 tag and publishes the language and application identity as one immutable
     * pair.
     *
     * @param bcp47 language selected in the desktop app
     * @param packageId application identifier from the distribution settings
     */
    public static void setLanguage(String bcp47, String packageId) {
        var locale = new Locale.Builder().setLanguageTag(bcp47).build();
        if (locale.getLanguage().isEmpty())
            throw new IllegalArgumentException("Expected a language tag.");
        headers = forLanguage(locale.toLanguageTag(), packageId);
    }

    /** Returns a stable pair of headers for the lifetime of a request. */
    static Map<String, String> snapshot() {
        return headers;
    }

    /** Uses the same language tag in the user agent and the Accept-Language header. */
    private static Map<String, String> forLanguage(String language, String packageId) {
        String agent =
                "PowerAuthNetworking/2.0.0 ("
                        + language
                        + "; unknown) "
                        + packageId
                        + "/"
                        + APP_VERSION
                        + " ("
                        + DEVICE
                        + ")";
        return Map.of("Accept-Language", language, "User-Agent", agent);
    }

    /** Describes the OS version and model family using the mobile networking format. */
    private static String device() {
        String os = System.getProperty("os.name", "");
        String release = version(System.getProperty("os.version"), "unknown");
        if (os.startsWith("Mac")) return "Apple; macOS/" + release + "; " + macModel();
        String system =
                os.startsWith("Windows") ? "Windows" : os.startsWith("Linux") ? "Linux" : "Desktop";
        return "unknown; " + system + "/" + release + "; PC";
    }

    /** Extracts up to four leading numeric version components or returns the supplied fallback. */
    private static String version(String input, String fallback) {
        if (input == null) return fallback;
        var match = VERSION.matcher(input);
        return match.find() ? match.group() : fallback;
    }

    /**
     * Reads the bounded macOS hardware model identifier and falls back to a generic Mac label if
     * unavailable or malformed.
     */
    private static String macModel() {
        // hw.model identifies the product family. Limit both the native read and the accepted
        // format.
        try (var buffer = new Memory(64)) {
            var length = new size_t.ByReference(buffer.size());
            if (SystemB.INSTANCE.sysctlbyname("hw.model", buffer, length, null, size_t.ZERO) == 0
                    && length.longValue() > 1
                    && length.longValue() <= buffer.size()) {
                var value =
                        new String(
                                buffer.getByteArray(0, (int) length.longValue() - 1),
                                StandardCharsets.US_ASCII);
                if (value.matches("(?:Mac|iMac|VirtualMac|Xserve)[A-Za-z]*[0-9]+,[0-9]+"))
                    return value;
            }
        } catch (RuntimeException | LinkageError unavailable) {
            // A restricted runtime can still send a generic Mac identifier.
        }
        return "Mac";
    }
}
