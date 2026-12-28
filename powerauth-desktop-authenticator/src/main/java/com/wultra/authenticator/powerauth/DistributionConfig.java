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

import com.wultra.authenticator.branding.Support;
import com.wultra.authenticator.core.Distribution;

import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.io.InputStream;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Only packaged metadata is read here. Missing or invalid settings must never silently unlock a
 * build.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class DistributionConfig {
    private static final Set<String> FIELDS =
            Set.of(
                    "publisher",
                    "packageId",
                    "storageNamespace",
                    "linkScheme",
                    "verifiedDomains",
                    "appleTeamId",
                    "distributionMode",
                    "updateChannel",
                    "updateUrl",
                    "lockedProfile",
                    "features");
    private static final Pattern ID = Pattern.compile("[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*");
    private static final Pattern HOST =
            Pattern.compile("(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}");

    /** Prevents instantiation of the packaged settings reader. */
    private DistributionConfig() {}

    /**
     * Validates the package identity, link handlers, update settings and feature limits. Custom
     * packages must use a separate storage namespace and link scheme. Domain checks here cover
     * syntax only.
     *
     * @throws IOException if the packaged metadata is missing or invalid
     */
    static Distribution read(InputStream input) throws IOException {
        if (input == null) throw new IOException("Missing distribution.json");
        var root = Config.readJson(input);
        require(root.isObject() && FIELDS.containsAll(root.propertyNames()), "settings");
        var base = Distribution.DEFAULT;
        String publisher = Config.text(root, "publisher", base.publisher());
        require(
                publisher.matches("[\\p{L}\\p{N}][\\p{L}\\p{M}\\p{N} ._&'(),-]{0,95}"),
                "publisher");
        String id = identifier(root, "packageId", base.packageId());
        String namespace = identifier(root, "storageNamespace", id);
        boolean standard = id.equals(base.packageId());
        require(standard || !namespace.equals(base.storageNamespace()), "storageNamespace");
        require(
                !namespace.matches("(?:con|prn|aux|nul|com[0-9]|lpt[0-9])\\..*"),
                "storageNamespace");

        String scheme = standard ? base.linkScheme() : "";
        if (root.has("linkScheme")) {
            var value = root.get("linkScheme");
            require(value.isString(), "linkScheme");
            scheme = value.asString();
            // Require a namespaced scheme and never let a customer claim the standard handler.
            require(
                    scheme.isEmpty()
                            || (scheme.matches("[a-z][a-z0-9]{0,30}(?:[.-][a-z0-9]+)+")
                                    && scheme.length() <= 64
                                    && (standard || !scheme.equals(base.linkScheme()))),
                    "linkScheme");
        }
        var domains = new LinkedHashSet<String>();
        if (root.has("verifiedDomains")) {
            var hosts = root.get("verifiedDomains");
            require(hosts.isArray() && hosts.size() <= 32, "verifiedDomains");
            for (var host : hosts) {
                require(
                        host.isString()
                                && host.asString().length() <= 253
                                && HOST.matcher(host.asString()).matches()
                                && domains.add(host.asString()),
                        "verifiedDomains");
            }
        }
        String team = root.has("appleTeamId") ? Config.text(root, "appleTeamId", null) : null;
        require(team == null || team.matches("[A-Z0-9]{10}"), "appleTeamId");
        String mode = Config.text(root, "distributionMode", base.distributionMode());
        require(Set.of("managed", "direct", "store").contains(mode), "distributionMode");
        String channel = Config.text(root, "updateChannel", base.updateChannel());
        require(channel.matches("[a-z0-9][a-z0-9._-]{0,31}"), "updateChannel");
        String url = root.has("updateUrl") ? Config.text(root, "updateUrl", null) : null;
        if (url != null) {
            require(!mode.equals("managed"), "updateUrl");
            try {
                Support.https(url);
            } catch (IllegalArgumentException invalid) {
                throw new IOException("Invalid distribution updateUrl");
            }
        }
        return new Distribution(
                publisher,
                id,
                namespace,
                scheme,
                List.copyOf(domains),
                team,
                mode,
                channel,
                url,
                Config.flag(root, "lockedProfile", false, "distribution"),
                Config.features(root.get("features")));
    }

    /** Reads a lowercase dotted package or storage identifier of at most 64 characters. */
    private static String identifier(JsonNode root, String field, String fallback)
            throws IOException {
        String value = Config.text(root, field, fallback);
        require(value.length() <= 64 && value.contains(".") && ID.matcher(value).matches(), field);
        return value;
    }

    /** Reports the offending setting by name without echoing its value. */
    private static void require(boolean valid, String field) throws IOException {
        if (!valid) throw new IOException("Invalid distribution " + field);
    }
}
