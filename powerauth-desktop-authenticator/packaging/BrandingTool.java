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

import com.wultra.authenticator.branding.Branding;
import com.wultra.authenticator.branding.Palette;
import com.wultra.authenticator.core.Distribution;
import com.wultra.authenticator.powerauth.Config;
import com.wultra.authenticator.ui.BrandIcons;
import com.wultra.authenticator.ui.BrandText;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Properties;

/**
 * Packaging and preview builds share the application's parser and bundled artwork.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class BrandingTool {
    /** Reads the bundled customer assets and emits the settings requested by a packaging script. */
    public static void main(String[] args) throws IOException {
        Branding brand = Config.bundledBranding();
        BrandIcons.validate();
        BrandText.load();
        if (args.length == 2 && args[0].equals("--preview")) {
            Properties settings = new Properties();
            settings.setProperty("displayName", brand.displayName());
            var build = Config.bundledDistribution();
            settings.setProperty("publisher", build.publisher());
            settings.setProperty("channel", build.updateChannel());
            if (build.updateUrl() != null) settings.setProperty("updateUrl", build.updateUrl());
            brand.light().forEach((key, color) -> settings.setProperty("light." + key, color));
            brand.dark().forEach((key, color) -> settings.setProperty("dark." + key, color));
            try (var stream = Files.newOutputStream(Path.of(args[1]))) {
                settings.store(stream, "Preview appearance");
            }
        } else if (args.length == 2 && args[0].equals("--metadata")) {
            // Keep each validated literal in a separate file. Never source shell text from the
            // customer.
            var build = Config.bundledDistribution();
            var dir = Path.of(args[1]);
            Files.writeString(dir.resolve("package-id"), build.packageId());
            Files.writeString(dir.resolve("publisher"), build.publisher());
            Files.writeString(dir.resolve("link-scheme"), build.linkScheme());
            Files.writeString(
                    dir.resolve("links-enabled"), Boolean.toString(build.supportsLinks()));
        } else if (args.length == 1 && args[0].equals("--name")) {
            String name = brand.displayName();
            if (!name.matches("[\\p{L}\\p{N}][\\p{L}\\p{M}\\p{N} ._&'()-]*")
                    || name.endsWith(".")) {
                throw new IllegalArgumentException(
                        "Choose a displayName suitable for a native application filename.");
            }
            System.out.print(name);
        } else if (args.length == 2 && args[0].equals("--assets")) {
            export(brand, Path.of(args[1]));
        } else {
            throw new IllegalArgumentException(
                    "Use --name, --metadata <directory>, --preview <file> or --assets <directory>.");
        }
    }

    /** Writes the resolved brand assets for use outside the Java client. */
    private static void export(Branding brand, Path output) throws IOException {
        var build = Config.bundledDistribution();
        String id = build.packageId();
        String desktop = Files.readString(Path.of("packaging", "com.wultra.authenticator.desktop"));
        if (!id.equals(Distribution.DEFAULT_PACKAGE_ID)) {
            desktop = desktop.replace("/opt/wultra-authenticator/", "/opt/" + id + "/");
        }
        String name = brand.displayName();
        Files.writeString(
                output.resolve(id + ".desktop"),
                desktop.replace(
                        "Name=" + Branding.DEFAULT.displayName(),
                        "Name=" + name.replace("\\", "\\\\")));
        if (!build.supportsLinks()) return;
        if (!build.verifiedDomains().isEmpty()) exportDomains(build, output);
        // Never send a test OTP to an HTTPS endpoint if the installed app cannot open the link.
        if (build.linkScheme().isEmpty()) return;

        // The name is substituted only in HTML text nodes. The browser never loads the deployment
        // profile.
        String html = Files.readString(Path.of("examples/browser-link.html"));
        String icon =
                Base64.getEncoder()
                        .encodeToString(
                                Files.readAllBytes(output.resolve("wultra-authenticator.png")));
        String image =
                "<img width=\"32\" height=\"32\" alt=\"\" src=\"data:image/png;base64,"
                        + icon
                        + "\">";
        String primary = String.format("#%06x", Palette.PRIMARY_FILL.rgb(brand.light(), false));
        String text = String.format("#%06x", Palette.ACTION_TEXT.rgb(brand.light(), false));
        html =
                html.replace(
                                Distribution.DEFAULT_SCHEME + "://operation",
                                build.linkScheme() + "://operation")
                        .replace("#c61660", primary)
                        .replace("#a0124e", primary)
                        .replace("color: white; gap: 8px", "color: " + text + "; gap: 8px")
                        .replaceFirst("(?s)<!-- logo -->.*?<!-- /logo -->", image)
                        .replace(
                                Branding.DEFAULT.displayName(),
                                name.replace("&", "&amp;")
                                        .replace("<", "&lt;")
                                        .replace(">", "&gt;"));
        Files.writeString(output.resolve("browser-link.html"), html);
    }

    /**
     * Templates for a signed distribution. Ownership is established by the OS and website, never by
     * JSON alone.
     */
    private static void exportDomains(Distribution build, Path output) throws IOException {
        var entries = new StringBuilder();
        for (String domain : build.verifiedDomains()) {
            entries.append("    <string>applinks:").append(domain).append("</string>\n");
        }
        Files.writeString(
                output.resolve("associated-domains.entitlements"),
                """
                <?xml version="1.0" encoding="UTF-8"?>
                <plist version="1.0">
                <dict>
                  <key>com.apple.developer.associated-domains</key>
                  <array>
                %s  </array>
                </dict>
                </plist>
                """
                        .formatted(entries));
        if (build.appleTeamId() != null) {
            Files.writeString(
                    output.resolve("apple-app-site-association"),
                    """
                    {
                      "applinks": {
                        "details": [{
                          "appIDs": ["%s.%s"],
                          "components": [{"/": "/operation"}]
                        }]
                      }
                    }
                    """
                            .formatted(build.appleTeamId(), build.packageId()));
        }
    }
}
