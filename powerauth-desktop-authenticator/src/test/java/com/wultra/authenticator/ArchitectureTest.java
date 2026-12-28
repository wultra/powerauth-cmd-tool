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

import com.wultra.authenticator.core.Client;

import org.junit.jupiter.api.Test;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.spi.ToolProvider;

/**
 * Inspect the compiled application in either a classes directory or the shipped JAR.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class ArchitectureTest {
    private static final String ROOT = ArchitectureTest.class.getPackageName() + ".";
    // Direct dependencies between application packages. The root launcher assembles them.
    private static final Map<String, Set<String>> DEPENDENCIES =
            Map.of(
                    "branding", Set.of(),
                    "core", Set.of(),
                    "diagnostics", Set.of(),
                    "ui", Set.of("branding", "core", "diagnostics"),
                    "desktop", Set.of("branding", "core"),
                    "links", Set.of("core", "diagnostics", "storage"),
                    "network", Set.of("core", "diagnostics"),
                    "storage", Set.of("core"),
                    "powerauth", Set.of("branding", "core", "network", "storage"));

    /** Checks every compiled dependency against the allowed package and JDK module boundaries. */
    @Test
    void dependenciesFollowTheApplicationBoundaries() throws Exception {
        var location = Client.class.getProtectionDomain().getCodeSource().getLocation();
        var jdeps = ToolProvider.findFirst("jdeps").orElseThrow();
        var output = new StringWriter();
        var writer = new PrintWriter(output);
        int result =
                jdeps.run(
                        writer,
                        writer,
                        "-q",
                        "-v",
                        "--multi-release",
                        "21",
                        "--ignore-missing-deps",
                        Path.of(location.toURI()).toString());
        assertEquals(0, result, output::toString);

        var checked = new HashSet<String>();
        for (String line : output.toString().lines().toList()) {
            // jdeps -v prints "source.Class -> target.Class module-or-archive".
            String[] edge = line.strip().split("\\s+", 4);
            if (edge.length != 4 || !edge[1].equals("->") || !edge[0].startsWith(ROOT)) continue;
            // Maven may emit empty metadata classes for package documentation.
            if (edge[0].endsWith(".package-info")) continue;
            String layer = applicationPackage(edge[0]);
            if (layer.isEmpty()) {
                assertEquals(
                        ROOT + "Authenticator",
                        edge[0].split("[$]", 2)[0],
                        "Only the application entry point belongs in the root package");
            } else {
                checked.add(layer);
            }
            assertTrue(allowed(layer, edge[2], edge[3]), line);
        }
        assertEquals(DEPENDENCIES.keySet(), checked, "All application layers must be inspected.");
    }

    /**
     * Returns the package below the application namespace, or the empty string for the launcher.
     */
    private static String applicationPackage(String className) {
        String relative = className.substring(ROOT.length());
        int separator = relative.lastIndexOf('.');
        return separator < 0 ? "" : relative.substring(0, separator);
    }

    /** Decides whether a compiled reference is part of the permitted dependency graph. */
    private static boolean allowed(String layer, String target, String module) {
        if (target.startsWith(ROOT)) {
            String dependency = applicationPackage(target);
            if (layer.isEmpty())
                return dependency.isEmpty() || DEPENDENCIES.containsKey(dependency);
            if (!DEPENDENCIES.containsKey(layer)) return false;
            if (layer.equals(dependency)) return true;
            if (!DEPENDENCIES.get(layer).contains(dependency)) return false;
            if (layer.equals("links") && dependency.equals("storage")) {
                return target.equals(ROOT + "storage.PrivateDirectory");
            }
            // Desktop indicators can observe snapshots, but cannot drive the controller.
            if (layer.equals("desktop"))
                return !target.startsWith(ROOT + "core.Controller")
                        && !target.startsWith(ROOT + "core.Ui$Actions");
            // Other adapters do not depend on the presentation contract.
            return layer.equals("ui")
                    || !target.startsWith(ROOT + "core.Ui")
                            && !target.startsWith(ROOT + "core.Controller");
        }
        // A URI is a value object. Only the user's explicit Help action can open it with
        // Desktop.browse.
        if (target.equals("java.net.URI") && (layer.equals("branding") || layer.equals("ui")))
            return true;
        boolean base =
                module.equals("java.base")
                        && !target.startsWith("java.net.")
                        && !target.startsWith("javax.net.");
        return switch (layer) {
            case "" -> true;
            case "desktop" ->
                    base || module.equals("java.desktop") || target.startsWith("com.sun.jna.");
            case "links" -> module.equals("java.base") || module.equals("java.desktop");
            case "branding", "core" -> base;
            case "ui" ->
                    base || module.equals("java.desktop") || module.equals("java.datatransfer");
            case "powerauth", "network", "storage", "diagnostics" ->
                    !target.startsWith("javax.swing.") && !target.startsWith("java.awt.");
            default -> false;
        };
    }
}
