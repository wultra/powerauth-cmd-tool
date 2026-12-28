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

import static com.wultra.authenticator.diagnostics.BuildFeatures.DEBUG_ENABLED;

import com.wultra.authenticator.core.Controller;
import com.wultra.authenticator.core.Distribution;
import com.wultra.authenticator.core.Language;
import com.wultra.authenticator.core.Ui;
import com.wultra.authenticator.desktop.DesktopAlerts;
import com.wultra.authenticator.desktop.WindowAppearance;
import com.wultra.authenticator.diagnostics.Diagnostics;
import com.wultra.authenticator.links.OperationLinks;
import com.wultra.authenticator.links.PortableLinks;
import com.wultra.authenticator.network.ClientHeaders;
import com.wultra.authenticator.powerauth.Config;
import com.wultra.authenticator.powerauth.PowerAuthClient;
import com.wultra.authenticator.ui.BrandIcons;
import com.wultra.authenticator.ui.BrandStyle;
import com.wultra.authenticator.ui.BrandText;
import com.wultra.authenticator.ui.DesktopView;
import com.wultra.authenticator.ui.I18n;
import com.wultra.authenticator.ui.ProfileChooser;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.awt.Desktop;
import java.awt.GraphicsEnvironment;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Path;
import java.security.Security;
import java.util.concurrent.atomic.AtomicReference;
import java.util.prefs.Preferences;

import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;

/**
 * Starts the desktop client and connects the selected deployment to the controller, native services
 * and Swing views.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class Authenticator {
    private static final String DARK_MODE = "darkMode";
    private static final String LANGUAGE = "language";

    /** Keeps application startup behind the static entry point. */
    private Authenticator() {}

    /**
     * Command-line settings validated before a deployment is opened.
     *
     * @author Petr Dvorak, petr@wultra.com
     * @param config optional path to the deployment profile
     * @param debug whether to enable the diagnostic viewer at startup
     * @param unmasked whether to permit sensitive values in the debug trace
     */
    public record Options(Path config, boolean debug, boolean unmasked) {
        /**
         * Accepts each option once and requires explicit debugging for unmasked capture.
         *
         * @param args launcher arguments excluding the separate browser handoff mode
         * @return the validated launch options
         * @throws IllegalArgumentException if a flag is unavailable, repeated or missing a value
         */
        public static Options parse(String[] args) {
            Path config = null;
            boolean debug = false, unmasked = false;
            for (int i = 0; i < args.length; i++) {
                if (DEBUG_ENABLED && "--debug".equals(args[i]) && !debug) {
                    debug = true;
                } else if (DEBUG_ENABLED && "--unmasked".equals(args[i]) && !unmasked) {
                    unmasked = true;
                } else if ("--config".equals(args[i])
                        && config == null
                        && i + 1 < args.length
                        && !args[i + 1].isBlank()
                        && !args[i + 1].startsWith("--")) {
                    config = Path.of(args[++i]);
                } else {
                    throw new IllegalArgumentException();
                }
            }
            if (unmasked && !debug) throw new IllegalArgumentException();
            return new Options(config, debug, unmasked);
        }
    }

    /**
     * Starts a desktop session or forwards a browser request to the existing instance.
     *
     * @param args optional deployment and diagnostics switches or the native handoff flag
     * @throws Exception if the bundled configuration, resources or Swing startup fail
     */
    public static void main(String[] args) throws Exception {
        // The native launcher and profile chooser exist before a deployment is selected.
        var build = Config.bundledDistribution();
        var packaged = Config.bundledBranding();
        System.setProperty("apple.awt.application.name", packaged.displayName());
        String saved = preference(build, LANGUAGE);
        Language language = Language.preferred(Language.DEFAULTS, saved);
        boolean portable =
                PortableLinks.supported(
                        build,
                        System.getProperty("os.name", ""),
                        Boolean.getBoolean("wultra.browserLinks"));
        boolean handoff = portable && PortableLinks.fromBrowser(args);
        Options options;
        try {
            options = Options.parse(handoff ? new String[0] : args);
            if (build.lockedProfile() && options.config() != null) {
                System.err.println(language.text("profile.locked"));
                System.exit(2);
                return;
            }
        } catch (IllegalArgumentException invalid) {
            System.err.println(
                    language.text(
                            build.lockedProfile() ? "launcher.locked" : "launcher.usage",
                            DEBUG_ENABLED ? " [--debug [--unmasked]]" : ""));
            System.exit(2);
            return;
        }
        String savedTheme = preference(build, DARK_MODE);
        boolean dark = Boolean.parseBoolean(savedTheme);
        WindowAppearance.beforeToolkit(dark);
        if (GraphicsEnvironment.isHeadless()) {
            System.err.println(language.text("launcher.desktop", packaged.displayName()));
            System.exit(2);
        }
        System.setProperty("jna.nosys", "true");
        // A secondary invocation never opens the vault, changes the profile or starts diagnostics.
        var installed = new AtomicReference<OperationLinks>();
        if (portable) {
            try {
                var links = PortableLinks.launch(build, handoff ? System.in : null);
                if (links == null) {
                    if (args.length != 0 && !handoff) {
                        showWarning(language, packaged.displayName(), "launcher.alreadyOpen");
                    }
                    return;
                }
                installed.set(links);
            } catch (IOException | RuntimeException | LinkageError unavailable) {
                showWarning(language, packaged.displayName(), "launcher.linkUnavailable");
                if (handoff || unavailable instanceof PortableLinks.DeliveryFailed) return;
            }
        }
        BrandIcons.validate();
        BrandText.load();
        Security.addProvider(new BouncyCastleProvider());
        if (DEBUG_ENABLED) Diagnostics.start(options.debug(), options.unmasked());
        if (DEBUG_ENABLED && options.unmasked()) {
            System.err.println(language.text("launcher.warning"));
        }
        // Install the URI handler before profile selection so cold-start links are queued.
        SwingUtilities.invokeAndWait(
                () -> {
                    if (!portable && build.supportsLinks()) {
                        installed.set(
                                OperationLinks.installMac(
                                        build.linkScheme(), build.verifiedDomains()));
                    }
                    I18n.use(language);
                    BrandStyle.install(packaged);
                });
        OperationLinks links = installed.get();
        Config config =
                build.lockedProfile()
                        ? Config.load(null)
                        : chooseConfig(options.config(), dark, language);
        if (config == null) {
            if (links != null) SwingUtilities.invokeAndWait(links::close);
            return;
        }
        Language initial = config.initialLanguage(saved);
        ClientHeaders.setLanguage(initial.tag, build.packageId());
        boolean theme = config.initialDark(savedTheme);
        SwingUtilities.invokeLater(
                () -> {
                    if (links != null && !config.features().browserLinks()) links.disable();
                    if (theme != dark) WindowAppearance.change(theme);
                    start(config, links, initial, theme);
                });
    }

    /** Wire the real client and view on the Swing event thread. */
    private static void start(Config config, OperationLinks links, Language initial, boolean dark) {
        I18n.use(initial);
        BrandStyle.install(config.branding());
        var intervals =
                new Controller.Intervals(
                        config.pendingSeconds(),
                        config.statusSeconds(),
                        config.operationsSeconds(),
                        config.blockedSeconds());
        var controller =
                new Controller(
                        () -> new PowerAuthClient(config),
                        intervals,
                        SwingUtilities::invokeLater,
                        actions -> createView(actions, config, dark, links),
                        links != null && !links.disabled(),
                        config.passwordPolicy(),
                        config.features());
        // Route the native Quit command through the same asynchronous save as window close.
        if (Desktop.isDesktopSupported()) {
            var desktop = Desktop.getDesktop();
            if (desktop.isSupported(Desktop.Action.APP_QUIT_HANDLER)) {
                desktop.setQuitHandler(
                        (event, response) -> {
                            response.cancelQuit();
                            controller.close();
                        });
            }
        }
        controller.start();
        if (links != null) links.connect(controller::receiveLink);
    }

    /**
     * Binds the view to the selected deployment, desktop services and saved presentation
     * preferences.
     */
    private static DesktopView createView(
            Ui.Actions actions, Config config, boolean dark, OperationLinks links) {
        String enrollment = URI.create(config.enrollmentUrl()).getAuthority();
        String operations = URI.create(config.operationsUrl()).getAuthority();
        String environment =
                enrollment.equals(operations) ? enrollment : enrollment + " / " + operations;
        var build = config.distribution();
        var view = new DesktopView(actions, environment, true, DEBUG_ENABLED, config.features());
        if (links != null) view.onDispose(links::close);
        view.configureHelp(
                build.publisher(),
                build.updateChannel(),
                build.updateUrl(),
                ClientHeaders.APP_VERSION);
        view.configureIndicators(
                frame ->
                        new DesktopAlerts(
                                frame, config.branding(), build.packageId(), config.features()));
        view.configureAppearance(
                dark,
                enabled -> {
                    WindowAppearance.change(enabled);
                    savePreference(build, DARK_MODE, Boolean.toString(enabled));
                });
        view.configureLanguages(
                config.languages(),
                language -> {
                    ClientHeaders.setLanguage(language.tag, build.packageId());
                    savePreference(build, LANGUAGE, language.tag);
                });
        return view;
    }

    /** Shows a localized startup warning on the event thread before a main window exists. */
    private static void showWarning(Language language, String name, String key) throws Exception {
        SwingUtilities.invokeAndWait(
                () ->
                        JOptionPane.showMessageDialog(
                                null, language.text(key), name, JOptionPane.WARNING_MESSAGE));
    }

    /**
     * Selects the preference node for this distribution while preserving the original default
     * location.
     */
    private static Preferences preferences(Distribution build) {
        var parent = Preferences.userNodeForPackage(Authenticator.class);
        return Distribution.DEFAULT_PACKAGE_ID.equals(build.storageNamespace())
                ? parent
                : parent.node(build.storageNamespace());
    }

    /** Reads a saved preference or returns an empty value when the backing store is unavailable. */
    private static String preference(Distribution build, String key) {
        try {
            return preferences(build).get(key, "");
        } catch (SecurityException | IllegalStateException unavailable) {
            return "";
        }
    }

    /** Saves a presentation choice when the operating system permits preference writes. */
    private static void savePreference(Distribution build, String key, String value) {
        try {
            preferences(build).put(key, value);
        } catch (SecurityException | IllegalStateException unavailable) {
            // A read-only profile can still change language and theme for the current session.
        }
    }

    /** Retries profile selection after a load error and returns null when the user cancels. */
    private static Config chooseConfig(Path initial, boolean dark, Language language)
            throws Exception {
        Path path = initial;
        while (true) {
            try {
                return Config.load(path);
            } catch (IOException e) {
                String error =
                        e instanceof Config.InvalidProfile invalid
                                ? invalid.message(language)
                                : language.text("profile.open");
                path = ProfileChooser.choose(dark, path == null ? null : error);
                if (path == null) return null;
            }
        }
    }
}
