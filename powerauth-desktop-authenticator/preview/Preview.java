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

package com.wultra.authenticator.ui;

import static com.wultra.authenticator.core.Ui.*;
import static com.wultra.authenticator.ui.DesktopStyle.*;
import static com.wultra.authenticator.ui.I18n.tr;
import static com.wultra.authenticator.ui.Tone.*;

import com.wultra.authenticator.branding.Branding;
import com.wultra.authenticator.branding.Palette;
import com.wultra.authenticator.core.ActivationCode;
import com.wultra.authenticator.core.Client;
import com.wultra.authenticator.core.Controller;
import com.wultra.authenticator.core.DeviceStatus;
import com.wultra.authenticator.core.Failure;
import com.wultra.authenticator.core.Language;
import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.Operation.Field;
import com.wultra.authenticator.core.RejectionReason;
import com.wultra.authenticator.core.Ui;

import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.text.NumberFormat;
import java.time.Instant;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.time.format.FormatStyle;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.swing.*;

/**
 * Standalone offline example. Excluded from the Maven application and its runtime classpath.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class Preview implements Client {
    static final String AUTOMATIC = "AUTOC-OMMIT-DEMOA-ANDSQ";
    static final String EXTERNAL = "EXTER-NALCO-MMITA-AM3OA";
    private static final String FINGERPRINT = "2643 1810";
    private static final String PAYMENT = "sample-payment";
    private static final String LOGIN = "sample-login";
    private static final String ACCOUNT = "CZ23550000000000123";
    private final AtomicReference<Language> language;
    private final Map<String, Instant> pending = new HashMap<>();
    private LocalDate dueDate;
    private final byte[] salt = new byte[16];
    private byte[] verifier;
    private DeviceStatus status = DeviceStatus.ACTIVE;
    private DeviceStatus resume = DeviceStatus.ACTIVE;
    private long availableAt;
    private int attempts = 3;

    /** Starts an isolated demo session with the sample password and two pending operations. */
    Preview(AtomicReference<Language> language) throws GeneralSecurityException {
        this.language = language;
        char[] testPin = {'4', '8', '2', '6'};
        try {
            choose(testPin);
        } finally {
            Arrays.fill(testPin, '\0');
        }
        populate();
    }

    /**
     * Creates fresh sample deadlines and a payment date for a newly confirmed preview activation.
     */
    private void populate() {
        pending.clear();
        var now = Instant.now();
        dueDate = LocalDate.now().plusDays(1);
        pending.put(PAYMENT, now.plusSeconds(900));
        pending.put(LOGIN, now.plusSeconds(960));
    }

    /** Simulate a localized server response without regenerating or extending pending requests. */
    @Override
    public List<Operation> list() {
        var lang = language.get();
        var result = new ArrayList<Operation>();
        if (pending.containsKey(PAYMENT)) {
            var number = NumberFormat.getNumberInstance(lang.locale());
            number.setMinimumFractionDigits(2);
            String amount = number.format(100) + " EUR";
            String date =
                    dueDate.format(
                            DateTimeFormatter.ofLocalizedDate(FormatStyle.LONG)
                                    .withLocale(lang.locale()));
            result.add(
                    new Operation(
                            PAYMENT,
                            PAYMENT,
                            lang.text("preview.payment.title"),
                            lang.text("preview.payment.message", amount, ACCOUNT),
                            List.of(
                                    new Field(lang.text("preview.payment.amount"), amount, false),
                                    new Field(lang.text("preview.payment.account"), ACCOUNT, false),
                                    new Field(lang.text("preview.payment.due"), date, false)),
                            pending.get(PAYMENT),
                            true,
                            ""));
        }
        if (pending.containsKey(LOGIN)) {
            result.add(
                    new Operation(
                            LOGIN,
                            LOGIN,
                            lang.text("preview.login.title"),
                            lang.text("preview.login.message"),
                            List.of(
                                    new Field(
                                            lang.text("preview.login.browser"),
                                            lang.text("preview.login.browserValue"),
                                            false),
                                    new Field(
                                            lang.text("preview.login.location"),
                                            lang.text("preview.login.locationValue"),
                                            false)),
                            pending.get(LOGIN),
                            true,
                            ""));
        }
        return List.copyOf(result);
    }

    /** Replaces the session's password verifier and resets the retry counter. */
    private void choose(char[] password) throws GeneralSecurityException {
        byte[] nextSalt = new byte[salt.length];
        new SecureRandom().nextBytes(nextSalt);
        byte[] nextVerifier = derive(password, nextSalt);
        if (verifier != null) Arrays.fill(verifier, (byte) 0);
        System.arraycopy(nextSalt, 0, salt, 0, salt.length);
        verifier = nextVerifier;
        attempts = 3;
    }

    /** Derives the preview verifier from the supplied password and a per-session salt. */
    private static byte[] derive(char[] password, byte[] salt) throws GeneralSecurityException {
        var input = new PBEKeySpec(password, salt, 120_000, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(input)
                    .getEncoded();
        } finally {
            input.clearPassword();
        }
    }

    /** Checks the sample password and simulates a ten-second block on the third failed attempt. */
    private void check(char[] password) throws Exception {
        byte[] entered = derive(password, salt);
        try {
            if (!MessageDigest.isEqual(verifier, entered)) {
                if (--attempts == 0) {
                    resume = status;
                    status = DeviceStatus.BLOCKED;
                    availableAt = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
                }
                throw new Failure("preview.error.password", false, true);
            }
            attempts = 3;
        } finally {
            Arrays.fill(entered, (byte) 0);
        }
    }

    /** Advances a simulated external commit or temporary block when its deadline passes. */
    @Override
    public DeviceStatus status() {
        if (System.nanoTime() >= availableAt) {
            if (status == DeviceStatus.PENDING) status = DeviceStatus.CONFIRMATION_REQUIRED;
            if (status == DeviceStatus.BLOCKED) {
                attempts = 3;
                status = resume;
            }
        }
        return status;
    }

    /** Returns the sample fingerprint only while a registration exists. */
    @Override
    public String fingerprint() {
        return status == DeviceStatus.UNACTIVATED ? "" : FINGERPRINT;
    }

    /** Returns the number of tries before the preview blocks password entry. */
    @Override
    public int remainingAttempts() {
        return attempts;
    }

    /** Selects the automatic or external commit scenario from the sample activation code. */
    @Override
    public void activate(String code, char[] password) throws Exception {
        if (!AUTOMATIC.equals(code) && !EXTERNAL.equals(code)) {
            throw new Failure("preview.error.code");
        }
        choose(password);
        status = EXTERNAL.equals(code) ? DeviceStatus.PENDING : DeviceStatus.CONFIRMATION_REQUIRED;
        availableAt = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    }

    /** Checks the new password and displays the sample operations. */
    @Override
    public void confirm(char[] password) throws Exception {
        check(password);
        status = DeviceStatus.ACTIVE;
        populate();
    }

    /** Checks the password and removes only the matching version of the sample operation. */
    @Override
    public void approve(Operation operation, char[] password) throws Exception {
        check(password);
        pending.remove(operation.id(), operation.expires());
    }

    /** Removes the selected operation without requesting a password. */
    @Override
    public void reject(Operation operation, RejectionReason reason) {
        pending.remove(operation.id(), operation.expires());
    }

    /** Checks the existing password before replacing the preview verifier. */
    @Override
    public void changePassword(char[] current, char[] replacement) throws Exception {
        if (status != DeviceStatus.ACTIVE) throw new Failure("error.activation.changedStatus");
        if (current == null
                || current.length == 0
                || replacement == null
                || replacement.length == 0) {
            throw new Failure("error.password.empty");
        }
        check(current);
        choose(replacement);
    }

    /** Authenticates the removal request and clears the simulated registration. */
    @Override
    public void remove(char[] password) throws Exception {
        check(password);
        reset();
    }

    /**
     * Clears the verifier and sample operations so the welcome screen can be demonstrated again.
     */
    @Override
    public void reset() {
        if (verifier != null) Arrays.fill(verifier, (byte) 0);
        verifier = null;
        Arrays.fill(salt, (byte) 0);
        pending.clear();
        status = DeviceStatus.UNACTIVATED;
    }

    /** Drops the in-memory registration when the preview window closes. */
    @Override
    public void close() {
        reset();
    }

    /**
     * Keep the real desktop UI and controller. Add only short, preview-specific guidance and sample
     * inputs.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    static final class Screen implements Ui {
        final DesktopView desktop;
        private final JPanel samples = new JPanel(new FlowLayout(FlowLayout.CENTER, 10, 6));

        /** Connects the sample activation buttons to the production desktop view. */
        Screen(Actions actions, AtomicReference<Language> language) {
            desktop = new DesktopView(actions, tr("preview.environment"));
            if (settings.containsKey("publisher")) {
                desktop.configureHelp(
                        settings.getProperty("publisher"),
                        settings.getProperty("channel"),
                        settings.getProperty("updateUrl"),
                        "Preview");
            }
            var root = desktop.content();
            var footer = ((BorderLayout) root.getLayout()).getLayoutComponent(BorderLayout.SOUTH);
            var bottom = panel(new BorderLayout());
            bg(samples, PAPER);
            var hint = label(tr("preview.fillCode"), 13, true, DIM);
            var automatic = button(tr("preview.automatic"), Kind.SECONDARY, () -> fill(AUTOMATIC));
            var external = button(tr("preview.external"), Kind.SECONDARY, () -> fill(EXTERNAL));
            samples.add(hint);
            samples.add(automatic);
            samples.add(external);
            samples.setVisible(false);
            bottom.add(samples, BorderLayout.NORTH);
            bottom.add(footer, BorderLayout.SOUTH);
            root.add(bottom, BorderLayout.SOUTH);
            desktop.configureLanguages(
                    Language.DEFAULTS,
                    selected -> {
                        language.set(selected);
                        desktop.setEnvironment(tr("preview.environment"));
                        hint.setText(tr("preview.fillCode"));
                        automatic.setText(tr("preview.automatic"));
                        external.setText(tr("preview.external"));
                    });
        }

        /** Places a sample activation code in the welcome form without submitting it. */
        private void fill(String code) {
            JTextField field = activationField(desktop.content());
            if (field != null && field.isEnabled()) {
                field.setText(code);
                field.transferFocus();
            }
        }

        /** Finds the activation input in the nested Swing component tree. */
        private static JTextField activationField(Container parent) {
            for (var c : parent.getComponents()) {
                if (c instanceof JTextField field && !(field instanceof JPasswordField))
                    return field;
                if (c instanceof Container child) {
                    var found = activationField(child);
                    if (found != null) return found;
                }
            }
            return null;
        }

        /** Renders the controller snapshot and updates the hints specific to the preview. */
        @Override
        public void render(State state) {
            samples.setVisible(state.page() == Page.WELCOME && !state.busy());
            var tip =
                    switch (state.page()) {
                        case WELCOME -> "preview.tip.welcome";
                        case PENDING -> "preview.tip.pending";
                        case BLOCKED -> "preview.tip.blocked";
                        default -> "";
                    };
            if (!state.busy()
                    && !tip.isEmpty()
                    && (!state.error() || state.page() == Page.BLOCKED)) {
                state =
                        new State(
                                state.page(),
                                state.fingerprint(),
                                state.operations(),
                                state.lastSync(),
                                state.busy(),
                                state.offline(),
                                tip,
                                false,
                                state.link(),
                                state.remainingAttempts(),
                                state.retry(),
                                state.refreshing(),
                                state.keyProtection(),
                                state.passwordPolicy());
            }
            desktop.render(state);
        }

        /** Releases the underlying Swing view. */
        @Override
        public void dispose() {
            desktop.dispose();
        }
    }

    /** Lays out the complete Swing hierarchy before painting it without a display. */
    private static void layout(Container panel) {
        panel.doLayout();
        for (var c : panel.getComponents()) if (c instanceof Container child) layout(child);
    }

    /**
     * The build can exercise real Swing painting on a machine without a display. No image is saved.
     */
    private static void renderCheck() throws Exception {
        var language = new AtomicReference<>(Language.ENGLISH);
        try (var example = new Preview(language)) {
            ActivationCode.validate(AUTOMATIC);
            ActivationCode.validate(EXTERNAL);
            SwingUtilities.invokeAndWait(
                    () -> {
                        var app =
                                new Controller(
                                        () -> example,
                                        intervals(),
                                        SwingUtilities::invokeLater,
                                        actions -> {
                                            var screen = new Screen(actions, language);
                                            var root = screen.desktop.content();
                                            root.setSize(940, 690);
                                            for (Page page :
                                                    List.of(
                                                            Page.ACTIVE,
                                                            Page.WELCOME,
                                                            Page.PENDING,
                                                            Page.CONFIRM)) {
                                                screen.render(
                                                        new State(
                                                                page,
                                                                FINGERPRINT,
                                                                example.list(),
                                                                Instant.now(),
                                                                false,
                                                                false,
                                                                "",
                                                                false));
                                                if (page == Page.WELCOME) {
                                                    screen.fill(AUTOMATIC);
                                                    if (!AUTOMATIC.equals(
                                                            Screen.activationField(root).getText()))
                                                        throw new AssertionError();
                                                }
                                                for (int i = 0; i < 4; i++) layout(root);
                                                var graphics =
                                                        new BufferedImage(
                                                                        940,
                                                                        690,
                                                                        BufferedImage.TYPE_INT_RGB)
                                                                .createGraphics();
                                                try {
                                                    root.printAll(graphics);
                                                } finally {
                                                    graphics.dispose();
                                                }
                                            }
                                            return screen;
                                        });
                        app.close();
                    });
            char[] pin = {'4', '8', '2', '6'};
            char[] replacement = {' ', '5', '7', '2', '8', ' '};
            try {
                var before = example.list();
                example.changePassword(pin, replacement);
                try {
                    example.changePassword(pin, pin);
                    throw new AssertionError("Previous preview PIN still accepted");
                } catch (Failure denied) {
                    if (!denied.authenticationDenied || example.remainingAttempts() != 2)
                        throw new AssertionError();
                }
                example.changePassword(replacement, pin);
                if (!example.list().equals(before) || example.remainingAttempts() != 3)
                    throw new AssertionError();
                for (String code : List.of(AUTOMATIC, EXTERNAL)) {
                    if (example.list().size() != 2) throw new AssertionError();
                    example.reject(example.list().getLast(), RejectionReason.UNEXPECTED_OPERATION);
                    var payment = example.list().getFirst();
                    language.set(Language.CZECH);
                    var localized = example.list().getFirst();
                    if (example.list().size() != 1
                            || !payment.id().equals(localized.id())
                            || !payment.data().equals(localized.data())
                            || !payment.expires().equals(localized.expires())
                            || payment.title().equals(localized.title())
                            || !localized.message().contains(ACCOUNT)) {
                        throw new AssertionError();
                    }
                    example.approve(localized, pin);
                    language.set(Language.ENGLISH);
                    if (!example.list().isEmpty()) throw new AssertionError();
                    example.remove(pin);
                    if (example.status() != DeviceStatus.UNACTIVATED) throw new AssertionError();
                    example.activate(code, pin);
                    if (EXTERNAL.equals(code)) {
                        if (example.status() != DeviceStatus.PENDING) throw new AssertionError();
                        example.availableAt = System.nanoTime();
                    }
                    if (example.status() != DeviceStatus.CONFIRMATION_REQUIRED)
                        throw new AssertionError();
                    example.confirm(pin);
                    if (example.status() != DeviceStatus.ACTIVE) throw new AssertionError();
                }
            } finally {
                Arrays.fill(pin, '\0');
                Arrays.fill(replacement, '\0');
            }
            System.out.println(
                    "Offline preview rendered four screens and checked both setup flows. Open it in a desktop session to interact.");
        }
    }

    /** Returns short polling delays in seconds for the simulated registration and operations. */
    private static Controller.Intervals intervals() {
        return new Controller.Intervals(1, 15, 3, 1);
    }

    /**
     * The preview includes resolved branding and public Help metadata. It has no deployment
     * profile.
     */
    private static final Properties settings = new Properties();

    /**
     * Loads the appearance settings exported by the preview build, with the standard brand as
     * fallback.
     */
    private static Branding previewBrand() throws IOException {
        try (var input = Preview.class.getResourceAsStream("/branding/preview.properties")) {
            if (input == null) return Branding.DEFAULT;
            settings.load(input);
        }
        Map<String, String> light = new HashMap<>(), dark = new HashMap<>();
        for (Palette role : Palette.values()) {
            String key = role.key();
            if (settings.containsKey("light." + key))
                light.put(key, settings.getProperty("light." + key));
            if (settings.containsKey("dark." + key))
                dark.put(key, settings.getProperty("dark." + key));
        }
        return new Branding(settings.getProperty("displayName"), light, dark);
    }

    /** Opens the interactive demo or runs the rendering checks in a headless build. */
    public static void main(String[] args) throws Exception {
        var brand = previewBrand();
        BrandText.load();
        System.setProperty(
                "apple.awt.application.name", tr("preview.appName", brand.displayName()));
        SwingUtilities.invokeAndWait(() -> BrandStyle.install(brand));
        if (GraphicsEnvironment.isHeadless()) {
            renderCheck();
            return;
        }
        SwingUtilities.invokeLater(
                () -> {
                    var language = new AtomicReference<>(I18n.current());
                    new Controller(
                                    () -> new Preview(language),
                                    intervals(),
                                    SwingUtilities::invokeLater,
                                    actions -> new Screen(actions, language))
                            .start();
                });
    }
}
