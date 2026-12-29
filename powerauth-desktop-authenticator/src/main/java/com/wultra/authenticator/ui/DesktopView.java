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

import static com.wultra.authenticator.diagnostics.BuildFeatures.DEBUG_ENABLED;
import static com.wultra.authenticator.ui.DesktopStyle.*;
import static com.wultra.authenticator.ui.DesktopStyle.Shape;
import static com.wultra.authenticator.ui.I18n.tr;
import static com.wultra.authenticator.ui.Tone.*;

import com.wultra.authenticator.core.Features;
import com.wultra.authenticator.core.KeyProtection;
import com.wultra.authenticator.core.Language;
import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.Review;
import com.wultra.authenticator.core.Ui;
import com.wultra.authenticator.diagnostics.Diagnostics;
import com.wultra.authenticator.ui.DecisionPrompt.Decision;

import java.awt.*;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Function;

import javax.swing.*;

/**
 * Swing presentation of the workflow. All desktop events and rendering run on the EDT.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class DesktopView implements Ui {
    private static final DateTimeFormatter CLOCK =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());
    private final Actions actions;
    private final Features features;
    private Runnable openHelp;
    private boolean hasUpdateLink;
    private final JButton help = button("", Kind.LINK, () -> openHelp.run());
    private final JPanel root = new JPanel(new BorderLayout());
    private final JPanel body = panel(new BorderLayout());

    private final JLabel stateLabel = label("", 13, true, DIM);
    private final JLabel storageWarning = new JLabel(new Symbol(Shape.WARNING, 18, AMBER));
    private final JLabel attempts = label("", 13, true, DIM);
    private final JLabel sync = label("", 13, false, DIM);
    private final ToastLayer notices;
    private final JButton refreshButton;
    private final Spinner progress = new Spinner(16);
    private final JButton appearance = button("", Kind.LINK, this::toggleAppearance);
    private Consumer<Boolean> saveAppearance = dark -> {};
    private final JPanel tools = row();
    private final LanguageSelector language = new LanguageSelector(this::switchLanguage);
    private final JLabel host = label("", 13, false, DIM);
    private Consumer<Language> languageChanged = language -> {};
    private DebugWindow debug;

    private final JTextField activationCode = input(new JTextField());
    private final JPasswordField password = passwordField();
    private final JPasswordField repeated = passwordField();
    private final JTextArea passwordFeedback = text(" ", 13, false, DIM);
    private final JButton activate;
    private final JButton confirm;
    private final JButton reset;
    private final JButton registerAgain = button("", Kind.SECONDARY, () -> confirmLocalReset(true));
    private final JButton keepRegistration =
            button("", Kind.SECONDARY, () -> confirmLocalReset(false));
    private final JButton clearRegistration =
            button("", Kind.REJECT, this::removeBlockedRegistration);
    private boolean confirmingReset;
    private boolean activating;

    private OperationsPane operationsPane;
    private final Timer expiry = new Timer(1000, e -> checkExpiry());
    private final boolean withWindow;
    private JFrame frame;
    private Function<Frame, Indicators> createIndicators;
    private Indicators indicators;
    private Runnable onDispose = () -> {};
    private State state;
    private RejectionDialog rejection;
    private PinPane pinPane;

    /** Constructs the client view, using a real window when the graphics environment allows it. */
    DesktopView(Actions actions, String environment) {
        this(actions, environment, !GraphicsEnvironment.isHeadless());
    }

    /**
     * Builds the standard screens without a diagnostics button, optionally for headless rendering.
     */
    DesktopView(Actions actions, String environment, boolean withWindow) {
        this(actions, environment, withWindow, false);
    }

    /** Creates the standard view with all deployment features available. */
    public DesktopView(
            Actions actions, String environment, boolean withWindow, boolean showDebugControl) {
        this(actions, environment, withWindow, showDebugControl, Features.ALL);
    }

    /**
     * Builds the application panels, deferring native window creation until the first render.
     *
     * @param actions controller callbacks for user decisions
     * @param environment deployment label displayed in the header
     * @param withWindow whether to open a frame and run the operation expiry timer
     * @param showDebugControl whether to offer diagnostics when the build permits them
     * @param features deployment switches for the operation and activation controls
     */
    public DesktopView(
            Actions actions,
            String environment,
            boolean withWindow,
            boolean showDebugControl,
            Features features) {
        this.features = features;
        this.withWindow = withWindow;
        this.actions = actions;
        refreshButton = refresh("", actions::refresh);
        activate = button("", Kind.PRIMARY, this::submitActivation);
        confirm = button("", Kind.PRIMARY, this::submitConfirmation);
        reset = button("", Kind.SECONDARY, actions::reset);
        operationsPane = new OperationsPane(this::ask, features);
        bg(root, BG);
        root.setPreferredSize(new Dimension(940, 690));
        debug = DEBUG_ENABLED && showDebugControl ? new DebugWindow() : null;
        notices = new ToastLayer(header(environment), body);
        root.add(notices);
        root.add(footer(), BorderLayout.SOUTH);
        bindSetupFields();
    }

    /** Updates the visible deployment label and the tooltip that preserves its full text. */
    void setEnvironment(String environment) {
        host.setText(environment);
        host.setToolTipText(environment);
    }

    /**
     * Builds the header with the product identity, deployment, storage warning and activation
     * status.
     */
    private JPanel header(String environment) {
        JPanel header = new JPanel(new BorderLayout(24, 0));
        bg(header, PAPER);
        header.setBorder(padding(16, 24, 16, 24));
        JLabel brand = label(BrandStyle.name(), 18, true, INK);
        // Keep room for the deployment, attempts and status when the customer name is long.
        brand.setToolTipText(BrandStyle.name());
        brand.setIcon(new Symbol(Shape.MARK, 32, LOGO));
        brand.setIconTextGap(10);
        Dimension size = brand.getPreferredSize();
        brand.setPreferredSize(new Dimension(Math.min(300, size.width), size.height));
        help.setIcon(new Symbol(Shape.INFO, 18, DIM));
        help.setBorder(padding(7, 7, 7, 7));
        help.setVisible(false);
        var identity = panel(new BorderLayout(10, 0));
        identity.add(brand, BorderLayout.CENTER);
        identity.add(help, BorderLayout.EAST);
        header.add(identity, BorderLayout.WEST);
        setEnvironment(environment);
        host.setHorizontalAlignment(SwingConstants.RIGHT);
        JPanel environmentRow = panel(new BorderLayout(16, 0));
        storageWarning.setVisible(false);
        var deployment = panel(new BorderLayout(7, 0));
        deployment.add(host);
        deployment.add(storageWarning, BorderLayout.EAST);
        environmentRow.add(deployment, BorderLayout.CENTER);
        environmentRow.add(attempts, BorderLayout.EAST);
        header.add(environmentRow, BorderLayout.CENTER);
        stateLabel.setIconTextGap(6);
        header.add(stateLabel, BorderLayout.EAST);
        return header;
    }

    /** Builds the status bar with refresh history on the left and session controls on the right. */
    private JPanel footer() {
        JPanel footer = new JPanel(new BorderLayout(12, 0));
        bg(footer, PAPER);
        footer.setBorder(BorderFactory.createCompoundBorder(divider(false), padding(4, 16, 4, 16)));
        progress.setVisible(false);
        var history = panel(new GridBagLayout());
        history.add(
                row(
                        refreshButton,
                        Box.createHorizontalStrut(12),
                        sync,
                        Box.createHorizontalStrut(8),
                        progress));
        footer.add(history, BorderLayout.WEST);
        language.configure(Language.DEFAULTS);
        updateLanguage();
        footer.add(tools, BorderLayout.EAST);
        return footer;
    }

    /** Connects live validation and Enter key navigation to the reusable activation fields. */
    private void bindSetupFields() {
        onEdit(this::validateInput, activationCode, password, repeated);
        activationCode.addActionListener(e -> password.requestFocusInWindow());
        password.addActionListener(
                e -> {
                    if (state.page() == Page.CONFIRM) confirm.doClick();
                    else repeated.requestFocusInWindow();
                });
        repeated.addActionListener(e -> activate.doClick());
    }

    /** Installed by the client launcher only. The preview has no desktop side effects. */
    public void configureIndicators(Function<Frame, Indicators> factory) {
        createIndicators = factory;
    }

    /**
     * Connects the help button to the current language's support information and the optional
     * update URL.
     */
    public void configureHelp(String publisher, String channel, String updateUrl, String version) {
        openHelp =
                () ->
                        HelpDialog.show(
                                frame,
                                BrandText.support(I18n.current()),
                                publisher,
                                channel,
                                updateUrl,
                                version);
        hasUpdateLink = updateUrl != null;
        updateHelp();
    }

    /**
     * Offers help only when the current language has support content or an update link is
     * available.
     */
    private void updateHelp() {
        var support = BrandText.support(I18n.current());
        String caption = tr("help.action");
        help.setToolTipText(caption);
        help.getAccessibleContext().setAccessibleName(caption);
        help.setVisible(
                openHelp != null && support != null && (!support.isEmpty() || hasUpdateLink));
    }

    /**
     * Installs the supported languages and the callback for subsequent user selections.
     *
     * @throws IllegalArgumentException if the initial language is unavailable
     */
    public void configureLanguages(List<Language> available, Consumer<Language> changed) {
        if (!available.contains(I18n.current()))
            throw new IllegalArgumentException("Unsupported initial language");
        language.configure(available);
        languageChanged = Objects.requireNonNull(changed);
        updateLanguage();
    }

    /** Refreshes persistent labels, accessible names and tooltips in the selected language. */
    private void updateLanguage() {
        refreshButton.setText(tr("action.refresh"));
        activate.setText(tr("action.activate"));
        confirm.setText(tr("action.complete"));
        reset.setText(tr("action.reactivate"));
        registerAgain.setText(tr("action.startNew"));
        keepRegistration.setText(tr("action.cancel"));
        clearRegistration.setText(tr("action.removeLocal"));
        progress.setToolTipText(tr("status.refreshing"));
        for (var field : List.of(password, repeated)) {
            for (Component child : field.getComponents()) {
                if (child instanceof PasswordVisibility eye) eye.refreshLanguage();
            }
        }
        language.refreshLanguage();
        updateHelp();
        String warning = tr("storage.softwareHint");
        storageWarning.setToolTipText(warning);
        storageWarning.getAccessibleContext().setAccessibleName(warning);
        tools.removeAll();
        if (debug != null) tools.add(debug.control());
        if (language.getItemCount() > 1) tools.add(language);
        tools.add(appearance);
        updateAppearance();
    }

    /**
     * Rebuilds localized screens between decisions, preserving setup input and requesting fresh
     * operation text.
     */
    private void switchLanguage(Language target) {
        if (target == I18n.current()
                || state == null
                || state.busy()
                || activating
                || rejection != null
                || pinPane != null
                || operationsPane.warningContent() != null) return;
        I18n.use(target);
        languageChanged.accept(target);
        if (debug != null) {
            debug.dispose();
            debug = new DebugWindow();
        }
        // Keep the setup fields and their documents. Rebuild localized labels and
        // discard any previous warning acknowledgement when changing languages.
        var selected = operationsPane.selectedId();
        operationsPane.clear();
        operationsPane = new OperationsPane(this::ask, features);
        updateLanguage();
        body.removeAll();
        if (state.page() == Page.ACTIVE) {
            body.add(operationsPane);
            operationsPane.render(state);
            operationsPane.selectId(selected);
        } else {
            body.add(form(state));
        }
        updateStatus();
        validateInput();
        root.revalidate();
        root.repaint();
        if (state.page() == Page.ACTIVE) actions.refresh();
    }

    /** The launcher owns the preference. The offline preview never writes settings. */
    public void configureAppearance(boolean dark, Consumer<Boolean> save) {
        saveAppearance = Objects.requireNonNull(save);
        Tone.setDark(dark);
        updateAppearance();
    }

    /** Applies the opposite theme and notifies the launcher of the new preference. */
    private void toggleAppearance() {
        Tone.setDark(!Tone.dark());
        updateAppearance();
        saveAppearance.accept(Tone.dark());
    }

    /**
     * Updates the theme switch to describe its next action and repaints the main and diagnostic
     * views.
     */
    private void updateAppearance() {
        appearance.setText(Tone.dark() ? tr("appearance.light") : tr("appearance.dark"));
        appearance.setIcon(new Symbol(Tone.dark() ? Shape.SUN : Shape.MOON, 17, DIM));
        appearance.setIconTextGap(6);
        root.revalidate();
        root.repaint();
        if (debug != null) debug.repaint();
    }

    /** Returns the root panel for embedding or headless rendering. */
    JPanel content() {
        return root;
    }

    /** Returns the current credential prompt, or {@code null} if none is open. */
    PinPane pinContent() {
        return pinPane;
    }

    /**
     * Applies a workflow snapshot on the Swing event thread. A change of page or activation
     * fingerprint clears setup input and invalidates open decisions.
     *
     * @throws IllegalStateException if called outside the Swing event thread
     */
    @Override
    public void render(State next) {
        if (!SwingUtilities.isEventDispatchThread())
            throw new IllegalStateException("Render on EDT");
        boolean first = state == null;
        boolean changed =
                first
                        || state.page() != next.page()
                        || !Objects.equals(state.fingerprint(), next.fingerprint());
        boolean setupFinished = activating && (!next.busy() || next.page() != Page.WELCOME);
        if (setupFinished) activating = false;
        state = next;
        if (rejection != null) {
            if (changed) rejection.dispose();
            else rejection.closeIfStale(next);
        }
        if (pinPane != null) {
            if (changed) pinPane.dispose();
            else pinPane.render(next);
        }
        if (changed || setupFinished) {
            confirmingReset = false;
            clearSecrets();
            activationCode.setText("");
            body.removeAll();
            operationsPane.clear();
            if (next.page() == Page.ACTIVE) body.add(operationsPane);
            else body.add(form(next));
        }
        boolean received = next.page() == Page.ACTIVE && operationsPane.render(next);
        if (next.page() == Page.ACTIVE && withWindow) expiry.start();
        else expiry.stop();
        updateStatus();
        validateInput();
        root.revalidate();
        root.repaint();
        if (first && withWindow) showWindow();
        if (indicators != null) indicators.update(next, I18n.current());
        if (frame != null && (changed || received)) focusPage(received);
    }

    /**
     * Focuses the primary control for the current page and restores the frame after a matching
     * browser handoff.
     */
    private void focusPage(boolean received) {
        if (received) {
            frame.setExtendedState(frame.getExtendedState() & ~Frame.ICONIFIED);
            frame.toFront();
        }
        JComponent focus =
                switch (state.page()) {
                    case WELCOME -> activationCode;
                    case CONFIRM -> password;
                    case REMOVED -> reset;
                    case ACTIVE ->
                            state.operations().isEmpty()
                                    ? refreshButton
                                    : operationsPane.focusTarget();
                    default -> refreshButton;
                };
        if (pinPane == null && operationsPane.warningContent() == null)
            SwingUtilities.invokeLater(focus::requestFocusInWindow);
    }

    /** Creates the main frame and attaches any platform indicators once the window is visible. */
    private void showWindow() {
        frame = new JFrame(BrandStyle.name());
        windowBackground(frame, BG);
        frame.setIconImage(BrandIcons.appIcon(128));
        frame.setContentPane(root);
        frame.setMinimumSize(new Dimension(800, 620));
        frame.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        frame.addWindowListener(
                new WindowAdapter() {
                    /** Delegates shutdown to the controller so it can finish its cleanup. */
                    @Override
                    public void windowClosing(WindowEvent e) {
                        actions.close();
                    }
                });
        frame.pack();
        frame.setLocationRelativeTo(null);
        frame.setVisible(true);
        if (createIndicators != null) indicators = createIndicators.apply(frame);
    }

    /**
     * Synchronizes the activation badge, key storage warning, attempt counter and refresh status.
     */
    private void updateStatus() {
        Page page = state.page();
        Tone color =
                state.offline()
                        ? AMBER
                        : switch (page) {
                            case ACTIVE -> GREEN;
                            case BLOCKED, REMOVED, ERROR -> RED;
                            case PENDING, CONFIRM -> AMBER;
                            default -> DIM;
                        };
        storageWarning.setVisible(state.keyProtection() == KeyProtection.OPERATING_SYSTEM);
        showAttempts(attempts, state.remainingAttempts());
        attempts.setVisible(
                !state.offline()
                        && (page == Page.ACTIVE || page == Page.CONFIRM || page == Page.BLOCKED));
        stateLabel.setText(tr(statusTitle(page)));
        stateLabel.setIcon(new Symbol(Shape.DOT, 11, color));
        fg(stateLabel, color);
        updateRefreshControls(page);
        updateNotice(page);
    }

    /**
     * Selects the header message key, giving activation progress and connectivity precedence over
     * the page title.
     */
    private String statusTitle(Page page) {
        if (activating) return "status.activating";
        if (state.offline()) return "status.offline";
        return switch (page) {
            case ACTIVE -> "status.active";
            case BLOCKED -> "status.blocked";
            case PENDING -> "status.pending";
            case CONFIRM -> "activation.setupRequired";
            case REMOVED -> "status.removed";
            case ERROR -> "status.unavailable";
            case STARTING -> "status.starting";
            case WELCOME -> "status.inactive";
        };
    }

    /** Reflects busy and polling states without replacing the last successful refresh time. */
    private void updateRefreshControls(Page page) {
        boolean pollable = page != Page.WELCOME && page != Page.STARTING && page != Page.REMOVED;
        refreshButton.setVisible(pollable || state.offline());
        boolean updating = state.busy() || state.refreshing();
        refreshButton.setEnabled(!activating && !updating);
        language.setEnabled(!activating && !state.busy() && page != Page.STARTING);
        progress.setVisible(pollable && updating);
        sync.setText(
                page == Page.WELCOME
                        ? tr("activation.setup")
                        : state.lastSync() == null
                                ? ""
                                : tr("status.updated", CLOCK.format(state.lastSync())));
    }

    /**
     * Shows workflow feedback above the content and leaves credential errors to the open prompt.
     */
    private void updateNotice(Page page) {
        boolean notice = state.notice() != null && !state.notice().isBlank();
        if (activating || state.busy() || pinPane != null || (!notice && !state.offline())) {
            notices.clear();
            return;
        }
        String key = notice ? state.notice() : "error.network.unreachable";
        notices.display(
                key, state.error() || state.offline(), state.offline() && page == Page.ACTIVE);
    }

    /** Builds the scrollable card for the current activation, recovery or startup state. */
    private JComponent form(State state) {
        JPanel card = surface(PAPER, EDGE, 22);
        card.setBorder(padding(26, 32, 28, 32));
        JPanel form = column();
        card.add(form);
        switch (state.page()) {
            case WELCOME -> {
                boolean pinOnly = state.passwordPolicy().numericOnly();
                stack(form, 0, label(tr("activation.welcome"), 26, true, INK));
                stack(
                        form,
                        7,
                        text(
                                tr(pinOnly ? "activation.setupPinInfo" : "activation.setupInfo"),
                                14,
                                false,
                                DIM));
                addField(form, 21, tr("activation.code"), activationCode);
                addField(form, 14, tr(pinOnly ? "password.newPin" : "password.new"), password);
                addField(
                        form, 14, tr(pinOnly ? "password.repeatPin" : "password.repeat"), repeated);
                stack(form, 5, passwordFeedback);
                primary(form, activate);
            }
            case STARTING -> {
                stack(form, 0, label(tr("activation.checking"), 22, true, INK));
                var progress = new Spinner(36);
                stack(form, 18, progress);
            }
            case PENDING -> {
                status(form, Shape.TIME, AMBER, "activation.waiting", "activation.pendingInfo");
                fingerprint(form, state.fingerprint());
            }
            case CONFIRM -> {
                status(form, Shape.CHECK, GREEN, "activation.finish", "activation.confirmInfo");
                fingerprint(form, state.fingerprint());
                addField(form, 20, tr("password.label"), password);
                primary(form, confirm);
            }
            case BLOCKED -> {
                if (confirmingReset) {
                    status(form, Shape.WARNING, AMBER, "removal.localTitle", "removal.localInfo");
                    stack(
                            form,
                            20,
                            row(
                                    keepRegistration,
                                    Box.createHorizontalStrut(10),
                                    clearRegistration));
                    form.registerKeyboardAction(
                            e -> confirmLocalReset(false),
                            KeyStroke.getKeyStroke("ESCAPE"),
                            JComponent.WHEN_IN_FOCUSED_WINDOW);
                } else {
                    status(form, Shape.MINUS, RED, "activation.blocked", "activation.blockedInfo");
                    stack(form, 20, registerAgain);
                }
            }
            case REMOVED -> {
                status(
                        form,
                        Shape.MINUS,
                        RED,
                        "activation.deviceRemoved",
                        "activation.removedInfo");
                primary(form, reset);
            }
            case ERROR ->
                    status(
                            form,
                            Shape.MINUS,
                            RED,
                            "activation.unavailable",
                            "activation.retryInfo");
            default -> throw new IllegalStateException("Unexpected screen");
        }
        int width = 428;
        card.setPreferredSize(new Dimension(width, card.getPreferredSize().height));
        JPanel center = panel(new GridBagLayout());
        center.setBorder(padding(14, 0, 14, 0));
        center.add(card);
        JScrollPane scroll =
                new JScrollPane(
                        center,
                        ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED,
                        ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        scroll.setBorder(null);
        bg(scroll.getViewport(), BG);
        scroll.getVerticalScrollBar().setUnitIncrement(16);
        return scroll;
    }

    /** Appends the main form action with the shared spacing and height limit. */
    private static void primary(JPanel form, JButton button) {
        button.setMaximumSize(new Dimension(Integer.MAX_VALUE, 44));
        stack(form, 14, button);
    }

    /** Adds the status symbol, localized heading and explanatory text to an activation card. */
    private static void status(JPanel form, Shape icon, Tone color, String title, String info) {
        stack(form, 0, new JLabel(new Symbol(icon, 44, color)));
        stack(form, 18, label(tr(title), 24, true, INK));
        stack(form, 9, text(tr(info), 15, false, DIM));
    }

    /** Displays the activation fingerprint for comparison when the server supplied one. */
    private static void fingerprint(JPanel form, String fingerprint) {
        if (fingerprint == null || fingerprint.isBlank()) return;
        stack(form, 20, label(tr("activation.fingerprint"), 13, true, DIM));
        stack(form, 5, text(fingerprint, 20, true, INK));
    }

    /**
     * Enables setup and recovery controls only when the current state and local validation allow
     * them.
     */
    private void validateInput() {
        if (state == null) return;
        boolean ready = !activating && !state.busy() && !state.offline();
        activationCode.setEnabled(ready);
        password.setEnabled(ready);
        repeated.setEnabled(ready);
        reset.setEnabled(ready);
        registerAgain.setEnabled(pageIsBlocked() && ready && !confirmingReset);
        keepRegistration.setEnabled(confirmingReset);
        clearRegistration.setEnabled(pageIsBlocked() && ready && confirmingReset);
        boolean valid =
                state.page() == Page.WELCOME
                        && validateNewPassword(
                                state.passwordPolicy(), password, repeated, passwordFeedback);
        activate.setEnabled(ready && valid && !activationCode.getText().isBlank());
        confirm.setEnabled(
                state.page() == Page.CONFIRM && ready && password.getDocument().getLength() > 0);
    }

    /** Checks whether the current page permits the blocked registration recovery flow. */
    private boolean pageIsBlocked() {
        return state.page() == Page.BLOCKED;
    }

    /** Switches between the blocked device explanation and confirmation of local removal. */
    private void confirmLocalReset(boolean confirm) {
        if (!pageIsBlocked() || (confirm && !registerAgain.isEnabled())) return;
        confirmingReset = confirm;
        body.removeAll();
        body.add(form(state));
        validateInput();
        body.revalidate();
        body.repaint();
        (confirm ? keepRegistration : registerAgain).requestFocusInWindow();
    }

    /** Requests a local reset only while the blocked registration confirmation is still valid. */
    private void removeBlockedRegistration() {
        if (!confirmingReset || !clearRegistration.isEnabled() || !pageIsBlocked()) return;
        confirmLocalReset(false);
        actions.reset();
    }

    /**
     * Takes the validated setup values and replaces the form with progress before dispatching
     * activation.
     */
    private void submitActivation() {
        if (!activate.isEnabled()) return;
        char[] entered = password.getPassword();
        char[] repeat = repeated.getPassword();
        String code = activationCode.getText().strip();
        // Swap the form synchronously, including when a poll is finishing on the worker.
        activating = true;
        clearSecrets();
        activationCode.setText("");
        validateInput();
        updateStatus();
        var loading = panel(new GridBagLayout());
        var card = surface(PAPER, EDGE, 22);
        card.setBorder(padding(32, 54, 32, 54));
        var indicator = new Spinner(42);
        card.add(indicator, BorderLayout.NORTH);
        var title = label(tr("activation.activating"), 20, true, INK);
        title.setBorder(padding(18, 0, 0, 0));
        card.add(title);
        loading.add(card);
        body.removeAll();
        body.add(loading);
        root.revalidate();
        root.repaint();
        actions.activate(code, entered, repeat);
    }

    /** Clears the credential fields before handing the confirmation password to the controller. */
    private void submitConfirmation() {
        if (!confirm.isEnabled()) return;
        char[] entered = password.getPassword();
        clearSecrets();
        actions.confirm(entered);
    }

    /** Empties both reusable password documents. */
    private void clearSecrets() {
        password.setText("");
        repeated.setText("");
    }

    /** Rechecks expiry-sensitive controls and open decisions between server polls. */
    private void checkExpiry() {
        if (rejection != null) rejection.closeIfStale(state);
        if (pinPane != null) pinPane.render(state);
        operationsPane.updateActions();
    }

    /**
     * Opens a single decision dialog for a still-current operation or registration action.
     *
     * @param decision action requested by the user
     * @param op the selected operation, or {@code null} for registration actions
     * @param completion matching pre-approval review, when required
     * @param phone optional support number to display during rejection
     */
    private void ask(Decision decision, Operation op, Review.Completion completion, String phone) {
        if (rejection != null || pinPane != null) return;
        var binding = new DecisionPrompt(decision, op, state, completion);
        if (!binding.current(state)) return;
        if (decision != Decision.REJECT) {
            pinPane = new PinPane(decision, op, completion, state, actions, () -> pinPane = null);
            pinPane.open(frame);
            return;
        }

        // Recheck the latest snapshot on submit. Polls continue during the modal event loop.
        rejection =
                new RejectionDialog(
                        frame,
                        op,
                        phone,
                        binding,
                        reason -> binding.submit(state, actions, null, reason));
        try {
            rejection.setVisible(true);
        } finally {
            rejection = null;
            binding.dismiss(actions);
        }
    }

    /** Keep the session open unless the user explicitly accepts losing the unsaved record. */
    @Override
    public boolean confirmDiscardChanges() {
        var dialog =
                new AppDialog(frame, tr("quit.unsavedTitle"), Dialog.ModalityType.APPLICATION_MODAL);
        dialog.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        var form = column();
        form.setOpaque(true);
        bg(form, PAPER);
        form.setBorder(padding(24, 28, 24, 28));
        stack(form, 0, label(dialog.getTitle(), 21, true, INK));
        stack(form, 12, text(tr("quit.unsavedDetails"), 15, false, INK));

        var confirmed = new AtomicBoolean();
        var keep = button(tr("quit.keepOpen"), Kind.SECONDARY, dialog::dispose);
        var discard =
                button(
                        tr("quit.discard"),
                        Kind.DANGER,
                        () -> {
                            confirmed.set(true);
                            dialog.dispose();
                        });
        var buttons = panel(new BorderLayout());
        buttons.add(row(keep, Box.createHorizontalStrut(10), discard), BorderLayout.EAST);
        stack(form, 24, buttons);
        dialog.setContentPane(form);
        dialog.getRootPane().setDefaultButton(keep);
        dialog.getRootPane()
                .registerKeyboardAction(
                        e -> dialog.dispose(),
                        KeyStroke.getKeyStroke("ESCAPE"),
                        JComponent.WHEN_IN_FOCUSED_WINDOW);
        dialog.pack();
        dialog.setResizable(false);
        dialog.setLocationRelativeTo(frame);
        dialog.setVisible(true);
        return confirmed.get();
    }

    /** Registers launcher cleanup to run before any Swing resources are released. */
    public void onDispose(Runnable cleanup) {
        onDispose = Objects.requireNonNull(cleanup);
    }

    /**
     * Stops timers, clears sensitive fields and closes the dialogs, desktop indicators and main
     * window.
     */
    @Override
    public void dispose() {
        onDispose.run();
        expiry.stop();
        if (debug != null) {
            Diagnostics.setEnabled(false);
            debug.dispose();
        }
        if (rejection != null) rejection.dispose();
        if (pinPane != null) pinPane.dispose();
        operationsPane.clear();
        clearSecrets();
        activationCode.setText("");
        if (indicators != null) indicators.close();
        if (frame != null) frame.dispose();
    }
}
