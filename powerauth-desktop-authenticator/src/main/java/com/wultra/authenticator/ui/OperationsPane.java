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
import static com.wultra.authenticator.ui.DesktopStyle.Shape;
import static com.wultra.authenticator.ui.I18n.tr;
import static com.wultra.authenticator.ui.Tone.*;

import com.wultra.authenticator.core.Features;
import com.wultra.authenticator.core.Operation;
import com.wultra.authenticator.core.Operation.Field;
import com.wultra.authenticator.core.Review;
import com.wultra.authenticator.ui.DecisionPrompt.Decision;

import java.awt.*;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Objects;

import javax.swing.*;

/**
 * A refresh never transfers an existing selection to a different operation.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class OperationsPane extends JPanel {
    private final JList<Operation> list =
            new JList<>() {
                /** Keeps operation cards as wide as the available viewport. */
                @Override
                public boolean getScrollableTracksViewportWidth() {
                    return true;
                }
            };
    private final PendingCount count = new PendingCount();
    private final JPanel right = panel(new BorderLayout());
    private final JPanel listContainer = panel(new BorderLayout());
    private final JScrollPane leftScroll = scroll(list);
    private final JButton changePassword;
    private final JButton remove;

    /**
     * Delegates operation and registration decisions to the window that owns the dialogs.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    @FunctionalInterface
    interface Ask {
        /**
         * Requests a prompt for the given action.
         *
         * @param decision action requested by the user
         * @param operation the selected operation, or {@code null} for registration actions
         * @param completion completed warning steps for an approval, if any
         * @param phone optional support number to show during rejection
         */
        void open(
                Decision decision, Operation operation, Review.Completion completion, String phone);
    }

    private final Ask ask;
    private JButton approve;
    private JButton reject;
    private Review.Completion reviewed;
    private WarningDialog warning;
    private final JLabel validity = label("", 13, false, DIM);
    private final JTextArea browserHint = text("", 14, true, AMBER);
    private State state;
    private Operation shown;
    private boolean replacing;
    private long presentedLink;

    /** Builds a pending list and detail pane with all registration actions available. */
    OperationsPane(Ask ask) {
        this(ask, Features.ALL);
    }

    /** Builds the operation list, details and registration controls enabled by the deployment. */
    OperationsPane(Ask ask, Features features) {
        super(new BorderLayout(16, 0));
        setOpaque(false);
        setBorder(padding(20, 20, 20, 20));
        this.ask = ask;
        validity.setIcon(new Symbol(Shape.TIME, 17, DIM));
        validity.setIconTextGap(6);
        validity.getAccessibleContext().setAccessibleDescription(tr("timer.accessible"));
        changePassword =
                button(
                        tr("password.change"),
                        Kind.LINK,
                        () -> ask.open(Decision.CHANGE_PASSWORD, null, null, null));
        remove =
                button(
                        tr("action.remove"),
                        Kind.LINK,
                        () -> ask.open(Decision.REMOVE, null, null, null));
        JPanel left = surface(PAPER, EDGE, 20);
        JPanel header = panel(new BorderLayout());
        header.setBorder(padding(15, 18, 13, 18));
        header.add(label(tr("operations.pending"), 16, true, INK));
        header.add(count, BorderLayout.EAST);
        left.add(header, BorderLayout.NORTH);
        list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        list.setFixedCellHeight(116);
        list.setCellRenderer(new OperationCell());
        bg(list, PAPER);
        list.setBorder(padding(0, 9, 0, 9));
        list.getAccessibleContext().setAccessibleName(tr("operations.pending"));
        list.addListSelectionListener(
                event -> {
                    if (!event.getValueIsAdjusting() && !replacing) showSelection(false);
                });
        listContainer.setBorder(padding(0, 1, 0, 1));
        left.add(listContainer);
        JPanel management = panel(new BorderLayout());
        management.setBorder(padding(9, 10, 9, 10));
        if (features.changePassword()) management.add(changePassword, BorderLayout.WEST);
        management.add(Box.createHorizontalStrut(6), BorderLayout.CENTER);
        if (features.removeActivation()) management.add(remove, BorderLayout.EAST);
        if (features.changePassword() || features.removeActivation())
            left.add(management, BorderLayout.SOUTH);
        left.setPreferredSize(
                new Dimension(Math.max(315, management.getPreferredSize().width), 400));
        add(left, BorderLayout.WEST);
        JPanel details = surface(PAPER, EDGE, 20);
        details.setBorder(padding(8, 2, 2, 2));
        details.add(right);
        add(details);
    }

    /** Returns the pending list as the initial keyboard focus target. */
    JComponent focusTarget() {
        return list;
    }

    /** Returns the displayed operation ID or {@code null} when no request is selected. */
    String selectedId() {
        return shown == null ? null : shown.id();
    }

    /**
     * Restores a selection by ID, clearing it if the operation has disappeared. A null ID leaves
     * the selection unchanged.
     */
    void selectId(String id) {
        if (id == null) return;
        for (int i = 0; i < list.getModel().getSize(); i++) {
            if (id.equals(list.getModel().getElementAt(i).id())) {
                selectIndex(i);
                return;
            }
        }
        // Never transfer the selection to a different request if the original just disappeared.
        list.clearSelection();
    }

    /** Selects the matching row and scrolls it into view. */
    private void selectIndex(int index) {
        list.setSelectedIndex(index);
        list.ensureIndexIsVisible(index);
    }

    /** Returns the current warning panel, or {@code null} outside a review. */
    WarningDialog warningContent() {
        return warning;
    }

    /** Discards the completed review and closes any warning still on screen. */
    private void clearReview() {
        reviewed = null;
        if (warning != null) warning.dispose();
        warning = null;
    }

    /** Resets the operation list, browser link tracking and review when leaving the active page. */
    void clear() {
        clearReview();
        state = null;
        presentedLink = 0;
        count.updateCount(0);
        list.setListData(new Operation[0]);
        shown = null;
        right.removeAll();
    }

    /** Return true once per matching browser link, even when the operations list was unchanged. */
    boolean render(State next) {
        boolean replace = state == null || !state.operations().equals(next.operations());
        boolean offlineChange = state != null && state.offline() != next.offline();
        boolean linkChange = state != null && !Objects.equals(state.link(), next.link());
        state = next;
        int target = newLinkTarget();
        if (target >= 0) {
            presentedLink = next.link().reference();
            // A mouse release from the old selection must not act on the new selection.
            if (approve != null) approve.getModel().setArmed(false);
            if (reject != null) reject.getModel().setArmed(false);
        }
        if (replace || target >= 0) updateList(next.operations(), replace, target);
        boolean force = offlineChange || linkChange || target >= 0;
        if (replace || force) showSelection(force);
        updateActions();
        return target >= 0;
    }

    /**
     * Updates the list and selection together, giving a new browser link precedence over the
     * existing selection.
     *
     * @param operations latest pending operations in display order
     * @param replace whether to replace the list model
     * @param target index of the linked operation, or a negative value to restore the previous
     *     selection
     */
    private void updateList(List<Operation> operations, boolean replace, int target) {
        count.updateCount(operations.size());
        // Suppress selection callbacks while replacing the model. Render the final selection once.
        replacing = true;
        try {
            if (replace) list.setListData(operations.toArray(Operation[]::new));
            if (target >= 0) selectIndex(target);
            else if (shown != null) selectId(shown.id());
            else if (!operations.isEmpty()) selectIndex(0);
        } finally {
            replacing = false;
        }
        if (replace) {
            listContainer.removeAll();
            if (!operations.isEmpty()) listContainer.add(leftScroll);
        }
        if (target >= 0) {
            // On cold start the list has no viewport dimensions until after the first layout.
            SwingUtilities.invokeLater(
                    () -> {
                        if (list.getSelectedIndex() == target) list.ensureIndexIsVisible(target);
                    });
        }
    }

    /**
     * Returns the index of the unexpired operation for a new browser link, or {@code -1} if none
     * can be presented.
     */
    private int newLinkTarget() {
        Link link = state.link();
        if (link == null
                || link.reference() <= 0
                || link.reference() == presentedLink
                || state.busy()
                || state.offline()) return -1;
        for (int i = 0; i < state.operations().size(); i++) {
            Operation op = state.operations().get(i);
            if (state.linked(op) && !op.expiredAt(Instant.now())) return i;
        }
        return -1;
    }

    /** Checks whether the selected operation should display browser link guidance. */
    private boolean browserApproval() {
        return state.link() != null && (shown.requiresLink() || state.linkTargets(shown));
    }

    /** Checks for an unexpired selection while the controller is idle and online. */
    private boolean available() {
        return state != null
                && !state.busy()
                && !state.offline()
                && shown != null
                && !shown.expiredAt(Instant.now());
    }

    /** Checks whether the next approval action should first open the warning sequence. */
    private boolean needsReview() {
        return shown.needsReview()
                && reviewed == null
                && (shown.canApprove() || state.link() != null && shown.requiresLink());
    }

    /**
     * Opens the review or consumes a completed review for one approval prompt, ignoring stale
     * selections.
     */
    private void approveSelected(Operation selected) {
        if (warning != null || !available() || !selected.equals(shown)) return;
        if (needsReview()) {
            warning =
                    new WarningDialog(
                            selected,
                            this::available,
                            completion -> {
                                clearReview();
                                reviewed = completion;
                                showSelection(true);
                            },
                            phone -> {
                                clearReview();
                                showSelection(true);
                                ask.open(Decision.REJECT, selected, null, phone);
                            });
            updateActions();
            if (warning != null) warning.open(SwingUtilities.getWindowAncestor(this));
        } else if (state.canApprove(selected)) {
            var completion = reviewed;
            reviewed = null;
            ask.open(Decision.APPROVE, selected, completion, null);
            if (state != null && selected.equals(shown)) showSelection(true);
        }
    }

    /**
     * Rebuilds the selected details and clears the review when going offline or switching
     * operations.
     *
     * @param force whether to redraw even when the selected operation is unchanged
     */
    private void showSelection(boolean force) {
        if (state == null) return;
        Operation selected = list.getSelectedValue();
        if (!force && selected != null && Objects.equals(selected, shown)) return;
        if (state.offline() || !Objects.equals(shown, selected)) clearReview();
        shown = selected;
        right.removeAll();
        if (selected == null) {
            right.add(emptySelection());
        } else {
            right.add(operationDetails());
            right.add(actionBar(selected), BorderLayout.SOUTH);
        }
        updateActions();
        right.revalidate();
        right.repaint();
    }

    /** Distinguishes an empty inbox, a failed load and a list waiting for selection. */
    private JPanel emptySelection() {
        if (!state.operations().isEmpty()) {
            return placeholder(Shape.TIME, DIM, "operations.select", "operations.selectHint");
        }
        if (state.offline()) {
            return placeholder(Shape.MINUS, AMBER, "operations.loadFailed", "action.reconnect");
        }
        return placeholder(Shape.CHECK, GREEN, "operations.empty", "operations.emptyHint");
    }

    /** Centers the supplied symbol with a localized heading and explanation. */
    private static JPanel placeholder(Shape shape, Tone color, String heading, String detail) {
        JPanel prompt = column();
        JLabel icon = new JLabel(new Symbol(shape, 46, color));
        JLabel title = label(tr(heading), 20, true, INK);
        JLabel subtitle = label(tr(detail), 14, false, DIM);
        for (JLabel label : new JLabel[] {icon, title, subtitle}) {
            label.setAlignmentX(Component.CENTER_ALIGNMENT);
            prompt.add(label);
            prompt.add(Box.createVerticalStrut(12));
        }
        JPanel center = panel(new GridBagLayout());
        center.add(prompt);
        return center;
    }

    /**
     * Builds the scrollable summary with review progress, labeled fields and any approval
     * restriction.
     */
    private JScrollPane operationDetails() {
        Details details = new Details();
        details.setBorder(padding(18, 25, 16, 25));
        stack(details, 0, label(tr("operation.details"), 13, true, DIM));
        if (needsReview()) {
            int warnings = shown.preApproval().screens().size();
            stack(details, 8, text(tr("operation.reviewWarnings", warnings), 14, true, AMBER));
        } else if (reviewed != null) {
            stack(details, 8, text(tr("operation.reviewed"), 14, true, INK));
        }
        stack(details, 9, text(I18n.operationTitle(shown), 23, true, INK));
        if (shown.message() != null && !shown.message().isBlank()) {
            stack(details, 10, text(shown.message(), 15, false, DIM));
        }
        for (Field field : shown.fields()) {
            stack(details, 17, line());
            stack(
                    details,
                    10,
                    text(I18n.fieldLabel(field), 13, false, field.warning() ? RED : DIM));
            stack(details, 4, text(I18n.fieldValue(field), 16, true, field.warning() ? RED : INK));
        }
        if (!state.canApprove(shown) && !browserApproval()) {
            String why = shown.restriction();
            stack(
                    details,
                    20,
                    text(
                            why == null || why.isBlank()
                                    ? tr("error.approval.disallowed")
                                    : tr(why),
                            14,
                            true,
                            AMBER));
        }
        return scroll(details);
    }

    /**
     * Binds the countdown and decision controls to the displayed snapshot so a late click cannot
     * act on a different operation.
     */
    private JPanel actionBar(Operation selected) {
        JPanel bar = panel(new BorderLayout(16, 12));
        bar.setBorder(BorderFactory.createCompoundBorder(divider(false), padding(16, 25, 17, 25)));
        if (browserApproval()) bar.add(browserHint, BorderLayout.NORTH);
        bar.add(validity, BorderLayout.CENTER);
        boolean flip = selected.preApproval().flipButtons();
        approve =
                button(
                        needsReview() ? tr("action.review") : tr("action.approve"),
                        flip ? Kind.SECONDARY : Kind.PRIMARY,
                        () -> approveSelected(selected));
        reject =
                button(
                        tr("action.reject"),
                        flip ? Kind.DANGER : Kind.REJECT,
                        () -> {
                            if (warning == null && available() && selected.equals(shown))
                                ask.open(Decision.REJECT, selected, null, null);
                        });
        JPanel buttons = panel(new BorderLayout());
        buttons.add(flip ? approve : reject, BorderLayout.WEST);
        buttons.add(Box.createHorizontalStrut(10), BorderLayout.CENTER);
        buttons.add(flip ? reject : approve, BorderLayout.EAST);
        bar.add(buttons, BorderLayout.EAST);
        return bar;
    }

    /**
     * Updates expiry and link guidance, closes expired reviews and rechecks action availability.
     */
    void updateActions() {
        if (state == null) return;
        Instant now = Instant.now();
        if (shown != null && shown.expiredAt(now)) clearReview();
        if (warning != null) warning.updateActions();
        list.setEnabled(warning == null);
        boolean canManage =
                warning == null
                        && !state.offline()
                        && !state.busy()
                        && state.remainingAttempts() != 0;
        changePassword.setEnabled(canManage);
        remove.setEnabled(canManage);
        if (shown == null) return;
        Instant end = shown.expires();
        boolean expired = shown.expiredAt(now);
        validity.setVisible(end != null);
        validity.setText(
                end == null
                        ? ""
                        : expired ? tr("timer.expired") : countdown(Duration.between(now, end)));
        fg(validity, expired ? RED : DIM);
        if (browserApproval()) {
            boolean linked = state.linked(shown);
            long seconds = linked ? secondsLeft(Duration.between(now, state.link().expires())) : 0;
            String message;
            if (linked) {
                message = tr("link.received", seconds);
            } else if (needsReview()) {
                message = tr("link.reviewFirst");
            } else {
                message = BrandStyle.text("link.instructions");
            }
            browserHint.setVisible(!expired);
            fg(browserHint, linked ? INK : AMBER);
            if (!message.equals(browserHint.getText())) browserHint.setText(message);
        }
        boolean available = warning == null && !state.busy() && !state.offline() && !expired;
        approve.setEnabled(
                available
                        && state.remainingAttempts() != 0
                        && (needsReview() || state.canApprove(shown)));
        reject.setEnabled(available);
    }

    /** Rounds up to whole seconds so the timer stays positive until the operation expires. */
    private static long secondsLeft(Duration remaining) {
        return remaining.getSeconds() + (remaining.getNano() == 0 ? 0 : 1);
    }

    /** Formats the time left in minutes and seconds, adding hours for longer intervals. */
    static String countdown(Duration remaining) {
        long seconds = secondsLeft(remaining);
        return seconds < 3600
                ? tr("timer.minutes", seconds / 60, seconds % 60)
                : tr("timer.hours", seconds / 3600, seconds / 60 % 60, seconds % 60);
    }

    /** Creates a one-pixel divider that spans the available detail width. */
    private static JComponent line() {
        JPanel line = new JPanel();
        bg(line, EDGE);
        line.setMinimumSize(new Dimension(1, 1));
        line.setPreferredSize(new Dimension(1, 1));
        line.setMaximumSize(new Dimension(Integer.MAX_VALUE, 1));
        return line;
    }

    /** Wraps content in a borderless viewport that scrolls only vertically. */
    static JScrollPane scroll(JComponent content) {
        JScrollPane pane =
                new JScrollPane(
                        content,
                        ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED,
                        ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        bg(pane.getViewport(), PAPER);
        pane.setBorder(null);
        pane.getVerticalScrollBar().setUnitIncrement(18);
        return pane;
    }

    /**
     * Width-tracking column for wrapped operation details and warning text.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    static final class Details extends JPanel implements Scrollable {
        /** Stacks each detail or warning element in reading order. */
        Details() {
            bg(this, PAPER);
            setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
        }

        /** {@inheritDoc} */
        @Override
        public Dimension getPreferredScrollableViewportSize() {
            return getPreferredSize();
        }

        /** {@inheritDoc} */
        @Override
        public int getScrollableUnitIncrement(Rectangle r, int axis, int dir) {
            return 18;
        }

        /** Leaves one scroll unit visible between pages to aid reading. */
        @Override
        public int getScrollableBlockIncrement(Rectangle r, int axis, int dir) {
            return Math.max(18, r.height - 18);
        }

        /** Keeps the column as wide as the viewport so long lines wrap. */
        @Override
        public boolean getScrollableTracksViewportWidth() {
            return true;
        }

        /** Allows content to exceed the viewport height and scroll vertically. */
        @Override
        public boolean getScrollableTracksViewportHeight() {
            return false;
        }

        /** Recalculates wrapped line heights when the viewport width changes. */
        @Override
        public void setBounds(int x, int y, int width, int height) {
            boolean changed = width != getWidth();
            super.setBounds(x, y, width, height);
            if (changed) revalidate();
        }
    }

    /**
     * Circular header badge visible only when operations are pending.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class PendingCount extends JLabel {
        /** Prepares a centered, initially hidden badge. */
        PendingCount() {
            super("", CENTER);
            setFont(font(13, true));
            fg(this, ACTION_TEXT);
            setVisible(false);
        }

        /** Updates the displayed number, visibility and accessible label together. */
        void updateCount(int size) {
            setText(size == 0 ? "" : Integer.toString(size));
            getAccessibleContext().setAccessibleName(tr("operations.pending") + " (" + size + ")");
            setVisible(size > 0);
        }

        /** Chooses a square large enough to fit all digits with padding. */
        @Override
        public Dimension getPreferredSize() {
            Dimension text = super.getPreferredSize();
            int diameter = Math.max(28, Math.max(text.width + 8, text.height + 6));
            return new Dimension(diameter, diameter);
        }

        /** Centers a filled circle behind the count. */
        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D gg = smooth(g);
            gg.setColor(PRIMARY_FILL.color());
            int diameter = Math.min(getWidth(), getHeight());
            gg.fillOval(
                    (getWidth() - diameter) / 2, (getHeight() - diameter) / 2, diameter, diameter);
            gg.dispose();
            super.paintComponent(g);
        }
    }

    /**
     * Reusable list renderer for the title, summary and local expiry time of a pending operation.
     *
     * @author Petr Dvorak, petr@wultra.com
     */
    private static final class OperationCell extends JPanel implements ListCellRenderer<Operation> {
        private static final DateTimeFormatter CLOCK =
                DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());
        private final JLabel title = label("", 15, true, INK);
        private final JTextArea message = text("", 13, false, DIM);
        private final JLabel expires = label("", 12, false, DIM);
        private boolean selected;
        private boolean focus;

        /** Lays out the summary between a fixed title and an expiry label. */
        OperationCell() {
            super(new BorderLayout(0, 7));
            setBorder(padding(11, 14, 19, 14));
            setOpaque(false);
            add(title, BorderLayout.NORTH);
            add(message);
            add(expires, BorderLayout.SOUTH);
        }

        /** Paints the selection background and gives keyboard focus priority in the outline. */
        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D gg = smooth(g);
            gg.setColor((selected ? OPERATION_HIGHLIGHT : PAPER).color());
            gg.fillRoundRect(0, 0, getWidth(), getHeight() - 8, 14, 14);
            gg.setColor((focus ? FOCUS : selected ? OPERATION_ACCENT : EDGE).color());
            gg.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 9, 14, 14);
            gg.dispose();
            doLayout();
        }

        /**
         * Reuses the cell for one operation, updating all text, selection and accessibility state.
         */
        @Override
        public Component getListCellRendererComponent(
                JList<? extends Operation> list,
                Operation op,
                int index,
                boolean selected,
                boolean focus) {
            this.selected = selected;
            this.focus = focus;
            title.setText(I18n.operationTitle(op));
            fg(title, selected ? OPERATION_ACCENT : INK);
            message.setText(op.message() == null ? "" : op.message().replace('\n', ' '));
            expires.setText(
                    op.expires() == null ? " " : tr("timer.expires", CLOCK.format(op.expires())));
            getAccessibleContext().setAccessibleName(I18n.operationTitle(op));
            return this;
        }
    }
}
