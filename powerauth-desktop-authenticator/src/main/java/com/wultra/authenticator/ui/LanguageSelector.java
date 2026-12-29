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

import static com.wultra.authenticator.ui.I18n.tr;

import com.wultra.authenticator.core.Language;

import java.util.List;
import java.util.function.Consumer;

import javax.swing.*;

/**
 * Native language names stay recognizable across language changes.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
final class LanguageSelector extends JComboBox<Language> {
    /**
     * Submits user selections and restores the active language if a pending decision prevented the
     * switch.
     */
    LanguageSelector(Consumer<Language> select) {
        SelectorUI.install(
                this, SelectorUI.Style.FOOTER, language -> language.text("language.name"));
        addActionListener(
                event -> {
                    if (!(getSelectedItem() instanceof Language selected)
                            || selected == I18n.current()) return;
                    if (isEnabled()) select.accept(selected);
                    // A modal decision can start while the list is open.
                    if (selected != I18n.current()) setSelectedItem(I18n.current());
                });
    }

    /** Replaces the available choices while keeping the current language selected. */
    void configure(List<Language> languages) {
        var model = new DefaultComboBoxModel<>(languages.toArray(Language[]::new));
        model.setSelectedItem(I18n.current());
        setModel(model);
    }

    /** Updates the tooltip and accessible name without translating the languages' own names. */
    void refreshLanguage() {
        String title = tr("language.selector");
        setToolTipText(title);
        getAccessibleContext().setAccessibleName(title);
    }
}
