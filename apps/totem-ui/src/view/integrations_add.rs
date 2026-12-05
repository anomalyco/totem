//! The add flow (form, pairing, result), one integration's details, and the Apple Home code.
//!
//! Each is a page inside Settings > Integrations rather than a dialog: one column, the state
//! in words first, then the one action that moves it on.

use rune::{Color, El, ImageFilter, TextStyle, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, Switch, TextInput};
use rune_theme_opencode::icons;

use crate::integrations::IntegrationStatus;
use crate::manage::form::{Form, FormField, SecretView};
use crate::manage::wire::{CatalogEntry, FieldKind, IntegrationSettings, PairingStatus};
use crate::manage::{
    APPLE_HOME_ID, AddStage, Adding, Details, FormTarget, Load, ManageMsg, Page, PairingView,
    READ_ONLY, not_addable_reason, step_titles,
};
use crate::state::{Msg, State, dispatch};
use crate::view::controls::pill_action_button_compact;
use crate::view::integrations::{back_link, loading_line, quiet_block, send, state_color};
use crate::view::system::{card, hairline};
use crate::view::{is_narrow, signal_danger, ty_mono_strong, ty_overline, ty_section_title};

/// The hub's key for a choice of the serial ports it sees (Insteon's modem).
const SERIAL_PORT_KEY: &str = "serial_port";

/// Widest a form column gets; past this a line of input is harder to scan.
const COLUMN: f32 = 560.0;

fn page(key: &str) -> El {
    col().key(key).w_full().max_w(COLUMN).gap(14.0)
}

fn title_block(k: &Kit, name: &str, summary: &str) -> El {
    col()
        .key("integration-title")
        .w_full()
        .gap(3.0)
        .child(text(name).font(ty_section_title()).color(k.c.text_base))
        .children((!summary.is_empty()).then(|| {
            text(summary)
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap()
        }))
}

fn error_line(k: &Kit, key: &str, message: &str) -> El {
    text(message)
        .key(key)
        .role("alert")
        .font(k.ty.text_xsmall)
        .color(signal_danger(k))
        .w_full()
        .wrap()
}

fn muted_line(k: &Kit, key: &str, message: &str) -> El {
    text(message)
        .key(key)
        .font(k.ty.text_xsmall)
        .color(k.c.text_muted)
        .w_full()
        .wrap()
}

/// The buttons under a card: secondary first, the primary action last.
fn actions(children: Vec<El>) -> El {
    row()
        .key("integration-actions")
        .w_full()
        .center_y()
        .justify_end()
        .gap(8.0)
        .flex_wrap()
        .children(children)
}

fn ghost(k: &Kit, key: &str, label: &str, disabled: bool, msg: ManageMsg) -> El {
    Button::new(label)
        .variant(ButtonVariant::GhostMuted)
        .control_size(ControlSize::Regular)
        .disabled(disabled)
        .on_press_tx(send(msg))
        .build(k)
        .key(key)
}

fn outline(k: &Kit, key: &str, label: &str, disabled: bool, msg: ManageMsg) -> El {
    Button::new(label)
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Regular)
        .disabled(disabled)
        .on_press_tx(send(msg))
        .build(k)
        .key(key)
}

fn primary(k: &Kit, dark: bool, key: &str, label: &str, disabled: bool, msg: ManageMsg) -> El {
    pill_action_button_compact(k, dark, key.to_owned(), label, None, true, disabled, send(msg))
}

// ---------------------------------------------------------------------------------------------
// Form fields

fn form_card(k: &Kit, dark: bool, form: &Form, target: FormTarget, key: &str) -> El {
    let mut body = col().key(key).w_full().gap(16.0).px(18.0).py(16.0);
    for field in form.fields.iter().filter(|field| form.applies(field)) {
        body = body.child(field_view(k, dark, field, target, &field.spec.key));
    }
    card(k, &format!("{key}-card")).child(body)
}

/// One input. `path` names it for edits and the hub's errors: its key, or `devices.1.host`
/// for a field inside a group's second copy.
fn field_view(k: &Kit, dark: bool, field: &FormField, target: FormTarget, path: &str) -> El {
    let spec = &field.spec;
    let key = path.to_owned();
    if spec.kind == FieldKind::Group {
        return group_view(k, dark, field, target, path);
    }
    let label_row = row()
        .w_full()
        .center_y()
        .gap(6.0)
        .child(text(&spec.label).font(k.ty.text_xsmall_medium).color(k.c.text_base))
        .children((!spec.required && spec.kind != FieldKind::Toggle).then(|| {
            text("Optional").font(k.ty.text_xsmall).color(k.c.text_faint)
        }));

    let control = match spec.kind {
        FieldKind::Toggle => {
            let on = field.on;
            let k2 = key.clone();
            return row()
                .key(format!("field-{key}"))
                .w_full()
                .center_y()
                .justify_between()
                .gap(16.0)
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(3.0)
                        .child(label_row)
                        .children(help(k, field)),
                )
                .child(
                    Switch::new(on)
                        .label(&spec.label)
                        .hide_label()
                        .on_toggle_tx(move |s: &mut State, tx| {
                            dispatch(
                                s,
                                Msg::Manage(ManageMsg::SetToggle { target, key: k2.clone(), on: !on }),
                                tx,
                            );
                        })
                        .build(k)
                        .key(format!("field-input-{key}")),
                );
        }
        FieldKind::Select if field.options_loading => {
            loading_line(k, &format!("field-loading-{key}"), "Asking the hub what is plugged in")
        }
        // The hub lists what it sees (the serial ports plugged into it); nothing yet.
        FieldKind::Select if field.spec.options.is_empty() => {
            row()
                .key(format!("field-input-{key}"))
                .w_full()
                .center_y()
                .gap(10.0)
                .child(
                    text("The hub sees no serial port yet.")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .grow(1.0)
                        .min_w(0.0)
                        .wrap(),
                )
                .child(
                    Button::new("Look again")
                        .icon(&icons::REFRESH)
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(send(ManageMsg::ReloadOptions(target)))
                        .build(k)
                        .key(format!("field-reload-{key}")),
                )
        }
        // The serial ports the hub sees: one plugged in later is found by asking again, which
        // the field's help says.
        FieldKind::Select if spec.key == SERIAL_PORT_KEY => col()
            .w_full()
            .gap(8.0)
            .child(choice_row(k, dark, field, target, path))
            .child(
                row().child(
                    Button::new("Look again")
                        .icon(&icons::REFRESH)
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(send(ManageMsg::ReloadOptions(target)))
                        .build(k)
                        .key(format!("field-reload-{key}")),
                ),
            ),
        FieldKind::Select => choice_row(k, dark, field, target, path),
        FieldKind::Secret if matches!(field.secret(), SecretView::Saved | SecretView::Forgotten) => {
            saved_secret_row(k, field, target, path)
        }
        _ => {
            // An empty field marked in red would draw its example address in red too, so it
            // would read as a typed value: the example goes while the error shows.
            let empty_with_error = field.error.is_some() && field.text.text.is_empty();
            let placeholder = match spec.kind {
                _ if empty_with_error => "",
                FieldKind::Host => "192.168.1.20",
                FieldKind::Secret if field.secret_saved => "Type the new one",
                _ => "",
            };
            let edit_key = key.clone();
            let change_key = key.clone();
            let mut input = TextInput::new(&field.text)
                .label(&spec.label)
                .placeholder(placeholder)
                .width(None)
                .invalid(field.error.is_some())
                .on_edit(move |s: &mut State| s.manage.edit_for(target, &edit_key))
                .on_change(move |s: &mut State, tx| {
                    dispatch(
                        s,
                        Msg::Manage(ManageMsg::Edited { target, key: change_key.clone() }),
                        tx,
                    );
                })
                .on_submit(move |s: &mut State, tx| {
                    let msg = match target {
                        FormTarget::Add => ManageMsg::Submit,
                        FormTarget::Step => ManageMsg::ContinuePairing,
                        FormTarget::Change => ManageMsg::SubmitChange,
                    };
                    dispatch(s, Msg::Manage(msg), tx);
                });
            if spec.kind == FieldKind::Secret {
                input = input.secure();
            }
            if let Some(h) = &spec.help {
                input = input.description(h);
            }
            let input = input.build(k).key(format!("field-input-{key}"));
            if field.secret() == SecretView::Replacing {
                // Replacing a saved one: the way back keeps it.
                col().w_full().gap(6.0).child(input).child(
                    row().child(
                        Button::new("Keep the saved one")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Small)
                            .on_press_tx(send(ManageMsg::KeepSecret { target, key: key.clone() }))
                            .build(k)
                            .key(format!("field-keep-{key}")),
                    ),
                )
            } else {
                input
            }
        }
    };

    col()
        .key(format!("field-{key}"))
        .w_full()
        .gap(6.0)
        .child(label_row)
        .child(control)
        .children(field.error.as_deref().map(|e| error_line(k, &format!("field-error-{key}"), e)))
        .children(if field.error.is_none() { help(k, field) } else { None })
}

/// A saved password or key: never shown, only that it is saved, with Replace and (when the
/// integration can do without it) Forget; or, once Forget is chosen, that it goes on save.
fn saved_secret_row(k: &Kit, field: &FormField, target: FormTarget, path: &str) -> El {
    let key = path.to_owned();
    let forgotten = field.secret() == SecretView::Forgotten;
    let mut line = row()
        .key(format!("field-input-{key}"))
        .role("group")
        .label(field.spec.label.clone())
        .w_full()
        .center_y()
        .gap(8.0)
        .child(
            text(if forgotten { "Forgotten when you save" } else { "Saved" })
                .key(format!("field-saved-{key}"))
                .font(k.ty.text_xsmall_medium)
                .color(if forgotten { k.c.text_muted } else { k.c.text_base })
                .grow(1.0)
                .min_w(0.0)
                .wrap(),
        );
    let button = |label: &str, variant: ButtonVariant, msg: ManageMsg, id: &str| {
        Button::new(label)
            .variant(variant)
            .control_size(ControlSize::Small)
            .on_press_tx(send(msg))
            .build(k)
            .key(format!("field-{id}-{key}"))
    };
    if forgotten {
        line = line.child(button(
            "Keep it",
            ButtonVariant::Outline,
            ManageMsg::KeepSecret { target, key: key.clone() },
            "keep",
        ));
    } else {
        line = line.child(button(
            "Replace",
            ButtonVariant::Outline,
            ManageMsg::ReplaceSecret { target, key: key.clone() },
            "replace",
        ));
        if field.can_forget() {
            line = line.child(button(
                "Forget",
                ButtonVariant::GhostMuted,
                ManageMsg::ForgetSecret { target, key: key.clone() },
                "forget",
            ));
        }
    }
    line
}

fn help(k: &Kit, field: &FormField) -> Option<El> {
    field
        .spec
        .help
        .as_deref()
        .map(|h| muted_line(k, &format!("field-help-{}", field.spec.key), h))
}

/// A group: each item of its fields in its own block, titled by its name once typed, with
/// Remove while more items than the hub needs are left, then the hub's "Add another device".
fn group_view(k: &Kit, dark: bool, field: &FormField, target: FormTarget, path: &str) -> El {
    let spec = &field.spec;
    let mut column = col()
        .key(format!("field-{path}"))
        .w_full()
        .gap(8.0)
        .child(
            row()
                .w_full()
                .center_y()
                .gap(6.0)
                .child(text(&spec.label).font(k.ty.text_xsmall_medium).color(k.c.text_base))
                .children((!spec.required).then(|| text("Optional").font(k.ty.text_xsmall).color(k.c.text_faint))),
        )
        .children(help(k, field));
    let count = field.items.len();
    for (i, item) in field.items.iter().enumerate() {
        let item_path = format!("{path}.{i}");
        let title = item.item_title(i, count);
        let mut block = col()
            .key(format!("group-item-{item_path}"))
            .role("group")
            .label(title.clone())
            .w_full()
            .gap(14.0)
            .px(14.0)
            .py(12.0)
            .radius(k.radius.lg)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted)
            .child(
                row()
                    .w_full()
                    .h(22.0)
                    .center_y()
                    .justify_between()
                    .child(text(&title).font(k.ty.text_xsmall_medium).color(k.c.text_muted).a11y_hidden())
                    .children(field.can_remove().then(|| {
                        Button::new("Remove")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Small)
                            .on_press_tx(send(ManageMsg::RemoveItem { target, key: path.to_owned(), index: i }))
                            .build(k)
                            .key(format!("group-remove-{item_path}"))
                    })),
            );
        // Only the fields of the type chosen for this item.
        for sub in item.fields.iter().filter(|sub| item.applies(sub)) {
            block = block.child(field_view(k, dark, sub, target, &format!("{item_path}.{}", sub.spec.key)));
        }
        column = column.child(block);
    }
    if field.can_add() {
        // "Add another device" reads wrong above an empty optional group.
        let label = match &spec.add_label {
            Some(label) if count > 0 => label.clone(),
            _ if count > 0 => "Add another device".to_owned(),
            _ => "Add a device".to_owned(),
        };
        column = column.child(
            row().child(
                Button::new(label)
                    .icon(&icons::PLUS)
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(send(ManageMsg::AddItem { target, key: path.to_owned() }))
                    .build(k)
                    .key(format!("group-add-{path}")),
            ),
        );
    }
    column.children(field.error.as_deref().map(|e| error_line(k, &format!("field-error-{path}"), e)))
}

/// A select field as a row of choices: every option visible, the chosen one filled.
fn choice_row(k: &Kit, _dark: bool, field: &FormField, target: FormTarget, path: &str) -> El {
    let key = path.to_owned();
    field.spec.options.iter().fold(
        row()
            .key(format!("field-input-{key}"))
            .role("radiogroup")
            .label(&field.spec.label)
            .center_y()
            .flex_wrap()
            .gap(2.0)
            .padding(2.0)
            .radius(14.0)
            .fill(k.c.layer_02)
            .border(1.0, if field.error.is_some() { signal_danger(k) } else { k.c.border_muted }),
        |r, option| {
            let active = field.choice.as_deref() == Some(option.value.as_str());
            let msg = ManageMsg::SetChoice {
                target,
                key: key.clone(),
                value: option.value.clone(),
            };
            r.child(
                el().key(format!("field-choice-{key}-{}", option.value))
                    .role("radio")
                    .label(&option.label)
                    .checked(active)
                    .focusable(true)
                    .h(24.0)
                    .px(10.0)
                    .center()
                    .radius(12.0)
                    .fill(if active { k.c.layer_03 } else { Color::TRANSPARENT })
                    .hover(if active { Color::TRANSPARENT } else { k.c.hover })
                    .on_press_tx(send(msg))
                    .child(
                        text(&option.label)
                            .font(k.ty.text_xsmall)
                            .color(if active { k.c.text_base } else { k.c.text_muted })
                            .nowrap()
                            .a11y_hidden(),
                    ),
            )
        },
    )
}

// ---------------------------------------------------------------------------------------------
// Add

pub(super) fn add_page(s: &State, k: &Kit, dark: bool) -> El {
    let Some(adding) = &s.manage.adding else {
        return quiet_block(k, "add-missing", "Nothing is being added.", None);
    };
    let entry = &adding.entry;
    let (back_label, back_key) = if adding.from_found {
        ("Integrations", "add-back-list")
    } else {
        ("Add an integration", "add-back-picker")
    };
    let mut column = page("add-page")
        .child(back_link(k, back_key, back_label, ManageMsg::CancelAdd))
        .child(title_block(k, &entry.name, &entry.summary));

    if let Some(reason) = not_addable_reason(entry) {
        return column
            .child(
                card(k, "add-not-here").child(
                    col()
                        .w_full()
                        .px(18.0)
                        .py(16.0)
                        .child(
                            text(reason)
                                .key("add-not-here-text")
                                .font(k.ty.ui)
                                .color(k.c.text_base)
                                .w_full()
                                .wrap(),
                        ),
                ),
            )
            .child(actions(vec![outline(k, "add-not-here-back", "Back", false, ManageMsg::CancelAdd)]));
    }

    let steps = if entry.steps.is_empty() { Vec::new() } else { step_titles(entry) };
    if steps.len() > 1 {
        column = column.child(progress(k, &steps, current_step(adding)));
    }

    match &adding.stage {
        AddStage::Form | AddStage::Sending => {
            let sending = adding.stage == AddStage::Sending;
            if !adding.form.fields.is_empty() {
                column = column.child(form_card(k, dark, &adding.form, FormTarget::Add, "add-form"));
            } else {
                column = column.child(muted_line(k, "add-no-fields", "Nothing to fill in. The hub sets it up on its own."));
            }
            if let Some(error) = &adding.error {
                column = column.child(error_line(k, "add-error", error));
            }
            let label = match (sending, entry.add == crate::manage::wire::AddKind::Pairing) {
                (true, true) => "Connecting…",
                (true, false) => "Adding…",
                (false, true) => "Continue",
                (false, false) => "Add",
            };
            column.child(actions(vec![
                ghost(k, "add-cancel", "Cancel", false, ManageMsg::CancelAdd),
                primary(k, dark, "add-submit", label, sending, ManageMsg::Submit),
            ]))
        }
        AddStage::Pairing(view) => column.child(pairing_view(k, dark, adding, view, steps.len())),
        AddStage::Added(status) => column.child(added_view(k, dark, entry, status.as_ref())),
    }
}

fn current_step(adding: &Adding) -> usize {
    let has_form = !adding.entry.fields.is_empty();
    let base = usize::from(has_form);
    match &adding.stage {
        AddStage::Form | AddStage::Sending => 0,
        AddStage::Pairing(view) => {
            let idx = view
                .step
                .as_ref()
                .and_then(|step| adding.entry.steps.iter().position(|s| s.id == step.id))
                .unwrap_or(0);
            base + idx
        }
        AddStage::Added(_) => usize::MAX,
    }
}

/// "1 Bridge address  2 Press the link button": done steps get a check, the current one is
/// bold, the rest are faint.
fn progress(k: &Kit, steps: &[String], current: usize) -> El {
    let mut line = row()
        .key("add-progress")
        .role("list")
        .label(format!(
            "Step {} of {}",
            current.saturating_add(1).min(steps.len()),
            steps.len()
        ))
        .w_full()
        .center_y()
        .flex_wrap()
        .gap(14.0);
    for (idx, title) in steps.iter().enumerate() {
        let (color, weight) = if idx < current {
            (k.c.text_muted, k.ty.text_xsmall)
        } else if idx == current {
            (k.c.text_base, k.ty.text_xsmall_medium)
        } else {
            (k.c.text_faint, k.ty.text_xsmall)
        };
        let marker: El = if idx < current {
            icon(&icons::CHECK_SMALL, 14.0).color(k.c.icon_muted).a11y_hidden()
        } else {
            text((idx + 1).to_string())
                .font(weight.features("'tnum' 1"))
                .color(color)
                .a11y_hidden()
        };
        line = line.child(
            row()
                .key(format!("add-progress-{idx}"))
                .role("listitem")
                .label(title)
                .center_y()
                .gap(6.0)
                .child(marker)
                .child(text(title).font(weight).color(color).a11y_hidden()),
        );
    }
    line
}

fn pairing_view(k: &Kit, dark: bool, adding: &Adding, view: &PairingView, steps: usize) -> El {
    let entry = &adding.entry;
    let failed = view.status == PairingStatus::Failed;
    let working = view.status == PairingStatus::Pairing || view.busy;
    let step_no = current_step(adding).saturating_add(1);
    let (title, message) = match (&view.step, failed) {
        (_, true) => ("Pairing didn't finish".to_owned(), String::new()),
        (Some(step), false) => (step.title.clone(), step.message.clone()),
        (None, false) => (format!("Pairing with {}", entry.name), String::new()),
    };

    // Where this step sits is in the progress line above the card.
    let mut body = col()
        .key("pairing-step")
        .label(format!("Step {} of {}", step_no.min(steps.max(1)), steps.max(1)))
        .w_full()
        .gap(8.0)
        .px(18.0)
        .py(16.0);
    body = body.child(
        text(&title)
            .key("pairing-title")
            .font(k.ty.ui_medium)
            .color(k.c.text_base)
            .w_full()
            .wrap(),
    );
    if !message.is_empty() {
        body = body.child(
            text(&message)
                .key("pairing-message")
                .font(k.ty.ui)
                .color(k.c.text_base)
                .w_full()
                .wrap(),
        );
    }
    if !view.step_form.fields.is_empty() && !failed {
        let mut inputs = col().w_full().gap(16.0).pt(8.0);
        for field in &view.step_form.fields {
            inputs = inputs.child(field_view(k, dark, field, FormTarget::Step, &field.spec.key));
        }
        body = body.child(inputs);
    }
    if let Some(problem) = &view.message {
        body = body.child(col().w_full().pt(4.0).child(error_line(k, "pairing-problem", problem)));
    }
    if working && !failed {
        body = body.child(
            col()
                .pt(4.0)
                .child(loading_line(k, "pairing-working", &format!("Waiting for {} to answer", entry.name))),
        );
    }

    let buttons = if failed {
        vec![
            ghost(k, "pairing-cancel", "Cancel", false, ManageMsg::CancelAdd),
            primary(k, dark, "pairing-retry", "Try again", false, ManageMsg::RetryPairing),
        ]
    } else {
        vec![
            ghost(k, "pairing-cancel", "Cancel", false, ManageMsg::CancelAdd),
            primary(k, dark, "pairing-continue", "Continue", working, ManageMsg::ContinuePairing),
        ]
    };
    col()
        .key("pairing")
        .w_full()
        .gap(14.0)
        .child(card(k, "pairing-card").child(body))
        .child(actions(buttons))
}

fn added_view(k: &Kit, dark: bool, entry: &CatalogEntry, status: Option<&serde_json::Value>) -> El {
    let status = status.and_then(crate::manage::wire::status_of);
    let now = crate::store::now_ms();
    let state_line = status.as_ref().map(|st| {
        row()
            .key("added-state")
            .center_y()
            .gap(6.0)
            .child(text(st.health().label()).font(k.ty.text_xsmall_medium).color(state_color(k, st.health())))
            .children(st.detail(now).map(|d| {
                text(d).font(k.ty.text_xsmall).color(k.c.text_muted).grow(1.0).min_w(0.0).wrap()
            }))
    });
    let body = col()
        .key("added")
        .w_full()
        .gap(6.0)
        .px(18.0)
        .py(16.0)
        .child(
            row()
                .center_y()
                .gap(8.0)
                .child(icon(&icons::CHECK, 14.0).color(k.c.icon_base).a11y_hidden())
                .child(
                    text(format!("{} is added", entry.name))
                        .key("added-title")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base),
                ),
        )
        .children(state_line)
        .child(muted_line(
            k,
            "added-next",
            "Its devices appear on Home as the hub finds them.",
        ));
    col()
        .w_full()
        .gap(14.0)
        .child(card(k, "added-card").child(body))
        .child(actions(vec![primary(k, dark, "added-done", "Done", false, ManageMsg::Done)]))
}

// ---------------------------------------------------------------------------------------------
// Details

pub(super) fn details_page(s: &State, k: &Kit, dark: bool) -> El {
    let Some(details) = &s.manage.details else {
        return quiet_block(k, "details-missing", "Nothing is open.", None);
    };
    let entry = s.manage.entry(&details.id);
    let status = crate::integrations::collect(&s.values)
        .into_iter()
        .find(|st| st.id == details.id);
    let name = status
        .as_ref()
        .map(|st| st.name.clone())
        .or_else(|| entry.map(|e| e.name.clone()))
        .unwrap_or_else(|| details.id.clone());

    let mut column = page("details-page")
        .child(back_link(k, "details-back", "Integrations", ManageMsg::ShowList))
        .child(details_header(k, &name, status.as_ref()));

    let read_only = details.settings.ready().is_some_and(IntegrationSettings::read_only)
        || entry.is_some_and(|e| e.state == crate::manage::wire::EntryState::AddedInConfigFile);

    match &details.settings {
        Load::Idle | Load::Loading => {
            column = column.child(loading_line(k, "details-loading", "Getting its settings from the hub"));
        }
        Load::Failed(message) => {
            column = column.child(quiet_block(k, "details-failed", message, None));
        }
        Load::Ready(settings) => {
            if read_only {
                column = column.child(
                    card(k, "details-read-only")
                        .child(
                            col().w_full().px(18.0).py(14.0).child(
                                text(READ_ONLY)
                                    .key("details-read-only-text")
                                    .font(k.ty.ui)
                                    .color(k.c.text_base)
                                    .w_full()
                                    .wrap(),
                            ),
                        )
                        .children(settings_rows(k, entry, settings).map(|rows| {
                            col().w_full().child(hairline(k, "details-read-only-sep")).child(rows)
                        })),
                );
            } else if let Some(form) = &details.change {
                column = column
                    .child(form_card(k, dark, form, FormTarget::Change, "change-form"))
                    .children(details.error.as_deref().map(|e| error_line(k, "details-error", e)))
                    .child(actions(vec![
                        ghost(k, "change-cancel", "Cancel", details.busy, ManageMsg::CancelChange),
                        primary(
                            k,
                            dark,
                            "change-save",
                            if details.busy { "Saving…" } else { "Save" },
                            details.busy,
                            ManageMsg::SubmitChange,
                        ),
                    ]));
                return column;
            } else {
                if let Some(rows) = settings_rows(k, entry, settings) {
                    column = column.child(card(k, "details-settings").child(rows));
                }
                if !settings.enabled {
                    column = column.child(muted_line(
                        k,
                        "details-off",
                        "Turned off. Its devices stay listed but don't update.",
                    ));
                }
            }
        }
    }

    if let Some(notice) = &details.notice {
        column = column.child(muted_line(k, "details-notice", notice));
    }
    if let Some(error) = &details.error {
        column = column.child(error_line(k, "details-error", error));
    }

    let settings = details.settings.ready();
    if details.id == APPLE_HOME_ID {
        column = column.child(
            row().child(outline(k, "details-apple-home", "Show pairing code", false, ManageMsg::OpenAppleHome)),
        );
    }
    if read_only {
        return column;
    }
    let Some(settings) = settings else {
        return column;
    };
    if details.confirm_remove {
        return column.child(remove_confirm(k, &name, details));
    }
    let can_change = entry.is_some_and(|e| !e.fields.is_empty());
    let mut left = row().center_y().gap(8.0).flex_wrap();
    if can_change {
        left = left.child(outline(k, "details-change", "Change settings", details.busy, ManageMsg::StartChange));
    }
    left = left.child(outline(
        k,
        "details-enable",
        if settings.enabled { "Turn off" } else { "Turn on" },
        details.busy,
        ManageMsg::SetEnabled(!settings.enabled),
    ));
    column.child(
        row()
            .key("details-actions")
            .w_full()
            .center_y()
            .justify_between()
            .gap(8.0)
            .flex_wrap()
            .child(left)
            .child(ghost(k, "details-remove", "Remove", details.busy, ManageMsg::ArmRemove)),
    )
}

fn details_header(k: &Kit, name: &str, status: Option<&IntegrationStatus>) -> El {
    let now = crate::store::now_ms();
    let detail = status.and_then(|st| st.detail(now));
    col()
        .key("details-header")
        .w_full()
        .gap(3.0)
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .gap(12.0)
                .child(text(name).font(ty_section_title()).color(k.c.text_base).truncate().shrink())
                .children(status.map(|st| {
                    text(st.health().label())
                        .key("details-state")
                        .font(k.ty.text_xsmall_medium)
                        .color(state_color(k, st.health()))
                        .nowrap()
                })),
        )
        .children(detail.map(|d| muted_line(k, "details-problem", &d)))
        .children(status.is_none().then(|| {
            muted_line(k, "details-no-status", "The hub hasn't reported how it is doing yet.")
        }))
}

/// The saved settings, one row each, secrets only as "Saved".
fn settings_rows(k: &Kit, entry: Option<&CatalogEntry>, settings: &IntegrationSettings) -> Option<El> {
    let mut rows: Vec<(String, String, bool)> = Vec::new();
    match entry {
        Some(entry) => {
            for spec in &entry.fields {
                let value = settings.values.get(&spec.key);
                let shown = match spec.kind {
                    FieldKind::Secret => {
                        if settings.secrets.get(&spec.key).is_some_and(|s| s.saved) {
                            "Saved".to_owned()
                        } else {
                            "Not set".to_owned()
                        }
                    }
                    FieldKind::Toggle => {
                        let on = value
                            .or(spec.default.as_ref())
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false);
                        if on { "On" } else { "Off" }.to_owned()
                    }
                    // Options the hub lists on request are not in the catalog: the saved value
                    // (a serial port, say) is shown as it is.
                    FieldKind::Select => match value.and_then(serde_json::Value::as_str) {
                        Some(v) => spec
                            .options
                            .iter()
                            .find(|o| o.value == v)
                            .map_or_else(|| v.to_owned(), |o| o.label.clone()),
                        None => "Not set".to_owned(),
                    },
                    // A group shows how many copies it holds.
                    FieldKind::Group => value
                        .and_then(serde_json::Value::as_array)
                        .map_or_else(|| "None".to_owned(), |list| list.len().to_string()),
                    _ => match value {
                        Some(serde_json::Value::String(s)) if !s.is_empty() => s.clone(),
                        Some(serde_json::Value::Number(n)) => n.to_string(),
                        _ => "Not set".to_owned(),
                    },
                };
                let mono = matches!(spec.kind, FieldKind::Host | FieldKind::Number | FieldKind::Group);
                rows.push((spec.label.clone(), shown, mono));
            }
        }
        None => {
            for (key, value) in &settings.values {
                if let Some(shown) = value.as_str().map(str::to_owned).or_else(|| value.as_number().map(ToString::to_string)) {
                    rows.push((humanise_key(key), shown, true));
                }
            }
        }
    }
    if rows.is_empty() {
        return None;
    }
    let mut list = col().key("details-values").w_full();
    for (idx, (label, value, mono)) in rows.into_iter().enumerate() {
        if idx > 0 {
            list = list.child(hairline(k, &format!("details-sep-{idx}")));
        }
        list = list.child(
            row()
                .w_full()
                .h(40.0)
                .px(18.0)
                .center_y()
                .justify_between()
                .gap(16.0)
                .child(text(label).font(k.ty.text_xsmall).color(k.c.text_muted).nowrap())
                .child(
                    text(value)
                        .font(if mono { ty_mono_strong() } else { k.ty.text_xsmall_medium })
                        .color(k.c.text_base)
                        .truncate()
                        .shrink(),
                ),
        );
    }
    Some(list)
}

/// "base_url" reads as "Base url": only for settings the catalog does not describe.
fn humanise_key(key: &str) -> String {
    let spaced = key.replace(['_', '-'], " ");
    let mut chars = spaced.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

fn remove_confirm(k: &Kit, name: &str, details: &Details) -> El {
    let strip = col()
        .key("remove-confirm")
        .role("alertdialog")
        .label(format!("Remove {name}?"))
        .w_full()
        .gap(10.0)
        .px(18.0)
        .py(14.0)
        .child(
            text(format!("Remove {name}?"))
                .font(k.ty.ui_medium)
                .color(k.c.text_base),
        )
        .child(muted_line(
            k,
            "remove-confirm-detail",
            "Its devices leave Home, and the settings and passwords saved from the app are deleted.",
        ))
        .child(
            row()
                .w_full()
                .pt(4.0)
                .center_y()
                .justify_end()
                .gap(8.0)
                .child(ghost(k, "remove-cancel", "Cancel", details.busy, ManageMsg::CancelRemove))
                .child(
                    Button::new(if details.busy { "Removing…" } else { "Remove" })
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Regular)
                        .disabled(details.busy)
                        .on_press_tx(send(ManageMsg::ConfirmRemove))
                        .build(k)
                        .key("remove-yes"),
                ),
        );
    el().key("remove-confirm-card")
        // Escape takes the first press back, as Cancel does.
        .on_escape(send(ManageMsg::CancelRemove))
        .w_full()
        .radius(14.0)
        .border(1.0, k.c.danger.border)
        .fill(k.c.layer_01)
        .child(strip)
}

// ---------------------------------------------------------------------------------------------
// Apple Home

pub(super) fn apple_home_page(s: &State, k: &Kit, _dark: bool) -> El {
    let (label, msg) = match s.manage.apple_back {
        Page::Details => ("Apple Home", ManageMsg::OpenDetails(APPLE_HOME_ID.to_owned())),
        _ => ("Integrations", ManageMsg::ShowList),
    };
    let mut column = page("apple-home")
        .child(back_link(k, "apple-home-back", label, msg))
        .child(title_block(
            k,
            "Pair with Apple Home",
            "Your devices then show in the Home app on iPhone, iPad and Mac.",
        ));
    match &s.manage.homekit {
        Load::Idle | Load::Loading => {
            column = column.child(loading_line(k, "apple-home-loading", "Getting the code from the hub"));
        }
        Load::Failed(message) => column = column.child(quiet_block(k, "apple-home-failed", message, None)),
        Load::Ready(pairing) => {
            let narrow = is_narrow();
            let code = col()
                .key("apple-home-code")
                .gap(10.0)
                .grow(1.0)
                .min_w(0.0)
                .child(text("SETUP CODE").font(ty_overline()).color(k.c.text_muted))
                .child(
                    text(&pairing.setup_code)
                        .key("apple-home-code-text")
                        .font(TextStyle::new(26.0, 560.0).mono().lh(32.0).features("'tnum' 1"))
                        .color(k.c.text_base)
                        .selectable(true),
                )
                .child(
                    text(if pairing.paired {
                        "Already paired. To pair again, remove this hub from the Home app first."
                    } else {
                        "In the Home app, add an accessory, then scan this code with the camera. Or choose to enter the code and type the numbers."
                    })
                    .key("apple-home-steps")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .w_full()
                    .wrap(),
                );
            let qr = qr_tile(k, &pairing.setup_uri);
            let layout = if narrow {
                col().w_full().gap(18.0).children(qr).child(code)
            } else {
                row().w_full().items_start().gap(24.0).children(qr).child(code)
            };
            column = column.child(card(k, "apple-home-card").child(col().w_full().px(18.0).py(18.0).child(layout)));
        }
    }
    column
}

/// The QR code as dark modules on a white tile (scanners need the light quiet zone).
fn qr_tile(k: &Kit, uri: &str) -> Option<El> {
    let pixels = qr_pixels(uri)?;
    Some(
        el().key("apple-home-qr")
            .role("img")
            .label("QR code for pairing with Apple Home")
            .size(168.0, 168.0)
            .radius(10.0)
            .border(1.0, k.c.border_muted)
            .clip_rounded(10.0)
            .pixels(&pixels)
            .image_filter(ImageFilter::Nearest),
    )
}

thread_local! {
    static QR_CACHE: std::cell::RefCell<Option<(String, rune::Pixels)>> =
        const { std::cell::RefCell::new(None) };
}

/// One pixel per module, four modules of quiet zone, built once per link.
fn qr_pixels(uri: &str) -> Option<rune::Pixels> {
    QR_CACHE.with(|cache| {
        if let Some((cached, pixels)) = cache.borrow().as_ref()
            && cached == uri
        {
            return Some(pixels.clone());
        }
        let code = crate::manage::qr::QrCode::encode(uri.as_bytes())?;
        let quiet = 4;
        let side = code.size() + quiet * 2;
        let mut rgba = Vec::with_capacity(side * side * 4);
        for y in 0..side {
            for x in 0..side {
                let dark = x >= quiet
                    && y >= quiet
                    && code.dark(x - quiet, y - quiet);
                let v = if dark { 0 } else { 255 };
                rgba.extend_from_slice(&[v, v, v, 255]);
            }
        }
        let pixels = rune::Pixels::new();
        pixels.set(side as u32, side as u32, rgba);
        *cache.borrow_mut() = Some((uri.to_owned(), pixels.clone()));
        Some(pixels)
    })
}

