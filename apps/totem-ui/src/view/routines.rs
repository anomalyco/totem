//! Routines workspace: a calm list of household routines beside a two-step "WHEN → THEN"
//! builder, plus the Scenes and Dry-run sub-views selected from the header tabs.
//!
//! The builder is deliberately single-level: each step shows one contextual control for the
//! chosen trigger or action, so a routine reads as a sentence instead of a form. Every value is
//! edited through [`crate::state::Msg`] and previewed live in plain English. All three sub-views
//! share this pane's header, gutter, padding and scroll behaviour.

use rune::{Color, El, ScrollSpec, col, el, icon, row, text};
use rune_kit::{
    Button, ButtonVariant, ControlSize, IconButton, IconButtonVariant, Kit, Switch, TextInput,
};
use rune_theme_opencode::icons;

use crate::state::{
    ActionKind, FlowSummary, Msg, RoutineSpec, RoutinesTab, State, TriggerKind, dispatch,
    format_time_12h, human_room_name, human_thing_name, parent_prefix,
};
use crate::view::controls::pill_action_button_compact;
use crate::view::{
    GUTTER, error_banner, signal_ok, status_dot, ty_device_title, ty_mono_strong, ty_overline,
    ty_section_title, workspace_header,
};

/// Household light groups always offered for the `Light` action, ahead of discovered Things.
const HOUSEHOLD_LIGHTS: [&str; 2] = ["Exterior Lights", "Garage Lights"];
/// Brightness choices shown when a light is turned on.
const BRIGHTNESS_CHOICES: [u8; 4] = [25, 50, 80, 100];

/// Routines workspace: header, sub-view tabs, quiet status strip, and the active sub-view body.
pub(super) fn view(s: &State, k: &Kit, dark: bool) -> El {
    let body = match s.routines_tab {
        RoutinesTab::Routines => routines_workspace(s, k, dark),
        RoutinesTab::Scenes => super::routines_scenes::view(s, k, dark),
        RoutinesTab::DryRun => super::routines_dryrun::view(s, k, dark),
    };

    col()
        .key("routines-pane")
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .child(workspace_header(
            k,
            s.routines_tab.label(),
            header_controls(s, k, dark),
        ))
        .children(error_banner(s, k))
        .child(status_strip(s, k))
        .child(
            col()
                .key("routines-body")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .px(GUTTER)
                .py(20.0)
                .child(body),
        )
}

/// Trailing header cluster: sub-view tabs, refresh, and the Routines-only count + new button.
fn header_controls(s: &State, k: &Kit, dark: bool) -> El {
    let mut controls = row()
        .key("routines-hdr-controls")
        .center_y()
        .gap(10.0)
        .child(routines_tabs(s, k))
        .child(
            IconButton::new(&icons::REFRESH)
                .label("Refresh routines")
                .variant(IconButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(|s: &mut State, tx| dispatch(s, Msg::RefreshRoutines, tx))
                .build(k)
                .key("routines-refresh-btn"),
        );

    if s.routines_tab == RoutinesTab::Routines {
        let active_count = s.flows.iter().filter(|flow| flow.active).count();
        controls = controls
            .child(
                text(format!("{active_count} active"))
                    .key("routines-active-count")
                    .font(k.ty.text_xsmall_medium)
                    .color(k.c.text_muted),
            )
            .child(pill_action_button_compact(
                k,
                dark,
                "routine-new-btn".to_owned(),
                "New routine",
                Some(&icons::PLUS),
                true,
                false,
                |s: &mut State, tx| dispatch(s, Msg::OpenNewRoutine, tx),
            ));
    }

    controls
}

/// Quiet segmented control switching between Routines, Scenes and Dry-run.
fn routines_tabs(s: &State, k: &Kit) -> El {
    let mut tabs = row()
        .key("routines-tabs")
        .role("tablist")
        .label("Routines views")
        .center_y()
        .gap(2.0)
        .padding(2.0)
        .radius(14.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted);

    for tab in RoutinesTab::ALL {
        let active = s.routines_tab == tab;
        tabs = tabs.child(
            el().key(tab.key())
                .role("tab")
                .label(tab.label())
                .checked(active)
                .focusable(true)
                .h(24.0)
                .px(12.0)
                .center()
                .radius(12.0)
                .fill(if active {
                    k.c.layer_03
                } else {
                    Color::TRANSPARENT
                })
                .hover(if active {
                    Color::TRANSPARENT
                } else {
                    k.c.hover
                })
                .press(k.c.pressed)
                .on_press_tx(move |s: &mut State, tx| {
                    dispatch(s, Msg::SelectRoutinesTab(tab), tx);
                })
                .child(
                    text(tab.label())
                        .font(k.ty.text_xsmall)
                        .color(if active {
                            k.c.text_base
                        } else {
                            k.c.text_muted
                        })
                        .a11y_hidden(),
                ),
        );
    }

    tabs
}

/// One quiet line under the header: where the data comes from, plus any soft status note.
fn status_strip(s: &State, k: &Kit) -> El {
    let live = s.routines_live && s.connection.is_connected();

    row()
        .key("routines-status-strip")
        .w_full()
        .px(GUTTER)
        .py(7.0)
        .center_y()
        .gap(8.0)
        .child(status_dot(if live {
            signal_ok(k)
        } else {
            k.c.icon_faint
        }))
        .child(
            text(if live {
                "Live from hub"
            } else {
                "Preview data"
            })
            .key("routines-live-affordance")
            .font(k.ty.text_xsmall)
            .color(k.c.text_muted),
        )
        .children(s.routines_status.as_deref().map(|status| {
            row()
                .key("routines-status-note")
                .center_y()
                .gap(8.0)
                .min_w(0.0)
                .child(
                    el().key("routines-status-dot")
                        .size(3.0, 3.0)
                        .radius(1.5)
                        .fill(k.c.border_strong)
                        .a11y_hidden(),
                )
                .child(
                    text(status)
                        .key("routines-status-text")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .min_w(0.0)
                        .truncate()
                        .shrink(),
                )
        }))
}

/// Routines list beside the optional visual step builder.
fn routines_workspace(s: &State, k: &Kit, dark: bool) -> El {
    if s.routine_builder.open {
        row()
            .key("routines-workspace")
            .w_full()
            .gap(20.0)
            .items_start()
            .child(routines_card(s, k, true))
            .child(
                col()
                    .key("routine-builder-column")
                    .w(492.0)
                    .shrink()
                    .child(builder_card(s, k, dark)),
            )
    } else {
        col()
            .key("routines-workspace")
            .w_full()
            .child(routines_card(s, k, false))
    }
}

/// Routines list card; grows beside the builder or stays a comfortable single column.
fn routines_card(s: &State, k: &Kit, beside_builder: bool) -> El {
    let mut card = col()
        .key("routines-card")
        .w_full()
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_muted)
        .clip_rounded(14.0);

    card = if beside_builder {
        card.grow(1.0).min_w(0.0)
    } else {
        card.max_w(860.0)
    };

    if s.flows.is_empty() {
        return card.child(empty_state(k));
    }

    for (index, flow) in s.flows.iter().enumerate() {
        card = card.child(routine_row(s, k, flow));
        if index + 1 < s.flows.len() {
            card = card.child(
                el().key(format!("routine-sep-{}", flow.id))
                    .w_full()
                    .h(1.0)
                    .fill(k.c.border_muted)
                    .a11y_hidden(),
            );
        }
    }

    card
}

fn empty_state(k: &Kit) -> El {
    col()
        .key("routines-empty")
        .w_full()
        .py(56.0)
        .center()
        .gap(4.0)
        .child(
            text("No routines yet")
                .font(k.ty.ui_medium)
                .color(k.c.text_muted),
        )
        .child(
            text("Add a routine and your home will take care of the rest.")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint),
        )
}

/// One tappable routine row with a quiet summary and its active switch.
fn routine_row(s: &State, k: &Kit, flow: &FlowSummary) -> El {
    let selected = s.routine_builder.editing_id.as_deref() == Some(flow.id.as_str());
    let edit_id = flow.id.clone();
    let toggle_id = flow.id.clone();
    let summary = format!("{} → {}", flow.trigger_summary, flow.action_summary);

    row()
        .key(format!("routine-row-{}", flow.id))
        .role("button")
        .label(format!("Edit {}", flow.name))
        .checked(selected)
        .focusable(true)
        .w_full()
        .min_h(64.0)
        .px(18.0)
        .py(12.0)
        .center_y()
        .justify_between()
        .gap(16.0)
        .fill(if selected {
            k.c.layer_02
        } else {
            Color::TRANSPARENT
        })
        .hover(k.c.hover)
        .press(k.c.pressed)
        .on_press_tx(move |s: &mut State, tx| dispatch(s, Msg::EditRoutine(edit_id.clone()), tx))
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(&flow.name)
                        .font(ty_device_title())
                        .color(if flow.active {
                            k.c.text_base
                        } else {
                            k.c.text_muted
                        })
                        .truncate()
                        .shrink(),
                )
                .child(
                    text(summary)
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink(),
                ),
        )
        .child(
            Switch::new(flow.active)
                .label(format!("{} routine", flow.name))
                .hide_label()
                .on_toggle_tx(move |s: &mut State, tx| {
                    dispatch(
                        s,
                        Msg::ToggleFlow {
                            flow_id: toggle_id.clone(),
                        },
                        tx,
                    );
                })
                .build(k)
                .key(format!("routine-switch-{}", flow.id)),
        )
}

/// Visual two-step routine builder.
fn builder_card(s: &State, k: &Kit, dark: bool) -> El {
    let spec = &s.routine_builder.spec;
    let editing = s.routine_builder.editing_id.is_some();

    let header = row()
        .key("routine-builder-header")
        .w_full()
        .center_y()
        .justify_between()
        .gap(12.0)
        .child(
            text(if editing {
                "Edit routine"
            } else {
                "New routine"
            })
            .font(ty_section_title())
            .color(k.c.text_base),
        )
        .child(
            IconButton::new(&icons::CLOSE)
                .label("Close routine builder")
                .variant(IconButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(|s: &mut State, tx| dispatch(s, Msg::CloseRoutineBuilder, tx))
                .build(k)
                .key("routine-builder-close"),
        );

    let name_input = TextInput::new(&s.routine_builder.name)
        .label("Routine name")
        .placeholder(spec.suggested_name())
        .width(None)
        .on_edit(|s: &mut State| &mut s.routine_builder.name)
        .build(k)
        .key("routine-name-input");

    col()
        .key("routine-builder-card")
        .w_full()
        .gap(16.0)
        .padding(18.0)
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_base)
        .child(header)
        .child(name_input)
        .child(when_step(s, k, spec, dark))
        .child(flow_connector(k))
        .child(then_step(s, k, spec, dark))
        .child(preview_strip(k, s, spec))
        .child(builder_footer(s, k, dark, editing))
}

/// STEP 1 — the trigger card.
fn when_step(s: &State, k: &Kit, spec: &RoutineSpec, dark: bool) -> El {
    step_card(k, "routine-when-card", "WHEN", dark)
        .child(trigger_kind_chips(k, spec, dark))
        .child(trigger_controls(s, k, spec, dark))
}

/// STEP 2 — the action card.
fn then_step(s: &State, k: &Kit, spec: &RoutineSpec, dark: bool) -> El {
    step_card(k, "routine-then-card", "THEN", dark)
        .child(action_kind_chips(k, spec, dark))
        .child(action_controls(s, k, spec, dark))
}

/// Shared shell for both step cards.
fn step_card(k: &Kit, key: &str, eyebrow: &str, dark: bool) -> El {
    col()
        .key(key)
        .w_full()
        .gap(12.0)
        .padding(14.0)
        .radius(12.0)
        .fill(if dark { k.c.bg_base } else { k.c.bg_deep })
        .border(1.0, k.c.border_muted)
        .child(text(eyebrow).font(ty_overline()).color(k.c.text_muted))
}

fn trigger_kind_chips(k: &Kit, spec: &RoutineSpec, dark: bool) -> El {
    let mut chips = row()
        .key("routine-trigger-chips")
        .w_full()
        .gap(6.0)
        .flex_wrap();
    for kind in TriggerKind::ALL {
        chips = chips.child(choice_chip(
            k,
            dark,
            format!("builder-trigger-{}", kind.label()),
            kind.label(),
            spec.trigger_kind == kind,
            Msg::SetRoutineTriggerKind(kind),
        ));
    }
    chips
}

fn action_kind_chips(k: &Kit, spec: &RoutineSpec, dark: bool) -> El {
    let mut chips = row()
        .key("routine-action-chips")
        .w_full()
        .gap(6.0)
        .flex_wrap();
    for kind in ActionKind::ALL {
        chips = chips.child(choice_chip(
            k,
            dark,
            format!("builder-action-{}", kind.label()),
            kind.label(),
            spec.action_kind == kind,
            Msg::SetRoutineActionKind(kind),
        ));
    }
    chips
}

/// The one contextual control that belongs to the selected trigger.
fn trigger_controls(s: &State, k: &Kit, spec: &RoutineSpec, dark: bool) -> El {
    match spec.trigger_kind {
        TriggerKind::Sunset => {
            let label = match spec.sunset_offset_min {
                0 => "At sunset".to_owned(),
                minutes if minutes < 0 => format!("{}m before", -minutes),
                minutes => format!("{minutes}m after"),
            };
            stepper(
                k,
                "routine-sunset-steps",
                &label,
                Msg::StepRoutineSunsetOffset(-15),
                Msg::StepRoutineSunsetOffset(15),
                "15 minutes earlier",
                "15 minutes later",
            )
        }
        TriggerKind::TimeOfDay => stepper(
            k,
            "routine-time-steps",
            &format_time_12h(spec.time_hour, spec.time_minute),
            Msg::StepRoutineTime { delta_minutes: -30 },
            Msg::StepRoutineTime { delta_minutes: 30 },
            "30 minutes earlier",
            "30 minutes later",
        ),
        TriggerKind::Motion => room_chips(s, k, spec, dark),
        TriggerKind::VacantFor => col()
            .key("routine-vacant-controls")
            .w_full()
            .gap(10.0)
            .child(room_chips(s, k, spec, dark))
            .child(stepper(
                k,
                "routine-vacant-steps",
                &format!("{} min", spec.vacant_minutes),
                Msg::StepRoutineVacantMinutes(-5),
                Msg::StepRoutineVacantMinutes(5),
                "5 minutes shorter",
                "5 minutes longer",
            )),
    }
}

/// The one contextual control that belongs to the selected action.
fn action_controls(s: &State, k: &Kit, spec: &RoutineSpec, dark: bool) -> El {
    match spec.action_kind {
        ActionKind::Light => col()
            .key("routine-light-controls")
            .w_full()
            .gap(10.0)
            .child(light_target_chips(s, k, spec, dark))
            .child(
                row()
                    .key("routine-light-toggle-row")
                    .self_start()
                    .child(toggle_segments(
                        k,
                        dark,
                        "routine-light-toggle",
                        [
                            ("Turn on", spec.turn_on, Msg::SetRoutineTurnOn(true)),
                            ("Turn off", !spec.turn_on, Msg::SetRoutineTurnOn(false)),
                        ],
                    )),
            )
            .children(spec.turn_on.then(|| brightness_pills(k, spec, dark))),
        ActionKind::Lock => {
            let note =
                (!spec.turn_on).then(|| quiet_note(k, "Asks for your approval before unlocking"));
            col()
                .key("routine-lock-controls")
                .w_full()
                .gap(10.0)
                .child(device_toggle(
                    k,
                    dark,
                    "routine-lock-toggle",
                    &spec.target,
                    [
                        ("Lock", !spec.turn_on, Msg::SetRoutineTurnOn(true)),
                        ("Unlock", spec.turn_on, Msg::SetRoutineTurnOn(false)),
                    ],
                ))
                .children(note)
        }
        ActionKind::Cover => {
            let note = spec
                .turn_on
                .then(|| quiet_note(k, "Asks for your approval before opening"));
            col()
                .key("routine-cover-controls")
                .w_full()
                .gap(10.0)
                .child(device_toggle(
                    k,
                    dark,
                    "routine-cover-toggle",
                    &spec.target,
                    [
                        ("Close", !spec.turn_on, Msg::SetRoutineTurnOn(false)),
                        ("Open", spec.turn_on, Msg::SetRoutineTurnOn(true)),
                    ],
                ))
                .children(note)
        }
        ActionKind::Notify => col().key("routine-notify-controls").w_full().child(
            TextInput::new(&s.routine_builder.notify_text)
                .label("Notification message")
                .placeholder("Notification message…")
                .width(None)
                .on_edit(|s: &mut State| &mut s.routine_builder.notify_text)
                .build(k)
                .key("routine-notify-input"),
        ),
    }
}

/// Real rooms from the household, in the same order the left rail lists them.
fn room_names(s: &State, spec: &RoutineSpec) -> Vec<String> {
    let mut rooms: Vec<String> = s.rooms().into_iter().map(|room| room.label).collect();
    if !spec.room.is_empty() && !rooms.iter().any(|room| room == &spec.room) {
        rooms.push(spec.room.clone());
    }
    rooms
}

fn room_chips(s: &State, k: &Kit, spec: &RoutineSpec, dark: bool) -> El {
    let mut chips = row()
        .key("routine-room-chips")
        .w_full()
        .gap(6.0)
        .flex_wrap();
    for room in room_names(s, spec) {
        chips = chips.child(choice_chip(
            k,
            dark,
            format!("builder-room-{room}"),
            &room,
            spec.room == room,
            Msg::SetRoutineRoom(room.clone()),
        ));
    }
    chips
}

/// Real light-capable Things rendered as `{Room} {Name}`, after the household groups.
fn light_target_names(s: &State, spec: &RoutineSpec) -> Vec<String> {
    let mut targets: Vec<String> = HOUSEHOLD_LIGHTS
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    for thing in &s.things {
        let dimmable = thing
            .schemas_accepted
            .iter()
            .any(|schema| schema == "brightness@1" || schema == "switch@1");
        if !dimmable {
            continue;
        }
        let target = format!(
            "{} {}",
            human_room_name(&parent_prefix(&thing.primary_path)),
            human_thing_name(&thing.primary_path)
        );
        if !targets.iter().any(|existing| existing == &target) {
            targets.push(target);
        }
    }
    if !spec.target.is_empty() && !targets.iter().any(|target| target == &spec.target) {
        targets.push(spec.target.clone());
    }
    targets
}

fn light_target_chips(s: &State, k: &Kit, spec: &RoutineSpec, dark: bool) -> El {
    let mut chips = row()
        .key("routine-light-targets")
        .w_full()
        .gap(6.0)
        .flex_wrap();
    for target in light_target_names(s, spec) {
        chips = chips.child(choice_chip(
            k,
            dark,
            format!("builder-target-{target}"),
            &target,
            spec.target == target,
            Msg::SetRoutineTarget(target.clone()),
        ));
    }
    chips
}

fn brightness_pills(k: &Kit, spec: &RoutineSpec, dark: bool) -> El {
    let mut pills = row()
        .key("routine-brightness")
        .w_full()
        .gap(6.0)
        .flex_wrap();
    for pct in BRIGHTNESS_CHOICES {
        pills = pills.child(choice_chip(
            k,
            dark,
            format!("builder-brightness-{pct}"),
            &format!("{pct}%"),
            spec.brightness_pct == pct,
            Msg::SetRoutineBrightness(pct),
        ));
    }
    pills
}

/// A device name beside a Lock/Unlock or Close/Open pair.
fn device_toggle(
    k: &Kit,
    dark: bool,
    key: &str,
    device: &str,
    options: [(&str, bool, Msg); 2],
) -> El {
    row()
        .key(format!("{key}-row"))
        .w_full()
        .center_y()
        .justify_between()
        .gap(12.0)
        .child(
            text(device)
                .font(ty_device_title())
                .color(k.c.text_base)
                .truncate()
                .shrink(),
        )
        .child(toggle_segments(k, dark, key, options))
}

/// Two-pill segmented toggle driven by [`Msg::SetRoutineTurnOn`].
fn toggle_segments(k: &Kit, dark: bool, key: &str, options: [(&str, bool, Msg); 2]) -> El {
    let mut segments = row()
        .key(key)
        .role("radiogroup")
        .label("Routine action")
        .h(30.0)
        .padding(2.0)
        .gap(2.0)
        .radius(15.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted);

    for (index, (label, selected, msg)) in options.into_iter().enumerate() {
        segments = segments.child(choice_chip(
            k,
            dark,
            format!("{key}-{index}"),
            label,
            selected,
            msg,
        ));
    }

    segments
}

/// Quiet pill used for trigger, action, room, target and brightness choices.
pub(super) fn choice_chip(
    k: &Kit,
    dark: bool,
    key: String,
    label: &str,
    selected: bool,
    msg: Msg,
) -> El {
    let unselected_fill = if dark { k.c.layer_01 } else { k.c.white };
    el().key(key)
        .role("radio")
        .label(label)
        .checked(selected)
        .focusable(true)
        .h(26.0)
        .px(10.0)
        .center()
        .radius(13.0)
        .fill(if selected {
            k.c.layer_03
        } else {
            unselected_fill
        })
        .border(
            1.0,
            if selected {
                k.c.border_strong
            } else {
                k.c.border_muted
            },
        )
        .hover(if selected {
            Color::TRANSPARENT
        } else {
            k.c.hover
        })
        .press(k.c.pressed)
        .on_press_tx(move |s: &mut State, tx| dispatch(s, msg.clone(), tx))
        .child(
            text(label)
                .font(k.ty.text_xsmall_medium)
                .color(if selected {
                    k.c.text_base
                } else {
                    k.c.text_muted
                })
                .a11y_hidden(),
        )
}

/// Pill stepper: `−  value  +` with a monospaced readout.
fn stepper(
    k: &Kit,
    key: &str,
    value: &str,
    decrement: Msg,
    increment: Msg,
    decrement_label: &str,
    increment_label: &str,
) -> El {
    row()
        .key(key)
        .w_full()
        .h(30.0)
        .padding(2.0)
        .center_y()
        .justify_between()
        .radius(15.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(step_cap(
            k,
            key,
            "dec",
            &icons::MINUS,
            decrement_label,
            decrement,
        ))
        .child(
            text(value)
                .grow(1.0)
                .align(rune::Align::Center)
                .font(ty_mono_strong())
                .color(k.c.text_base)
                .truncate()
                .shrink(),
        )
        .child(step_cap(
            k,
            key,
            "inc",
            &icons::PLUS,
            increment_label,
            increment,
        ))
}

fn step_cap(
    k: &Kit,
    key: &str,
    side: &str,
    glyph: &'static rune::Icon,
    label: &str,
    msg: Msg,
) -> El {
    el().key(format!("{key}-{side}"))
        .role("button")
        .label(label)
        .focusable(true)
        .size(26.0, 26.0)
        .center()
        .radius(13.0)
        .fill(k.c.layer_03)
        .border(1.0, k.c.border_muted)
        .hover(k.c.hover)
        .press(k.c.pressed)
        .on_press_tx(move |s: &mut State, tx| dispatch(s, msg.clone(), tx))
        .child(icon(glyph, 11.0).color(k.c.icon_base).a11y_hidden())
}

/// Visible flow connector: a hairline stem into a small chevron badge and out again, so
/// WHEN → THEN reads as a single downward flow.
fn flow_connector(k: &Kit) -> El {
    col()
        .key("routine-flow-connector")
        .w_full()
        .center()
        .child(connector_stem(k, "routine-flow-stem-top"))
        .child(
            el().key("routine-flow-badge")
                .size(22.0, 22.0)
                .center()
                .radius(11.0)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_base)
                .a11y_hidden()
                .child(
                    icon(&icons::CHEVRON_DOWN, 12.0)
                        .color(k.c.icon_base)
                        .a11y_hidden(),
                ),
        )
        .child(connector_stem(k, "routine-flow-stem-bottom"))
}

fn connector_stem(k: &Kit, key: &str) -> El {
    el().key(key)
        .w(1.0)
        .h(10.0)
        .fill(k.c.border_strong)
        .a11y_hidden()
}

/// Live plain-English sentence describing what the routine will do.
fn preview_strip(k: &Kit, s: &State, spec: &RoutineSpec) -> El {
    let sentence = if spec.action_kind == ActionKind::Notify {
        let mut live = spec.clone();
        live.notify_message = s.routine_builder.notify_text.text.trim().to_owned();
        live.preview_sentence()
    } else {
        spec.preview_sentence()
    };

    col()
        .key("routine-preview-sentence")
        .w_full()
        .px(14.0)
        .py(11.0)
        .radius(10.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(
            text(sentence)
                .font(k.ty.text_xsmall)
                .color(k.c.text_base)
                .w_full()
                .wrap(),
        )
}

fn builder_footer(s: &State, k: &Kit, dark: bool, editing: bool) -> El {
    let delete = s.routine_builder.editing_id.clone().map(|flow_id| {
        Button::new("Delete")
            .icon(&icons::TRASH)
            .variant(ButtonVariant::GhostMuted)
            .control_size(ControlSize::Regular)
            .on_press_tx(move |s: &mut State, tx| {
                dispatch(s, Msg::DeleteRoutine(flow_id.clone()), tx);
            })
            .build(k)
            .key("routine-delete-btn")
    });

    row()
        .key("routine-builder-footer")
        .w_full()
        .center_y()
        .justify_between()
        .gap(8.0)
        .child(col().key("routine-delete-slot").children(delete))
        .child(
            row()
                .key("routine-builder-actions")
                .center_y()
                .gap(8.0)
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Regular)
                        .on_press_tx(|s: &mut State, tx| dispatch(s, Msg::CloseRoutineBuilder, tx))
                        .build(k)
                        .key("routine-cancel-btn"),
                )
                .child(pill_action_button_compact(
                    k,
                    dark,
                    "routine-save-btn".to_owned(),
                    if editing {
                        "Save routine"
                    } else {
                        "Add routine"
                    },
                    None,
                    true,
                    false,
                    |s: &mut State, tx| dispatch(s, Msg::SaveRoutine, tx),
                )),
        )
}

/// Quiet approval note shown beneath actions that need a human confirmation.
fn quiet_note(k: &Kit, message: &str) -> El {
    row()
        .key("routine-approval-note")
        .w_full()
        .items_start()
        .gap(6.0)
        .child(
            icon(&icons::SHIELD, 12.0)
                .color(k.c.icon_faint)
                .a11y_hidden(),
        )
        .child(
            text(message)
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .grow(1.0)
                .min_w(0.0)
                .wrap(),
        )
}
