//! Routines workspace: a calm list of household routines beside a sentence-shaped builder
//! (`WHEN` → `ONLY IF` → `THEN`), plus the Scenes and Dry-run sub-views selected from the
//! header tabs.
//!
//! The builder is deliberately single-level: each clause shows one contextual control for the
//! chosen trigger, condition or action, so a routine reads as a sentence instead of a form. A
//! plain-English prompt bar sits at the top of the card; what it parses is only ever shown as a
//! reviewable proposal and is never applied silently. Every value is edited through
//! [`crate::state::Msg`] and previewed live in plain English. All three sub-views share this
//! pane's header, gutter, padding and scroll behaviour.

use rune::{Color, El, ScrollSpec, TextEdit, col, el, icon, row, text};
use rune_kit::{
    Button, ButtonVariant, ControlSize, IconButton, IconButtonVariant, Kit, Switch, TextInput,
};
use rune_theme_opencode::icons;
use serde_json::Value;

use crate::state::{
    ActionKind, FlowSummary, MAX_ROUTINE_ACTIONS, MAX_ROUTINE_CONDITIONS, Msg, ProposalChange,
    ProposalClauseKind, ProposalItem, RoutineAction, RoutineCondition, RoutineProposal,
    RoutineSpec, RoutineTargetOption, RoutinesTab, State, TriggerKind, dispatch, format_time_12h,
};
use crate::view::controls::pill_action_button_compact;
use crate::view::{
    GUTTER, error_banner, ty_device_title, ty_mono_sm, ty_mono_strong, ty_overline,
    ty_section_title, workspace_header,
};

/// Brightness choices shown when a light is turned on.
const BRIGHTNESS_CHOICES: [u8; 4] = [25, 50, 80, 100];
/// Rows rendered in a selectable option list before an "and N more" note takes over.
const MAX_VISIBLE_OPTIONS: usize = 6;
/// Placeholder for the natural-language prompt bar.
const PROMPT_PLACEHOLDER: &str = "Describe a routine in plain English… e.g. When motion is detected in Living Room, turn on Ceiling Lamp at 80%";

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
        .child(routines_body(s, body))
}

/// The scrolling body under the Routines header.
///
/// With the builder open the two panes scroll independently, so the builder's footer (Cancel /
/// Save) always stays on screen no matter how long the sentence card grows. With the builder
/// closed the whole body scrolls as one column, as before.
fn routines_body(s: &State, body: El) -> El {
    let builder_open = s.routines_tab == RoutinesTab::Routines && s.routine_builder.open;
    let mut pane = col()
        .key("routines-body")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .px(GUTTER)
        .py(20.0);
    if !builder_open {
        pane = pane.scroll(ScrollSpec::default());
    }
    pane.child(body)
}

/// Trailing header cluster: optional tab-local action on the left, with Refresh and the
/// `Routines | Scenes | Dry-run` segmented tabs permanently anchored on the right edge so
/// switching sub-views never shifts the tab control under the pointer.
fn header_controls(s: &State, k: &Kit, dark: bool) -> El {
    let mut controls = row()
        .key("routines-hdr-controls")
        .center_y()
        .gap(8.0);

    if s.routines_tab == RoutinesTab::Routines {
        controls = controls.child(pill_action_button_compact(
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
        .child(
            IconButton::new(&icons::REFRESH)
                .label("Refresh routines")
                .variant(IconButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(|s: &mut State, tx| dispatch(s, Msg::RefreshRoutines, tx))
                .build(k)
                .key("routines-refresh-btn"),
        )
        .child(routines_tabs(s, k))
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
                .px(10.0)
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
        .child(
            text(if s.preview_mode {
                "Sample routines and scenes in the demo home"
            } else if live {
                "From your hub"
            } else if s.connection.is_connected() {
                "Loading from your hub"
            } else {
                "The hub is offline. This is the last list it sent."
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
            .h_full()
            .min_h(0.0)
            .gap(20.0)
            .items_stretch()
            .child(
                col()
                    .key("routines-list-pane")
                    .grow(1.0)
                    .min_w(0.0)
                    .min_h(0.0)
                    .scroll(ScrollSpec::default())
                    .clip_fade(0.0, 0.0, 0.0, 16.0)
                    .child(routines_card(s, k, true)),
            )
            .child(
                col()
                    .key("routine-builder-column")
                    .w(492.0)
                    .shrink()
                    .h_full()
                    .min_h(0.0)
                    .child(builder_card(s, k, dark)),
            )
    } else {
        col()
            .key("routines-workspace")
            .w_full()
            .child(routines_card(s, k, false))
    }
}

/// Routines list card: full width, growing beside the builder when it is open.
fn routines_card(s: &State, k: &Kit, beside_builder: bool) -> El {
    let mut card = col()
        .key("routines-card")
        .w_full()
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_muted)
        .clip_rounded(14.0);

    if beside_builder {
        card = card.grow(1.0).min_w(0.0);
    }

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
    let summary = format!(
        "{}, {}",
        flow.trigger_summary,
        crate::state::lowercase_first(&flow.action_summary)
    );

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

/// Visual sentence-shaped routine builder: prompt bar, proposal preview, then the clauses.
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

    // The clause stack scrolls inside the card while the header and the footer stay pinned, so
    // Cancel / Save are always reachable however many conditions and actions a routine grows.
    col()
        .key("routine-builder-card")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_base)
        .clip_rounded(14.0)
        .child(
            col()
                .key("routine-builder-header-wrap")
                .w_full()
                .px(18.0)
                .pt(18.0)
                .pb(12.0)
                .child(header),
        )
        .child(
            col()
                .key("routine-builder-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .clip_fade(0.0, 0.0, 0.0, 14.0)
                .px(18.0)
                .pb(12.0)
                .gap(16.0)
                .child(prompt_bar(s, k, dark))
                .children(
                    s.routine_proposal
                        .as_ref()
                        .map(|proposal| proposal_card(k, dark, proposal)),
                )
                .child(name_input)
                .child(when_step(s, k, spec, dark))
                .child(flow_connector(k, "when"))
                .child(only_if_card(s, k, spec, dark))
                .child(flow_connector(k, "only-if"))
                .child(then_step(s, k, spec, dark))
                .child(preview_strip(k, s, spec)),
        )
        .child(
            col()
                .key("routine-builder-footer-wrap")
                .w_full()
                .px(18.0)
                .pt(12.0)
                .pb(18.0)
                .child(builder_footer(s, k, dark, editing, can_save(s, spec))),
        )
}

/// Plain-English prompt bar: the sentence is parsed on this device into a reviewable proposal.
fn prompt_bar(s: &State, k: &Kit, dark: bool) -> El {
    let can_parse = !s.routine_builder.prompt.text.trim().is_empty();

    col()
        .key("routine-prompt")
        .w_full()
        .gap(6.0)
        .child(
            row()
                .key("routine-prompt-row")
                .w_full()
                .center_y()
                .gap(8.0)
                .child(
                    col()
                        .key("routine-prompt-field")
                        .grow(1.0)
                        .min_w(0.0)
                        .child(
                            TextInput::new(&s.routine_builder.prompt)
                                .label("Describe a routine")
                                .placeholder(PROMPT_PLACEHOLDER)
                                .width(None)
                                .on_edit(|s: &mut State| &mut s.routine_builder.prompt)
                                .build(k)
                                .key("routine-prompt-input"),
                        ),
                )
                .child(pill_action_button_compact(
                    k,
                    dark,
                    "routine-prompt-parse".to_owned(),
                    "Parse",
                    None,
                    false,
                    !can_parse,
                    |s: &mut State, tx| dispatch(s, Msg::SubmitRoutinePrompt, tx),
                )),
        )
        .child(
            text("Read on this device. No assistant is involved.")
                .key("routine-prompt-note")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .w_full()
                .wrap(),
        )
}

/// Transparent proposal preview: every clause the parser produced, what it could not resolve,
/// and an explicit Apply. Nothing here has changed the routine yet.
fn proposal_card(k: &Kit, dark: bool, proposal: &RoutineProposal) -> El {
    let mut card = col()
        .key("routine-proposal")
        .w_full()
        .gap(12.0)
        .padding(14.0)
        .radius(12.0)
        .fill(if dark { k.c.bg_base } else { k.c.bg_deep })
        .border(1.0, k.c.border_strong)
        .child(
            text("Suggested changes. Nothing has changed yet.")
                .key("routine-proposal-title")
                .font(ty_section_title())
                .color(k.c.text_base)
                .w_full()
                .wrap(),
        )
        .child(
            col()
                .key("routine-proposal-source")
                .w_full()
                .gap(3.0)
                .child(
                    text("FROM YOUR SENTENCE")
                        .font(ty_overline())
                        .color(k.c.text_muted),
                )
                .child(
                    text(&proposal.sentence)
                        .key("routine-proposal-sentence")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_base)
                        .w_full()
                        .wrap(),
                ),
        );

    let mut items = col().key("routine-proposal-items").w_full().gap(8.0);
    for (index, item) in proposal.items.iter().enumerate() {
        items = items.child(proposal_item_row(k, index, item));
    }
    card = card.child(items);

    if !proposal.unresolved.is_empty() {
        let mut questions = col()
            .key("routine-proposal-questions")
            .w_full()
            .gap(6.0)
            .child(
                text("STILL TO ANSWER")
                    .font(ty_overline())
                    .color(k.c.text_muted),
            );
        for (index, question) in proposal.unresolved.iter().enumerate() {
            questions = questions.child(
                row()
                    .key(format!("routine-proposal-question-{index}"))
                    .w_full()
                    .items_start()
                    .gap(8.0)
                    .child(
                        text("?")
                            .font(ty_mono_strong())
                            .color(k.c.text_muted)
                            .a11y_hidden(),
                    )
                    .child(
                        text(question)
                            .font(k.ty.text_xsmall)
                            .color(k.c.text_base)
                            .grow(1.0)
                            .min_w(0.0)
                            .wrap(),
                    ),
            );
        }
        card = card.child(questions);
    }

    card = card.child(
        text("Applying it doesn't change what this routine is allowed to do.")
            .key("routine-proposal-scope")
            .font(k.ty.text_xsmall)
            .color(k.c.text_muted)
            .w_full()
            .wrap(),
    );

    // A proposal with open questions is a partial parse: applying it would merge the resolved
    // clauses onto whatever the draft already said, so it is never applicable as-is.
    let has_questions = !proposal.unresolved.is_empty();
    let blocked_reason = if proposal.stale {
        Some("Out of date: you changed the routine after this was suggested. Describe it again.")
    } else if has_questions {
        Some("Some of this sentence could not be resolved. Answer the questions above, or reword it.")
    } else {
        None
    };

    if let Some(reason) = blocked_reason {
        card = card.child(
            text(reason)
                .key("routine-proposal-stale")
                .font(k.ty.text_xsmall)
                .color(k.c.text_base)
                .w_full()
                .wrap(),
        );
    }

    card.child(
        row()
            .key("routine-proposal-actions")
            .w_full()
            .center_y()
            .justify_end()
            .gap(8.0)
            .child(
                Button::new("Discard")
                    .variant(ButtonVariant::GhostMuted)
                    .control_size(ControlSize::Regular)
                    .on_press_tx(|s: &mut State, tx| {
                        dispatch(s, Msg::DiscardRoutineProposal, tx);
                    })
                    .build(k)
                    .key("routine-proposal-discard"),
            )
            .child(pill_action_button_compact(
                k,
                dark,
                "routine-proposal-apply".to_owned(),
                "Apply",
                None,
                true,
                blocked_reason.is_some(),
                |s: &mut State, tx| dispatch(s, Msg::ApplyRoutineProposal, tx),
            )),
    )
}

/// One proposed clause: its eyebrow, a text change marker, the label and any muted detail.
fn proposal_item_row(k: &Kit, index: usize, item: &ProposalItem) -> El {
    let eyebrow = match item.kind {
        ProposalClauseKind::When => "WHEN",
        ProposalClauseKind::OnlyIf => "ONLY IF",
        ProposalClauseKind::Then => "THEN",
    };
    let (marker, emphasized) = match item.change {
        ProposalChange::Remove => ("−", true),
        ProposalChange::Add => ("+", true),
        ProposalChange::Change => ("~", true),
        ProposalChange::Unchanged => (" ", false),
    };

    let mut body = col()
        .key(format!("routine-proposal-item-body-{index}"))
        .grow(1.0)
        .min_w(0.0)
        .gap(2.0)
        .child(
            text(&item.label)
                .font(k.ty.text_xsmall_medium)
                .color(if emphasized {
                    k.c.text_base
                } else {
                    k.c.text_muted
                })
                .w_full()
                .wrap(),
        );
    if let Some(detail) = item.detail.as_deref() {
        body = body.child(
            text(detail)
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap(),
        );
    }

    row()
        .key(format!("routine-proposal-item-{index}"))
        .w_full()
        .items_start()
        .gap(8.0)
        .child(
            text(eyebrow)
                .font(ty_overline())
                .color(k.c.text_muted)
                .min_w(52.0),
        )
        .child(text(marker).font(ty_mono_strong()).color(if emphasized {
            k.c.text_base
        } else {
            k.c.text_muted
        }))
        .child(body)
}

/// STEP 1 — the trigger card.
fn when_step(s: &State, k: &Kit, spec: &RoutineSpec, dark: bool) -> El {
    step_card(k, "routine-when-card", "WHEN", dark)
        .child(trigger_kind_segments(k, dark, spec))
        .child(trigger_controls(s, k, spec))
}

fn trigger_kind_segments(k: &Kit, dark: bool, spec: &RoutineSpec) -> El {
    let mut segments = row()
        .key("routine-trigger-chips")
        .role("radiogroup")
        .label("Trigger")
        .w_full()
        .gap(4.0)
        .flex_wrap();
    for kind in TriggerKind::ALL {
        segments = segments.child(choice_chip(
            k,
            dark,
            format!("builder-trigger-{}", kind.label()),
            kind.label(),
            spec.trigger_kind == kind,
            Msg::SetRoutineTriggerKind(kind),
        ));
    }
    segments
}

/// The one contextual control that belongs to the selected trigger.
fn trigger_controls(s: &State, k: &Kit, spec: &RoutineSpec) -> El {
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
        TriggerKind::Motion => room_list(s, k, spec),
        TriggerKind::VacantFor => col()
            .key("routine-vacant-controls")
            .w_full()
            .gap(10.0)
            .child(room_list(s, k, spec))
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

/// Real household rooms as a compact selectable list; never an adapter namespace.
fn room_list(s: &State, k: &Kit, spec: &RoutineSpec) -> El {
    let rooms = s.routine_room_options();
    let total = rooms.len();
    if rooms.is_empty() {
        return empty_list_note(k, "routine-room-list", "No rooms discovered yet");
    }

    let options: Vec<ListOption> = rooms
        .into_iter()
        .map(|room| ListOption {
            key: format!("builder-room-{room}"),
            selected: spec.room.eq_ignore_ascii_case(&room),
            msg: Msg::SetRoutineRoom(room.clone()),
            label: room,
            meta: None,
        })
        .collect();

    option_list(k, "routine-room-list", "ROOM", options, total)
}

/// STEP 2 — every combinable `ONLY IF` condition, plus the explicit menu of what can be added.
fn only_if_card(s: &State, k: &Kit, spec: &RoutineSpec, dark: bool) -> El {
    let mut card = step_card(k, "routine-only-if-card", "ONLY IF", dark);

    if spec.conditions.is_empty() {
        card = card.child(
            text("No conditions. This routine runs every time it's triggered.")
                .key("routine-only-if-empty")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .w_full()
                .wrap(),
        );
    }

    for (index, condition) in spec.conditions.iter().enumerate() {
        card = card.child(condition_row(k, index, condition));
    }

    card.child(add_condition_row(
        s,
        k,
        dark,
        spec.conditions.len() >= MAX_ROUTINE_CONDITIONS,
    ))
}

/// One condition: its plain-English label, a quiet remove, and steppers for a time window.
fn condition_row(k: &Kit, index: usize, condition: &RoutineCondition) -> El {
    let mut body = col()
        .key(format!("routine-condition-{index}"))
        .w_full()
        .gap(8.0)
        .padding(10.0)
        .radius(10.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .child(
            row()
                .key(format!("routine-condition-head-{index}"))
                .w_full()
                .items_start()
                .justify_between()
                .gap(10.0)
                .child(
                    text(condition.label())
                        .key(format!("routine-condition-label-{index}"))
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_base)
                        .grow(1.0)
                        .min_w(0.0)
                        .wrap(),
                )
                .child(
                    Button::new("Remove")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut State, tx| {
                            dispatch(s, Msg::RemoveRoutineCondition(index), tx);
                        })
                        .build(k)
                        .key(format!("routine-condition-remove-{index}")),
                ),
        );

    if let RoutineCondition::TimeWindow {
        from_hour,
        from_minute,
        to_hour,
        to_minute,
    } = condition
    {
        body = body.child(
            row()
                .key(format!("routine-condition-window-{index}"))
                .w_full()
                .center_y()
                .gap(8.0)
                .flex_wrap()
                .child(stepper(
                    k,
                    &format!("routine-condition-from-{index}"),
                    &format_time_12h(*from_hour, *from_minute),
                    Msg::SetRoutineCondition {
                        index,
                        condition: window_shifted(condition, -30, 0),
                    },
                    Msg::SetRoutineCondition {
                        index,
                        condition: window_shifted(condition, 30, 0),
                    },
                    "30 minutes earlier",
                    "30 minutes later",
                ))
                .child(stepper(
                    k,
                    &format!("routine-condition-to-{index}"),
                    &format_time_12h(*to_hour, *to_minute),
                    Msg::SetRoutineCondition {
                        index,
                        condition: window_shifted(condition, 0, -30),
                    },
                    Msg::SetRoutineCondition {
                        index,
                        condition: window_shifted(condition, 0, 30),
                    },
                    "30 minutes earlier",
                    "30 minutes later",
                )),
        );
    }

    body
}

/// The explicit menu of conditions that can be added; nothing is guessed.
fn add_condition_row(s: &State, k: &Kit, dark: bool, full: bool) -> El {
    // Only conditions the flow engine can actually evaluate for this trigger are offered. A
    // condition it cannot read would save cleanly and never fire.
    let trigger = s.routine_builder.spec.trigger_kind;
    let options: [(&str, String, Option<RoutineCondition>); 4] = [
        (
            "After sunset",
            "routine-condition-add-sunset".to_owned(),
            Some(RoutineCondition::AfterSunset).filter(|c| c.is_supported_for(trigger)),
        ),
        (
            "Daytime",
            "routine-condition-add-daytime".to_owned(),
            Some(RoutineCondition::Daytime).filter(|c| c.is_supported_for(trigger)),
        ),
        (
            "Time window",
            "routine-condition-add-window".to_owned(),
            Some(RoutineCondition::TimeWindow {
                from_hour: 22,
                from_minute: 0,
                to_hour: 6,
                to_minute: 0,
            })
            .filter(|c| c.is_supported_for(trigger)),
        ),
        (
            "Device state",
            "routine-condition-add-device".to_owned(),
            None,
        ),
    ];

    let mut menu = row()
        .key("routine-condition-add")
        .w_full()
        .center_y()
        .gap(6.0)
        .flex_wrap()
        .child(
            text("Add condition")
                .key("routine-condition-add-label")
                .font(k.ty.text_xsmall_medium)
                .color(k.c.text_muted),
        );

    for (label, key, condition) in options {
        let Some(condition) = condition else {
            continue;
        };
        menu = menu.child(pill_action_button_compact(
            k,
            dark,
            key,
            label,
            Some(&icons::PLUS),
            false,
            full,
            move |s: &mut State, tx| {
                dispatch(s, Msg::AddRoutineCondition(condition.clone()), tx);
            },
        ));
    }

    menu
}

/// A `DeviceState` condition against the first real Thing whose state can actually be checked.
///
/// The flow engine evaluates predicates against the trigger event's own payload, so it cannot
/// read another Thing's retained state. This is therefore never offered: the option is kept in
/// the menu only as an explicit "not available" entry.
#[allow(dead_code)]
fn device_state_condition(s: &State) -> Option<RoutineCondition> {
    if let Some(option) = s.routine_target_options(ActionKind::Lock).first() {
        return Some(RoutineCondition::DeviceState {
            target: option.label.clone(),
            schema: "lock@1".to_owned(),
            field: "locked".to_owned(),
            value: Value::Bool(true),
        });
    }

    let lights = s.routine_target_options(ActionKind::Light);
    if let Some(option) = lights
        .iter()
        .find(|option| option.schemas.iter().any(|schema| schema == "switch@1"))
    {
        return Some(RoutineCondition::DeviceState {
            target: option.label.clone(),
            schema: "switch@1".to_owned(),
            field: "on".to_owned(),
            value: Value::Bool(true),
        });
    }

    let covers = s.routine_target_options(ActionKind::Cover);
    covers
        .iter()
        .find(|option| option.schemas.iter().any(|schema| schema == "cover@1"))
        .map(|option| RoutineCondition::DeviceState {
            target: option.label.clone(),
            schema: "cover@1".to_owned(),
            field: "open".to_owned(),
            value: Value::Bool(false),
        })
}

/// STEP 3 — the numbered `THEN` cascade, one editable row per action.
fn then_step(s: &State, k: &Kit, spec: &RoutineSpec, dark: bool) -> El {
    let actions = spec.actions();
    let removable = actions.len() > 1;

    let mut card = step_card(k, "routine-then-card", "THEN", dark);
    for (index, action) in actions.iter().enumerate() {
        card = card.child(action_row(
            s,
            k,
            dark,
            index,
            action,
            removable,
        ));
    }

    card.child(add_action_row(
        s,
        k,
        dark,
        spec.action_count() >= MAX_ROUTINE_ACTIONS,
    ))
}

/// One `THEN` action: its number, summary, kind, target and per-kind controls.
fn action_row(
    s: &State,
    k: &Kit,
    dark: bool,
    index: usize,
    action: &RoutineAction,
    removable: bool,
) -> El {
    col()
        .key(format!("routine-action-{index}"))
        .w_full()
        .gap(10.0)
        .padding(12.0)
        .radius(10.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .child(action_head(k, index, action, removable))
        .child(action_kind_segments(s, k, dark, index, action))
        .child(action_controls(s, k, dark, index, action))
}

fn action_head(k: &Kit, index: usize, action: &RoutineAction, removable: bool) -> El {
    let mut head = row()
        .key(format!("routine-action-head-{index}"))
        .w_full()
        .center_y()
        .justify_between()
        .gap(10.0)
        .child(
            row()
                .key(format!("routine-action-title-{index}"))
                .grow(1.0)
                .min_w(0.0)
                .center_y()
                .gap(8.0)
                .child(
                    el().key(format!("routine-action-num-{index}"))
                        .size(20.0, 20.0)
                        .center()
                        .radius(10.0)
                        .fill(k.c.layer_03)
                        .border(1.0, k.c.border_muted)
                        .child(
                            text((index + 1).to_string())
                                .font(ty_mono_sm())
                                .color(k.c.text_base)
                                .a11y_hidden(),
                        ),
                )
                .child(
                    text(action.summary())
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink(),
                ),
        );

    if removable {
        head = head.child(
            Button::new("Remove")
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut State, tx| {
                    dispatch(s, Msg::RemoveRoutineAction(index), tx);
                })
                .build(k)
                .key(format!("routine-action-remove-{index}")),
        );
    }

    head
}

fn action_kind_segments(
    s: &State,
    k: &Kit,
    dark: bool,
    index: usize,
    action: &RoutineAction,
) -> El {
    let mut segments = row()
        .key(format!("routine-action-kind-{index}"))
        .role("radiogroup")
        .label("Action kind")
        .w_full()
        .gap(4.0)
        .flex_wrap();

    for kind in ActionKind::ALL {
        segments = segments.child(choice_chip(
            k,
            dark,
            format!("routine-action-{index}-kind-{}", kind.label()),
            kind.label(),
            action.kind == kind,
            Msg::SetRoutineAction {
                index,
                action: action_with_kind(s, action, kind),
            },
        ));
    }

    segments
}

/// The one contextual control that belongs to this row's action kind.
fn action_controls(s: &State, k: &Kit, dark: bool, index: usize, action: &RoutineAction) -> El {
    match action.kind {
        ActionKind::Light => col()
            .key(format!("routine-action-{index}-light"))
            .w_full()
            .gap(10.0)
            .child(target_list(s, k, index, action))
            .child(pair_segments(
                k,
                dark,
                index,
                action,
                "power",
                "Turn on or off",
                [("Turn on", true), ("Turn off", false)],
            ))
            .children(
                action
                    .turn_on
                    .then(|| brightness_segments(k, dark, index, action)),
            ),
        ActionKind::Lock => col()
            .key(format!("routine-action-{index}-lock"))
            .w_full()
            .gap(10.0)
            .child(target_list(s, k, index, action))
            .child(pair_segments(
                k,
                dark,
                index,
                action,
                "lock",
                "Lock or unlock",
                [("Lock", true), ("Unlock", false)],
            ))
            .children(
                s.is_critical_schema("lock@1")
                    .then(|| critical_note(k, index, "lock@1")),
            ),
        ActionKind::Cover => col()
            .key(format!("routine-action-{index}-cover"))
            .w_full()
            .gap(10.0)
            .child(target_list(s, k, index, action))
            .child(pair_segments(
                k,
                dark,
                index,
                action,
                "cover",
                "Close or open",
                [("Close", false), ("Open", true)],
            ))
            .children(
                s.is_critical_schema("cover@1")
                    .then(|| critical_note(k, index, "cover@1")),
            ),
        ActionKind::Notify => notify_control(s, k, index),
    }
}

/// Real discovered Things for this row's kind, with the schemas that justify each choice.
fn target_list(s: &State, k: &Kit, index: usize, action: &RoutineAction) -> El {
    let options = s.routine_target_options(action.kind);
    let total = options.len();
    let key = format!("routine-action-{index}-targets");

    if options.is_empty() {
        return empty_list_note(k, &key, empty_target_note(action.kind));
    }

    let rows: Vec<ListOption> = options
        .into_iter()
        .map(|option| {
            let label = option.label.clone();
            ListOption {
                // Keyed and selected by authoritative path: two adapters can mount the same room
                // and device name, and a label-keyed row would collide and select both.
                key: format!("routine-action-{index}-target-{}", option.path),
                selected: action.target_path.as_deref() == Some(option.path.as_str())
                    || (action.target_path.is_none()
                        && action.target.eq_ignore_ascii_case(&label)),
                meta: Some(option.schemas.join(", ")),
                msg: Msg::SetRoutineAction {
                    index,
                    action: action_with_option(action, &option),
                },
                label,
            }
        })
        .collect();

    let mut list = option_list(k, &key, "TARGET", rows, total);
    if !target_is_real(s, action) {
        list = list.child(
            text("Pick one of these. The current choice isn't a device the hub knows.")
                .key(format!("routine-action-{index}-target-note"))
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap(),
        );
    }
    list
}

/// Calm wording for a kind that has no real target to offer.
fn empty_target_note(kind: ActionKind) -> &'static str {
    match kind {
        ActionKind::Light => "No lights discovered yet",
        ActionKind::Lock => "No locks discovered yet",
        ActionKind::Cover => "No covers discovered yet",
        ActionKind::Notify => "No notification target discovered yet",
    }
}

/// `true` when this action's target resolves to a real discovered Thing.
fn target_is_real(s: &State, action: &RoutineAction) -> bool {
    if action.kind == ActionKind::Notify {
        return true;
    }
    let wanted = action.target.trim();
    !wanted.is_empty()
        && s.routine_target_options(action.kind).iter().any(|option| {
            option.label.eq_ignore_ascii_case(wanted) || option.path.eq_ignore_ascii_case(wanted)
        })
}

/// A routine can only be saved when every action points at something real and every condition
/// is one the flow engine can evaluate for this trigger.
fn can_save(s: &State, spec: &RoutineSpec) -> bool {
    spec.actions().iter().all(|action| target_is_real(s, action))
        && spec
            .conditions
            .iter()
            .all(|condition| condition.is_supported_for(spec.trigger_kind))
}

fn action_with_kind(s: &State, action: &RoutineAction, kind: ActionKind) -> RoutineAction {
    if action.kind == kind {
        return action.clone();
    }

    let mut next = action.clone();
    next.kind = kind;
    // Changing kind rebinds the target, so the old path must never survive: keeping it would
    // emit, say, `lock@1` at a lamp's path while the row shows a lock.
    let option = s.routine_target_options(kind).into_iter().next();
    next.target = option
        .as_ref()
        .map(|option| option.label.clone())
        .unwrap_or_else(|| match kind {
            ActionKind::Notify => "Household".to_owned(),
            _ => String::new(),
        });
    next.target_path = option.map(|option| option.path);
    next.turn_on = matches!(kind, ActionKind::Light | ActionKind::Lock);
    next
}

/// Rebinds an action to a chosen option, carrying its authoritative path.
fn action_with_option(action: &RoutineAction, option: &RoutineTargetOption) -> RoutineAction {
    let mut next = action.clone();
    next.target = option.label.clone();
    next.target_path = Some(option.path.clone());
    next
}

/// The notification message editor for one cascade row.
///
/// Every notification row owns its own message: `RoutineBuilderState::notify_texts` holds one
/// `TextEdit` per action, and [`Msg::SaveRoutine`] copies each one back into its action.
fn notify_control(s: &State, k: &Kit, index: usize) -> El {
    let key = format!("routine-action-{index}-notify");

    let Some(edit) = s.routine_builder.notify_texts.get(index) else {
        return col().key(key).w_full().child(
            text("This notification has no message editor yet.")
                .key(format!("routine-action-{index}-notify-text"))
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap(),
        );
    };

    col().key(key).w_full().gap(6.0).child(
        TextInput::new(edit)
            .label("Notification message")
            .placeholder("Notification message…")
            .width(None)
            .on_edit(move |s: &mut State| notify_text_edit(s, index))
            .build(k)
            .key(format!("routine-notify-input-{index}")),
    )
}

/// Binds one cascade row's message editor to its own slot in `notify_texts`.
///
/// The slot always exists while the row is rendered: the state layer resizes `notify_texts` to
/// the cascade whenever an action is added or removed. If a row ever outran the vector the
/// editor parks its text in the primary slot rather than panicking.
fn notify_text_edit(s: &mut State, index: usize) -> &mut TextEdit {
    let builder = &mut s.routine_builder;
    // The state layer keeps one editor per action, so `index` is always in range; the fallback
    // parks edits in the first slot rather than panicking if the vector is ever shorter.
    if index < builder.notify_texts.len() {
        return &mut builder.notify_texts[index];
    }
    if builder.notify_texts.is_empty() {
        return &mut builder.notify_text;
    }
    let last = builder.notify_texts.len() - 1;
    &mut builder.notify_texts[last]
}

fn add_action_row(s: &State, k: &Kit, dark: bool, full: bool) -> El {
    let target = s
        .routine_target_options(ActionKind::Light)
        .into_iter()
        .next()
        .map(|option| option.label)
        .unwrap_or_default();
    let action = RoutineAction::new(ActionKind::Light, target);

    row()
        .key("routine-action-add")
        .w_full()
        .center_y()
        .gap(8.0)
        .child(pill_action_button_compact(
            k,
            dark,
            "routine-action-add-btn".to_owned(),
            "Add action",
            Some(&icons::PLUS),
            false,
            full,
            move |s: &mut State, tx| {
                dispatch(s, Msg::AddRoutineAction(action.clone()), tx);
            },
        ))
}

/// Two-option segmented pair (`Lock / Unlock`, `Close / Open`, `Turn on / Turn off`).
fn pair_segments(
    k: &Kit,
    dark: bool,
    index: usize,
    action: &RoutineAction,
    key: &str,
    group_label: &str,
    options: [(&str, bool); 2],
) -> El {
    let segments = options
        .into_iter()
        .map(|(label, turn_on)| {
            let mut next = action.clone();
            next.turn_on = turn_on;
            Segment {
                key: format!(
                    "routine-action-{index}-{key}-{}",
                    label.to_ascii_lowercase().replace(' ', "-")
                ),
                label: label.to_owned(),
                selected: action.turn_on == turn_on,
                msg: Msg::SetRoutineAction {
                    index,
                    action: next,
                },
            }
        })
        .collect();

    segmented(
        k,
        dark,
        &format!("routine-action-{index}-{key}"),
        group_label,
        segments,
    )
}

fn brightness_segments(k: &Kit, dark: bool, index: usize, action: &RoutineAction) -> El {
    let segments = BRIGHTNESS_CHOICES
        .iter()
        .map(|pct| {
            let mut next = action.clone();
            next.brightness_pct = *pct;
            next.turn_on = true;
            Segment {
                key: format!("routine-action-{index}-brightness-{pct}"),
                label: format!("{pct}%"),
                selected: action.brightness_pct == *pct,
                msg: Msg::SetRoutineAction {
                    index,
                    action: next,
                },
            }
        })
        .collect();

    segmented(
        k,
        dark,
        &format!("routine-action-{index}-brightness"),
        "Brightness",
        segments,
    )
}

/// One option in a segmented control.
struct Segment {
    key: String,
    label: String,
    selected: bool,
    msg: Msg,
}

/// Compact, intrinsic-width segmented control: the active segment is unmistakably filled.
fn segmented(k: &Kit, dark: bool, key: &str, group_label: &str, segments: Vec<Segment>) -> El {
    let mut group = row()
        .key(key)
        .role("radiogroup")
        .label(group_label)
        .self_start()
        .padding(2.0)
        .gap(2.0)
        .radius(16.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted);

    for segment in segments {
        group = group.child(choice_chip(
            k,
            dark,
            segment.key,
            &segment.label,
            segment.selected,
            segment.msg,
        ));
    }

    group
}

/// One row in a compact selectable list.
struct ListOption {
    key: String,
    label: String,
    meta: Option<String>,
    selected: bool,
    msg: Msg,
}

/// Compact selectable list: one row per option, the selected row filled, truncation announced.
fn option_list(k: &Kit, key: &str, title: &str, options: Vec<ListOption>, total: usize) -> El {
    let visible: Vec<ListOption> = options.into_iter().take(MAX_VISIBLE_OPTIONS).collect();

    let mut rows = col()
        .key(format!("{key}-rows"))
        .role("radiogroup")
        .label(title)
        .w_full()
        .radius(10.0)
        .border(1.0, k.c.border_muted)
        .clip_rounded(10.0);

    for (index, option) in visible.into_iter().enumerate() {
        if index > 0 {
            rows = rows.child(hairline(k, &format!("{key}-sep-{index}")));
        }
        rows = rows.child(option_row(k, option));
    }

    let hidden = total.saturating_sub(MAX_VISIBLE_OPTIONS);

    col()
        .key(key)
        .w_full()
        .gap(6.0)
        .child(text(title).font(ty_overline()).color(k.c.text_muted))
        .child(rows)
        .children((hidden > 0).then(|| {
            text(format!("and {hidden} more"))
                .key(format!("{key}-more"))
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
        }))
}

fn option_row(k: &Kit, option: ListOption) -> El {
    let ListOption {
        key,
        label,
        meta,
        selected,
        msg,
    } = option;

    let mut item = row()
        .key(key)
        .role("radio")
        .label(label.clone())
        .checked(selected)
        .focusable(true)
        .w_full()
        .min_h(34.0)
        .px(10.0)
        .py(6.0)
        .center_y()
        .justify_between()
        .gap(10.0)
        .fill(if selected {
            k.c.layer_03
        } else {
            Color::TRANSPARENT
        })
        .hover(if selected {
            Color::TRANSPARENT
        } else {
            k.c.hover
        })
        .press(k.c.pressed)
        .on_press_tx(move |s: &mut State, tx| dispatch(s, msg.clone(), tx))
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(1.0)
                .child(
                    text(&label)
                        .font(if selected {
                            k.ty.text_xsmall_medium
                        } else {
                            k.ty.text_xsmall
                        })
                        .color(if selected {
                            k.c.text_base
                        } else {
                            k.c.text_muted
                        })
                        .truncate()
                        .shrink(),
                )
                .children(meta.as_deref().map(|meta| {
                    text(meta)
                        .font(ty_mono_sm())
                        .color(k.c.text_faint)
                        .truncate()
                        .shrink()
                })),
        );

    if selected {
        item = item.child(icon(&icons::CHECK, 13.0).color(k.c.icon_base).a11y_hidden());
    }

    item
}

fn empty_list_note(k: &Kit, key: &str, message: &str) -> El {
    col().key(key).w_full().gap(6.0).child(
        text(message)
            .key(format!("{key}-empty"))
            .font(k.ty.text_xsmall)
            .color(k.c.text_faint)
            .w_full()
            .wrap(),
    )
}

fn hairline(k: &Kit, key: &str) -> El {
    el().key(key)
        .w_full()
        .h(1.0)
        .fill(k.c.border_muted)
        .a11y_hidden()
}

/// Shared shell for every clause card.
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

/// Quiet pill used for every choice: trigger, action kind, target state and brightness.
///
/// The active segment is filled with the inverse surface so the current choice is unmistakable;
/// every other option stays quiet — transparent fill, muted text and a muted border.
pub(super) fn choice_chip(
    k: &Kit,
    dark: bool,
    key: String,
    label: &str,
    selected: bool,
    msg: Msg,
) -> El {
    let quiet_border = if dark {
        k.c.border_muted
    } else {
        k.c.border_base
    };

    el().key(key)
        .role("radio")
        .label(label)
        .checked(selected)
        .focusable(true)
        .h(28.0)
        .px(12.0)
        .center()
        .radius(14.0)
        .fill(if selected {
            k.c.bg_inverse
        } else {
            Color::TRANSPARENT
        })
        .border(
            1.0,
            if selected {
                Color::TRANSPARENT
            } else {
                quiet_border
            },
        )
        .hover(if selected {
            k.c.contrast_hover
        } else {
            k.c.hover
        })
        .press(if selected {
            k.c.contrast_pressed
        } else {
            k.c.pressed
        })
        .on_press_tx(move |s: &mut State, tx| dispatch(s, msg.clone(), tx))
        .child(
            text(label)
                .font(k.ty.text_xsmall_medium)
                .color(if selected {
                    k.c.text_inverse
                } else {
                    k.c.text_muted
                })
                .a11y_hidden(),
        )
}

/// Pill stepper sized to its content: `−  value  +` with a monospaced readout.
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
        .self_start()
        .h(32.0)
        .padding(2.0)
        .center_y()
        .gap(2.0)
        .radius(16.0)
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
                .font(ty_mono_strong())
                .color(k.c.text_base)
                .px(8.0)
                .align(rune::Align::Center),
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

/// Visible flow connector: a hairline stem into a small chevron badge and out again, so the
/// clauses read as one downward flow.
fn flow_connector(k: &Kit, suffix: &str) -> El {
    col()
        .key(format!("routine-flow-connector-{suffix}"))
        .w_full()
        .center()
        .child(connector_stem(
            k,
            &format!("routine-flow-stem-top-{suffix}"),
        ))
        .child(
            el().key(format!("routine-flow-badge-{suffix}"))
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
        .child(connector_stem(
            k,
            &format!("routine-flow-stem-bottom-{suffix}"),
        ))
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
    col()
        .key("routine-preview-sentence")
        .w_full()
        .px(14.0)
        .py(11.0)
        .radius(10.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(
            text(spec_with_live_notify(s, spec).preview_sentence())
                .font(k.ty.text_xsmall)
                .color(k.c.text_base)
                .w_full()
                .wrap(),
        )
}

/// The draft with every live message editor folded in, so the preview never lags behind typing.
fn spec_with_live_notify(s: &State, spec: &RoutineSpec) -> RoutineSpec {
    let mut next = spec.clone();
    for (index, message) in s.routine_builder.notify_texts.iter().enumerate() {
        let trimmed = message.text.trim().to_owned();
        if index == 0 {
            next.notify_message = trimmed;
        } else if let Some(slot) = next.then_more.get_mut(index - 1) {
            slot.notify_message = trimmed;
        }
    }
    next
}

fn builder_footer(s: &State, k: &Kit, dark: bool, editing: bool, can_save: bool) -> El {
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

    col()
        .key("routine-builder-footer")
        .w_full()
        .gap(8.0)
        .children((!can_save).then(|| {
            text("Choose a real device for every action before saving.")
                .key("routine-save-note")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap()
        }))
        .child(
            row()
                .key("routine-builder-footer-row")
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
                                .on_press_tx(|s: &mut State, tx| {
                                    dispatch(s, Msg::CloseRoutineBuilder, tx);
                                })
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
                            !can_save,
                            |s: &mut State, tx| dispatch(s, Msg::SaveRoutine, tx),
                        )),
                ),
        )
}

/// Safety note derived from the schema's own classification, never an approval policy claim.
fn critical_note(k: &Kit, index: usize, schema: &str) -> El {
    quiet_note(
        k,
        &format!("routine-critical-note-{index}"),
        if schema == "lock@1" {
            "A lock keeps working by hand, even when Totem is unavailable."
        } else {
            "A door keeps working by hand, even when Totem is unavailable."
        },
    )
}

/// Quiet inline note; never the global error banner.
fn quiet_note(k: &Kit, key: &str, message: &str) -> El {
    row()
        .key(key)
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
                .key(format!("{key}-text"))
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .grow(1.0)
                .min_w(0.0)
                .wrap(),
        )
}

/// Moves each end of a time window by its own delta in minutes, wrapping past midnight.
fn window_shifted(
    condition: &RoutineCondition,
    from_delta: i32,
    to_delta: i32,
) -> RoutineCondition {
    if let RoutineCondition::TimeWindow {
        from_hour,
        from_minute,
        to_hour,
        to_minute,
    } = condition
    {
        let (from_hour, from_minute) = shift_clock(*from_hour, *from_minute, from_delta);
        let (to_hour, to_minute) = shift_clock(*to_hour, *to_minute, to_delta);
        return RoutineCondition::TimeWindow {
            from_hour,
            from_minute,
            to_hour,
            to_minute,
        };
    }
    condition.clone()
}

fn shift_clock(hour: u8, minute: u8, delta: i32) -> (u8, u8) {
    let total = (i32::from(hour) * 60 + i32::from(minute) + delta).rem_euclid(24 * 60);
    ((total / 60) as u8, (total % 60) as u8)
}
