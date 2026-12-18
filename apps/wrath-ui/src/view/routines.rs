//! Routines workspace: a calm list of household routines beside a sentence-shaped builder
//! (`WHEN` → `ONLY IF` → `THEN`), plus Scenes. Replay lives in the saved routine’s editor.
//!
//! The builder is deliberately single-level: each clause shows one contextual control for the
//! chosen trigger, condition or action, so a routine reads as a sentence instead of a form. A
//! plain-English prompt bar sits at the top of the card; what it parses is only ever shown as a
//! reviewable proposal and is never applied silently. Every value is edited through
//! [`crate::state::Msg`] and previewed live in plain English. Both sub-views share this
//! pane's header, gutter, padding and scroll behaviour.

use rune::{Color, El, ScrollSpec, TextEdit, Tx, col, el, icon, row, text};
use rune_kit::{
    Button, ButtonVariant, ControlSize, IconButton, IconButtonVariant, Switch, TextInput,
};
use rune_theme_opencode::icons;

use crate::routine_edit::RoutineMsg;
use crate::routine_model::TriggerSubject;
use crate::state::{
    ActionKind, ConditionMode, FlowSummary, MAX_ROUTINE_ACTIONS, MAX_ROUTINE_CONDITIONS, Msg, ProposalChange,
    ProposalClauseKind, ProposalItem, RoutineAction, RoutineCondition, RoutineProposal,
    RoutineSpec, RoutinesTab, SessionState, State, TriggerKind, dispatch, format_time_12h,
};
use crate::view::controls::pill_action_button_compact;
use crate::view::{
    Kit, error_banner, ty_device_title, ty_mono_sm, ty_mono_strong, ty_overline,
    ty_section_title, workspace_header,
};

/// Rows rendered in a selectable option list before an "and N more" note takes over.
const MAX_VISIBLE_OPTIONS: usize = 6;
/// Placeholder for the natural-language prompt bar.
const PROMPT_PLACEHOLDER: &str = "At sunset, turn on the patio lights";

/// Routines workspace: header, sub-view tabs, quiet status strip, and the active sub-view body.
pub(super) fn view(s: &State, k: &Kit, dark: bool) -> El {
    let body = match s.routines_tab {
        RoutinesTab::Routines => routines_workspace(s, k, dark),
        RoutinesTab::Scenes => super::routines_scenes::view(s, k, dark),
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
        .children(status_strip(s, k))
        .child(routines_body(s, k, body))
}

/// The scrolling body under the Routines header.
///
/// With the builder open the two panes scroll independently, so the builder's footer (Cancel /
/// Save) always stays on screen no matter how long the sentence card grows. With the builder
/// closed the whole body scrolls as one column, as before.
fn routines_body(s: &State, k: &Kit, body: El) -> El {
    let builder_open = s.routines_tab == RoutinesTab::Routines && s.routine_builder.open;
    let mut pane = col()
        .key("routines-body")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .px(k.page_gutter())
        .pt(14.0)
        .pb(k.bottom_scroll_pad());
    if !builder_open {
        pane = pane
            .scroll(ScrollSpec::default())
            .clip_fade(0.0, 0.0, 0.0, k.bottom_fade());
    }
    pane.child(body)
}

/// Trailing header cluster: optional tab-local action on the left, with Refresh and the
/// `Routines | Scenes` segmented tabs permanently anchored on the right edge so
/// switching sub-views never shifts the tab control under the pointer.
fn header_controls(s: &State, k: &Kit, dark: bool) -> El {
    let mut controls = row()
        .key("routines-hdr-controls")
        .center_y()
        .gap(8.0);

    let can_new = s.routines_tab == RoutinesTab::Routines && !s.routines_not_allowed() && s.may_manage_routines();
    let new_btn = can_new.then(|| {
        pill_action_button_compact(
            k,
            dark,
            "routine-new-btn".to_owned(),
            if k.narrow { "New" } else { "New routine" },
            Some(&icons::PLUS),
            true,
            false,
            |s: &mut State, tx| dispatch(s, Msg::OpenNewRoutine, tx),
        )
    });
    if k.narrow {
        controls = controls
            .w_full()
            .justify_between()
            .child(routines_tabs(s, k))
            .children(new_btn);
        controls
    } else {
        controls
            .children(new_btn)
            .child(
                IconButton::new(&icons::REFRESH)
                    .label("Refresh routines")
                    .variant(IconButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut State, tx: &mut Tx| dispatch(s, Msg::RefreshRoutines, tx))
                    .build(k)
                    .min_h(k.min_target())
                    .key("routines-refresh-btn"),
            )
            .child(routines_tabs(s, k))
    }
}

/// Quiet segmented control switching between Routines and Scenes.
fn routines_tabs(s: &State, k: &Kit) -> El {
    let tab_size = k.target_size(24.0);
    let mut tabs = row()
        .key("routines-tabs")
        .role("tablist")
        .label("Routines views")
        .center_y()
        .gap(2.0)
        .padding(2.0)
        .radius(tab_size / 2.0 + 2.0)
        .fill(super::surface::control(k.dark));

    for tab in RoutinesTab::ALL {
        let active = s.routines_tab == tab;
        tabs = tabs.child(
            el().key(tab.key())
                .role("tab")
                .label(tab.label())
                .checked(active)
                .focusable(true)
                .h(tab_size)
                .px(10.0)
                .center()
                .radius(tab_size / 2.0)
                .fill(if active {
                    super::surface::control_active(k.dark)
                } else {
                    Color::TRANSPARENT
                })
                .hover(if active {
                    Color::TRANSPARENT
                } else {
                    k.c.hover
                })
                .press(k.c.pressed)
                .on_press(move |s: &mut State, tx: &mut Tx| {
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

/// The live list needs no introduction. Explain samples, loading and stale lists.
fn status_strip(s: &State, k: &Kit) -> Option<El> {
    let source = if s.connection.is_demo() {
        Some("Sample routines and scenes in the demo home")
    } else if s.routines_not_allowed() || (s.routines_live && s.connection.is_connected()) {
        None
    } else if matches!(s.connection, SessionState::Offline { .. }) {
        if s.routines_tab == RoutinesTab::Routines && s.flows.is_empty() {
            Some("Routines will load when the hub is back online.")
        } else {
            Some("The hub is offline. This is the last list it sent.")
        }
    } else {
        s.routines_status.is_none().then_some("Loading from your hub")
    };
    if source.is_none() && s.routines_status.is_none() {
        return None;
    }
    Some(col()
        .key("routines-status-strip")
        .w_full()
        .px(k.page_gutter())
        .py(7.0)
        .gap(4.0)
        .children(source.map(|line| {
            text(line)
                .key("routines-live-affordance")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap()
        }))
        .children(s.routines_status.as_deref().map(|status| {
            text(status)
                .key("routines-status-text")
                .font(k.ty.text_xsmall)
                .color(k.c.text_base)
                .w_full()
                .wrap()
        })))
}

/// Routines list beside the optional visual step builder.
fn routines_workspace(s: &State, k: &Kit, dark: bool) -> El {
    // A phone-width window has room for the editor or the list, not both side by side.
    if s.routine_builder.open && k.narrow {
        return col()
            .key("routines-workspace")
            .w_full()
            .h_full()
            .min_h(0.0)
            .child(builder_card(s, k, dark));
    }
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
                    .child(routines_card(s, k, dark, true)),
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
            .child(routines_card(s, k, dark, false))
    }
}

/// Routines list card: full width, growing beside the builder when it is open.
fn routines_card(s: &State, k: &Kit, dark: bool, beside_builder: bool) -> El {
    let mut card = super::surface::style_card(col().key("routines-card").w_full(), dark, super::surface::R_PAGE);

    if beside_builder {
        card = card.grow(1.0).min_w(0.0);
    }

    if s.flows.is_empty() {
        let current = s.connection.is_demo() || (s.routines_live && s.connection.is_connected());
        if s.routines_not_allowed() || !current {
            // The status line says why there is nothing to show; "none yet" would be a guess.
            return el().key("routines-card");
        }
        return card.child(super::empty::no_routines(k));
    }

    // A family member or an assistant sees what each routine does, and why it can't change it.
    if !s.may_manage_routines() {
        card = card.child(
            text(crate::state::OWNER_ONLY_ROUTINES)
                .key("routines-owner-only")
                .px(18.0)
                .pt(12.0)
                .pb(4.0)
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap(),
        );
    }

    if k.narrow {
        let mut active_list: Vec<&FlowSummary> = Vec::new();
        let mut off_list: Vec<&FlowSummary> = Vec::new();
        for flow in &s.flows {
            if flow.active {
                active_list.push(flow);
            } else {
                off_list.push(flow);
            }
        }
        let mut stack = col().key("routines-card").w_full().gap(10.0);
        if !s.may_manage_routines() {
            stack = stack.child(
                text(crate::state::OWNER_ONLY_ROUTINES)
                    .key("routines-owner-only")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .w_full()
                    .wrap(),
            );
        }
        for flow in active_list {
            stack = stack.child(routine_card_narrow(s, k, dark, flow));
        }
        if !off_list.is_empty() {
            stack = stack.child(
                text("Off")
                    .pt(8.0)
                    .font(super::ty_section_title())
                    .color(k.c.text_muted),
            );
            for flow in off_list {
                stack = stack.child(routine_card_narrow(s, k, dark, flow));
            }
        }
        return stack;
    }

    for (index, flow) in s.flows.iter().enumerate() {
        card = card.child(routine_row(s, k, dark, flow));
        if index + 1 < s.flows.len() {
            card = card.child(
                el().key(format!("routine-sep-{}", flow.id))
                    .w_full()
                    .px(18.0)
                    .child(el().w_full().h(1.0).fill(super::surface::hairline(dark)))
                    .a11y_hidden(),
            );
        }
    }

    card
}

/// Individual scannable routine card for phone screens with trigger badge, readable title and
/// full summary, toggle switch, and compact Run button.
fn routine_card_narrow(s: &State, k: &Kit, dark: bool, flow: &FlowSummary) -> El {
    let manage = s.may_manage_routines();
    let edit_id = flow.id.clone();
    let toggle_id = flow.id.clone();
    let run_id = flow.id.clone();
    let unit = s.devices.unit;
    let readable = flow
        .raw_spec
        .as_ref()
        .is_none_or(|raw| crate::routine_wire::read(raw).is_some());
    let summary = match &flow.spec {
        Some(spec) if readable => format!(
            "{}, {}",
            spec.trigger_summary_in(unit),
            crate::state::lowercase_first(&spec.action_summary_in(unit, Some(s)))
        ),
        _ => format!(
            "{}, {}",
            flow.trigger_summary,
            crate::state::lowercase_first(&flow.action_summary)
        ),
    };
    let ran = s
        .routine_ui
        .last_run
        .as_ref()
        .filter(|(id, _)| id == &flow.id)
        .map(|(_, message)| message.clone())
        .or_else(|| flow.last_run.as_ref().map(|run| run.words(s.clock_ms)));
    let lower_sum = summary.to_ascii_lowercase();
    let glyph = if lower_sum.contains("sunset")
        || lower_sum.contains("sunrise")
        || lower_sum.contains("every ")
        || lower_sum.contains("weekday")
        || lower_sum.contains("weekend")
        || lower_sum.contains(" at ")
        || lower_sum.starts_with("at ")
    {
        &super::surface::ICON_CLOCK
    } else if lower_sum.contains("motion")
        || lower_sum.contains("detect")
        || lower_sum.contains("opens")
        || lower_sum.contains("door")
    {
        &super::surface::ICON_SENSOR
    } else {
        &super::surface::ICON_BOLT
    };
    let (badge_bg, badge_fg) = if flow.active {
        if dark {
            (super::surface::srgba(255, 198, 76, 0.16), super::surface::srgba(255, 206, 98, 1.0))
        } else {
            (super::surface::srgba(218, 148, 16, 0.14), super::surface::srgba(172, 110, 0, 1.0))
        }
    } else {
        (super::surface::control(dark), k.c.text_muted)
    };
    let badge = el()
        .size(34.0, 34.0)
        .radius(17.0)
        .center()
        .fill(badge_bg)
        .child(icon(glyph, 16.0).color(badge_fg).a11y_hidden());
    let title_color = if flow.active { k.c.text_base } else { k.c.text_muted };
    let mut title_btn = row()
        .grow(1.0)
        .min_w(0.0)
        .min_h(44.0)
        .center_y()
        .gap(10.0)
        .child(badge)
        .child(
            text(&flow.name)
                .font(super::ty_device_title())
                .color(title_color)
                .truncate()
                .shrink(),
        );
    if manage {
        let described = if flow.active { summary.clone() } else { format!("Off. {summary}") };
        title_btn = title_btn
            .role("button")
            .label(format!("Edit {}", flow.name))
            .description(described)
            .focusable(true)
            .on_press(move |s: &mut State, tx: &mut Tx| {
                dispatch(s, Msg::EditRoutine(edit_id.clone()), tx);
            });
    }
    let mut header = row()
        .w_full()
        .center_y()
        .justify_between()
        .gap(10.0)
        .child(title_btn);
    if manage {
        header = header.child(
            Switch::new(flow.active)
                .label(format!("{} routine", flow.name))
                .hide_label()
                .on_toggle_tx(move |s: &mut State, tx| {
                    dispatch(s, Msg::ToggleFlow { flow_id: toggle_id.clone() }, tx);
                })
                .build(k)
                .min_h(k.min_target())
                .key(format!("routine-switch-{}", flow.id)),
        );
    }
    let mut footer = row()
        .w_full()
        .pl(44.0)
        .mt(-4.0)
        .center_y()
        .justify_between()
        .gap(10.0)
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(3.0)
                .child(
                    text(&summary)
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .w_full()
                        .wrap(),
                )
                .children(ran.map(|msg| {
                    text(msg)
                        .key(format!("routine-ran-{}", flow.id))
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_faint)
                        .w_full()
                        .wrap()
                })),
        );
    if manage {
        footer = footer.child(
            pill_action_button_compact(
                k,
                dark,
                format!("routine-run-{}", flow.id),
                "Run",
                None,
                false,
                false,
                move |s: &mut State, tx| {
                    dispatch(s, Msg::Routine(RoutineMsg::RunNow(run_id.clone())), tx);
                },
            )
            .label(format!("Run {} now", flow.name)),
        );
    }
    super::surface::style_card(
        col()
            .key(format!("routine-row-{}", flow.id))
            .w_full()
            .px(14.0)
            .py(12.0)
            .gap(4.0),
        dark,
        super::surface::R_PAGE,
    )
    .child(header)
    .child(footer)
}

/// One tappable routine row: name and summary, Run now, and its on/off switch. After Run now the
/// row says what was sent.
fn routine_row(s: &State, k: &Kit, dark: bool, flow: &FlowSummary) -> El {
    let selected = s.routine_builder.editing_id.as_deref() == Some(flow.id.as_str());
    let edit_id = flow.id.clone();
    let toggle_id = flow.id.clone();
    let run_id = flow.id.clone();
    let unit = s.devices.unit;
    // A routine the editor reads in full is described in the display unit; one made elsewhere
    // keeps the summary drawn from its parts.
    let readable = flow
        .raw_spec
        .as_ref()
        .is_none_or(|raw| crate::routine_wire::read(raw).is_some());
    let summary = match &flow.spec {
        Some(spec) if readable => format!(
            "{}, {}",
            spec.trigger_summary_in(unit),
            crate::state::lowercase_first(&spec.action_summary_in(unit, Some(s)))
        ),
        _ => format!(
            "{}, {}",
            flow.trigger_summary,
            crate::state::lowercase_first(&flow.action_summary)
        ),
    };
    let ran = s
        .routine_ui
        .last_run
        .as_ref()
        .filter(|(id, _)| id == &flow.id)
        .map(|(_, message)| message.clone())
        // How its last run went, as the hub tells it.
        .or_else(|| flow.last_run.as_ref().map(|run| run.words(s.clock_ms)));

    // The name and summary are the row's Edit button: Run now and the switch beside them are
    // buttons of their own, and a button inside a button is left out of the accessibility tree.
    let edit_from_text = edit_id.clone();
    let described = if flow.active { summary.clone() } else { format!("Off. {summary}") };
    // How its last run went is read with it: the line drawn under it is inside the button.
    let described = match &ran {
        Some(ran) => format!("{described}. {ran}"),
        None => described,
    };
    // A family member or an assistant reads the routine; only those who may change it edit it.
    let manage = s.may_manage_routines();
    let mut text_col = col().key(format!("routine-edit-{}", flow.id));
    text_col = if manage {
        text_col
            .role("button")
            .label(format!("Edit {}", flow.name))
            // What it does, read after its name: the summary drawn under it is part of the button.
            .description(described)
            .checked(selected)
            .focusable(true)
            .on_press(move |s: &mut State, tx: &mut Tx| dispatch(s, Msg::EditRoutine(edit_from_text.clone()), tx))
    } else {
        text_col.label(flow.name.clone()).description(described)
    };
    let mut text_col = text_col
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
            text(if flow.active {
                summary
            } else {
                format!("Off. {summary}")
            })
            .font(k.ty.text_xsmall)
            .color(k.c.text_muted)
            .truncate()
            .shrink(),
        );
    let run_button = pill_action_button_compact(
        k,
        dark,
        format!("routine-run-{}", flow.id),
        "Run",
        None,
        false,
        false,
        move |s: &mut State, tx| {
            dispatch(s, Msg::Routine(RoutineMsg::RunNow(run_id.clone())), tx);
        },
    )
    .label(format!("Run {} now", flow.name));
    let inline_run = manage.then_some(run_button);
    if let Some(message) = ran {
        text_col = text_col.child(
            text(message)
                .key(format!("routine-ran-{}", flow.id))
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap(),
        );
    }

    let container = col()
        .key(format!("routine-row-{}", flow.id))
        .w_full()
        .min_h(60.0)
        .px(16.0)
        .py(12.0)
        .gap(8.0)
        .fill(if selected {
            super::surface::control_active(dark)
        } else {
            Color::TRANSPARENT
        });
    if !manage {
        return container.child(text_col);
    }
    let top_row = row()
        .w_full()
        .center_y()
        .justify_between()
        .gap(8.0)
        .child(text_col)
        .children(inline_run)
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
                .min_h(k.min_target())
                .key(format!("routine-switch-{}", flow.id)),
        );
    container
        .hover(k.c.hover)
        .press(k.c.pressed)
        .on_press(move |s: &mut State, tx: &mut Tx| dispatch(s, Msg::EditRoutine(edit_id.clone()), tx))
        .child(top_row)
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
                .on_press(|s: &mut State, tx: &mut Tx| dispatch(s, Msg::CloseRoutineBuilder, tx))
                .build(k)
                .min_h(k.min_target())
                .key("routine-builder-close"),
        );

    let name_input = TextInput::new(&s.routine_builder.name)
        .label("Routine name")
        .placeholder(spec.suggested_name(s.devices.unit))
        .width(None)
        .on_edit(|s: &mut State| &mut s.routine_builder.name)
        .build(k)
        .min_h(k.min_target())
        .key("routine-name-input");

    let blocker = save_blocker(s);

    // The clause stack scrolls inside the card while the header and the footer stay pinned, so
    // Cancel / Save are always reachable however many conditions and actions a routine grows.
    col()
        .key("routine-builder-card")
        // Escape closes the builder, as its close button does.
        .on_escape(|s: &mut State, tx| dispatch(s, Msg::CloseRoutineBuilder, tx))
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .radius(14.0)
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
                .children(s.routine_builder.editing_id.as_deref()
                    .filter(|_| s.may_manage_routines() && !s.routines_not_allowed())
                    .and_then(|id| s.flows.iter().find(|flow| flow.id == id))
                    .map(|flow| super::routines_dryrun::view(s, k, flow)))
                .child(prompt_bar(s, k, dark))
                .children(
                    s.routine_proposal
                        .as_ref()
                        .map(|proposal| proposal_card(s, k, dark, proposal, spec)),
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
                .child(builder_footer(s, k, dark, editing, blocker)),
        )
}

/// What stops the draft from being saved, with every live message editor folded in.
fn save_blocker(s: &State) -> Option<String> {
    let spec = spec_with_live_notify(s, &s.routine_builder.spec);
    let id = s
        .routine_builder
        .editing_id
        .clone()
        .unwrap_or_else(|| "draft".to_owned());
    crate::state::routine_save_spec(s, &spec, &id, true).err()
}

/// Plain-English prompt bar: the sentence is read on this device into a reviewable proposal.
fn prompt_bar(s: &State, k: &Kit, dark: bool) -> El {
    let can_read = !s.routine_builder.prompt.text.trim().is_empty();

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
                                .min_h(k.min_target())
                                .key("routine-prompt-input"),
                        ),
                )
                .child(pill_action_button_compact(
                    k,
                    dark,
                    "routine-prompt-parse".to_owned(),
                    "Fill in",
                    None,
                    false,
                    !can_read,
                    |s: &mut State, tx| dispatch(s, Msg::SubmitRoutinePrompt, tx),
                )),
        )
        .child(
            text("Fills in the steps below for you to check. Read on this device; no assistant is involved.")
                .key("routine-prompt-note")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .w_full()
                .wrap(),
        )
}

/// Transparent proposal preview: every clause the sentence produced, the questions it left open
/// with the answers that settle them, and an explicit Apply. Nothing has changed yet.
fn proposal_card(s: &State, k: &Kit, dark: bool, proposal: &RoutineProposal, draft: &RoutineSpec) -> El {
    let blocker = crate::routine_edit::apply_blocker(proposal, draft);
    // What the hub lacks to run it, said now rather than only when Save is pressed.
    let hub_lacks = crate::routine_edit::hub_lacks(s, proposal);
    let understood_nothing = !proposal.understood;

    let mut card = col()
        .key("routine-proposal")
        .w_full()
        .gap(12.0)
        .padding(14.0)
        .radius(12.0)
        .fill(if dark { k.c.bg_base } else { k.c.bg_deep })
        .child(
            text(if understood_nothing {
                "Not understood"
            } else {
                "Suggested changes. Nothing has changed yet."
            })
            .key("routine-proposal-title")
            .font(ty_section_title())
            .color(k.c.text_base)
            .w_full()
            .wrap(),
        )
        .child(
            text(format!("\u{201c}{}\u{201d}", proposal.sentence))
                .key("routine-proposal-sentence")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap(),
        );

    if !understood_nothing {
        let mut items = col().key("routine-proposal-items").w_full().gap(8.0);
        for (index, item) in proposal.items.iter().enumerate() {
            items = items.child(proposal_item_row(k, index, item));
        }
        card = card.child(items);
    }

    if !proposal.questions.is_empty() {
        let mut questions = col()
            .key("routine-proposal-questions")
            .w_full()
            .gap(10.0)
            .child(
                text("STILL TO ANSWER")
                    .font(ty_overline())
                    .color(k.c.text_muted),
            );
        for (index, question) in proposal.questions.iter().enumerate() {
            let mut answers = row()
                .key(format!("routine-proposal-answers-{index}"))
                .role("group")
                .label("Answers")
                .w_full()
                .gap(4.0)
                .flex_wrap();
            for (choice, (label, _)) in question.choices.iter().enumerate() {
                answers = answers.child(choice_chip(
                    k,
                    dark,
                    format!("routine-proposal-answer-{index}-{choice}"),
                    label,
                    false,
                    Msg::Routine(RoutineMsg::AnswerQuestion {
                        question: index,
                        choice: Some(choice),
                    }),
                ));
            }
            answers = answers.child(choice_chip(
                k,
                dark,
                format!("routine-proposal-answer-{index}-skip"),
                "Leave it out",
                false,
                Msg::Routine(RoutineMsg::AnswerQuestion {
                    question: index,
                    choice: None,
                }),
            ));
            questions = questions.child(
                col()
                    .key(format!("routine-proposal-question-{index}"))
                    .w_full()
                    .gap(6.0)
                    .child(
                        text(&question.text)
                            .font(k.ty.text_xsmall)
                            .color(k.c.text_base)
                            .w_full()
                            .wrap(),
                    )
                    .child(answers),
            );
        }
        card = card.child(questions);
    }

    if let Some(reason) = hub_lacks.filter(|_| blocker.is_none()) {
        card = card.child(
            text(reason)
                .key("routine-proposal-hub-lacks")
                .font(k.ty.text_xsmall)
                .color(k.c.text_base)
                .w_full()
                .wrap(),
        );
    }
    if let Some(reason) = blocker {
        card = card.child(
            text(reason)
                .key("routine-proposal-stale")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap(),
        );
    }

    let mut actions = row()
        .key("routine-proposal-actions")
        .w_full()
        .center_y()
        .justify_end()
        .gap(8.0)
        .child(
            Button::new(if understood_nothing { "Close" } else { "Discard" })
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Regular)
                .on_press(|s: &mut State, tx: &mut Tx| {
                    dispatch(s, Msg::DiscardRoutineProposal, tx);
                })
                .build(k)
                .min_h(k.min_target())
                .key("routine-proposal-discard"),
        );
    // A sentence that was not understood offers nothing to apply, not a button that does nothing.
    if !understood_nothing {
        actions = actions.child(pill_action_button_compact(
            k,
            dark,
            "routine-proposal-apply".to_owned(),
            "Apply",
            None,
            true,
            blocker.is_some(),
            |s: &mut State, tx| dispatch(s, Msg::ApplyRoutineProposal, tx),
        ));
    }
    card.child(actions)
}

/// One proposed clause: its eyebrow, a text change marker, and the label.
fn proposal_item_row(k: &Kit, index: usize, item: &ProposalItem) -> El {
    let eyebrow = match item.kind {
        ProposalClauseKind::When => "WHEN",
        ProposalClauseKind::OnlyIf => "ONLY IF",
        ProposalClauseKind::Then => "THEN",
    };
    let (marker, emphasized) = match item.change {
        ProposalChange::Remove => ("\u{2212}", true),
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

/// STEP 1: the trigger card.
fn when_step(s: &State, k: &Kit, spec: &RoutineSpec, dark: bool) -> El {
    step_card(k, "routine-when-card", "WHEN", dark)
        .child(trigger_kind_segments(s, k, dark, spec))
        .child(trigger_controls(s, k, dark, spec))
}

fn trigger_kind_segments(s: &State, k: &Kit, dark: bool, spec: &RoutineSpec) -> El {
    let mut segments = row()
        .key("routine-trigger-chips")
        .role("radiogroup")
        .label("Trigger")
        .w_full()
        .gap(4.0)
        .flex_wrap();
    let people = !crate::routine_choices::trigger_sources(s, true).is_empty();
    for kind in TriggerKind::ALL {
        // "Someone comes or goes" needs someone the hub follows; without one it isn't offered.
        if kind == TriggerKind::Presence && !people && spec.trigger_kind != kind {
            continue;
        }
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

/// The contextual controls that belong to the selected trigger.
fn trigger_controls(s: &State, k: &Kit, dark: bool, spec: &RoutineSpec) -> El {
    match spec.trigger_kind {
        TriggerKind::Sunset | TriggerKind::Sunrise => {
            let event = if spec.trigger_kind == TriggerKind::Sunset {
                "sunset"
            } else {
                "sunrise"
            };
            let label = match spec.sunset_offset_min {
                0 => format!("At {event}"),
                minutes if minutes < 0 => format!("{} min before", -minutes),
                minutes => format!("{minutes} min after"),
            };
            col()
                .key("routine-sun-controls")
                .w_full()
                .gap(6.0)
                .child(stepper(
                    k,
                    "routine-sunset-steps",
                    &label,
                    Msg::StepRoutineSunsetOffset(-15),
                    Msg::StepRoutineSunsetOffset(15),
                    "15 minutes earlier",
                    "15 minutes later",
                ))
                .child(days_controls(k, dark, spec.days))
                .child(faint_note(
                    k,
                    "routine-sun-note",
                    &format!(
                        "Runs up to two hours before {event} or an hour after it, {}.",
                        crate::routine_model::days_phrase(spec.days)
                    ),
                ))
        }
        TriggerKind::TimeOfDay => col()
            .key("routine-time-controls")
            .w_full()
            .gap(6.0)
            .child(clock_steppers(
                k,
                "routine-time",
                spec.time_hour,
                spec.time_minute,
                |delta| Msg::StepRoutineTime {
                    delta_minutes: delta,
                },
            ))
            .child(days_controls(k, dark, spec.days))
            .child(faint_note(
                k,
                "routine-time-note",
                &format!("Runs {}.", crate::routine_model::days_phrase(spec.days)),
            )),
        TriggerKind::Device | TriggerKind::Presence => {
            subject_controls(s, k, dark, spec, spec.trigger_kind == TriggerKind::Presence)
        }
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

/// Which days a time or sun trigger runs: every day, weekdays, weekends, or chosen days.
fn days_controls(k: &Kit, dark: bool, days: u8) -> El {
    use crate::routine_model::{DAY_SHORT, EVERY_DAY, WEEKDAYS, WEEKENDS};
    let set = match days & EVERY_DAY {
        0 => EVERY_DAY,
        set => set,
    };
    let mut presets = row()
        .key("routine-days-presets")
        .role("radiogroup")
        .label("Days")
        .w_full()
        .gap(4.0)
        .flex_wrap();
    for (label, preset) in [("Every day", EVERY_DAY), ("Weekdays", WEEKDAYS), ("Weekends", WEEKENDS)] {
        presets = presets.child(choice_chip(
            k,
            dark,
            format!("routine-days-{}", label.to_lowercase().replace(' ', "-")),
            label,
            set == preset,
            Msg::Routine(RoutineMsg::SetDays(preset)),
        ));
    }
    let mut each = row()
        .key("routine-days-each")
        .role("group")
        .label("Days of the week")
        .w_full()
        .gap(4.0)
        .flex_wrap();
    for (day, label) in DAY_SHORT.iter().enumerate() {
        each = each.child(choice_chip(
            k,
            dark,
            format!("routine-day-{}", label.to_lowercase()),
            label,
            set & (1 << day) != 0,
            Msg::Routine(RoutineMsg::ToggleDay(day as u8)),
        ));
    }
    col().key("routine-days").w_full().gap(4.0).child(presets).child(each)
}

/// An hour stepper and a five-minute stepper side by side.
fn clock_steppers(k: &Kit, key: &str, hour: u8, minute: u8, step: impl Fn(i16) -> Msg) -> El {
    row()
        .key(format!("{key}-steps"))
        .center_y()
        .gap(8.0)
        .flex_wrap()
        .child(stepper(
            k,
            &format!("{key}-hour"),
            &format_time_12h(hour, minute),
            step(-60),
            step(60),
            "1 hour earlier",
            "1 hour later",
        ))
        .child(stepper(
            k,
            &format!("{key}-minute"),
            &format!(":{minute:02}"),
            step(-5),
            step(5),
            "5 minutes earlier",
            "5 minutes later",
        ))
}

/// The device (or person) a change trigger listens to, then the change itself.
fn subject_controls(s: &State, k: &Kit, dark: bool, spec: &RoutineSpec, people: bool) -> El {
    let sources = crate::routine_choices::trigger_sources(s, people);
    let key = if people {
        "routine-person-list"
    } else {
        "routine-device-list"
    };
    if sources.is_empty() {
        return empty_list_note(
            k,
            key,
            if people {
                "Nobody is followed by your hub yet"
            } else {
                "No devices that report changes yet"
            },
        );
    }
    let total = sources.len();
    let current = spec.subject.as_ref();
    let unit = s.devices.unit;
    let options: Vec<ListOption> = sources
        .iter()
        .map(|source| {
            let keep = current
                .filter(|subject| subject.path == source.path)
                .map(|subject| subject.change);
            let change = keep.unwrap_or(source.changes[0]);
            ListOption {
                key: format!("builder-subject-{}", source.path),
                label: source.label.clone(),
                meta: Some(
                    source
                        .changes
                        .iter()
                        .map(|c| c.chip_label().to_lowercase())
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
                selected: current.is_some_and(|subject| subject.path == source.path),
                msg: Msg::Routine(RoutineMsg::SetSubject(TriggerSubject {
                    path: source.path.clone(),
                    label: source.label.clone(),
                    change,
                })),
            }
        })
        .collect();
    let title = if people { "PERSON" } else { "DEVICE" };
    let mut controls = col()
        .key(format!("{key}-controls"))
        .w_full()
        .gap(10.0)
        .child(option_list(s, k, key, title, options, total));

    if let Some(subject) = current
        && let Some(source) = sources.iter().find(|source| source.path == subject.path)
    {
        let mut chips = row()
            .key("routine-subject-changes")
            .role("radiogroup")
            .label("Change")
            .w_full()
            .gap(4.0)
            .flex_wrap();
        for change in &source.changes {
            let chosen = if change.same_kind(subject.change) {
                subject.change
            } else {
                *change
            };
            chips = chips.child(choice_chip(
                k,
                dark,
                format!("routine-subject-change-{}", change.chip_label().to_lowercase().replace(' ', "-")),
                change.chip_label(),
                change.same_kind(subject.change),
                Msg::Routine(RoutineMsg::SetSubject(TriggerSubject {
                    path: subject.path.clone(),
                    label: subject.label.clone(),
                    change: chosen,
                })),
            ));
        }
        controls = controls.child(chips);
        if let Some(threshold) = subject.change.threshold() {
            controls = controls.child(stepper(
                k,
                "routine-subject-threshold",
                &crate::devices::format::temp(f64::from(threshold), unit),
                Msg::Routine(RoutineMsg::StepSubjectThreshold(-1)),
                Msg::Routine(RoutineMsg::StepSubjectThreshold(1)),
                "1 degree lower",
                "1 degree higher",
            ));
        }
        if !people {
            let minutes = spec.device_hold_minutes();
            let value = if minutes == 0 { "Right away".to_owned() } else { format!("{minutes} min") };
            controls = controls.child(
                row().center_y().gap(8.0).flex_wrap()
                    .child(text("Hold for").font(k.ty.text_xsmall).color(k.c.text_muted))
                    .child(stepper(
                        k, "routine-hold", &value,
                        Msg::StepRoutineHoldMinutes(-1), Msg::StepRoutineHoldMinutes(1),
                        "Hold for one minute less", "Hold for one minute more",
                    )),
            );
        }
        controls = controls.child(faint_note(
            k,
            "routine-subject-note",
            "Runs once each time this happens, not again until it changes back.",
        ));
    }
    controls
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

    option_list(s, k, "routine-room-list", "ROOM", options, total)
}

/// STEP 2: every `ONLY IF` condition, plus what can be added.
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

    if spec.conditions.len() >= 2 {
        let mut modes = row().key("routine-condition-mode").role("radiogroup")
            .label("Match conditions").center_y().gap(4.0)
            .child(text("Match").font(k.ty.text_xsmall).color(k.c.text_muted));
        for (mode, label) in [(ConditionMode::All, "All"), (ConditionMode::Any, "Any")] {
            modes = modes.child(choice_chip(
                k, dark, format!("routine-match-{}", label.to_lowercase()), label,
                spec.condition_mode == mode, Msg::SetRoutineConditionMode(mode),
            ));
        }
        card = card.child(modes);
    }

    for (index, condition) in spec.conditions.iter().enumerate() {
        card = card.child(condition_row(s, k, dark, index, condition));
    }

    card.child(add_condition_row(
        s,
        k,
        dark,
        spec.conditions.len() >= MAX_ROUTINE_CONDITIONS,
    ))
}

/// One condition: its plain-English label, a quiet remove, steppers for a time window, and the
/// device and state for a device condition.
fn condition_row(s: &State, k: &Kit, dark: bool, index: usize, condition: &RoutineCondition) -> El {
    let mut body = col()
        .key(format!("routine-condition-{index}"))
        .w_full()
        .gap(8.0)
        .padding(10.0)
        .radius(10.0)
        .fill(k.c.layer_01)
        .child(
            row()
                .key(format!("routine-condition-head-{index}"))
                .w_full()
                .items_start()
                .justify_between()
                .gap(10.0)
                .child(
                    text(condition.label_in(s.devices.unit))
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
                        .on_press(move |s: &mut State, tx: &mut Tx| {
                            dispatch(s, Msg::RemoveRoutineCondition(index), tx);
                        })
                        .build(k)
                        .min_h(k.min_target())
                        .key(format!("routine-condition-remove-{index}")),
                ),
        );

    if let RoutineCondition::DeviceState { target, .. } = condition {
        body = body.child(device_condition_controls(s, k, dark, index, condition, target));
    }

    if let Some(reason) = condition.unsupported_reason() {
        body = body.child(
            text(reason)
                .key(format!("routine-condition-unsupported-{index}"))
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap(),
        );
    }

    if let RoutineCondition::TimeWindow {
        from_hour,
        from_minute,
        to_hour,
        to_minute,
    } = condition
    {
        let from_step = |delta: i16| Msg::SetRoutineCondition {
            index,
            condition: window_shifted(condition, i32::from(delta), 0),
        };
        let to_step = |delta: i16| Msg::SetRoutineCondition {
            index,
            condition: window_shifted(condition, 0, i32::from(delta)),
        };
        body = body
            .child(labelled_row(
                k,
                &format!("routine-condition-from-{index}"),
                "From",
                clock_steppers(
                    k,
                    &format!("routine-condition-from-{index}"),
                    *from_hour,
                    *from_minute,
                    from_step,
                ),
            ))
            .child(labelled_row(
                k,
                &format!("routine-condition-to-{index}"),
                "Until",
                clock_steppers(
                    k,
                    &format!("routine-condition-to-{index}"),
                    *to_hour,
                    *to_minute,
                    to_step,
                ),
            ));
    }

    body
}

fn labelled_row(k: &Kit, key: &str, label: &str, control: El) -> El {
    row()
        .key(format!("{key}-row"))
        .w_full()
        .center_y()
        .gap(10.0)
        .child(
            text(label)
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .min_w(40.0),
        )
        .child(control)
}

/// The device a condition checks, then the state it checks for.
fn device_condition_controls(
    s: &State,
    k: &Kit,
    dark: bool,
    index: usize,
    condition: &RoutineCondition,
    target: &str,
) -> El {
    let sources = crate::routine_choices::condition_sources(s);
    let key = format!("routine-condition-{index}-devices");
    if sources.is_empty() {
        return empty_list_note(k, &key, "No devices that report a state yet");
    }
    let total = sources.len();
    let options: Vec<ListOption> = sources
        .iter()
        .map(|source| ListOption {
            key: format!("routine-condition-{index}-device-{}", source.path),
            label: source.label.clone(),
            meta: Some(
                source
                    .states
                    .iter()
                    .map(|state| crate::routine_choices::state_chip_label(state).to_lowercase())
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            selected: source.path == target,
            msg: Msg::SetRoutineCondition {
                index,
                condition: source.states[0].clone(),
            },
        })
        .collect();
    let mut controls = col()
        .key(format!("routine-condition-{index}-device"))
        .w_full()
        .gap(8.0)
        .child(option_list(s, k, &key, "DEVICE", options, total));
    if let Some(source) = sources.iter().find(|source| source.path == target) {
        let mut chips = row()
            .key(format!("routine-condition-{index}-states"))
            .role("radiogroup")
            .label("State")
            .w_full()
            .gap(4.0)
            .flex_wrap();
        let current_label = crate::routine_choices::state_chip_label(condition);
        for (state_index, state) in source.states.iter().enumerate() {
            let label = crate::routine_choices::state_chip_label(state);
            chips = chips.child(choice_chip(
                k,
                dark,
                format!("routine-condition-{index}-state-{state_index}"),
                label,
                label == current_label,
                Msg::SetRoutineCondition {
                    index,
                    condition: state.clone(),
                },
            ));
        }
        controls = controls.child(chips);
        if let RoutineCondition::DeviceState {
            target,
            schema,
            field,
            value,
        } = condition
            && field == "celsius"
        {
            let threshold = value.get("threshold").and_then(serde_json::Value::as_f64).unwrap_or(20.0);
            let op = value.get("op").cloned().unwrap_or(serde_json::json!("gt"));
            let with = |delta: f64| Msg::SetRoutineCondition {
                index,
                condition: RoutineCondition::DeviceState {
                    target: target.clone(),
                    schema: schema.clone(),
                    field: field.clone(),
                    value: serde_json::json!({ "op": op, "threshold": (threshold + delta).clamp(-30.0, 60.0) }),
                },
            };
            controls = controls.child(stepper(
                k,
                &format!("routine-condition-{index}-threshold"),
                &crate::devices::format::temp(threshold, s.devices.unit),
                with(-1.0),
                with(1.0),
                "1 degree lower",
                "1 degree higher",
            ));
        }
    }
    controls
}

/// What can be added: a time window, daylight or dark, or another device's state.
fn add_condition_row(s: &State, k: &Kit, dark: bool, full: bool) -> El {
    let first_device = crate::routine_choices::condition_sources(s)
        .into_iter()
        .next()
        .map(|source| source.states[0].clone());
    let sun = |label: &'static str, key: &'static str, condition: RoutineCondition| {
        pill_action_button_compact(
            k,
            dark,
            key.to_owned(),
            label,
            Some(&icons::PLUS),
            false,
            full,
            move |s: &mut State, tx| {
                dispatch(s, Msg::AddRoutineCondition(condition.clone()), tx);
            },
        )
    };
    let mut buttons = row()
        .key("routine-condition-add")
        .w_full()
        .center_y()
        .gap(6.0)
        .flex_wrap();
    buttons = buttons
        .child(pill_action_button_compact(
                    k,
                    dark,
                    "routine-condition-add-window".to_owned(),
                    "Time window",
                    Some(&icons::PLUS),
                    false,
                    full,
                    move |s: &mut State, tx| {
                        dispatch(
                            s,
                            Msg::AddRoutineCondition(RoutineCondition::TimeWindow {
                                from_hour: 22,
                                from_minute: 0,
                                to_hour: 6,
                                to_minute: 0,
                            }),
                            tx,
                        );
                    },
                ))
        .child(sun("Daytime", "routine-condition-add-daytime", RoutineCondition::Daytime))
        .child(sun("Dark", "routine-condition-add-dark", RoutineCondition::AfterSunset));
    if let Some(condition) = first_device {
        buttons = buttons.child(sun("A device", "routine-condition-add-device", condition));
    }
    col()
        .key("routine-condition-add-wrap")
        .w_full()
        .gap(6.0)
        .child(buttons)
        .child(faint_note(
            k,
            "routine-condition-add-note",
            "Wrath checks these just before the routine acts: the time, whether the sun is up, and other devices.",
        ))
}

/// STEP 3: the numbered `THEN` cascade, one editable row per action.
fn then_step(s: &State, k: &Kit, spec: &RoutineSpec, dark: bool) -> El {
    let actions = spec.actions();
    let removable = actions.len() > 1;

    let mut card = step_card(k, "routine-then-card", "THEN", dark);
    for (index, action) in actions.iter().enumerate() {
        card = card.child(action_row(s, k, dark, index, action, removable));
    }

    card.child(add_action_row(
        s,
        k,
        dark,
        spec.action_count() >= MAX_ROUTINE_ACTIONS,
    ))
}

/// One `THEN` action: its number, summary, kind, and the controls for that kind.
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
        .child(action_head(s, k, index, action, removable))
        .child(action_kind_segments(s, k, dark, index, action))
        .child(action_controls(s, k, dark, index, action))
}

fn action_head(s: &State, k: &Kit, index: usize, action: &RoutineAction, removable: bool) -> El {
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
                        .child(
                            text((index + 1).to_string())
                                .font(ty_mono_sm())
                                .color(k.c.text_base)
                                .a11y_hidden(),
                        ),
                )
                .child(
                    text(action.summary_in(s.devices.unit))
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
                .on_press(move |s: &mut State, tx: &mut Tx| {
                    dispatch(s, Msg::RemoveRoutineAction(index), tx);
                })
                .build(k)
                .min_h(k.min_target())
                .key(format!("routine-action-remove-{index}")),
        );
    }

    head
}

/// What an action row is: a device control, a wait, or a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowKind {
    Device,
    Scene,
    Wait,
    Notify,
}

impl RowKind {
    const ALL: [RowKind; 4] = [Self::Device, Self::Scene, Self::Wait, Self::Notify];

    fn of(action: &RoutineAction) -> Self {
        match action.kind {
            ActionKind::Wait => Self::Wait,
            ActionKind::Notify => Self::Notify,
            ActionKind::Scene => Self::Scene,
            _ => Self::Device,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Device => "Device",
            Self::Scene => "Scene",
            Self::Wait => "Wait",
            Self::Notify => "Notify",
        }
    }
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

    let current = RowKind::of(action);
    let can_notify = s
        .things
        .iter()
        .any(|thing| thing.schemas_accepted.iter().any(|schema| schema == "notify.send.request@1"));
    for kind in RowKind::ALL {
        // A notification needs something on the hub that sends one; without it, it isn't offered.
        if kind == RowKind::Notify && !can_notify && current != RowKind::Notify {
            continue;
        }
        // A scene needs a saved scene; without one it isn't offered.
        if kind == RowKind::Scene && s.scenes.is_empty() && current != RowKind::Scene {
            continue;
        }
        let next = if kind == current {
            action.clone()
        } else {
            match kind {
                RowKind::Device => crate::routine_choices::action_targets(s)
                    .first()
                    .map(|target| crate::routine_choices::first_action(s, target))
                    .unwrap_or_else(|| RoutineAction::new(ActionKind::Device, "")),
                RowKind::Wait => RoutineAction::wait(300),
                RowKind::Notify => RoutineAction::new(ActionKind::Notify, "Household"),
                RowKind::Scene => s
                    .scenes
                    .first()
                    .map(|scene| RoutineAction::scene(scene.id.clone(), scene.name.clone()))
                    .unwrap_or_else(|| RoutineAction::new(ActionKind::Scene, "")),
            }
        };
        segments = segments.child(choice_chip(
            k,
            dark,
            format!("routine-action-{index}-kind-{}", kind.label()),
            kind.label(),
            kind == current,
            Msg::SetRoutineAction {
                index,
                action: next,
            },
        ));
    }

    segments
}

/// The controls that belong to this row: a device and what it does, a wait, or a message.
fn action_controls(s: &State, k: &Kit, dark: bool, index: usize, action: &RoutineAction) -> El {
    match RowKind::of(action) {
        RowKind::Wait => col()
            .key(format!("routine-action-{index}-wait"))
            .w_full()
            .gap(6.0)
            .child(stepper(
                k,
                &format!("routine-action-{index}-wait-steps"),
                &crate::routine_model::wait_label(action.wait_seconds),
                Msg::Routine(RoutineMsg::StepWait { index, up: false }),
                Msg::Routine(RoutineMsg::StepWait { index, up: true }),
                "Shorter wait",
                "Longer wait",
            )),
        RowKind::Notify => notify_control(s, k, index),
        RowKind::Device => device_controls(s, k, dark, index, action),
        RowKind::Scene => scene_controls(s, k, index, action),
    }
}

/// The saved scene a scene action sets. It is set as it is when the routine runs.
fn scene_controls(s: &State, k: &Kit, index: usize, action: &RoutineAction) -> El {
    let key = format!("routine-action-{index}-scenes");
    if s.scenes.is_empty() {
        return empty_list_note(k, &key, "No scenes saved yet. Save one under Scenes.");
    }
    let total = s.scenes.len();
    let options: Vec<ListOption> = s
        .scenes
        .iter()
        .map(|scene| ListOption {
            key: format!("routine-action-{index}-scene-{}", scene.id),
            label: scene.name.clone(),
            meta: Some(if scene.entries == 1 {
                "1 device".to_owned()
            } else {
                format!("{} devices", scene.entries)
            }),
            selected: action.target_path.as_deref() == Some(scene.id.as_str()),
            msg: Msg::Routine(RoutineMsg::SetScene {
                index,
                id: scene.id.clone(),
            }),
        })
        .collect();
    col()
        .key(format!("routine-action-{index}-scene"))
        .w_full()
        .gap(6.0)
        .child(option_list(s, k, &key, "SCENE", options, total))
        .child(faint_note(
            k,
            &format!("routine-action-{index}-scene-note"),
            "Sets the scene as it is when the routine runs, so changes to the scene carry over.",
        ))
}

/// A device picker, then the controls Home offers for the chosen device.
fn device_controls(s: &State, k: &Kit, dark: bool, index: usize, action: &RoutineAction) -> El {
    let targets = crate::routine_choices::action_targets(s);
    let key = format!("routine-action-{index}-targets");
    if targets.is_empty() {
        return empty_list_note(k, &key, "No devices a routine can control yet");
    }
    let total = targets.len();
    let rows: Vec<ListOption> = targets
        .iter()
        .map(|target| ListOption {
            // Keyed and selected by authoritative path: two integrations can mount the same room
            // and device name, and a label-keyed row would collide and select both.
            key: format!("routine-action-{index}-target-{}", target.path),
            label: target.label.clone(),
            meta: Some(crate::routine_choices::kind_word(target.kind).to_owned()),
            selected: action.target_path.as_deref() == Some(target.path.as_str())
                || (action.target_path.is_none()
                    && target.label.eq_ignore_ascii_case(action.target.trim())),
            msg: Msg::SetRoutineAction {
                index,
                action: crate::routine_choices::first_action(s, target),
            },
        })
        .collect();
    let mut controls = col()
        .key(format!("routine-action-{index}-device"))
        .w_full()
        .gap(10.0)
        .child(option_list(s, k, &key, "DEVICE", rows, total));

    // Bound by path; an action read from an older routine may only carry the device's name.
    let chosen = match action.target_path.as_deref() {
        Some(path) => targets.iter().find(|target| target.path == path),
        None => targets
            .iter()
            .find(|target| target.label.eq_ignore_ascii_case(action.target.trim())),
    };
    match chosen {
        Some(target) => {
            let mut chips = row()
                .key(format!("routine-action-{index}-controls"))
                .role("radiogroup")
                .label("What it does")
                .w_full()
                .gap(4.0)
                .flex_wrap();
            for (choice_index, choice) in
                crate::routine_choices::action_choices(s, target, s.devices.unit)
                    .into_iter()
                    .enumerate()
            {
                chips = chips.child(choice_chip(
                    k,
                    dark,
                    format!("routine-action-{index}-control-{choice_index}"),
                    &choice.label,
                    crate::routine_choices::is_selected(action, &choice.action),
                    Msg::SetRoutineAction {
                        index,
                        action: choice.action,
                    },
                ));
            }
            controls = controls.child(chips);
            if action.kind == ActionKind::Lock && s.is_critical_schema("lock@1") {
                controls = controls.child(critical_note(k, index, "lock@1"));
            }
            if action.kind == ActionKind::Cover && s.is_critical_schema("cover@1") {
                controls = controls.child(critical_note(k, index, "cover@1"));
            }
        }
        None if action.target_path.is_some() || !action.target.trim().is_empty() => {
            controls = controls.child(
                text("Pick one of these. The current choice isn't a device on your hub.")
                    .key(format!("routine-action-{index}-target-note"))
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .w_full()
                    .wrap(),
            );
        }
        None => {}
    }
    controls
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
            .placeholder("Message")
            .width(None)
            .on_edit(move |s: &mut State| notify_text_edit(s, index))
            .build(k)
            .min_h(k.min_target())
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
    if index < builder.notify_texts.len() {
        return &mut builder.notify_texts[index];
    }
    if builder.notify_texts.is_empty() {
        return &mut builder.notify_text;
    }
    let last = builder.notify_texts.len() - 1;
    &mut builder.notify_texts[last]
}

/// Add another action, or every device a saved scene sets.
fn add_action_row(s: &State, k: &Kit, dark: bool, full: bool) -> El {
    let action = crate::routine_choices::action_targets(s)
        .first()
        .map(|target| crate::routine_choices::first_action(s, target))
        .unwrap_or_else(|| RoutineAction::new(ActionKind::Device, ""));

    let mut menu = row()
        .key("routine-action-add")
        .w_full()
        .center_y()
        .gap(6.0)
        .flex_wrap()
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
        ));
    for scene in s.scenes.iter().take(4) {
        let id = scene.id.clone();
        menu = menu.child(pill_action_button_compact(
            k,
            dark,
            format!("routine-action-add-scene-{}", scene.id),
            &format!("Set scene {}", scene.name),
            Some(&icons::PLUS),
            false,
            full,
            move |s: &mut State, tx| {
                dispatch(s, Msg::Routine(RoutineMsg::AddScene(id.clone())), tx);
            },
        ));
    }
    let mut wrap = col().key("routine-action-add-wrap").w_full().gap(6.0).child(menu);
    if !s.scenes.is_empty() {
        wrap = wrap.child(faint_note(
            k,
            "routine-action-scene-note",
            "A routine sets a scene as it is when it runs. Change the scene and the routine follows.",
        ));
    }
    wrap
}

fn faint_note(k: &Kit, key: &str, message: &str) -> El {
    text(message)
        .key(key.to_owned())
        .font(k.ty.text_xsmall)
        .color(k.c.text_faint)
        .w_full()
        .wrap()
}

/// One row in a compact selectable list.
struct ListOption {
    key: String,
    label: String,
    meta: Option<String>,
    selected: bool,
    msg: Msg,
}

/// Compact selectable list. Once something is chosen only that row shows, with "Change" to
/// pick again; before that, the first few options and "Show all".
fn option_list(
    s: &State,
    k: &Kit,
    key: &str,
    title: &str,
    options: Vec<ListOption>,
    total: usize,
) -> El {
    let expanded = s.routine_ui.expanded.contains(key);
    let has_choice = options.iter().any(|option| option.selected);
    let collapsed = has_choice && !expanded && total > 1;
    let visible: Vec<ListOption> = if collapsed {
        options.into_iter().filter(|option| option.selected).collect()
    } else if expanded {
        options
    } else {
        options.into_iter().take(MAX_VISIBLE_OPTIONS).collect()
    };
    let shown = visible.len();

    let mut rows = col()
        .key(format!("{key}-rows"))
        .role("radiogroup")
        .label(title)
        .w_full()
        .radius(10.0)
        .clip_rounded(10.0);

    for (index, option) in visible.into_iter().enumerate() {
        if index > 0 {
            rows = rows.child(hairline(k, &format!("{key}-sep-{index}")));
        }
        rows = rows.child(option_row(k, option));
    }

    let hidden = total.saturating_sub(shown);
    let toggle_key = key.to_owned();
    let label = if collapsed {
        "Change".to_owned()
    } else if expanded {
        "Show fewer".to_owned()
    } else {
        format!("Show all {total}")
    };
    let toggle = (hidden > 0 || expanded && total > MAX_VISIBLE_OPTIONS).then(|| {
        Button::new(label)
        .variant(ButtonVariant::GhostMuted)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut State, tx: &mut Tx| {
            dispatch(s, Msg::Routine(RoutineMsg::ToggleList(toggle_key.clone())), tx);
        })
        .build(k)
        .min_h(k.min_target())
        .key(format!("{key}-more"))
    });

    col()
        .key(key)
        .w_full()
        .gap(6.0)
        .child(text(title).font(ty_overline()).color(k.c.text_muted))
        .child(rows)
        .children(toggle)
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
        .min_h(k.target_size(34.0))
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
        .on_press(move |s: &mut State, tx: &mut Tx| dispatch(s, msg.clone(), tx))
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
                        .font(k.ty.text_xsmall)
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
        .child(text(eyebrow).font(ty_overline()).color(k.c.text_muted))
}

/// Quiet pill used for every choice: trigger, action kind, target state and brightness.
///
/// The active segment is filled with the inverse surface so the current choice is unmistakable;
/// every other option stays quiet: transparent fill, muted text and a muted border.
pub(super) fn choice_chip(
    k: &Kit,
    dark: bool,
    key: String,
    label: &str,
    selected: bool,
    msg: Msg,
) -> El {
    let size = k.target_size(28.0);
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
        .h(size)
        .min_w(size)
        .px(12.0)
        .center()
        .radius(size / 2.0)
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
        .on_press(move |s: &mut State, tx: &mut Tx| dispatch(s, msg.clone(), tx))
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
pub(super) fn stepper(
    k: &Kit,
    key: &str,
    value: &str,
    decrement: Msg,
    increment: Msg,
    decrement_label: &str,
    increment_label: &str,
) -> El {
    let height = k.target_size(26.0) + 6.0;
    row()
        .key(key)
        .self_start()
        .h(height)
        .padding(2.0)
        .center_y()
        .gap(2.0)
        .radius(height / 2.0)
        .fill(k.c.layer_02)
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
    let size = k.target_size(26.0);
    el().key(format!("{key}-{side}"))
        .role("button")
        .label(label)
        .focusable(true)
        .size(size, size)
        .center()
        .radius(size / 2.0)
        .fill(k.c.layer_03)
        .hover(k.c.hover)
        .press(k.c.pressed)
        .on_press(move |s: &mut State, tx: &mut Tx| dispatch(s, msg.clone(), tx))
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
        .child(
            text(spec_with_live_notify(s, spec).preview_sentence_in(s.devices.unit))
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

fn builder_footer(s: &State, k: &Kit, dark: bool, editing: bool, blocker: Option<String>) -> El {
    let armed = s.routine_ui.delete == crate::state::ConfirmStep::Armed;
    let name = s.routine_builder.name.text.trim().to_owned();

    // Delete is two presses, like a scene's: the first asks, the second removes.
    if armed && let Some(flow_id) = s.routine_builder.editing_id.clone() {
        return col()
            .key("routine-builder-footer")
            .w_full()
            .gap(8.0)
            .child(
                text(if name.is_empty() {
                    "Delete this routine? This can't be undone.".to_owned()
                } else {
                    format!("Delete \u{201c}{name}\u{201d}? This can't be undone.")
                })
                .key("routine-delete-question")
                .font(k.ty.text_xsmall)
                .color(k.c.text_base)
                .w_full()
                .wrap(),
            )
            .child(
                row()
                    .key("routine-delete-confirm-row")
                    .w_full()
                    .center_y()
                    .justify_end()
                    .gap(8.0)
                    .child(
                        Button::new("Keep it")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Regular)
                            .on_press(|s: &mut State, tx: &mut Tx| {
                                dispatch(s, Msg::Routine(RoutineMsg::CancelDelete), tx);
                            })
                            .build(k)
                            .min_h(k.min_target())
                            .key("routine-delete-cancel"),
                    )
                    .child(pill_action_button_compact(
                        k,
                        dark,
                        "routine-delete-confirm".to_owned(),
                        "Delete routine",
                        Some(&icons::TRASH),
                        true,
                        false,
                        move |s: &mut State, tx| {
                            dispatch(s, Msg::DeleteRoutine(flow_id.clone()), tx);
                        },
                    )),
            );
    }

    let delete = s.routine_builder.editing_id.clone().map(|_| {
        Button::new("Delete")
            .icon(&icons::TRASH)
            .variant(ButtonVariant::GhostMuted)
            .control_size(ControlSize::Regular)
            .on_press(|s: &mut State, tx: &mut Tx| {
                dispatch(s, Msg::Routine(RoutineMsg::ArmDelete), tx);
            })
            .build(k)
            .min_h(k.min_target())
            .key("routine-delete-btn")
    });

    col()
        .key("routine-builder-footer")
        .w_full()
        .gap(8.0)
        .children(blocker.as_deref().map(|reason| {
            text(reason)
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
                                .on_press(|s: &mut State, tx: &mut Tx| {
                                    dispatch(s, Msg::CloseRoutineBuilder, tx);
                                })
                                .build(k)
                                .min_h(k.min_target())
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
                            blocker.is_some(),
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
            "A lock keeps working by hand, even when Wrath is unavailable."
        } else {
            "A door keeps working by hand, even when Wrath is unavailable."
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
