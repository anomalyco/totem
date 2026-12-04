//! Test sub-view: replay a routine against what recently happened at home and read back exactly
//! what it would have done. Nothing is sent; the hub only simulates.
//!
//! The report is deliberately plain: which actions would have gone out, why each condition
//! passed or failed, and which triggers were skipped. Raw payloads never reach the screen.

use rune::{El, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit};
use rune_theme_opencode::icons;

use crate::protocol::{human_time_12h, summarize_payload};
use crate::state::{
    DryRunAction, DryRunReport, DryRunSuppressed, DryRunTrace, Msg, State, dispatch,
};
use crate::view::controls::pill_action_button_compact;
use crate::view::routines::choice_chip;
use crate::view::{
    signal_danger, signal_ok, ty_device_title, ty_mono_sm, ty_overline, ty_section_title,
};

/// Rows rendered per report list before an "and N more" note takes over.
const MAX_ROWS: usize = 50;

/// Dry-run body: explainer, routine picker, run/clear actions, and the replay report.
pub(super) fn view(s: &State, k: &Kit, dark: bool) -> El {
    let can_run = !s.dry_run.running && !s.flows.is_empty();

    let mut pane = col()
        .key("dryrun-pane")
        .w_full()
        .gap(16.0)
        .child(intro(k))
        .child(picker(s, k, dark))
        .child(
            row()
                .key("dryrun-actions")
                .w_full()
                .center_y()
                .gap(8.0)
                .child(pill_action_button_compact(
                    k,
                    dark,
                    "dryrun-run-btn".to_owned(),
                    "Test routine",
                    None,
                    true,
                    !can_run,
                    |s: &mut State, tx| dispatch(s, Msg::RunDryRun, tx),
                ))
                .children(s.dry_run.report.is_some().then(|| {
                    Button::new("Clear")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Regular)
                        .on_press_tx(|s: &mut State, tx| dispatch(s, Msg::ClearDryRun, tx))
                        .build(k)
                        .key("dryrun-clear-btn")
                })),
        );

    if s.dry_run.running {
        pane = pane.child(
            row()
                .key("dryrun-running")
                .w_full()
                .px(14.0)
                .py(12.0)
                .center_y()
                .gap(8.0)
                .radius(10.0)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    text("Replaying…")
                        .key("dryrun-running-text")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted),
                ),
        );
    }

    if let Some(message) = s.dry_run.error.as_deref() {
        pane = pane.child(quiet_note(k, "dryrun-error", message));
    }

    if let Some(report) = s.dry_run.report.as_ref() {
        pane = pane.child(report_view(s, k, report));
    }

    pane
}

/// What a dry-run is, in one calm line.
fn intro(k: &Kit) -> El {
    col()
        .key("dryrun-intro")
        .w_full()
        .gap(6.0)
        .child(
            text("Test a routine")
                .key("dryrun-title")
                .font(ty_section_title())
                .color(k.c.text_base),
        )
        .child(
            text(
                "Replays what just happened at home through a routine to show what it would have done, without touching a device.",
            )
            .key("dryrun-explainer")
            .font(k.ty.text_xsmall)
            .color(k.c.text_muted)
            .w_full()
            .wrap(),
        )
}

/// One selectable chip per routine, or a calm empty state when there is nothing to replay.
fn picker(s: &State, k: &Kit, dark: bool) -> El {
    if s.flows.is_empty() {
        return col()
            .key("dryrun-empty")
            .w_full()
            .py(48.0)
            .center()
            .gap(4.0)
            .child(
                text("No routines to test yet")
                    .key("dryrun-empty-title")
                    .font(k.ty.ui_medium)
                    .color(k.c.text_muted),
            )
            .child(
                text("Add a routine, then test it here against what just happened at home.")
                    .key("dryrun-empty-note")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_faint)
                    .w_full()
                    .wrap(),
            );
    }

    let mut chips = row()
        .key("dryrun-flow-chips")
        .role("radiogroup")
        .label("Routine to test")
        .w_full()
        .gap(6.0)
        .flex_wrap();

    for flow in &s.flows {
        let selected = s.dry_run.selected_flow_id.as_deref() == Some(flow.id.as_str());
        chips = chips.child(choice_chip(
            k,
            dark,
            format!("dryrun-flow-{}", flow.id),
            &flow.name,
            selected,
            Msg::SelectDryRunFlow(flow.id.clone()),
        ));
    }

    col()
        .key("dryrun-picker")
        .w_full()
        .gap(8.0)
        .child(
            text("ROUTINE")
                .key("dryrun-picker-label")
                .font(ty_overline())
                .color(k.c.text_muted),
        )
        .child(chips)
}

/// The complete, readable replay report.
fn report_view(s: &State, k: &Kit, report: &DryRunReport) -> El {
    let mut body = col()
        .key("dryrun-report")
        .w_full()
        .gap(16.0)
        .child(
            col()
                .key("dryrun-summary")
                .w_full()
                .px(16.0)
                .py(14.0)
                .gap(4.0)
                .radius(12.0)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_muted)
                .child(
                    text(if report.events_considered == 0 {
                        "Nothing has happened at home recently to test against.".to_owned()
                    } else if report.triggers_matched == 0 {
                        format!(
                            "None of the last {} things that happened would have started it.",
                            report.events_considered
                        )
                    } else {
                        format!(
                            "{} of the last {} things that happened would have started it.",
                            report.triggers_matched, report.events_considered
                        )
                    })
                    .key("dryrun-summary-text")
                    .font(ty_section_title())
                    .color(k.c.text_base)
                    .w_full()
                    .wrap(),
                )
                .children(report.truncated.then(|| {
                    text("The list is long, so only the first part is shown.")
                        .key("dryrun-summary-truncated")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .w_full()
                        .wrap()
                })),
        );

    if let Some(message) = report.error.as_deref() {
        body = body.child(quiet_note(k, "dryrun-report-error", message));
    }

    // With nothing to replay there is nothing to list either.
    if report.events_considered == 0 {
        return body;
    }
    body.child(actions_card(s, k, &report.actions))
        .child(why_card(k, &report.traces))
        .child(skipped_card(k, &report.suppressed))
}

/// "Would have done": every action the routine would have emitted.
fn actions_card(s: &State, k: &Kit, actions: &[DryRunAction]) -> El {
    let mut card = list_card(k, "dryrun-actions-card", "WOULD HAVE DONE");

    if actions.is_empty() {
        return card.child(list_empty(k, "dryrun-actions-empty", "Nothing would have been sent."));
    }

    for (index, action) in actions.iter().take(MAX_ROWS).enumerate() {
        if index > 0 {
            card = card.child(hairline(k, &format!("dryrun-action-sep-{index}")));
        }
        card = card.child(action_row(s, k, index, action));
    }

    card.children(more_note(k, "dryrun-actions-more", actions.len()))
}

fn action_row(s: &State, k: &Kit, index: usize, action: &DryRunAction) -> El {
    let target = s.device_label(&action.target_path);
    let summary = summarize_payload(&action.schema, &action.payload);
    let when = match action.at_timestamp.as_deref() {
        Some(timestamp) => human_time_12h(timestamp),
        None => String::new(),
    };

    let mut meta = row()
        .key(format!("dryrun-action-meta-{index}"))
        .w_full()
        .center_y()
        .gap(8.0);

    if action.unresolved {
        meta = meta.child(tag(
            k,
            format!("dryrun-action-unmounted-{index}"),
            "Device not found",
        ));
    }

    meta = meta.child(
        text(summary)
            .key(format!("dryrun-action-summary-{index}"))
            .font(k.ty.text_xsmall)
            .color(k.c.text_base)
            .min_w(0.0)
            .truncate()
            .shrink(),
    );

    col()
        .key(format!("dryrun-action-{index}"))
        .w_full()
        .px(18.0)
        .py(12.0)
        .gap(3.0)
        .child(
            row()
                .key(format!("dryrun-action-head-{index}"))
                .w_full()
                .center_y()
                .justify_between()
                .gap(12.0)
                .child(
                    text(target)
                        .key(format!("dryrun-action-target-{index}"))
                        .font(ty_device_title())
                        .color(k.c.text_base)
                        .grow(1.0)
                        .min_w(0.0)
                        .truncate()
                        .shrink(),
                )
                .child(
                    text(when)
                        .key(format!("dryrun-action-time-{index}"))
                        .font(ty_mono_sm())
                        .color(k.c.text_muted),
                ),
        )
        .child(meta)
}

/// "Why": every condition and transform the replay evaluated.
fn why_card(k: &Kit, traces: &[DryRunTrace]) -> El {
    let mut card = list_card(k, "dryrun-why-card", "WHY");

    if traces.is_empty() {
        return card.child(list_empty(
            k,
            "dryrun-why-empty",
            "No conditions were checked.",
        ));
    }

    // Only checks that read in plain words are shown; the hub's bookkeeping lines are not.
    let readable: Vec<(String, bool)> = traces
        .iter()
        .filter_map(|trace| {
            crate::routine_model::plain_check(&trace.stage, &trace.detail)
                .map(|words| (words, trace.outcome))
        })
        .collect();
    if readable.is_empty() {
        return card.child(list_empty(
            k,
            "dryrun-why-empty",
            "No conditions were checked.",
        ));
    }
    for (index, (words, outcome)) in readable.iter().take(MAX_ROWS).enumerate() {
        if index > 0 {
            card = card.child(hairline(k, &format!("dryrun-trace-sep-{index}")));
        }
        card = card.child(trace_row(k, index, words, *outcome));
    }

    card.children(more_note(k, "dryrun-why-more", readable.len()))
}

fn trace_row(k: &Kit, index: usize, words: &str, outcome: bool) -> El {
    let (glyph, color, verdict) = if outcome {
        (&icons::CHECK, signal_ok(k), "Passed")
    } else {
        (&icons::CLOSE, signal_danger(k), "Did not pass")
    };

    row()
        .key(format!("dryrun-trace-{index}"))
        .w_full()
        .px(18.0)
        .py(10.0)
        .items_start()
        .gap(10.0)
        .child(
            el().key(format!("dryrun-trace-mark-{index}"))
                .role("img")
                .label(verdict)
                .size(16.0, 16.0)
                .center()
                .child(icon(glyph, 12.0).color(color).a11y_hidden()),
        )
        .child(
            text(words)
                .key(format!("dryrun-trace-detail-{index}"))
                .font(k.ty.text_xsmall)
                .color(k.c.text_base)
                .grow(1.0)
                .min_w(0.0)
                .wrap(),
        )
}

/// "Skipped triggers": events that matched nothing, in plain English.
fn skipped_card(k: &Kit, suppressed: &[DryRunSuppressed]) -> El {
    let mut card = list_card(k, "dryrun-skipped-card", "SKIPPED");

    if suppressed.is_empty() {
        return card.child(list_empty(
            k,
            "dryrun-skipped-empty",
            "Nothing was skipped.",
        ));
    }

    for (index, item) in suppressed.iter().take(MAX_ROWS).enumerate() {
        if index > 0 {
            card = card.child(hairline(k, &format!("dryrun-skip-sep-{index}")));
        }
        card = card.child(
            row()
                .key(format!("dryrun-skip-{index}"))
                .w_full()
                .px(18.0)
                .py(10.0)
                .center_y()
                .justify_between()
                .gap(12.0)
                .child(
                    text(plain_reason(&item.reason))
                        .key(format!("dryrun-skip-reason-{index}"))
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_base)
                        .grow(1.0)
                        .min_w(0.0)
                        .wrap(),
                )
        );
    }

    card.children(more_note(k, "dryrun-skipped-more", suppressed.len()))
}

/// Maps a machine suppression reason to plain English, keeping unknown reasons as they are.
fn plain_reason(reason: &str) -> String {
    match reason {
        "route_mismatch" => "Not what this routine listens for".to_owned(),
        "filter" => "A condition didn't hold".to_owned(),
        "transform_suppressed" => "Already ran for this change".to_owned(),
        "mode_single_busy" => "The routine was still running".to_owned(),
        "mode_queue_full" => "Too many runs were waiting".to_owned(),
        "mode_parallel_cap" => "Too many runs at once".to_owned(),
        _ => "Skipped by the routine".to_owned(),
    }
}

/// Shared card shell for each report list.
fn list_card(k: &Kit, key: &str, title: &str) -> El {
    col()
        .key(key)
        .w_full()
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_muted)
        .clip_rounded(14.0)
        .child(
            row()
                .key(format!("{key}-head"))
                .w_full()
                .px(18.0)
                .py(12.0)
                .center_y()
                .child(
                    text(title)
                        .key(format!("{key}-title"))
                        .font(ty_overline())
                        .color(k.c.text_muted),
                ),
        )
}

fn list_empty(k: &Kit, key: &str, message: &str) -> El {
    row()
        .key(key)
        .w_full()
        .px(18.0)
        .py(14.0)
        .center_y()
        .child(
            text(message)
                .key(format!("{key}-text"))
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint),
        )
}

/// "and N more" note, shown only when a list is longer than [`MAX_ROWS`].
fn more_note(k: &Kit, key: &str, total: usize) -> Option<El> {
    let hidden = total.saturating_sub(MAX_ROWS);
    (hidden > 0).then(|| {
        row()
            .key(key)
            .w_full()
            .px(18.0)
            .py(10.0)
            .center_y()
            .child(
                text(format!("and {hidden} more"))
                    .key(format!("{key}-text"))
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_faint),
            )
    })
}

fn hairline(k: &Kit, key: &str) -> El {
    el().key(key)
        .w_full()
        .h(1.0)
        .fill(k.c.border_muted)
        .a11y_hidden()
}

/// Small quiet pill, e.g. the "not mounted" marker on an unresolved target.
fn tag(k: &Kit, key: String, label: &str) -> El {
    el().key(key)
        .h(18.0)
        .px(7.0)
        .center()
        .radius(9.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(text(label).font(k.ty.small).color(k.c.text_muted))
}

/// Quiet inline note; never the global error banner.
fn quiet_note(k: &Kit, key: &str, message: &str) -> El {
    row()
        .key(key)
        .w_full()
        .px(14.0)
        .py(12.0)
        .items_start()
        .gap(8.0)
        .radius(10.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(icon(&icons::INFO, 13.0).color(k.c.icon_muted).a11y_hidden())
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
