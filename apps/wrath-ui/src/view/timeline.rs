//! Activity: what happened at home, newest first under real day headers, and a "Why did this
//! happen?" panel that walks back through what led to an event. Identifiers, message types and
//! the raw message stay inside its Technical details.

use rune::{Align, Color, El, ScrollSpec, Tx, col, el, icon, row, text, text_input};
use rune_kit::{Button, ButtonVariant, ControlSize, IconButton, IconButtonVariant, TextInput};
use rune_theme_opencode::icons;

/// What the routines engine says when a routine did not run as planned.
const ROUTINE_RUN_SCHEMA: &str = "routine.run@1";

use crate::protocol::{
    Event, EventKind, format_wrapped_json, human_schema_label,
};
use crate::state::{
    EventFilter, Msg, State, dispatch, human_actor_name, human_event_context, human_event_headline,
    human_thing_name,
};
use crate::view::{
    Kit, HEADER_HEIGHT, INSPECTOR_WIDTH, TITLEBAR_INSET, error_banner, signal_danger,
    signal_warn,
    ty_device_title, ty_mono, ty_mono_sm, ty_section_title, workspace_header,
};

/// Fixed label column shared by every row of the technical details block.
const TECH_LABEL_WIDTH: f32 = 96.0;

pub(super) fn view(s: &State, k: &Kit, dark: bool) -> El {
    let selected_event = s
        .selected_event_id
        .as_deref()
        .and_then(|id| s.find_event(id));
    if k.narrow && let Some(ev) = selected_event {
        return why_inspector(s, k, dark, ev);
    }

    let filtered = s.filtered_events();
    let active_room = s.selected_room_label();
    let filter_size = k.target_size(24.0);

    let filter_pills = EventFilter::ALL.into_iter().fold(
        row()
            .key("timeline-filters")
            .role("radiogroup")
            .label("Activity filter")
            .center_y()
            .gap(2.0)
            .padding(2.0)
            .radius(filter_size / 2.0 + 2.0)
            .fill(k.c.layer_01),
        |r, f| {
            let active = s.event_filter == f;
            // A phone-width header has room for the short name only.
            let label = if k.narrow && f == EventFilter::Activity {
                "Devices"
            } else {
                f.label()
            };
            r.child(
                el().key(format!("tl-filter-{}", f.label()))
                    .role("radio")
                    .label(f.label())
                    .checked(active)
                    .focusable(true)
                    .h(filter_size)
                    .min_w(filter_size)
                    .px(11.0)
                    .center()
                    .radius(filter_size / 2.0)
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
                    .on_press(move |s: &mut State, tx: &mut Tx| dispatch(s, Msg::SetEventFilter(f), tx))
                    .child(
                        text(label)
                            .font(k.ty.text_xsmall)
                            .color(if active { k.c.text_base } else { k.c.text_muted })
                            .a11y_hidden(),
                    ),
            )
        },
    );

    let event_search_open = s.event_search_open || !s.event_search.text.is_empty();
    let trailing = if k.narrow {
        if event_search_open {
            row()
                .key("timeline-hdr-controls")
                .w_full()
                .center_y()
                .gap(8.0)
                .child(
                    row()
                        .grow(1.0)
                        .min_w(0.0)
                        .h(44.0)
                        .px(14.0)
                        .center_y()
                        .gap(8.0)
                        .radius(22.0)
                        .fill(super::surface::control(dark))
                        .child(icon(&super::surface::ICON_SEARCH, 16.0).color(k.c.text_muted).a11y_hidden())
                        .child(
                            text_input(&s.event_search, k.ty.ui)
                                .key("timeline-search")
                                .label("Search activity")
                                .color(k.c.text_base)
                                .placeholder("Search", k.c.text_muted)
                                .on_edit(|s: &mut State| &mut s.event_search)
                                .grow(1.0)
                                .min_w(0.0),
                        ),
                )
                .child(
                    el().key("timeline-search-close")
                        .role("button")
                        .label("Close search")
                        .focusable(true)
                        .h(44.0)
                        .px(12.0)
                        .center()
                        .radius(22.0)
                        .fill(super::surface::control(dark))
                        .on_press(|s: &mut State, tx: &mut Tx| {
                            let opening = !s.event_search_open;
                            dispatch(s, Msg::ToggleEventSearch, tx);
                            if opening {
                                tx.focus_when_shown("timeline-search".to_owned(), false);
                            }
                        })
                        .child(text("Done").font(k.ty.text_xsmall_medium).color(k.c.text_base).a11y_hidden()),
                )
        } else {
            row()
                .key("timeline-hdr-controls")
                .w_full()
                .center_y()
                .justify_between()
                .gap(8.0)
                .child(filter_pills)
                .child(
                    el().key("timeline-search-open")
                        .role("button")
                        .label("Search activity")
                        .focusable(true)
                        .size(44.0, 44.0)
                        .center()
                        .on_press(|s: &mut State, tx: &mut Tx| {
                            let opening = !s.event_search_open;
                            dispatch(s, Msg::ToggleEventSearch, tx);
                            if opening {
                                tx.focus_when_shown("timeline-search".to_owned(), false);
                            }
                        })
                        .child(
                            el().size(super::surface::H_MD, super::surface::H_MD)
                                .radius(super::surface::H_MD / 2.0)
                                .continuous_corners()
                                .center()
                                .fill(super::surface::control(dark))
                                .child(icon(&super::surface::ICON_SEARCH, 16.0).color(k.c.text_base).a11y_hidden()),
                        ),
                )
        }
    } else {
        row()
            .key("timeline-hdr-controls")
            .center_y()
            .gap(10.0)
            .child(filter_pills)
            .child(
                TextInput::new(&s.event_search)
                    .label("Search activity")
                    .placeholder("Search")
                    .width(Some(190.0))
                    .on_edit(|s: &mut State| &mut s.event_search)
                    .build(k)
                    .min_h(k.min_target())
                    .key("timeline-search"),
            )
    };

    let mut rail_list = col()
        .key("timeline-list")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .clip_fade(0.0, 0.0, 0.0, k.bottom_fade())
        .px(k.page_gutter())
        .pt(12.0)
        .pb(k.bottom_scroll_pad());

    if let Some(note) = &s.timeline_lag_note {
        rail_list = rail_list.child(
            text(note)
                .key("timeline-lag-note")
                .pb(12.0)
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted),
        );
    }

    if filtered.is_empty() {
        rail_list = rail_list.child(empty_or_no_results(s, k));
    } else {
        let pending_new = s.pending_timeline_count();
        // Days are the home's: the hub's time zone, the one routines run by.
        let offset = s.utc_offset_minutes;
        let zone = s.home_zone.as_ref();
        let stamps: Vec<&str> = filtered.iter().map(|ev| ev.timestamp.as_str()).collect();
        let headers = crate::activity::day_headers(&stamps, s.clock_ms, zone, offset);
        let day_of = |ts: &str| crate::activity::home_day(ts, zone, offset);
        let mut first_header = true;
        let total = filtered.len();
        if k.narrow {
            // Group consecutive same-minute events inside one flat clean inset card so rapid
            // bursts stay dense, calm, and easy to scan under a single clock label.
            let mut idx = 0usize;
            while idx < total {
                let day = day_of(&filtered[idx].timestamp);
                if let Some(Some(label)) = headers.get(idx) {
                    rail_list = rail_list.child(day_header(k, label, idx, first_header.then_some(pending_new)));
                    first_header = false;
                }
                let clock = s.clock_at_home(&filtered[idx].timestamp);
                let mut end = idx + 1;
                while end < total
                    && day_of(&filtered[end].timestamp) == day
                    && s.clock_at_home(&filtered[end].timestamp) == clock
                {
                    end += 1;
                }
                let mut group_card = super::surface::style_card(col().w_full(), dark, super::surface::R_INNER);
                for (g_i, ev) in filtered[idx..end].iter().enumerate() {
                    let is_selected = s.selected_event_id.as_deref() == Some(ev.id.as_str());
                    group_card = group_card.child(compact_timeline_row(s, k, dark, ev, is_selected));
                    if g_i + 1 < end - idx {
                        group_card = group_card.child(
                            el().w_full()
                                .pl(28.0)
                                .pr(14.0)
                                .child(el().w_full().h(1.0).fill(super::surface::hairline(dark)))
                                .a11y_hidden(),
                        );
                    }
                }
                rail_list = rail_list.child(
                    col()
                        .w_full()
                        .pb(12.0)
                        .gap(4.0)
                        .child(
                            text(&clock)
                                .pl(4.0)
                                .font(k.ty.text_xsmall_medium.features("'tnum' 1"))
                                .color(k.c.text_faint),
                        )
                        .child(group_card),
                );
                idx = end;
            }
        } else {
            for (idx, ev) in filtered.iter().enumerate() {
                let day = day_of(&ev.timestamp);
                if let Some(Some(label)) = headers.get(idx) {
                    rail_list = rail_list.child(day_header(k, label, idx, first_header.then_some(pending_new)));
                    first_header = false;
                }
                let is_selected = s.selected_event_id.as_deref() == Some(ev.id.as_str());
                let next_same_day = filtered
                    .get(idx + 1)
                    .is_some_and(|next| day_of(&next.timestamp) == day);
                let prev_same_day = idx > 0 && day_of(&filtered[idx - 1].timestamp) == day;
                rail_list = rail_list.child(timeline_node_row(
                    s,
                    k,
                    dark,
                    ev,
                    is_selected,
                    !prev_same_day,
                    idx + 1 == total || !next_same_day,
                ));
            }
        }
    }

    let page_title = active_room
        .as_deref()
        .map(|r| format!("Activity in {r}"))
        .unwrap_or_else(|| "Activity".to_owned());

    let main_col = col()
        .key("timeline-main")
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .child(workspace_header(k, &page_title, trailing))
        .children(error_banner(s, k))
        .child(rail_list);

    let mut split = row()
        .key("timeline-split")
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .child(main_col);

    if let Some(ev) = selected_event {
        split = split
            .child(
                el().key("why-sep")
                    .w(1.0)
                    .h_full()
                    .fill(k.c.border_muted)
                    .a11y_hidden(),
            )
            .child(why_inspector(s, k, dark, ev));
    }

    split
}

/// One day's header over the rail, with "N new, show latest" on the first one when the list is
/// held still under a selection.
fn day_header(k: &Kit, label: &str, index: usize, pending_new: Option<usize>) -> El {
    let pending_new = pending_new.unwrap_or(0);
    row()
        .key(format!("timeline-day-hdr-{index}"))
        .w_full()
        .h(if k.narrow && pending_new > 0 { k.target_size(26.0) + 6.0 } else { 26.0 })
        .pb(6.0)
        .pt(if index == 0 { 0.0 } else { 10.0 })
        .pl(if k.narrow { 0.0 } else { 94.0 })
        .center_y()
        .justify_between()
        .child(
            text(label)
                .key(format!("timeline-day-label-{index}"))
                .font(k.ty.text_xsmall_medium)
                .color(k.c.text_muted),
        )
        .children((pending_new > 0).then(|| {
            let label = if pending_new == 1 {
                "1 new, show latest".to_owned()
            } else {
                format!("{pending_new} new, show latest")
            };
            Button::new(label)
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut State, tx: &mut Tx| dispatch(s, Msg::ResumeTimeline, tx))
                .build(k)
                .min_h(k.min_target())
                .key("timeline-resume-btn")
        }))
}

/// Nothing to list: either nothing has happened yet, or nothing matches what is chosen.
fn empty_or_no_results(s: &State, k: &Kit) -> El {
    let searching = !s.event_search.text.trim().is_empty();
    let narrowed = searching || s.event_filter != EventFilter::All || s.selected_room.is_some();
    let (title, note) = if narrowed {
        (
            "No activity matches",
            if searching {
                "Nothing that happened matches this search. Try another word, or show all activity."
            } else {
                "Nothing like this has happened here yet. Show all activity to see everything."
            },
        )
    } else {
        (
            "Nothing has happened yet",
            "Activity shows up here as your devices change, routines run and people ask for things.",
        )
    };
    let mut empty = col()
        .key(if narrowed { "timeline-no-results" } else { "timeline-empty" })
        .w_full()
        .py(56.0)
        .center()
        .gap(6.0)
        .child(
            text(title)
                .font(k.ty.ui_medium)
                .color(k.c.text_muted)
                .align(Align::Center),
        )
        .child(
            text(note)
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .max_w(380.0)
                .w_full()
                .wrap()
                .align(Align::Center),
        );
    if narrowed {
        empty = empty.child(
            Button::new("Show all activity")
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut State, tx: &mut Tx| {
                    s.event_search = rune::TextEdit::new("");
                    dispatch(s, Msg::SetEventFilter(EventFilter::All), tx);
                    dispatch(s, Msg::SelectRoom(None), tx);
                })
                .build(k)
                .min_h(k.min_target())
                .key("timeline-show-all"),
        );
    }
    empty
}

fn node_color(k: &Kit, dark: bool, ev: &Event) -> Color {
    if ev.provenance.is_tainted_llm() || matches!(ev.kind, EventKind::Rejection { .. }) {
        if dark { super::surface::srgba(218, 118, 108, 0.86) } else { super::surface::srgba(196, 78, 68, 0.82) }
    } else if ev.schema == "grant.ask@1" || ev.provenance.tainted_by_external {
        if dark { super::surface::srgba(220, 174, 96, 0.82) } else { super::surface::srgba(186, 128, 32, 0.80) }
    } else if matches!(ev.provenance.origin, crate::protocol::Origin::Human) {
        k.c.text_muted
    } else {
        k.c.border_strong
    }
}

fn compact_timeline_row(s: &State, k: &Kit, dark: bool, ev: &Event, selected: bool) -> El {
    let id = ev.id.clone();
    let dot_col = node_color(k, dark, ev);
    let time_label = s.clock_at_home(&ev.timestamp);
    let subject = match ev.payload.get("routine_name").and_then(serde_json::Value::as_str) {
        Some(name) if ev.schema == ROUTINE_RUN_SCHEMA => name.to_owned(),
        _ => crate::state::scene_run_subject(ev).unwrap_or_else(|| s.device_name(&ev.path)),
    };
    let action = crate::state::scene_run_words(s, ev)
        .unwrap_or_else(|| human_event_headline(s.devices.unit, ev));
    row()
        .key(format!("tl-row-{}", ev.id))
        .role("button")
        .label(format!("{subject}, {action}, {time_label}"))
        .checked(selected)
        .focusable(true)
        .w_full()
        .min_h(44.0)
        .px(14.0)
        .py(8.0)
        .center_y()
        .gap(10.0)
        .fill(if selected { super::surface::control_active(dark) } else { Color::TRANSPARENT })
        .on_press(move |s: &mut State, tx: &mut Tx| {
            dispatch(s, Msg::SelectEvent(Some(id.clone())), tx);
            tx.focus_when_shown("why-close".to_owned(), false);
        })
        .child(el().size(6.0, 6.0).radius(3.0).fill(dot_col).a11y_hidden())
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(1.0)
                .child(
                    text(&subject)
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink(),
                )
                .child(
                    text(&action)
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink(),
                ),
        )
}

fn timeline_node_row(
    s: &State,
    k: &Kit,
    dark: bool,
    ev: &Event,
    selected: bool,
    is_first: bool,
    is_last: bool,
) -> El {
    let id = ev.id.clone();
    let dot_col = node_color(k, dark, ev);
    let narrow = k.narrow;
    // The time in the home's zone, like the day it sits under.
    let time_label = s.clock_at_home(&ev.timestamp);
    // A routine that did not run as planned is told under its own name.
    // A scene a device refused part of is told under the scene's name, each device by its own.
    let subject = match ev.payload.get("routine_name").and_then(serde_json::Value::as_str) {
        Some(name) if ev.schema == ROUTINE_RUN_SCHEMA => name.to_owned(),
        _ => crate::state::scene_run_subject(ev).unwrap_or_else(|| s.device_name(&ev.path)),
    };
    let action = crate::state::scene_run_words(s, ev).unwrap_or_else(|| human_event_headline(s.devices.unit, ev));
    let context = human_event_context(s, ev);

    if narrow {
        let mut sub = action.clone();
        if let Some(room) = context
            .split(',')
            .next()
            .map(str::trim)
            .and_then(|c| c.strip_prefix("In "))
            .filter(|r| !r.is_empty())
            && !sub.to_ascii_lowercase().contains(&room.to_ascii_lowercase())
        {
            sub = format!("{room}, {sub}");
        }
        return col()
            .w_full()
            .pb(6.0)
            .child(
                super::surface::tactile_press(
                    if selected {
                        col()
                            .radius(18.0)
                            .continuous_corners()
                            .fill(super::surface::control_active(dark))
                    } else {
                        super::surface::style_card(col(), dark, 18.0)
                    }
                    .key(format!("tl-row-{}", ev.id))
                    .role("button")
                    .label(format!("{subject}, {action}, {time_label}"))
                    .checked(selected)
                    .focusable(true)
                    .w_full()
                    .px(16.0)
                    .py(12.0)
                    .gap(3.0),
                    0.985,
                    dark,
                )
                    .on_press(move |s: &mut State, tx: &mut Tx| {
                        dispatch(s, Msg::SelectEvent(Some(id.clone())), tx);
                        tx.focus_when_shown("why-close".to_owned(), false);
                    })
                    .child(
                        row()
                            .w_full()
                            .center_y()
                            .justify_between()
                            .gap(8.0)
                            .child(
                                row()
                                    .grow(1.0)
                                    .min_w(0.0)
                                    .center_y()
                                    .gap(8.0)
                                    .child(el().size(6.0, 6.0).radius(3.0).fill(dot_col).a11y_hidden())
                                    .child(
                                        text(&subject)
                                            .font(ty_device_title())
                                            .color(k.c.text_base)
                                            .truncate()
                                            .shrink(),
                                    ),
                            )
                            .child(
                                text(&time_label)
                                    .font(k.ty.text_xsmall.features("'tnum' 1"))
                                    .color(k.c.text_faint)
                                    .nowrap(),
                            ),
                    )
                    .child(
                        text(&sub)
                            .pl(14.0)
                            .font(k.ty.text_xsmall)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink(),
                    ),
            );
    }

    // Continuous hairline spine with subtle horizontal tick (no generic colored dots).
    let spine = col()
        .w(24.0)
        .h_full()
        .center_y()
        .child(
            el().w(1.0)
                .h(16.0)
                .fill(if is_first {
                    Color::TRANSPARENT
                } else {
                    k.c.border_muted
                })
                .a11y_hidden(),
        )
        .child(
            el().size(6.0, 2.0)
                .radius(1.0)
                .fill(if selected { k.c.text_base } else { dot_col })
                .a11y_hidden(),
        )
        .child(
            el().w(1.0)
                .grow(1.0)
                .min_h(26.0)
                .fill(if is_last {
                    Color::TRANSPARENT
                } else {
                    k.c.border_muted
                })
                .a11y_hidden(),
        );

    let card = row()
        .key(format!("tl-row-{}", ev.id))
        .role("button")
        .label(format!("{subject}, {action}, {time_label}"))
        .checked(selected)
        .focusable(true)
        .grow(1.0)
        .min_w(0.0)
        .px(14.0)
        .py(10.0)
        .center_y()
        .justify_between()
        .gap(10.0)
        .radius(12.0)
        .fill(if selected {
            k.c.layer_02
        } else {
            Color::TRANSPARENT
        })
        .border(
            1.0,
            if selected {
                k.c.border_base
            } else {
                Color::TRANSPARENT
            },
        )
        .hover(k.c.hover)
        .on_press(move |s: &mut State, tx: &mut Tx| {
            dispatch(s, Msg::SelectEvent(Some(id.clone())), tx);
            if narrow {
                tx.focus_when_shown("why-close".to_owned(), false);
            }
        })
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(if narrow {
                    // A phone-width row: the device, then what happened on its own line.
                    col()
                        .w_full()
                        .gap(1.0)
                        .child(
                            text(subject)
                                .font(ty_device_title())
                                .color(k.c.text_base)
                                .truncate()
                                .shrink(),
                        )
                        .child(
                            text(action)
                                .font(k.ty.ui)
                                .color(k.c.text_muted)
                                .w_full()
                                .wrap(),
                        )
                } else {
                    row()
                        .w_full()
                        .center_y()
                        .gap(6.0)
                        .child(
                            text(subject)
                                .font(ty_device_title())
                                .color(k.c.text_base),
                        )
                        .child(
                            text(action)
                                .font(k.ty.ui)
                                .color(k.c.text_muted)
                                .grow(1.0)
                                .min_w(0.0)
                                .truncate()
                                .shrink(),
                        )
                })
                .child({
                    let t = text(context)
                        .font(k.ty.text_xsmall)
                        .color(if ev.provenance.is_tainted_llm() {
                            signal_danger(k)
                        } else {
                            k.c.text_muted
                        });
                    if narrow { t.w_full().wrap() } else { t.truncate().shrink() }
                }),
        )
        .child(
            icon(&icons::CHEVRON_RIGHT, 13.0)
                .color(if selected {
                    k.c.icon_base
                } else {
                    k.c.icon_faint
                })
                .a11y_hidden(),
        );

    row()
        .key(format!("tl-wrap-{}", ev.id))
        .w_full()
        .min_h(58.0)
        .gap(6.0)
        .child(
            text(time_label)
                .w(if narrow { 58.0 } else { 64.0 })
                .pt(12.0)
                .font(ty_mono_sm())
                .color(k.c.text_muted)
                .align(Align::End),
        )
        .child(spine)
        .child(col().grow(1.0).min_w(0.0).pb(6.0).child(card))
}

fn why_inspector(s: &State, k: &Kit, dark: bool, ev: &Event) -> El {
    let chain = s.causal_chain(&ev.id);
    let subject = s.device_name(&ev.path);
    let room = s.room_label_of(&ev.path);
    let headline = human_event_headline(s.devices.unit, ev);
    let actor = human_actor_name(&ev.emitter);
    let time = s.clock_secs_at_home(&ev.timestamp);

    let narrow = k.narrow;
    let close = move |s: &mut State, tx: &mut rune::Tx| {
        if narrow && let Some(id) = &s.selected_event_id {
            tx.focus_when_shown(format!("tl-row-{id}"), false);
        }
        dispatch(s, Msg::SelectEvent(None), tx);
    };
    let hdr = row()
        .key("why-hdr")
        .w_full()
        .h(HEADER_HEIGHT + TITLEBAR_INSET)
        .pt(TITLEBAR_INSET)
        .px(18.0)
        .center_y()
        .justify_between()
        .child(
            text("Why did this happen?")
                .font(ty_section_title())
                .color(k.c.text_base),
        )
        .child(
            IconButton::new(&icons::CLOSE)
                .label("Close details")
                .variant(IconButtonVariant::Ghost)
                .control_size(ControlSize::Regular)
                .on_press(close)
                .build(k)
                .min_h(k.min_target())
                .min_w(k.min_target())
                .key("why-close"),
        );

    let trust_callout = ev.provenance.tainted_by_external.then(|| {
        let fg = if ev.provenance.is_tainted_llm() {
            signal_danger(k)
        } else {
            signal_warn(k, dark)
        };
        let bg = if ev.provenance.is_tainted_llm() {
            k.c.danger.bg
        } else {
            k.c.warning.bg
        };
        let border = if ev.provenance.is_tainted_llm() {
            k.c.danger.border
        } else {
            k.c.warning.border
        };
        col()
            .w_full()
            .px(12.0)
            .py(10.0)
            .radius(10.0)
            .fill(bg)
            .border(1.0, border)
            .child(
                text(if ev.provenance.is_tainted_llm() {
                    "Started by an outside message, then asked for by Assistant. It's waiting for your approval."
                } else {
                    "This came from outside your home, from a source the hub doesn't trust."
                })
                .font(k.ty.text_xsmall)
                .color(fg)
                .w_full()
                .wrap(),
            )
    });

    let summary_card = col()
        .key("why-summary")
        .w_full()
        .padding(14.0)
        .gap(10.0)
        .fill(k.c.layer_01)
        .radius(12.0)
        .child(
            col()
                .w_full()
                .gap(2.0)
                .child(
                    text(&subject)
                        .font(ty_device_title())
                        .color(k.c.text_base)
                        .w_full()
                        .truncate()
                        .shrink(),
                )
                .child(
                    text(&headline)
                        .font(k.ty.ui)
                        .color(k.c.text_muted)
                        .w_full()
                        .truncate()
                        .shrink(),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(12.0)
                .child(summary_stat_fixed(k, "Room", &room, 92.0))
                .child(summary_stat_fixed(k, "Time", &time, 88.0))
                .child(summary_stat_flex(k, "By", &actor)),
        )
        .children(trust_callout);

    // Visual 3-step causal node chain in plain English with unbroken vertical connector.
    let mut chain_card = col()
        .key("why-chain-card")
        .w_full()
        .padding(10.0)
        .fill(k.c.layer_01)
        .radius(12.0);

    let chain_len = chain.len();
    for (idx, hop) in chain.iter().enumerate() {
        let is_current = hop.id == ev.id;
        let hop_id = hop.id.clone();
        let dot = node_color(k, dark, hop);
        let hop_title = human_event_headline(s.devices.unit, hop);
        let hop_sub = format!(
            "{}, by {}",
            human_thing_name(&hop.path),
            human_actor_name(&hop.emitter)
        );
        let hop_time = s.clock_at_home(&hop.timestamp);
        let is_first = idx == 0;
        let is_last = idx + 1 == chain_len;

        let step = row()
            .key(format!("why-step-{}", hop.id))
            .role("button")
            .label(format!("Step {} {hop_title}", idx + 1))
            .checked(is_current)
            .focusable(true)
            .w_full()
            .px(8.0)
            .gap(10.0)
            .radius(10.0)
            .fill(if is_current {
                k.c.layer_02
            } else {
                Color::TRANSPARENT
            })
            .hover(k.c.hover)
            .on_press(move |s: &mut State, tx: &mut Tx| {
                dispatch(s, Msg::SelectEvent(Some(hop_id.clone())), tx);
            })
            .child(
                col()
                    .w(18.0)
                    .h_full()
                    .center_y()
                    .child(
                        el().w(1.0)
                            .h(8.0)
                            .fill(if is_first {
                                Color::TRANSPARENT
                            } else {
                                k.c.border_muted
                            })
                            .a11y_hidden(),
                    )
                    .child(
                        text(format!("{}", idx + 1))
                            .font(ty_mono_sm())
                            .color(if is_current {
                                k.c.text_base
                            } else if dot == signal_danger(k) || dot == signal_warn(k, dark) {
                                dot
                            } else {
                                k.c.text_muted
                            })
                            .a11y_hidden(),
                    )
                    .child(
                        el().w(1.0)
                            .grow(1.0)
                            .min_h(16.0)
                            .fill(if is_last {
                                Color::TRANSPARENT
                            } else {
                                k.c.border_muted
                            })
                            .a11y_hidden(),
                    ),
            )
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .py(8.0)
                    .gap(2.0)
                    .child(
                        row()
                            .w_full()
                            .center_y()
                            .justify_between()
                            .gap(6.0)
                            .child(
                                text(hop_title)
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base)
                                    .grow(1.0)
                                    .min_w(0.0)
                                    .truncate()
                                    .shrink(),
                            )
                            .child(
                                text(hop_time)
                                    .font(ty_mono_sm())
                                    .color(k.c.text_muted),
                            ),
                    )
                    .child(
                        text(hop_sub)
                            .font(k.ty.text_xsmall)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink(),
                    ),
            );
        chain_card = chain_card.child(step);
    }

    let chain_section = col()
        .key("why-chain")
        .w_full()
        .gap(8.0)
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(
                    text("What led to this")
                        .key("why-chain-title")
                        .font(k.ty.text_xsmall_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    text(if chain_len == 1 {
                        "1 step".to_owned()
                    } else {
                        format!("{chain_len} steps")
                    })
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted),
                ),
        )
        .child(if chain_len <= 1 {
            text(format!("Nothing else led to this. {actor} reported it."))
                .key("why-chain-alone")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap()
        } else {
            chain_card
        });

    // Collapsible technical details and the lazily formatted raw message, closed by default.
    let disclosure_hdr = row()
        .key("why-tech-toggle")
        .role("button")
        .label("Technical details")
        .expanded(s.inspector_raw_json_open)
        .focusable(true)
        .w_full()
        .h(k.target_size(30.0))
        .center_y()
        .gap(6.0)
        .radius(8.0)
        .hover(k.c.hover)
        .on_press(|s: &mut State, tx: &mut Tx| dispatch(s, Msg::ToggleInspectorRawJson, tx))
        .child(
            icon(
                if s.inspector_raw_json_open {
                    &icons::CHEVRON_DOWN
                } else {
                    &icons::CHEVRON_RIGHT
                },
                12.0,
            )
            .color(k.c.icon_muted)
            .a11y_hidden(),
        )
        .child(
            text("Technical details")
                .font(k.ty.text_xsmall_medium)
                .color(k.c.text_muted)
                .a11y_hidden(),
        );

    let tech_body = s.inspector_raw_json_open.then(|| {
        let raw_payload =
            serde_json::to_string_pretty(&ev.payload).unwrap_or_else(|_| ev.payload.to_string());
        let wrapped_payload = format_wrapped_json(&ev.payload, 42);
        let copy_payload = raw_payload;
        // The whole trace id, never middle-truncated: it is what support asks for.
        let trace_id = ev.causality.trace_id.clone();
        let copy_trace_id = trace_id.clone();
        let hops_left = if ev.causality.hop_count == 1 {
            "1 hop left".to_owned()
        } else {
            format!("{} hops left", ev.causality.hop_count)
        };
        let schema_value = format!("{} ({})", ev.schema, human_schema_label(&ev.schema));

        col()
            .key("why-tech-body")
            .w_full()
            .padding(12.0)
            .gap(10.0)
            .fill(k.c.layer_01)
            .radius(12.0)
            .clip_rounded(12.0)
            .child(tech_kv(k, "Device path", &ev.path))
            .child(tech_kv_wrap(k, "Message type", &schema_value))
            .child(tech_kv_wrap_action(
                k,
                "Trace ID",
                &trace_id,
                Button::new("Copy")
                    .variant(ButtonVariant::GhostMuted)
                    .control_size(ControlSize::Small)
                    .on_press(move |_: &mut State, tx: &mut Tx| tx.copy(copy_trace_id.clone()))
                    .build(k)
                    .min_h(k.min_target())
                    .key("why-copy-trace"),
            ))
            .child(tech_kv(k, "Loop guard", &hops_left))
            .child(el().w_full().h(1.0).fill(k.c.border_muted).a11y_hidden())
            .child(
                row()
                    .w_full()
                    .center_y()
                    .justify_between()
                    .child(text("Raw message").font(k.ty.text_xsmall_medium).color(k.c.text_muted))
                    .child(
                        Button::new("Copy")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Small)
                            .on_press(move |_: &mut State, tx: &mut Tx| tx.copy(copy_payload.clone()))
                            .build(k)
                            .min_h(k.min_target())
                            .key("why-copy-json"),
                    ),
            )
            .child(
                text(wrapped_payload)
                    .font(ty_mono_sm())
                    .color(k.c.text_base)
                    .w_full()
                    .wrap(),
            )
    });

    let body = col()
        .key("why-body")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .clip_fade(0.0, 0.0, 0.0, 14.0)
        .padding(18.0)
        .gap(16.0)
        .child(summary_card)
        .child(chain_section)
        .child(col().w_full().gap(6.0).child(disclosure_hdr).children(tech_body));

    let inspector = if k.narrow { col().w_full() } else { col().w(INSPECTOR_WIDTH) };
    inspector
        .key("trace-inspector")
        .role("complementary")
        .label("Why did this happen")
        .on_escape(close)
        .h_full()
        .fill(k.c.bg_deep)
        .child(hdr)
        .child(el().w_full().h(1.0).fill(k.c.border_muted).a11y_hidden())
        .children(if narrow { error_banner(s, k) } else { None })
        .child(body)
}

fn summary_stat_fixed(k: &Kit, label: &str, value: &str, width: f32) -> El {
    col()
        .w(width)
        .gap(2.0)
        .child(text(label).font(k.ty.small).color(k.c.text_muted))
        .child(
            text(value)
                .font(k.ty.text_xsmall_medium)
                .color(k.c.text_base)
                .w_full()
                .truncate()
                .shrink(),
        )
}

fn summary_stat_flex(k: &Kit, label: &str, value: &str) -> El {
    col()
        .grow(1.0)
        .min_w(0.0)
        .gap(2.0)
        .child(text(label).font(k.ty.small).color(k.c.text_muted))
        .child(
            text(value)
                .font(k.ty.text_xsmall_medium)
                .color(k.c.text_base)
                .w_full()
                .truncate()
                .shrink(),
        )
}

fn tech_kv(k: &Kit, label: &str, value: &str) -> El {
    row()
        .w_full()
        .center_y()
        .gap(8.0)
        .child(
            text(label)
                .w(TECH_LABEL_WIDTH)
                .font(k.ty.small)
                .color(k.c.text_muted),
        )
        .child(
            text(value)
                .font(ty_mono())
                .color(k.c.text_base)
                .grow(1.0)
                .min_w(0.0)
                .truncate()
                .shrink(),
        )
}

/// Same fixed label column, but the value wraps across lines instead of truncating.
fn tech_kv_wrap(k: &Kit, label: &str, value: &str) -> El {
    row()
        .w_full()
        .center_y()
        .gap(8.0)
        .child(
            text(label)
                .w(TECH_LABEL_WIDTH)
                .font(k.ty.small)
                .color(k.c.text_muted),
        )
        .child(
            text(value)
                .font(ty_mono())
                .color(k.c.text_base)
                .grow(1.0)
                .min_w(0.0)
                .wrap(),
        )
}

/// A wrapping technical row with a small action beside the value.
fn tech_kv_wrap_action(k: &Kit, label: &str, value: &str, action: El) -> El {
    row()
        .w_full()
        .center_y()
        .gap(8.0)
        .child(
            text(label)
                .w(TECH_LABEL_WIDTH)
                .font(k.ty.small)
                .color(k.c.text_muted),
        )
        .child(
            text(value)
                .font(ty_mono())
                .color(k.c.text_base)
                .grow(1.0)
                .min_w(0.0)
                .wrap(),
        )
        .child(action)
}
