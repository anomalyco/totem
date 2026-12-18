//! Consumer-first Home workspace view.
//!
//! Features a 2-column Room Layout Grid (default) with a subtle `Grid | List` toggle,
//! calm inline pending requests at the top, crisp tactile pill controls aligned onto
//! one strict vertical spine, and zero developer clutter.

use rune::{Color, El, ScrollSpec, Tx, col, el, icon, row, text, text_input};
use rune_kit::{Button, ButtonVariant, ControlSize, Switch, TextInput};
use rune_theme_opencode::icons;
use serde_json::Value;

use crate::protocol::{NO_DATA, ThingRecord, summarize_payload, title_case_word};
use crate::state::{
    HomeLayout, Msg, PendingApproval, Section, State, dispatch,
};
use crate::view::controls::{
    CoverBadgeTone, PILL_HEIGHT, cover_position_pill, cover_status_badge_keyed, dimmer_pill,
    pill_action_button, pill_action_button_compact,
};
use crate::devices::model::{CoverOffer, DeviceKind, Presence, ThermoMode, Tone};
use crate::view::controls_devices;
use crate::view::{
    Kit, error_banner, signal_danger, signal_warn, surface, ty_device_title, ty_metric,
    ty_mono_strong, ty_section_title, workspace_header,
};

const CONTROL_SLOT_GRID: f32 = 184.0;
const CONTROL_SLOT_LIST: f32 = 224.0;
const CONTROL_SLOT_NARROW: f32 = 184.0;
/// Below this window width Home drops to one column and tighter margins.
pub(super) const NARROW_WIDTH: f32 = 720.0;
/// Below this window width a two-column room grid no longer fits beside the rail.
const ONE_COLUMN_WIDTH: f32 = 1000.0;

pub(super) fn view(s: &State, k: &Kit, dark: bool, window_w: f32) -> El {
    let groups = s.grouped_things();
    let pending = s.filtered_approvals();
    let narrow = k.narrow;
    // `selected_room` already holds a human room label, so merged rooms title correctly.
    let active_room = s.selected_room_label();
    // Two columns only when there are two rooms to fill them: with one room the grid would
    // leave its card at half width beside an empty column.
    let named_rooms = groups
        .iter()
        .filter(|(label, _)| label != crate::rooms::NO_ROOM)
        .count();
    let use_grid = s.home_layout == HomeLayout::Grid
        && s.selected_room.is_none()
        && named_rooms > 1
        && window_w >= ONE_COLUMN_WIDTH;

    let tab_size = k.target_size(24.0);
    let layout_toggle = HomeLayout::ALL.into_iter().fold(
        row()
            .key("home-layout-toggle")
            .role("radiogroup")
            .label("Home layout")
            .center_y()
            .gap(2.0)
            .padding(2.0)
            .radius(tab_size / 2.0 + 2.0)
            .fill(k.c.layer_01),
        |r, mode| {
            let active = s.home_layout == mode;
            r.child(
                el().key(format!("home-layout-{}", mode.label()))
                    .role("radio")
                    .label(mode.label())
                    .checked(active)
                    .focusable(true)
                    .h(tab_size)
                    .px(11.0)
                    .center()
                    .radius(tab_size / 2.0)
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
                    .on_press(move |s: &mut State, tx: &mut Tx| {
                        dispatch(s, Msg::SetHomeLayout(mode), tx);
                    })
                    .child(
                        text(mode.label())
                            .font(k.ty.text_xsmall)
                            .color(if active { k.c.text_base } else { k.c.text_muted })
                            .a11y_hidden(),
                    ),
            )
        },
    );

    let search_open = s.home_search_open || !s.thing_search.text.is_empty();
    let search_pill = row()
        .grow(1.0)
        .min_w(0.0)
        .h(k.min_target().max(44.0))
        .px(14.0)
        .center_y()
        .gap(8.0)
        .radius(22.0)
        .fill(surface::control(dark))
        .child(icon(&surface::ICON_SEARCH, 16.0).color(k.c.text_muted).a11y_hidden())
        .child(
            text_input(&s.thing_search, k.ty.ui)
                .key("home-search")
                .label("Search home")
                .color(k.c.text_base)
                .placeholder("Search", k.c.text_muted)
                .on_edit(|s: &mut State| &mut s.thing_search)
                .grow(1.0)
                .min_w(0.0),
        );

    let trailing = if narrow {
        if search_open {
            row()
                .key("home-hdr-controls")
                .w_full()
                .center_y()
                .gap(8.0)
                .child(search_pill)
                .child(
                    el().key("home-search-close")
                        .role("button")
                        .label("Close search")
                        .focusable(true)
                        .h(44.0)
                        .px(12.0)
                        .center()
                        .radius(22.0)
                        .fill(surface::control(dark))
                        .on_press(|s: &mut State, tx: &mut Tx| {
                            let opening = !s.home_search_open;
                            dispatch(s, Msg::ToggleHomeSearch, tx);
                            if opening {
                                tx.focus_when_shown("home-search".to_owned(), false);
                            }
                        })
                        .child(text("Done").font(k.ty.text_xsmall_medium).color(k.c.text_base).a11y_hidden()),
                )
        } else {
            // Compact summary strip + search icon button on narrow screens.
            row()
                .key("home-hdr-controls")
                .w_full()
                .items_start()
                .justify_between()
                .gap(6.0)
                .child(home_summary_strip(s, k, dark))
                .child(
                    el().key("home-search-open")
                        .role("button")
                        .label("Search home")
                        .focusable(true)
                        .size(44.0, 44.0)
                        .center()
                        .on_press(|s: &mut State, tx: &mut Tx| {
                            let opening = !s.home_search_open;
                            dispatch(s, Msg::ToggleHomeSearch, tx);
                            if opening {
                                tx.focus_when_shown("home-search".to_owned(), false);
                            }
                        })
                        .child(
                            el().size(surface::H_MD, surface::H_MD)
                                .radius(surface::H_MD / 2.0)
                                .continuous_corners()
                                .center()
                                .fill(surface::control(dark))
                                .child(icon(&surface::ICON_SEARCH, 16.0).color(k.c.text_base).a11y_hidden()),
                        ),
                )
        }
    } else {
        row()
            .key("home-hdr-controls")
            .center_y()
            .gap(10.0)
            .child(layout_toggle)
            .child(
                TextInput::new(&s.thing_search)
                    .label("Search home")
                    .placeholder("Search")
                    .width(Some(200.0))
                    .on_edit(|s: &mut State| &mut s.thing_search)
                    .build(k)
                    .min_h(k.min_target())
                    .key("home-search"),
            )
    };

    let mut body = col()
        .key("home-body")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .clip_fade(0.0, 0.0, 0.0, k.bottom_fade())
        .px(k.page_gutter())
        .pt(8.0)
        .pb(k.bottom_scroll_pad())
        .gap(22.0);

    // Safety first: smoke, CO, a leak or a triggered alarm leads Home, wherever it is.
    if let Some(banner) = safety_banner(s, k, dark) {
        body = body.child(banner);
    }

    // Calm inline pending request banner at the top of Home.
    if let Some(first) = pending.first() {
        let now = s.clock_ms;
        let answers = s.may_answer_approvals() && !first.asked_by_me;
        body = body.child(inline_request_banner(k, dark, first, pending.len(), narrow, answers, now));
    }

    if !narrow {
        let notices: Vec<El> = [
            maintenance_strip(s, k, dark),
            integration_notice(s, k, dark),
        ]
        .into_iter()
        .flatten()
        .collect();
        if !notices.is_empty() {
            body = body.child(col().w_full().gap(6.0).children(notices));
        }
    }

    if s.selected_room.is_none() && s.thing_search.text.trim().is_empty()
        && let Some(context) = overview(s)
    {
        body = body.child(
            text(context).key("home-overview").font(k.ty.text_xsmall_medium)
                .color(k.c.text_muted).w_full().wrap(),
        );
    }

    // While every device is in no room, one line leads to Settings > Rooms.
    if let Some(line) = crate::view::rooms::unplaced_notice(s, k) {
        body = body.child(line);
    }

    if groups.is_empty() && s.home_things_count() == 0 {
        body = body.child(crate::view::empty::no_devices(s, k, dark));
    } else if groups.is_empty() {
        body = body.child(
            col()
                .key("home-empty")
                .w_full()
                .py(56.0)
                .center()
                .gap(4.0)
                .child(
                    text("No matching devices")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    text("Try another room or clear the search field.")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .align(rune::Align::Center)
                        .w_full()
                        .wrap(),
                ),
        );
    } else if use_grid {
        // Balanced 2-column Room Layout Grid (greedily places each room in the shorter column).
        // Devices in no room stay together, last, in the shorter column, so every card on the
        // grid is the same width.
        let mut sorted = groups;
        let no_room = sorted
            .iter()
            .position(|(label, _)| label == crate::rooms::NO_ROOM)
            .map(|idx| sorted.remove(idx));
        // Larger rooms first so the columns balance; rooms the same size keep the rail's order
        // (the person's), whatever letters their names are written in.
        sorted.sort_by_key(|group| std::cmp::Reverse(group.1.len()));

        let mut left_col = col().key("home-grid-left").grow(1.0).min_w(0.0).gap(18.0);
        let mut right_col = col().key("home-grid-right").grow(1.0).min_w(0.0).gap(18.0);
        let mut left_weight: usize = 0;
        let mut right_weight: usize = 0;

        for (room_prefix, items) in sorted {
            let weight = items.len() + 1;
            let section_el = room_section(s, k, dark, &room_prefix, &items, CONTROL_SLOT_GRID);
            if left_weight <= right_weight {
                left_col = left_col.child(section_el);
                left_weight += weight;
            } else {
                right_col = right_col.child(section_el);
                right_weight += weight;
            }
        }

        if let Some((label, items)) = no_room {
            let section_el = room_section(s, k, dark, &label, &items, CONTROL_SLOT_GRID);
            if left_weight <= right_weight {
                left_col = left_col.child(section_el);
            } else {
                right_col = right_col.child(section_el);
            }
        }

        body = body.child(
            row()
                .key("home-room-grid")
                .w_full()
                .gap(18.0)
                .child(left_col)
                .child(right_col),
        );
    } else {
        for (room_prefix, items) in groups {
            body = body.child(room_section(
                s,
                k,
                dark,
                &room_prefix,
                &items,
                if narrow {
                    CONTROL_SLOT_NARROW
                } else {
                    CONTROL_SLOT_LIST
                },
            ));
        }
    }

    if let Some(key) = s.selected_room.as_deref()
        && key != crate::rooms::NO_ROOM_KEY
        && s.thing_search.text.trim().is_empty()
        && let Some(scenes) = super::routines_scenes::integration_scenes(s, k, dark, Some(key))
    {
        body = body.child(scenes);
    }

    let page_title = active_room.as_deref().unwrap_or("Home");

    col()
        .key("home-pane")
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .child(workspace_header(k, page_title, trailing))
        .children(error_banner(s, k))
        .child(body)
}

fn integration_notice(s: &State, k: &Kit, dark: bool) -> Option<El> {
    let statuses = crate::integrations::collect(&s.values);
    let owners = s
        .things
        .iter()
        .filter(|t| s.is_home_row(t))
        .filter_map(|t| t.owner.as_deref());
    let message = crate::integrations::home_notice(&statuses, owners)?;
    Some(
        row()
            .key("home-integration-notice")
            .role("button")
            .label(format!("{message} Open integrations"))
            .focusable(true)
            .w_full()
            .min_h(k.target_size(36.0))
            .px(14.0)
            .py(8.0)
            .center_y()
            .gap(8.0)
            .radius(14.0)
            .fill(surface::warn_tint(dark))
            .hover(k.c.hover)
            .press(k.c.pressed)
            .on_press(|s: &mut State, tx: &mut Tx| {
                dispatch(s, Msg::Manage(crate::manage::ManageMsg::ShowList), tx);
            })
            .child(icon(&icons::WARNING, 12.0).color(signal_warn(k, dark)).a11y_hidden())
            .child(
                text(message)
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .min_w(0.0)
                    .grow(1.0)
                    .truncate()
                    .a11y_hidden(),
            )
            .child(icon(&icons::CHEVRON_RIGHT, 10.0).color(k.c.icon_faint).a11y_hidden()),
    )
}

fn maintenance_strip(s: &State, k: &Kit, dark: bool) -> Option<El> {
    let summary = crate::devices::maintenance(s);
    if summary.names.is_empty() && !s.maintenance_only {
        return None;
    }
    let mut counts = Vec::new();
    if summary.low > 0 {
        counts.push(if summary.low == 1 { "1 low battery".to_owned() } else { format!("{} low batteries", summary.low) });
    }
    if summary.unavailable > 0 {
        counts.push(format!("{} unavailable", summary.unavailable));
    }
    let message = if counts.is_empty() { "All devices are ready".to_owned() } else {
        format!("{}: {}", counts.join(", "), summary.names.join(", "))
    };
    let action = if s.maintenance_only { "Show all" } else { "Review" };
    let warn = signal_warn(k, dark);
    Some(row().key("home-maintenance").role("button").label(format!("{message}. {action}"))
        .focusable(true).w_full().min_h(k.target_size(36.0)).px(14.0).py(8.0).gap(8.0).center_y()
        .radius(14.0).fill(surface::warn_tint(dark)).hover(k.c.hover).press(k.c.pressed)
        .on_press(|s: &mut State, tx: &mut Tx| dispatch(s, Msg::ToggleMaintenance, tx))
        .child(icon(&icons::WARNING, 13.0).color(warn).a11y_hidden())
        .child(text(message).font(k.ty.text_xsmall).color(warn).min_w(0.0).grow(1.0).truncate().a11y_hidden())
        .child(text(action).font(k.ty.text_xsmall_medium).color(k.c.text_base).nowrap().a11y_hidden()))
}

fn inline_request_banner(
    k: &Kit,
    dark: bool,
    item: &PendingApproval,
    total_pending: usize,
    narrow: bool,
    answers: bool,
    now_ms: u64,
) -> El {
    let id = item.ask.approval_id.clone();
    let id_deny = id.clone();
    let id_allow = id.clone();
    let is_tainted = item.provenance.is_tainted_llm();
    let dot_color = if is_tainted {
        signal_danger(k)
    } else {
        signal_warn(k, dark)
    };
    let missing_payload = item.payload.is_none();

    let review_label = if total_pending > 1 {
        format!("{total_pending} pending")
    } else {
        "Details".to_owned()
    };

    // A phone-width window stacks the sentence above the actions, so neither is cut short.
    let banner = if narrow {
        col().gap(12.0)
    } else {
        row().center_y().justify_between().gap(18.0)
    };
    surface::style_approval_card(
        banner
            .key(format!("home-req-banner-{id}"))
            .w_full()
            .px(18.0)
            .py(16.0),
        dark,
        surface::R_PAGE,
    )
    .child(
            col()
                .grow(if narrow { 0.0 } else { 1.0 })
                .w_full()
                .min_w(0.0)
                .gap(3.0)
                .child(
                    row()
                        .center_y()
                        .gap(8.0)
                        .child(
                            icon(&icons::SHIELD, 14.0)
                                .color(dot_color)
                                .a11y_hidden(),
                        )
                        .child({
                            let t = text(&item.headline)
                                .font(ty_device_title())
                                .color(k.c.text_base);
                            if narrow { t.grow(1.0).min_w(0.0).wrap() } else { t.truncate().shrink() }
                        }),
                )
                .child({
                    // What Allow changes, when the headline doesn't say it; else why it asks;
                    // then how long it still waits.
                    let what = item.change_line().unwrap_or(item.reason_line());
                    let line = match item.expires_ms.map(|at| crate::approval_words::expires_in(at, now_ms)) {
                        Some(expires) if what.is_empty() => crate::approval_words::capitalised(&expires),
                        Some(expires) => {
                            let clean = what
                                .replace("Check it before you allow it.", "")
                                .replace("Check it before you allow it", "");
                            let clean = clean.trim().trim_end_matches('.');
                            if clean.is_empty() {
                                crate::approval_words::capitalised(&expires)
                            } else {
                                format!("{clean}, {expires}")
                            }
                        }
                        None => what.to_owned(),
                    };
                    let t = text(line)
                        .pl(22.0)
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted);
                    if narrow { t.w_full().wrap() } else { t.truncate().shrink() }
                }),
        )
        .child(
            row()
                .center_y()
                .justify_end()
                .gap(8.0)
                .child(
                    Button::new(review_label)
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Regular)
                        .on_press(|s: &mut State, tx: &mut Tx| {
                            dispatch(s, Msg::SelectSection(Section::Requests), tx);
                        })
                        .build(k)
                        .min_h(k.min_target())
                        .key("home-req-review-all"),
                )
                // Family, a guest or an assistant never answers: they see that it waits.
                .children((!answers).then(|| {
                    text("Waiting for approval")
                        .key(format!("home-req-waiting-{id}"))
                        .font(k.ty.text_xsmall_medium)
                        .color(k.c.text_muted)
                }))
                .children(answers.then(|| pill_action_button(
                    k,
                    dark,
                    format!("home-req-deny-{id}"),
                    "Deny",
                    None,
                    false,
                    item.submitting,
                    move |s: &mut State, tx| {
                        dispatch(
                            s,
                            Msg::DecideApproval {
                                approval_id: id_deny.clone(),
                                approved: false,
                            },
                            tx,
                        );
                    },
                )))
                .children(answers.then(|| pill_action_button(
                    k,
                    dark,
                    format!("home-req-allow-{id}"),
                    "Allow",
                    None,
                    true,
                    item.submitting || missing_payload,
                    move |s: &mut State, tx| {
                        dispatch(
                            s,
                            Msg::DecideApproval {
                                approval_id: id_allow.clone(),
                                approved: true,
                            },
                            tx,
                        );
                    },
                ))),
        )
}

fn room_section(
    s: &State,
    k: &Kit,
    dark: bool,
    prefix: &str,
    items: &[&ThingRecord],
    control_slot_w: f32,
) -> El {
    // `grouped_things` keys groups by human room name, so rooms merged across adapters
    // render one heading.
    let room_name = prefix.to_owned();
    let fold_idle_occupancy = k.narrow
        && s.thing_search.text.trim().is_empty()
        && !s.maintenance_only
        && !s.lights_only
        && !s.climate_only;
    let mut room_occupied = false;
    let mut hidden_occupancy = 0usize;
    let mut visible_items: Vec<&ThingRecord> = Vec::with_capacity(items.len());
    for thing in items {
        let view = crate::devices::view_for(s, thing);
        if is_occupancy_sensor(s, thing, &view) {
            let (active, _) = device_is_active(s, thing, view.kind);
            if active {
                room_occupied = true;
            }
            if fold_idle_occupancy
                && !active
                && view.alert.is_none()
                && view.operable()
                && !s.devices.expanded.contains(thing.primary_path.as_str())
            {
                hidden_occupancy += 1;
                continue;
            }
        }
        visible_items.push(*thing);
    }
    if visible_items.is_empty() && hidden_occupancy > 0 {
        visible_items.extend_from_slice(items);
    }
    let content = if k.narrow {
        let mut grid = col()
            .key(format!("room-card-{prefix}"))
            .w_full()
            .gap(12.0);
        let mut pending_tiles: Vec<&ThingRecord> = Vec::new();
        let flush_tiles = |grid: El, tiles: &mut Vec<&ThingRecord>| -> El {
            let mut g = grid;
            for pair in tiles.chunks(2) {
                let mut r = row().w_full().gap(12.0);
                for thing in pair {
                    let display = display_name_in_room(s, thing, &room_name, &visible_items);
                    r = r.child(device_tile(s, k, dark, thing, &display));
                }
                if pair.len() == 1 {
                    r = r.child(el().grow(1.0).min_w(0.0));
                }
                g = g.child(r);
            }
            tiles.clear();
            g
        };
        for thing in &visible_items {
            let view = crate::devices::view_for(s, thing);
            let path = thing.primary_path.as_str();
            let full_width = matches!(view.kind, DeviceKind::GarageDoor | DeviceKind::Lock | DeviceKind::Alarm)
                || s.devices.expanded.contains(path)
                || s.lock_confirm.as_ref().is_some_and(|c| c.path.as_str() == path)
                || s.cover_confirm.as_ref().is_some_and(|c| c.path.as_str() == path);
            if full_width {
                grid = flush_tiles(grid, &mut pending_tiles);
                let (active, climate_mode) = device_is_active(s, thing, view.kind);
                let row_card = if matches!(view.kind, DeviceKind::GarageDoor | DeviceKind::Lock | DeviceKind::Alarm)
                    && active
                {
                    surface::style_device_surface(
                        col().w_full(),
                        view.kind,
                        true,
                        climate_mode.as_deref(),
                        0.9,
                        dark,
                        surface::R_PAGE,
                    )
                } else {
                    surface::style_card(col().w_full(), dark, 22.0)
                };
                let short = display_name_in_room(s, thing, &room_name, &visible_items);
                let row_label = if s.devices.expanded.contains(path) || view.kind == DeviceKind::GarageDoor {
                    None
                } else {
                    Some(short.as_str())
                };
                grid = grid.child(row_card.child(device_row(s, k, dark, thing, control_slot_w, row_label)));
            } else {
                pending_tiles.push(*thing);
            }
        }
        grid = flush_tiles(grid, &mut pending_tiles);
        grid
    } else {
        let mut card = surface::style_card(
            col().key(format!("room-card-{prefix}")).w_full(),
            dark,
            surface::R_PAGE,
        );

        for (idx, thing) in items.iter().enumerate() {
            card = card.child(device_row(s, k, dark, thing, control_slot_w, None));
            if idx + 1 < items.len() {
                card = card.child(
                    el().key(format!("room-sep-{}", thing.thing_id.id))
                        .w_full()
                        .px(16.0)
                        .child(el().w_full().h(1.0).fill(surface::hairline(dark)))
                        .a11y_hidden(),
                );
            }
        }
        card
    };

    let hide_heading = k.narrow
        && s.selected_room.is_some()
        && s.rooms()
            .iter()
            .any(|r| s.selected_room.as_deref() == Some(r.key.as_str()) && r.label == room_name);
    col()
        .key(format!("room-group-{prefix}"))
        .w_full()
        .gap(8.0)
        .children((!hide_heading).then(|| {
            row()
                .w_full()
                .center_y()
                .gap(8.0)
                .child(
                    text(room_name)
                        .font(ty_section_title())
                        .color(k.c.text_muted),
                )
                .children(room_occupied.then(|| {
                    row()
                        .h(20.0)
                        .px(8.0)
                        .center_y()
                        .gap(5.0)
                        .radius(10.0)
                        .fill(surface::warn_tint(dark))
                        .child(
                            el().size(5.0, 5.0)
                                .radius(2.5)
                                .fill(signal_warn(k, dark))
                                .a11y_hidden(),
                        )
                        .child(
                            text("Occupied")
                                .font(k.ty.text_xsmall)
                                .color(signal_warn(k, dark))
                                .nowrap(),
                        )
                }))
        }))
        .child(content)
}

/// Whether a device is currently in an active/lit state for warm semantic tinting.
fn device_is_active(s: &State, thing: &ThingRecord, kind: DeviceKind) -> (bool, Option<String>) {
    let path = thing.primary_path.as_str();
    match kind {
        DeviceKind::Thermostat => {
            let mode = s
                .latest_value(path, "thermostat@1")
                .and_then(|v| v.get("mode").or_else(|| v.get("hvac_mode")))
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            let active = mode.as_deref().is_some_and(|m| m != "off" && m != "idle");
            (active, mode)
        }
        DeviceKind::Lock => {
            let unlocked = s
                .latest_value(path, "lock@1")
                .and_then(|v| v.get("locked"))
                .and_then(Value::as_bool)
                == Some(false);
            (unlocked, None)
        }
        DeviceKind::GarageDoor | DeviceKind::Cover | DeviceKind::Blind => {
            let open = s
                .latest_value(path, "cover@1")
                .and_then(|v| v.get("state"))
                .and_then(Value::as_str)
                .is_some_and(|st| st.eq_ignore_ascii_case("open") || st.eq_ignore_ascii_case("opening"));
            (open, None)
        }
        DeviceKind::Fan => {
            let on = s
                .latest_value(path, "switch@1")
                .and_then(|v| v.get("on"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || s.latest_value(path, "fan@1")
                    .and_then(|v| v.get("on").or_else(|| v.get("active")))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            (on, None)
        }
        _ => {
            let on = s
                .latest_value(path, "switch@1")
                .or_else(|| s.latest_value(path, "outlet@1"))
                .and_then(|v| v.get("on"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            (on, None)
        }
    }
}

/// Strips a redundant leading room name when a device is displayed inside that room heading
/// (for example, "Bedroom Lights" inside "Bedroom" becomes "Lights"), keeping full names whenever
/// stripping would leave an empty string or duplicate another visible device in the room.
fn display_name_in_room(
    s: &State,
    thing: &ThingRecord,
    room_name: &str,
    siblings: &[&ThingRecord],
) -> String {
    let full = s.device_name(&thing.primary_path);
    let room = room_name.trim();
    if room.is_empty() || room.eq_ignore_ascii_case(crate::rooms::NO_ROOM) {
        return full;
    }
    let strip_one = |candidate: &str| -> Option<String> {
        let trimmed = candidate.trim();
        let lower = trimmed.to_ascii_lowercase();
        let room_lower = room.to_ascii_lowercase();
        let rest = lower.strip_prefix(&room_lower)?;
        let prefix_len = trimmed.len() - rest.len();
        let tail = trimmed.get(prefix_len..)?;
        let after = tail
            .strip_prefix(" - ")
            .or_else(|| tail.strip_prefix(": "))
            .or_else(|| tail.strip_prefix("- "))
            .or_else(|| tail.strip_prefix("'s "))
            .or_else(|| tail.strip_prefix("\u{2019}s "))
            .or_else(|| tail.strip_prefix(' '))?
            .trim();
        (!after.is_empty()).then(|| after.to_owned())
    };
    let Some(short) = strip_one(&full) else {
        return full;
    };
    let short_lower = short.to_ascii_lowercase();
    let collides = siblings.iter().any(|other| {
        if other.primary_path == thing.primary_path {
            return false;
        }
        let other_full = s.device_name(&other.primary_path);
        let other_short = strip_one(&other_full).unwrap_or(other_full);
        other_short.to_ascii_lowercase() == short_lower
    });
    if collides { full } else { short }
}

/// Flat S (28 pt) filter/summary capsule inside a 44 pt touch target.
#[allow(clippy::too_many_arguments)]
fn summary_chip(
    k: &Kit,
    dark: bool,
    key: &str,
    a11y_label: String,
    text_label: String,
    glyph: &'static rune::Icon,
    icon_color: Color,
    active: bool,
    on_press: Option<impl Fn(&mut State, &mut Tx) + 'static>,
) -> El {
    let pill_fill = if active { k.c.bg_inverse } else { surface::control(dark) };
    let fg_text = if active { k.c.text_inverse } else { k.c.text_muted };
    let fg_icon = if active { k.c.text_inverse } else { icon_color };
    let visual = row()
        .h(surface::H_SM)
        .px(10.0)
        .center_y()
        .gap(4.0)
        .radius(surface::H_SM / 2.0)
        .continuous_corners()
        .fill(pill_fill)
        .child(icon(glyph, 13.0).color(fg_icon).a11y_hidden())
        .child(
            text(text_label)
                .font(k.ty.text_xsmall_medium.features("'tnum' 1"))
                .color(fg_text)
                .nowrap()
                .a11y_hidden(),
        );
    let mut wrap = el()
        .key(key)
        .h(k.min_target().max(surface::H_LG))
        .center()
        .child(visual);
    if let Some(handler) = on_press {
        wrap = wrap
            .role("button")
            .label(a11y_label)
            .checked(active)
            .focusable(true)
            .press_scale(0.96)
            .press_brightness(if dark { 1.06 } else { 0.96 })
            .on_press(handler);
    }
    wrap
}

/// Compact horizontal summary pills for the top of narrow Home (lights on, temp, issues).
fn home_summary_strip(s: &State, k: &Kit, dark: bool) -> El {
    let mut strip = row().grow(1.0).min_w(0.0).center_y().gap(5.0).flex_wrap();
    let mut lights_on = 0usize;
    let mut thermo_temp: Option<f64> = None;
    let mut sensor_temp_sum = 0.0f64;
    let mut sensor_temp_count = 0usize;
    let mut climate_count = 0usize;
    for t in &s.things {
        if !s.is_home_row(t) {
            continue;
        }
        let v = crate::devices::view_for(s, t);
        let (on, _) = device_is_active(s, t, v.kind);
        if v.kind == DeviceKind::Light && on {
            lights_on += 1;
        }
        let p = t.primary_path.as_str();
        if v.kind == DeviceKind::Thermostat {
            climate_count += 1;
            if thermo_temp.is_none() {
                thermo_temp = s
                    .latest_value(p, "thermostat@1")
                    .and_then(|val| {
                        val.get("current_celsius")
                            .or_else(|| val.get("current_temp"))
                            .or_else(|| val.get("current_temperature_c"))
                    })
                    .and_then(Value::as_f64)
                    .or_else(|| {
                        s.latest_value(p, "temperature@1")
                            .and_then(|val| val.get("celsius").or_else(|| val.get("value")))
                            .and_then(Value::as_f64)
                    });
            }
        } else if v.kind == DeviceKind::Sensor {
            let temp = s
                .latest_value(p, "temperature@1")
                .and_then(|val| val.get("celsius").or_else(|| val.get("value")))
                .and_then(Value::as_f64)
                .or_else(|| {
                    s.latest_value(p, "weather@1")
                        .and_then(|val| val.get("temperature_c"))
                        .and_then(Value::as_f64)
                });
            if let Some(c) = temp {
                climate_count += 1;
                sensor_temp_sum += c;
                sensor_temp_count += 1;
            }
        }
    }
    let display_temp = thermo_temp.or_else(|| (sensor_temp_count > 0).then(|| sensor_temp_sum / sensor_temp_count as f64));
    if lights_on > 0 || s.lights_only {
        let (_, _, fg) = surface::device_palette(DeviceKind::Light, true, None, dark);
        let label = if s.lights_only { "Lights on".to_owned() } else { format!("{lights_on} on") };
        strip = strip.child(summary_chip(
            k,
            dark,
            "home-summary-lights",
            if s.lights_only { "Show all devices".to_owned() } else { format!("Filter to {lights_on} lights on") },
            label,
            &surface::ICON_BULB,
            fg,
            s.lights_only,
            Some(|s: &mut State, tx: &mut Tx| {
                tx.haptic(rune::Haptic::Selection);
                dispatch(s, Msg::ToggleLightsOnly, tx);
            }),
        ));
    }
    if display_temp.is_some() || s.climate_only {
        let label = match display_temp {
            Some(c) => match s.devices.unit {
                crate::devices::format::TempUnit::Fahrenheit => format!("{}°", (c * 9.0 / 5.0 + 32.0).round() as i64),
                crate::devices::format::TempUnit::Celsius => format!("{}°", c.round() as i64),
            },
            None => "Climate".to_owned(),
        };
        let a11y = if s.climate_only {
            "Show all devices".to_owned()
        } else {
            format!("Indoor temperature {label}. Show {climate_count} climate devices")
        };
        let (_, _, cool_fg) = surface::device_palette(DeviceKind::Thermostat, true, Some("cool"), dark);
        strip = strip.child(summary_chip(
            k,
            dark,
            "home-summary-climate",
            a11y,
            label,
            &surface::ICON_THERMOSTAT,
            cool_fg,
            s.climate_only,
            Some(|s: &mut State, tx: &mut Tx| {
                tx.haptic(rune::Haptic::Selection);
                dispatch(s, Msg::ToggleClimateOnly, tx);
            }),
        ));
    }
    let summary = crate::devices::maintenance(s);
    let issue_count = summary.low + summary.unavailable;
    if issue_count > 0 || s.maintenance_only {
        let warn = signal_warn(k, dark);
        let label = if s.maintenance_only {
            "Show all".to_owned()
        } else if issue_count == 1 {
            "1 issue".to_owned()
        } else {
            format!("{issue_count} issues")
        };
        strip = strip.child(summary_chip(
            k,
            dark,
            "home-maintenance",
            label.clone(),
            label,
            &icons::WARNING,
            warn,
            s.maintenance_only,
            Some(|s: &mut State, tx: &mut Tx| {
                tx.haptic(rune::Haptic::Selection);
                dispatch(s, Msg::ToggleMaintenance, tx);
            }),
        ));
    }
    let statuses = crate::integrations::collect(&s.values);
    let owners = s
        .things
        .iter()
        .filter(|t| s.is_home_row(t))
        .filter_map(|t| t.owner.as_deref());
    if let Some(message) = crate::integrations::home_notice(&statuses, owners) {
        let short = message.split(':').next().unwrap_or(&message).trim().to_owned();
        let warn = signal_warn(k, dark);
        strip = strip.child(summary_chip(
            k,
            dark,
            "home-integration-notice",
            format!("{message} Open integrations"),
            short,
            &icons::WARNING,
            warn,
            false,
            Some(|s: &mut State, tx: &mut Tx| {
                dispatch(s, Msg::Manage(crate::manage::ManageMsg::ShowList), tx);
            }),
        ));
    }
    strip
}

/// Extracts a single dominant tabular metric (e.g. `72°`, `66%`, `100%`) and a crisp 1-2 word
/// state label for a phone tile, eliminating truncated sentences.
fn compact_tile_value(
    s: &State,
    thing: &ThingRecord,
    kind: DeviceKind,
    active: bool,
    climate_mode: Option<&str>,
    raw: &str,
) -> (Option<String>, String) {
    let path = thing.primary_path.as_str();
    if raw == NO_DATA {
        return (None, "Offline".to_owned());
    }
    match kind {
        DeviceKind::Light => {
            if !active {
                return (None, "Off".to_owned());
            }
            if let Some(pct) = s
                .latest_value(path, "brightness@1")
                .and_then(|v| v.get("level").or_else(|| v.get("value")).or_else(|| v.get("brightness")))
                .and_then(Value::as_f64)
            {
                let p = (crate::state::normalize_brightness_unit(pct) * 100.0).round() as i64;
                if p > 0 {
                    return (Some(format!("{p}%")), "On".to_owned());
                }
            }
            (None, "On".to_owned())
        }
        DeviceKind::Fan => {
            if !active {
                return (None, "Off".to_owned());
            }
            // Pull percentage token if present (e.g. "On, 66% speed" -> "66%")
            if let Some(tok) = raw.split(|c: char| c.is_whitespace() || c == ',').find(|w| w.ends_with('%')) {
                return (Some(tok.to_owned()), "On".to_owned());
            }
            (None, "On".to_owned())
        }
        DeviceKind::Thermostat => {
            let temp = raw
                .split(|c: char| c.is_whitespace() || c == ',')
                .find(|w| w.contains('°'))
                .map(|w| w.trim_end_matches(['F', 'C']).to_owned());
            let mode = match climate_mode {
                Some("cool") => "Cool",
                Some("heat") => "Heat",
                Some("auto") | Some("heat_cool") => "Auto",
                Some("off") => "Off",
                _ => if active { "Active" } else { "Idle" },
            };
            (temp, mode.to_owned())
        }
        DeviceKind::Sensor => {
            if let Some(num) = raw.split(|c: char| c.is_whitespace() || c == ',').find(|w| w.chars().next().is_some_and(|c| c.is_ascii_digit())) {
                let lower = raw.to_ascii_lowercase();
                let label = if lower.contains("good") {
                    "Good"
                } else if lower.contains("fair") {
                    "Fair"
                } else if lower.contains("poor") {
                    "Poor"
                } else if lower.contains("ppm") {
                    "ppm"
                } else {
                    raw.split(',').next().unwrap_or(raw).trim()
                };
                return (Some(num.to_owned()), label.to_owned());
            }
            (None, raw.split(',').next().unwrap_or(raw).trim().to_owned())
        }
        _ => (None, raw.split(',').next().unwrap_or(raw).trim().to_owned()),
    }
}

/// True when a sensor is a passive occupancy or motion detector (folded while idle on phones).
fn is_occupancy_sensor(s: &State, thing: &ThingRecord, view: &crate::devices::model::DeviceView) -> bool {
    if view.kind != DeviceKind::Sensor {
        return false;
    }
    let path = thing.primary_path.as_str();
    if s.latest_value(path, "occupancy@1").is_some() || s.latest_value(path, "motion@1").is_some() {
        return true;
    }
    let lower = s.device_name(path).to_ascii_lowercase();
    lower.contains("occupancy") || lower.contains("motion")
}

/// Normalized output intensity (`0.0..=1.0`) for active lights and fans, driving glow and spin speed.
fn device_level(s: &State, thing: &ThingRecord, kind: DeviceKind, active: bool, raw: &str) -> Option<f32> {
    if !active {
        return None;
    }
    let path = thing.primary_path.as_str();
    match kind {
        DeviceKind::Light => {
            let stored = s
                .latest_value(path, "brightness@1")
                .and_then(|v| v.get("level").or_else(|| v.get("value")).or_else(|| v.get("brightness")))
                .and_then(Value::as_f64)
                .map(|v| crate::state::normalize_brightness_unit(v) as f32);
            s.effective_dimmer_level(path).or(stored).map(|v| v.clamp(0.0, 1.0))
        }
        DeviceKind::Fan => {
            let from_val = s
                .latest_value(path, "fan@1")
                .and_then(|v| v.get("speed").or_else(|| v.get("percentage")).or_else(|| v.get("level")))
                .and_then(Value::as_f64)
                .map(|v| if v <= 1.0 { v as f32 } else { (v / 100.0) as f32 });
            from_val
                .or_else(|| {
                    raw.split(|c: char| c.is_whitespace() || c == ',')
                        .find_map(|w| w.strip_suffix('%').and_then(|n| n.parse::<f32>().ok()))
                        .map(|p| p / 100.0)
                })
                .map(|v| v.clamp(0.0, 1.0))
        }
        _ => None,
    }
}

/// Renders a skeuomorphic circular badge for a device: active fans spin proportionally to speed,
/// and garage doors use the crisp house-with-garage icon (closed or open variant).
#[allow(clippy::too_many_arguments)]
fn device_badge(
    s: &State,
    path: &str,
    shown: &str,
    kind: DeviceKind,
    active: bool,
    level: Option<f32>,
    climate_mode: Option<&str>,
    icon_fg: Color,
    size: f32,
    dark: bool,
) -> El {
    let intensity = level.unwrap_or(if active { 0.9 } else { 0.0 });
    let base = surface::style_badge(
        el().size(size, size).radius(size / 2.0).center(),
        active,
        kind,
        intensity,
        climate_mode,
        dark,
    );
    let glyph = if kind == DeviceKind::GarageDoor {
        let (state, position) = cover_state_and_position(s, path);
        let is_open = state
            .is_some_and(|st| st.eq_ignore_ascii_case("open") || st.eq_ignore_ascii_case("opening"))
            || position.is_some_and(|p| p > 0.2);
        if is_open { &surface::ICON_DOOR_OPEN } else { &surface::ICON_DOOR }
    } else {
        surface::device_icon(kind, shown)
    };
    let glyph_size = if kind == DeviceKind::Fan { size * 0.60 } else { size * 0.50 };
    let mut glyph_el = icon(glyph, glyph_size).color(icon_fg).a11y_hidden();
    if kind == DeviceKind::Fan && active {
        let speed = level.unwrap_or(0.66).clamp(0.15, 1.0);
        let period = (2.1 - speed * 1.45).clamp(0.55, 2.0) as f64;
        glyph_el = glyph_el
            .key(format!("fan-spin-{path}"))
            .origin(0.5, 0.5)
            .looping(rune::LoopSpec::rotation(period));
    }
    base.child(glyph_el)
}

/// Scroll-safe machined inline slider inside dimmable light and fan tiles.
///
/// Vertical scrolls starting on the track always pass through cleanly. A quick tap toggles the
/// device on/off; holding for 200 ms engages the slider (with haptic feedback and in-place
/// expansion from 10 pt to 16 pt plus a machined fader cap) for relative left/right scrubbing.
#[allow(clippy::too_many_arguments)]
fn tile_inline_slider(
    path: &str,
    name: &str,
    kind: DeviceKind,
    active: bool,
    engaged: bool,
    level: f32,
    accent: Color,
    dark: bool,
) -> El {
    let clamped = if active { level.clamp(0.0, 1.0) } else { 0.0 };
    let filled = if active { clamped.max(0.08) } else { 0.0 };
    let bar_h: f32 = if engaged { 16.0 } else { 9.0 };
    let bar_r = bar_h / 2.0;
    let fill_color = if kind == DeviceKind::Light && dark {
        surface::srgba(244, 194, 92, 1.0)
    } else {
        accent
    };
    let path_drag = path.to_owned();
    let path_tap = path.to_owned();
    let is_fan = kind == DeviceKind::Fan;

    // Concave 5-stop machined groove (dark top overhang, bright bottom bounce, outer card lip)
    let mut groove = surface::style_slider_track(
        row().w_full().h(bar_h).center_y().padding(1.0).a11y_hidden(),
        bar_r,
        dark,
    );
    if filled > 0.0 {
        let inner_h = (bar_h - 2.0).max(4.0);
        let mut bar = surface::style_slider_fill(
            row()
                .h(inner_h)
                .grow(filled)
                .min_w(if engaged { 18.0 } else { 8.0 })
                .center_y()
                .justify_end()
                .pr(if engaged { 1.0 } else { 0.0 }),
            fill_color,
            inner_h / 2.0,
            dark,
        );
        if engaged {
            let cap_w: f32 = 12.0;
            let cap_h: f32 = inner_h + 2.0;
            let ridge = surface::srgba(0, 0, 0, if dark { 0.38 } else { 0.18 });
            let cap = surface::style_slider_thumb(
                row()
                    .w(cap_w)
                    .h(cap_h)
                    .center()
                    .gap(1.5)
                    .child(el().w(1.0).h(6.0).radius(0.5).fill(ridge))
                    .child(el().w(1.0).h(6.0).radius(0.5).fill(ridge)),
                cap_h / 2.0,
                true,
                dark,
            );
            bar = bar.child(cap);
        } else {
            // Subtle flush machined tip bead at resting height so it reads as a tactile fader
            bar = bar.child(
                el().w(3.0)
                    .h(inner_h - 2.0)
                    .mr(2.0)
                    .radius(1.5)
                    .fill(if dark { surface::srgba(255, 255, 255, 0.42) } else { surface::srgba(255, 255, 255, 0.85) }),
            );
        }
        groove = groove.child(bar);
        if filled < 0.999 {
            groove = groove.child(el().h(inner_h).grow(1.0 - filled).min_w(0.0));
        }
    }

    el().key(format!("tile-slider-{path}"))
        .role("slider")
        .label(if is_fan { format!("{name} speed") } else { format!("{name} brightness") })
        .description(if active { format!("{}%", (clamped * 100.0).round() as u32) } else { "Off".to_owned() })
        .focusable(true)
        .w_full()
        .h(30.0)
        .center_y()
        .press_brightness(1.06)
        .on_press(move |s: &mut State, tx: &mut Tx| {
            if s.showing_stale_state() {
                return;
            }
            tx.haptic(rune::Haptic::Impact(rune::ImpactStrength::Light));
            dispatch(s, Msg::ToggleSwitch { path: path_tap.clone(), on: !active }, tx);
        })
        .long_press_delay(std::time::Duration::from_millis(200))
        .on_long_press_drag(move |s: &mut State, d: &mut rune::Drag, tx: &mut Tx| {
            if s.showing_stale_state() {
                s.devices.active_slider = None;
                return;
            }
            let w = d.w.max(1.0);
            match d.phase {
                rune::Phase::Down => {
                    // Fires at 200 ms hold with dx == 0; lock start value and engage with haptic.
                    d.data = clamped;
                    d.data_xy[0] = (clamped * 10.0).round();
                    s.devices.active_slider = Some(path_drag.clone());
                    tx.haptic(rune::Haptic::Impact(rune::ImpactStrength::Light));
                }
                rune::Phase::Move => {
                    let next = (d.data + d.dx / w).clamp(0.0, 1.0);
                    let snapped = if next < 0.04 { 0.0 } else { next };
                    let decile = (snapped * 10.0).round();
                    if (decile - d.data_xy[0]).abs() >= 1.0 {
                        d.data_xy[0] = decile;
                        tx.haptic(rune::Haptic::Selection);
                    }
                    tx.instant();
                    if !is_fan {
                        dispatch(
                            s,
                            Msg::SetDimmer { path: path_drag.clone(), level: snapped, commit: false },
                            tx,
                        );
                    }
                }
                rune::Phase::Up => {
                    s.devices.active_slider = None;
                    if d.cancelled() {
                        if !is_fan {
                            dispatch(
                                s,
                                Msg::SetDimmer { path: path_drag.clone(), level: d.data, commit: false },
                                tx,
                            );
                        }
                        return;
                    }
                    let next = (d.data + d.dx / w).clamp(0.0, 1.0);
                    let snapped = if next < 0.04 { 0.0 } else { next };
                    tx.haptic(rune::Haptic::Selection);
                    if is_fan {
                        let pct = (snapped * 100.0).round() as u8;
                        if pct == 0 {
                            dispatch(s, Msg::ToggleSwitch { path: path_drag.clone(), on: false }, tx);
                        } else {
                            dispatch(
                                s,
                                Msg::Device(crate::devices::ui::DeviceMsg::Run {
                                    path: path_drag.clone(),
                                    action: crate::devices::command::DeviceAction::SetFanSpeed(f64::from(pct)),
                                }),
                                tx,
                            );
                        }
                    } else {
                        dispatch(
                            s,
                            Msg::SetDimmer { path: path_drag.clone(), level: snapped, commit: true },
                            tx,
                        );
                    }
                }
            }
        })
        .child(groove)
}

/// Fixed-height popped-out 3D tile with inset icon well for narrow/phone screens.
fn device_tile(s: &State, k: &Kit, dark: bool, thing: &ThingRecord, shown: &str) -> El {
    let path = &thing.primary_path;
    let full_name = s.device_name(path);
    let view = crate::devices::view_for(s, thing);
    let (active, climate_mode) = device_is_active(s, thing, view.kind);
    let (_, _, icon_fg) =
        surface::device_palette(view.kind, active, climate_mode.as_deref(), dark);
    let raw_status = view
        .readout
        .clone()
        .or_else(|| view.subtitle.clone())
        .unwrap_or_else(|| NO_DATA.to_owned());
    let level = device_level(s, thing, view.kind, active, &raw_status);
    let intensity = level.unwrap_or(if active { 0.85 } else { 0.0 });
    let (metric, short_label) = compact_tile_value(
        s,
        thing,
        view.kind,
        active,
        climate_mode.as_deref(),
        &raw_status,
    );
    let has_slider = view.operable()
        && !s.showing_stale_state()
        && ((view.kind == DeviceKind::Light && accepts_schema(thing, "brightness"))
            || (view.kind == DeviceKind::Fan && accepts_schema(thing, "fan")));
    let quick_toggle = view.operable()
        && matches!(
            view.kind,
            DeviceKind::Light | DeviceKind::Switch | DeviceKind::Outlet | DeviceKind::Fan
        )
        && (accepts_schema(thing, "switch")
            || accepts_schema(thing, "outlet")
            || accepts_schema(thing, "fan"));
    let open = s.devices.expanded.contains(path.as_str());
    let tap_path = path.clone();
    let more_path = path.clone();
    let next_on = !active;

    let badge = device_badge(
        s,
        path,
        &full_name,
        view.kind,
        active,
        level,
        climate_mode.as_deref(),
        icon_fg,
        38.0,
        dark,
    );

    let mut more_btn = row()
        .key(format!("device-more-{path}"))
        .role("button")
        .label(format!("{full_name}, {raw_status}. Details"))
        .focusable(true)
        .min_w(44.0)
        .h(44.0)
        .mt(-5.0)
        .mr(-2.0)
        .center_y()
        .justify_end()
        .on_press(move |s: &mut State, tx: &mut Tx| {
            dispatch(
                s,
                Msg::Device(crate::devices::ui::DeviceMsg::ToggleExpanded(more_path.clone())),
                tx,
            );
        });
    if let Some(val) = metric {
        more_btn = more_btn.child(
            text(val)
                .font(ty_metric().features("'tnum' 1"))
                .color(if active { k.c.text_base } else { k.c.text_muted })
                .nowrap()
                .a11y_hidden(),
        );
    } else if open {
        more_btn = more_btn.child(icon(&icons::CHEVRON_DOWN, 12.0).color(k.c.text_muted).a11y_hidden());
    } else {
        more_btn = more_btn.child(
            text("...")
                .font(k.ty.text_xsmall_medium)
                .color(k.c.text_faint)
                .a11y_hidden(),
        );
    }

    let top = row()
        .key(format!("device-slot-{path}"))
        .w_full()
        .center_y()
        .justify_between()
        .child(badge)
        .child(more_btn);

    // For dimmable lights and fans, the lit vs grayed-out slider (and top-right %) already
    // communicates On/Off state; omit the redundant "On"/"Off" label to keep tiles minimal.
    let show_subtitle = !has_slider || !matches!(short_label.as_str(), "On" | "Off");
    let mut labels = col()
        .w_full()
        .gap(1.0)
        .child(
            text(shown)
                .font(ty_device_title())
                .color(if view.operable() { k.c.text_base } else { k.c.text_muted })
                .truncate()
                .shrink(),
        );
    if show_subtitle {
        labels = labels.child(
            text(&short_label)
                .key(format!("device-subtitle-{path}"))
                .font(k.ty.text_xsmall.features("'tnum' 1"))
                .color(if active { icon_fg } else { k.c.text_muted })
                .truncate()
                .shrink(),
        );
    }

    let upper = col()
        .key(format!("device-row-main-{path}"))
        .role("button")
        .label(format!("{full_name}, {raw_status}"))
        .focusable(true)
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .justify_between()
        .on_press(move |s: &mut State, tx: &mut Tx| {
            s.devices.active_slider = None;
            if s.showing_stale_state() {
                return;
            }
            if quick_toggle {
                tx.haptic(rune::Haptic::Impact(rune::ImpactStrength::Light));
                dispatch(
                    s,
                    Msg::ToggleSwitch {
                        path: tap_path.clone(),
                        on: next_on,
                    },
                    tx,
                );
            } else {
                dispatch(
                    s,
                    Msg::Device(crate::devices::ui::DeviceMsg::ToggleExpanded(tap_path.clone())),
                    tx,
                );
            }
        })
        .child(top)
        .child(labels);

    let slider_expanded = s.devices.active_slider.as_deref() == Some(path.as_str());
    let mut tile_inner = col()
        .w_full()
        .h(118.0)
        .px(14.0)
        .pt(13.0)
        .pb(if has_slider { 5.0 } else { 14.0 })
        .gap(2.0)
        .child(upper);
    if has_slider {
        tile_inner = tile_inner.child(tile_inline_slider(
            path,
            &full_name,
            view.kind,
            active,
            slider_expanded,
            level.unwrap_or(if active { 1.0 } else { 0.0 }),
            icon_fg,
            dark,
        ));
    }

    let tile_body = surface::tactile_press(
        surface::style_device_surface(
            tile_inner,
            view.kind,
            active,
            climate_mode.as_deref(),
            intensity,
            dark,
            surface::R_PAGE,
        ),
        0.972,
        dark,
    )
    .opacity(if view.operable() { 1.0 } else { 0.52 });

    col()
        .key(format!("device-row-{path}"))
        .grow(1.0)
        .min_w(0.0)
        .child(tile_body)
}
fn device_row(
    s: &State,
    k: &Kit,
    dark: bool,
    thing: &ThingRecord,
    control_slot_w: f32,
    display_override: Option<&str>,
) -> El {
    let path = &thing.primary_path;
    let shown = display_override
        .map(str::to_owned)
        .unwrap_or_else(|| s.device_name(path));
    // Its controls are reached one by one, away from the room heading, so they carry the room
    // too when another device has the same name.
    let name = s.distinct_device_name(path);
    let view = crate::devices::view_for(s, thing);
    let pending = s.devices.pending_label(path);
    let subtitle = pending.clone().or_else(|| match (view.kind, &view.presence) {
        // Doors and blinds keep their own live words (moving, obstructed, fault) and positions.
        (DeviceKind::GarageDoor | DeviceKind::Cover | DeviceKind::Blind, Presence::Live) => {
            human_state_subtitle(s, thing)
        }
        _ => view.subtitle.clone(),
    });
    let subtitle_tone = if pending.is_some() {
        Tone::Neutral
    } else {
        match (&view.presence, &view.alert) {
            (Presence::Live, Some(alert)) => alert.tone,
            _ => Tone::Neutral,
        }
    };
    let control = controls_devices::slot_control(s, k, dark, thing, &view, &name, control_slot_w)
        .unwrap_or_else(|| {
            if view.kind == DeviceKind::Cover {
                // A shade or awning that reports a position gets the position pill; it still
                // arms the two-step confirm on release, exactly like a door.
                let (_, raw) = cover_state_and_position(s, path);
                let pos = s
                    .effective_cover_position(path)
                    .or_else(|| s.cover_drag.get(path.as_str()).copied())
                    .unwrap_or(raw.unwrap_or(0.0) as f32);
                return cover_position_pill(k, dark, path, &name, pos, control_slot_w);
            }
            project_consumer_control(s, k, dark, thing, &name, control_slot_w)
        });
    // An armed lock change renders as a full-width strip beneath the row rather than inside the
    // control slot: the slot is narrower than the two actions, and clipping a safety
    // confirmation is never acceptable.
    let confirm = s
        .lock_confirm
        .as_ref()
        .filter(|confirm| confirm.path.as_str() == path.as_str())
        .map(|confirm| lock_confirm_strip(k, dark, path, &name, confirm.target_locked))
        .or_else(|| {
            s.cover_confirm
                .as_ref()
                .filter(|confirm| confirm.path.as_str() == path.as_str())
                .map(|confirm| {
                    cover_confirm_strip(k, dark, path, &name, confirm.target_position)
                })
        });
    let strips = controls_devices::strips(s, k, dark, thing, &view, &name);
    // While the hub is out of reach the row keeps its last known state, but its controls are
    // dimmed and take no input until the hub is back.
    let stale = s.showing_stale_state();
    let inert = |el: El| if stale { el.opacity(0.38).inert() } else { el };

    let mut title = row().center_y().gap(6.0).min_w(0.0).child(
        text(&shown)
            .font(ty_device_title())
            .color(if view.operable() { k.c.text_base } else { k.c.text_muted })
            .truncate()
            .shrink(),
    );
    // Every row has details: at least its room and name.
    {
        let open = s.devices.expanded.contains(path.as_str());
        let toggle_path = path.clone();
        let size = k.target_size(22.0);
        title = title.child(
            el().key(format!("device-more-{path}"))
                .role("button")
                .label(format!(
                    "{} {} for {name}",
                    if open { "Hide" } else { "Show" },
                    if view.kind == DeviceKind::Camera {
                        "snapshot and room".to_owned()
                    } else if crate::devices::history::supports_history(view.kind, thing) {
                        "history and room".to_owned()
                    } else if controls_devices::has_details(&view) {
                        format!("{} and room", controls_devices::disclosure_label(view.kind).to_lowercase())
                    } else {
                        "room and name".to_owned()
                    }
                ))
                .checked(open)
                .focusable(true)
                .size(size, size)
                .my(if k.narrow { -10.0 } else { 0.0 })
                .ml(if k.narrow { -10.0 } else { 0.0 })
                .radius(size / 2.0)
                .center()
                .hover(k.c.hover)
                .press(k.c.pressed)
                .on_press(move |s: &mut State, tx: &mut Tx| {
                    dispatch(
                        s,
                        Msg::Device(crate::devices::ui::DeviceMsg::ToggleExpanded(
                            toggle_path.clone(),
                        )),
                        tx,
                    );
                })
                .child(
                    icon(
                        if open {
                            &icons::CHEVRON_DOWN
                        } else {
                            &icons::CHEVRON_RIGHT
                        },
                        11.0,
                    )
                    .color(k.c.icon_faint)
                    .a11y_hidden(),
                ),
        );
    }

    let expanded = s.devices.expanded.contains(path.as_str());
    let garage_needs_stack = view.kind == DeviceKind::GarageDoor && {
        let live = CoverLive::read(s, path);
        let (st, pos) = cover_state_and_position(s, path);
        let pending = s.devices.pending.contains_key(path.as_str());
        let failed = !pending && s.devices.failures.contains_key(path.as_str());
        crate::devices::model::cover_offer(
            live.state.as_deref().or(st),
            pos,
            live.obstruction,
            live.fault.is_some(),
            failed,
        ) == CoverOffer::Both
    };
    let stacked = k.narrow
        && (garage_needs_stack
            || (expanded && !matches!(view.kind, DeviceKind::Lock | DeviceKind::Alarm)));
    let (main, info, slot) = if stacked {
        (col().gap(8.0), col().w_full(), row().w_full())
    } else {
        // Sliders and steppers set their own width. Cap the slot so compact readouts
        // and empty controls leave the remaining space to the name and subtitle.
        (
            row().center_y().gap(if view.operable() { 14.0 } else { 0.0 }),
            col().grow(1.0).min_w(0.0),
            row().max_w(control_slot_w).min_w(0.0).clip_rounded(0.0),
        )
    };
    let (row_active, row_climate) = device_is_active(s, thing, view.kind);
    let (_, _, row_icon_fg) =
        surface::device_palette(view.kind, row_active, row_climate.as_deref(), dark);
    let row_raw = subtitle.as_deref().unwrap_or("");
    let row_level = device_level(s, thing, view.kind, row_active, row_raw);
    let mut row_badge = device_badge(
        s,
        path,
        &shown,
        view.kind,
        row_active,
        row_level,
        row_climate.as_deref(),
        row_icon_fg,
        40.0,
        dark,
    );
    if k.narrow && view.kind == DeviceKind::GarageDoor && !stale && view.operable() {
        let arm_path = path.clone();
        let target_pos = if row_active { 0.0 } else { 1.0 };
        row_badge = surface::tactile_press(row_badge, 0.92, dark)
            .role("button")
            .label(if row_active { format!("Close {shown}") } else { format!("Open {shown}") })
            .focusable(true)
            .on_press(move |s: &mut State, tx: &mut Tx| {
                tx.haptic(rune::Haptic::Impact(rune::ImpactStrength::Medium));
                dispatch(
                    s,
                    Msg::ArmCoverConfirm {
                        path: arm_path.clone(),
                        position: target_pos,
                    },
                    tx,
                );
            });
    }
    let text_col = col().grow(1.0).min_w(0.0).gap(2.0).child(title).children(subtitle.map(|sub| {
        text(sub)
            .key(format!("device-subtitle-{path}"))
            .font(k.ty.text_xsmall.features("'tnum' 1"))
            .color(controls_devices::tone_color(k, dark, subtitle_tone))
            .truncate()
            .shrink()
    }));
    let info = info.child(row().w_full().center_y().gap(12.0).child(row_badge).child(text_col));
    let slot = if stacked {
        slot.key(format!("device-slot-{path}"))
            .center_y()
            .justify_start()
            .child(control)
    } else {
        slot.key(format!("device-slot-{path}"))
            .center_y()
            .justify_end()
            .child(control)
    };

    col()
        .key(format!("device-row-{path}"))
        .w_full()
        .child(
            main.key(format!("device-row-main-{path}"))
                .w_full()
                .min_h(58.0)
                .px(16.0)
                .py(11.0)
                .child(info)
                .child(inert(slot)),
        )
        .children(confirm.map(inert))
        .children(strips.into_iter().map(inert))
}

/// The safety facts that lead Home: smoke, carbon monoxide, a leak, a triggered alarm.
fn safety_banner(s: &State, k: &Kit, dark: bool) -> Option<El> {
    // What happened, and where: two texts side by side, never joined by a separator glyph.
    let mut lines: Vec<(String, String)> = Vec::new();
    for thing in s
        .things
        .iter()
        .filter(|t| crate::state::is_home_thing(t))
    {
        let view = crate::devices::view_for(s, thing);
        if view.presence != Presence::Live {
            continue;
        }
        if let Some(alert) = view.alert.filter(|a| a.tone == Tone::Danger) {
            let name = s.device_name(&thing.primary_path);
            let place = match s.room_id_of(&thing.primary_path) {
                Some(id) => format!("{name} in {}", s.room_name(&id)),
                None => name,
            };
            lines.push((alert.text, place));
        }
    }
    if lines.is_empty() {
        return None;
    }
    let danger = signal_danger(k);
    let _ = dark;
    Some(
        col()
            .key("home-safety-banner")
            .role("alert")
            .label(
                lines
                    .iter()
                    .map(|(what, place)| format!("{what}. {place}."))
                    .collect::<Vec<_>>()
                    .join(" "),
            )
            .w_full()
            .px(18.0)
            .py(12.0)
            .gap(4.0)
            .radius(14.0)
            .fill(k.c.danger.bg.alpha(0.14))
            .children(lines.into_iter().enumerate().map(|(i, (what, place))| {
                row()
                    .key(format!("home-safety-line-{i}"))
                    .w_full()
                    .center_y()
                    .gap(8.0)
                    .child(icon(&icons::WARNING, 14.0).color(danger).a11y_hidden())
                    .child(
                        text(what)
                            .font(ty_device_title())
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .a11y_hidden(),
                    )
                    .child(
                        text(place)
                            .font(k.ty.ui)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink()
                            .a11y_hidden(),
                    )
            })),
    )
}

/// Matches a Thing accepting either the canonical schema (`"switch@1"`) or its explicit
/// `*.request@1` form (`"switch.request@1"`).
fn accepts_schema(thing: &ThingRecord, family: &str) -> bool {
    let direct = format!("{family}@1");
    let req = format!("{family}.request@1");
    thing
        .schemas_accepted
        .iter()
        .any(|x| x == &direct || x == &req)
}

/// Calm, clean state subtitle under a device title (`"On, 72%"`, `"Off"`, `"Locked"`, `"Heating, now 21.2°"`).
pub(super) fn human_state_subtitle(s: &State, thing: &ThingRecord) -> Option<String> {
    let path = &thing.primary_path;

    if accepts_schema(thing, "brightness") {
        let on = s
            .latest_value(path, "switch@1")
            .and_then(|v| v.get("on"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let stored = s
            .latest_value(path, "brightness@1")
            .and_then(|v| v.get("level"))
            .and_then(Value::as_f64);
        // An in-flight compare-and-set wins, so this line never disagrees with the slider thumb.
        let lvl = s.effective_dimmer_level(path).map(f64::from).or(stored);
        return match (on, lvl) {
            (false, _) => Some("Off".to_owned()),
            (true, Some(l)) if (crate::state::normalize_brightness_unit(l) * 100.0).round() as u32 == 0 => {
                Some("Off".to_owned())
            }
            (true, Some(l)) => Some(format!(
                "On, {:.0}%",
                (crate::state::normalize_brightness_unit(l) * 100.0).round()
            )),
            (true, None) => Some("On".to_owned()),
        };
    }
    if accepts_schema(thing, "switch") || accepts_schema(thing, "outlet") || accepts_schema(thing, "fan") {
        let on = s
            .latest_value(path, "switch@1")
            .or_else(|| s.latest_value(path, "outlet@1"))
            .or_else(|| s.latest_value(path, "fan@1"))
            .and_then(|v| v.get("on"))
            .and_then(Value::as_bool);
        return match on {
            Some(true) => Some("On".to_owned()),
            Some(false) => Some("Off".to_owned()),
            None => Some("Unknown".to_owned()),
        };
    }
    if accepts_schema(thing, "lock") {
        return match s
            .latest_value(path, "lock@1")
            .and_then(|v| v.get("locked"))
            .and_then(Value::as_bool)
        {
            Some(true) => Some("Locked".to_owned()),
            Some(false) => Some("Unlocked".to_owned()),
            None => Some("Unknown".to_owned()),
        };
    }
    if accepts_schema(thing, "cover") || accepts_schema(thing, "blind") {
        let (state, base_pos) = cover_state_and_position(s, path);
        // An in-flight compare-and-set wins, then a live drag, then the stored position, so this
        // line never disagrees with the slider thumb.
        let pos = s
            .effective_cover_position(path)
            .map(f64::from)
            .or_else(|| s.cover_drag.get(path).map(|p| f64::from(*p)))
            .or(base_pos);
        if accepts_schema(thing, "cover") {
            // The adapter's own state words win over the position: a door that is closing is not
            // "Open, 50%", and an obstruction or a fault is never a position at all.
            return CoverLive::read(s, path).subtitle(pos);
        }
        return match (state, pos) {
            (_, Some(p)) if (p * 100.0).round() as u32 == 0 => Some("Closed".to_owned()),
            (_, Some(p)) => Some(format!("Open, {:.0}%", (p.clamp(0.0, 1.0) * 100.0).round())),
            (Some(st), None) => Some(title_case_word(st)),
            (None, None) => Some(NO_DATA.to_owned()),
        };
    }
    if accepts_schema(thing, "thermostat") {
        let val = s.latest_value(path, "thermostat@1");
        let current = val
            .and_then(|v| v.get("current_celsius").or_else(|| v.get("current_temp")))
            .and_then(Value::as_f64);
        let mode_label = val.and_then(ThermoMode::reported).map(|mode| match mode {
            ThermoMode::Heat => "Heating",
            ThermoMode::Cool => "Cooling",
            ThermoMode::Auto => "Auto",
            ThermoMode::Off => "Off",
        });
        return match (current, mode_label) {
            (Some(c), Some(m)) => Some(format!("{m}, now {}", crate::devices::format::temp(c, s.devices.unit))),
            (Some(c), None) => Some(crate::devices::format::temp(c, s.devices.unit)),
            (None, Some(m)) => Some(m.to_owned()),
            (None, None) => Some("Standby".to_owned()),
        };
    }
    // Live energy and weather readings instead of a blank line under the title.
    energy_weather_readout(s, thing)
}

/// One quiet line of home-wide readings, in the home's time zone and display units.
fn overview(s: &State) -> Option<String> {
    let mut parts = Vec::new();
    for thing in s.things.iter().filter(|thing| wrath_routines::names::home_context(thing)) {
        if let Some(sun) = s.latest_value(&thing.primary_path, "sun@1") {
            match sun.get("today").and_then(Value::as_str) {
                Some("no_sunrise") => parts.push("No sunrise today".to_owned()),
                Some("no_sunset") => parts.push("No sunset today".to_owned()),
                _ => {
                    let before = parts.len();
                    for (key, label) in [("next_rising", "Sunrise"), ("next_setting", "Sunset")] {
                        if let Some(at) = sun.get(key).and_then(Value::as_str)
                            .and_then(crate::approval_words::timestamp_ms)
                        {
                            parts.push(format!("{label} {}", s.clock_at_home_ms(at)));
                        }
                    }
                    if parts.len() == before && let Some(up) = sun.get("above_horizon").and_then(Value::as_bool) {
                        parts.push(if up { "Daylight" } else { "After sunset" }.to_owned());
                    }
                }
            }
        }
        parts.extend(energy_weather_parts(s, thing));
    }
    (!parts.is_empty()).then(|| parts.join(", "))
}

/// Live `power@1`, `energy@1` and `weather@1` readings as plain-text parts, power first.
///
/// Any field the Thing does not emit (or has not reported yet) is left out entirely.
fn energy_weather_parts(s: &State, thing: &ThingRecord) -> Vec<String> {
    let path = &thing.primary_path;
    let emits = |sc: &str| thing.schemas_emitted.iter().any(|x| x == sc);
    let mut parts: Vec<String> = Vec::new();

    if emits("power@1")
        && let Some(watts) = s
            .latest_value(path, "power@1")
            .and_then(|v| v.get("watts"))
            .and_then(Value::as_f64)
    {
        parts.push(format!("{watts:.0} W"));
    }
    if emits("energy@1")
        && let Some(kwh) = s
            .latest_value(path, "energy@1")
            .and_then(|v| v.get("kwh"))
            .and_then(Value::as_f64)
    {
        parts.push(format!("{kwh:.1} kWh"));
    }
    if emits("weather@1")
        && let Some(val) = s.latest_value(path, "weather@1")
    {
        if let Some(c) = val.get("temperature_c").or_else(|| val.get("temperature_celsius")).and_then(Value::as_f64) {
            parts.push(crate::devices::format::temp(c, s.devices.unit));
        }
        if let Some(condition) = val
            .get("condition")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|condition| !condition.is_empty())
        {
            parts.push(title_case_word(condition));
        }
        if let Some(h) = val.get("humidity_pct").or_else(|| val.get("humidity_percent")).and_then(Value::as_f64) {
            parts.push(format!("{h:.0}% humidity"));
        }
    }

    parts
}

/// The energy and weather line for a Thing, or `None` when it emits neither.
fn energy_weather_readout(s: &State, thing: &ThingRecord) -> Option<String> {
    let parts = energy_weather_parts(s, thing);
    (!parts.is_empty()).then(|| parts.join(", "))
}

/// `true` when this Thing's `weather@1` reading already carries `field`, so a separate
/// `temperature@1` / `humidity@1` number is never printed twice.
fn weather_supplies(s: &State, thing: &ThingRecord, field: &str) -> bool {
    thing.schemas_emitted.iter().any(|x| x == "weather@1")
        && s.latest_value(&thing.primary_path, "weather@1")
            .and_then(|v| v.get(field))
            .and_then(Value::as_f64)
            .is_some()
}

/// Projects ONE tactile, modern control per Thing from its Schemas.
fn project_consumer_control(
    s: &State,
    k: &Kit,
    dark: bool,
    thing: &ThingRecord,
    name: &str,
    slot_w: f32,
) -> El {
    let path = &thing.primary_path;
    let emits = |sc: &str| thing.schemas_emitted.iter().any(|x| x == sc);

    // 1. Dimmable light: ONE unified full-pill dimmer (0% = Off, 1–100% = On).
    if accepts_schema(thing, "brightness") {
        let on = s
            .latest_value(path, "switch@1")
            .and_then(|v| v.get("on"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let raw_level = s
            .latest_value(path, "brightness@1")
            .and_then(|v| v.get("level"))
            .and_then(Value::as_f64)
            .map(crate::state::normalize_brightness_unit)
            .unwrap_or(0.0) as f32;
        // An in-flight compare-and-set always wins, so the thumb never snaps back mid-drag or
        // while the server is still settling a committed change. An off light still renders 0%:
        // turning off leaves the last `brightness@1` hold in place, and that remembered level
        // must not light the thumb back up.
        let effective = if on {
            s.effective_dimmer_level(path).unwrap_or(raw_level)
        } else {
            0.0
        };
        return dimmer_pill(k, dark, path, name, effective, slot_w);
    }

    // 2. Non-dimmable switch, outlet, or fan: single crisp spring toggle.
    if accepts_schema(thing, "switch") || accepts_schema(thing, "outlet") || accepts_schema(thing, "fan") {
        let on = s
            .latest_value(path, "switch@1")
            .or_else(|| s.latest_value(path, "outlet@1"))
            .or_else(|| s.latest_value(path, "fan@1"))
            .and_then(|v| v.get("on"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let path_toggle = path.clone();
        return Switch::new(on)
            .label(format!("{name} power"))
            .hide_label()
            .on_toggle_tx(move |s: &mut State, tx| {
                dispatch(
                    s,
                    Msg::ToggleSwitch {
                        path: path_toggle.clone(),
                        on: !on,
                    },
                    tx,
                );
            })
            .build(k)
            .min_h(k.min_target())
            .key(format!("switch-{path}"));
    }

    // 3. Lock: a deliberate two-step. The first press only arms an inline confirm strip; nothing
    //    is sent until the person confirms.
    if accepts_schema(thing, "lock") {
        let locked = s
            .latest_value(path, "lock@1")
            .and_then(|v| v.get("locked"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let path_lock = path.clone();
        let label = if locked { "Unlock" } else { "Lock" };
        return pill_action_button(
            k,
            dark,
            format!("lock-btn-{path}"),
            label,
            Some(&icons::LOCK),
            !locked,
            s.devices.pending.contains_key(path.as_str()),
            move |s, tx| {
                dispatch(
                    s,
                    Msg::ArmLockConfirm {
                        path: path_lock.clone(),
                        locked: !locked,
                    },
                    tx,
                );
            },
        );
    }

    // 4. Blinds keep the full-pill position fill-bar slider: they are position-aware, not a
    //    binary garage door, and a blind@1 Thing keeps this control even if it also accepts a
    //    cover schema.
    if accepts_schema(thing, "blind") {
        let (state, raw_pos) = cover_state_and_position(s, path);
        let base_pos = raw_pos.map(|p| p as f32).unwrap_or_else(|| match state {
            Some("open" | "opening") => 1.0,
            _ => 0.0,
        });
        // An in-flight compare-and-set wins, then a live drag, then the stored position.
        let pos = s
            .effective_cover_position(path)
            .or_else(|| s.cover_drag.get(path).copied())
            .unwrap_or(base_pos);
        return cover_position_pill(k, dark, path, name, pos, slot_w);
    }

    // 5. Garage door (`cover@1`): a live status and one or two actions. A press
    //    only arms the inline two-step confirmation beneath the row; nothing is sent, and no
    //    slider thumb moves to a position the door has not reached.
    if accepts_schema(thing, "cover") {
        return cover_action_control(s, k, dark, path);
    }

    // Thermostats use the mode-aware control in controls_devices::slot_control.
    // 6. Read-only sensors: crisp tabular readout.
    let mut parts: Vec<String> = energy_weather_parts(s, thing);
    if !weather_supplies(s, thing, "temperature_c")
        && emits("temperature@1")
        && let Some(c) = s
            .latest_value(path, "temperature@1")
            .and_then(|v| v.get("celsius"))
            .and_then(Value::as_f64)
    {
        parts.push(crate::devices::format::temp(c, s.devices.unit));
    }
    if !weather_supplies(s, thing, "humidity_pct")
        && emits("humidity@1")
        && let Some(p) = s
            .latest_value(path, "humidity@1")
            .and_then(|v| v.get("percent"))
            .and_then(Value::as_f64)
    {
        parts.push(format!("{p:.0}%"));
    }
    if emits("contact@1")
        && let Some(open) = s
            .latest_value(path, "contact@1")
            .and_then(|v| v.get("open"))
            .and_then(Value::as_bool)
    {
        parts.push(if open { "Open" } else { "Closed" }.to_owned());
    }
    if emits("motion@1")
        && let Some(det) = s
            .latest_value(path, "motion@1")
            .and_then(|v| v.get("detected"))
            .and_then(Value::as_bool)
    {
        parts.push(if det { "Motion" } else { "Clear" }.to_owned());
    }
    if emits("occupancy@1")
        && let Some(occ) = s
            .latest_value(path, "occupancy@1")
            .and_then(|v| v.get("occupied"))
            .and_then(Value::as_bool)
    {
        parts.push(if occ { "Occupied" } else { "Vacant" }.to_owned());
    }

    if parts.is_empty() {
        let fallback = thing
            .schemas_emitted
            .first()
            .and_then(|sc| s.latest_value(path, sc).map(|v| summarize_payload(sc, v, s.devices.unit)))
            .unwrap_or_else(|| NO_DATA.to_owned());
        parts.push(fallback);
    }

    text(parts.join(", "))
        .font(ty_mono_strong())
        .color(k.c.text_muted)
        .min_w(0.0)
        .shrink()
        .truncate()
}

/// Binary garage-door control: a live status and the available actions.
///
/// `cover@1` is `SafetyClass::Critical`, so the button never actuates anything itself. It arms
/// the inline confirm strip beneath the row, exactly like the lock control, and the door only
/// moves after the second, explicit confirmation.
///
/// A door that stopped part way, reported an obstruction or a fault, or is somewhere unknown
/// offers both `Open` and `Close`, so it can always be closed from the app. So does one whose
/// last command failed, once nothing is in flight. On desktop
/// the subtitle carries the status to leave space for both buttons.
fn cover_action_control(s: &State, k: &Kit, dark: bool, path: &str) -> El {
    let live = CoverLive::read(s, path);
    let (state, position) = cover_state_and_position(s, path);
    let pending = s.devices.pending.contains_key(path);
    // A door whose last command failed (timed out, reversed) may have stopped anywhere, even
    // while its last report still says "closing": with nothing in flight, it offers both.
    let failed = !pending && s.devices.failures.contains_key(path);
    let offer = crate::devices::model::cover_offer(
        live.state.as_deref().or(state),
        position,
        live.obstruction,
        live.fault.is_some(),
        failed,
    );
    let button = |key: String, label: &'static str, target: f32| {
        let path_arm = path.to_owned();
        pill_action_button(k, dark, key, label, None, true, pending, move |s: &mut State, tx| {
            dispatch(s, Msg::ArmCoverConfirm { path: path_arm.clone(), position: target }, tx);
        })
        .min_h(k.target_size(PILL_HEIGHT))
    };
    let mut actions = row()
        .key(format!("cover-action-{path}"))
        .min_w(0.0)
        .center_y()
        .justify_end()
        .gap(8.0);
    if k.narrow {
        actions = actions.w_full().flex_wrap();
    }
    let show_badge = if k.narrow {
        offer == CoverOffer::Both
    } else {
        offer != CoverOffer::Both
    };
    if show_badge {
        let (status, tone) = live.status_badge(position);
        actions = actions.child(cover_status_badge_keyed(
            k,
            dark,
            format!("cover-control-badge-{path}"),
            &status,
            tone,
        ));
    }
    match offer {
        CoverOffer::Both => actions
            .child(button(format!("cover-btn-open-{path}"), "Open", 1.0))
            .child(button(format!("cover-btn-close-{path}"), "Close", 0.0)),
        CoverOffer::Close => actions.child(button(format!("cover-btn-{path}"), "Close", 0.0)),
        CoverOffer::Open => actions.child(button(format!("cover-btn-{path}"), "Open", 1.0)),
    }
}

/// HomeKit-style second step for a lock change: says what will happen, then asks for one
/// deliberate confirm. Renders full width beneath the device row while this Thing's change is
/// armed, so neither action is ever clipped by the fixed control slot.
/// The question and confirm label of a lock's second step.
fn lock_confirm_copy(name: &str, target_locked: bool) -> (String, &'static str) {
    if target_locked {
        (format!("Lock {name}?"), "Confirm lock")
    } else {
        (format!("Unlock {name}?"), "Confirm unlock")
    }
}

/// The question and confirm label of a cover's second step.
fn cover_confirm_copy(name: &str, position: f32) -> (String, &'static str) {
    let pct = (position.clamp(0.0, 1.0) * 100.0).round() as u32;
    if pct == 0 {
        (format!("Close {name}?"), "Confirm close")
    } else if pct >= 100 {
        (format!("Open {name}?"), "Confirm open")
    } else {
        (format!("Move {name} to {pct}%?"), "Confirm move")
    }
}

fn lock_confirm_strip(k: &Kit, dark: bool, path: &str, name: &str, target_locked: bool) -> El {
    let (question, confirm_label) = lock_confirm_copy(name, target_locked);
    let confirm_path = path.to_owned();
    let confirm_locked = target_locked;

    col()
        .key(format!("lock-confirm-{path}"))
        // Escape sends nothing, as Cancel does.
        .on_escape(|s: &mut State, tx| dispatch(s, Msg::CancelLockConfirm, tx))
        .role("group")
        .label(question.clone())
        .w_full()
        .px(16.0)
        .pb(12.0)
        .gap(8.0)
        .child(
            row()
                .w_full()
                .center_y()
                .gap(12.0)
                .child(
                    text(question)
                        .grow(1.0)
                        .min_w(0.0)
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink(),
                ),
        )
        .child(
            row()
                .w_full()
                .justify_end()
                .gap(8.0)
                .flex_wrap()
                .child(pill_action_button_compact(
                    k,
                    dark,
                    format!("lock-confirm-cancel-{path}"),
                    "Cancel",
                    None,
                    false,
                    false,
                    |s: &mut State, tx| dispatch(s, Msg::CancelLockConfirm, tx),
                ))
                .child(pill_action_button_compact(
                    k,
                    dark,
                    format!("lock-confirm-yes-{path}"),
                    confirm_label,
                    Some(&icons::CHEVRON_RIGHT),
                    true,
                    false,
                    move |s: &mut State, tx| {
                        dispatch(
                            s,
                            Msg::ConfirmLock {
                                path: confirm_path.clone(),
                                locked: confirm_locked,
                            },
                            tx,
                        )
                    },
                )),
        )
}

/// HomeKit-style second step for a cover move.
///
/// `cover@1` is `SafetyClass::Critical`, so a garage door gets the same deliberate confirm a
/// lock does rather than opening on one stray click.
fn cover_confirm_strip(k: &Kit, dark: bool, path: &str, name: &str, position: f32) -> El {
    let (question, confirm_label) = cover_confirm_copy(name, position);
    let confirm_path = path.to_owned();

    col()
        .key(format!("cover-confirm-{path}"))
        // Escape sends nothing, as Cancel does.
        .on_escape(|s: &mut State, tx| dispatch(s, Msg::CancelCoverConfirm, tx))
        .role("group")
        .label(question.clone())
        .w_full()
        .px(16.0)
        .pb(12.0)
        .gap(8.0)
        .child(
            row()
                .w_full()
                .center_y()
                .gap(12.0)
                .child(
                    text(question)
                        .grow(1.0)
                        .min_w(0.0)
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink(),
                ),
        )
        .child(
            row()
                .w_full()
                .justify_end()
                .gap(8.0)
                .flex_wrap()
                .child(pill_action_button_compact(
                    k,
                    dark,
                    format!("cover-confirm-cancel-{path}"),
                    "Cancel",
                    None,
                    false,
                    false,
                    |s: &mut State, tx| dispatch(s, Msg::CancelCoverConfirm, tx),
                ))
                .child(pill_action_button_compact(
                    k,
                    dark,
                    format!("cover-confirm-yes-{path}"),
                    confirm_label,
                    Some(&icons::CHEVRON_RIGHT),
                    true,
                    false,
                    move |s: &mut State, tx| {
                        dispatch(
                            s,
                            Msg::ConfirmCover {
                                path: confirm_path.clone(),
                                position,
                            },
                            tx,
                        )
                    },
                )),
        )
}

/// What a `cover@1` Thing is doing right now, as the adapter observed it.
///
/// A position alone cannot distinguish "half open and resting" from "half open because
/// something is in the way", so the safety fields the adapter reports are read here rather
/// than inferred from the slider.
struct CoverLive {
    state: Option<String>,
    obstruction: bool,
    fault: Option<String>,
}

impl CoverLive {
    fn read(s: &State, path: &str) -> Self {
        let val = s.latest_value(path, "cover@1").or_else(|| s.latest_value(path, "blind@1"));
        Self {
            state: val
                .and_then(|v| v.get("state"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            obstruction: val
                .and_then(|v| v.get("obstructed").or_else(|| v.get("obstruction")))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            fault: val
                .and_then(|v| v.get("fault"))
                .and_then(Value::as_str)
                .map(str::to_owned),
        }
    }

    /// The badge this door should show. Obstruction and fault win over motion, motion wins over
    /// a resting position, and a door that has not reported a state yet falls back to where its
    /// position says it is.
    fn status_badge(&self, position: Option<f64>) -> (String, CoverBadgeTone) {
        if self.obstruction {
            return ("Obstructed".to_owned(), CoverBadgeTone::Critical);
        }
        if self.fault.is_some() {
            return ("Fault".to_owned(), CoverBadgeTone::Warning);
        }
        match self.state.as_deref() {
            Some("open_timeout" | "closed_timeout" | "timeout_opening" | "timeout_closing" | "stopped") => {
                ("Stopped".to_owned(), CoverBadgeTone::Warning)
            }
            Some("opening") => ("Opening".to_owned(), CoverBadgeTone::Motion),
            Some("closing") => ("Closing".to_owned(), CoverBadgeTone::Motion),
            Some("open") => ("Open".to_owned(), CoverBadgeTone::Resting),
            Some("closed") => ("Closed".to_owned(), CoverBadgeTone::Resting),
            _ => match position {
                Some(p) if p <= 0.01 => ("Closed".to_owned(), CoverBadgeTone::Resting),
                Some(_) => ("Open".to_owned(), CoverBadgeTone::Resting),
                None => (NO_DATA.to_owned(), CoverBadgeTone::Resting),
            },
        }
    }

    /// The calm subtitle line: what the door is doing, then where it is.
    fn subtitle(&self, position: Option<f64>) -> Option<String> {
        if self.obstruction {
            return Some("Obstructed".to_owned());
        }
        if let Some(fault) = self.fault.as_deref() {
            // The integration's fault token stays out of sight; the person gets what it means.
            return Some(
                match fault {
                    "closed_timeout" => "Didn't finish closing",
                    "open_timeout" => "Didn't finish opening",
                    _ => "Fault: check the door",
                }
                .to_owned(),
            );
        }
        let pct = position.map(|p| (p.clamp(0.0, 1.0) * 100.0).round());
        match (self.state.as_deref(), pct) {
            (Some("open_timeout" | "timeout_opening"), _) => Some("Didn't finish opening".to_owned()),
            (Some("closed_timeout" | "timeout_closing"), _) => Some("Didn't finish closing".to_owned()),
            (Some("stopped"), Some(p)) => Some(format!("Stopped, {p:.0}%")),
            (Some("stopped"), None) => Some("Stopped".to_owned()),
            (Some("opening"), Some(p)) => Some(format!("Opening, {p:.0}%")),
            (Some("opening"), None) => Some("Opening".to_owned()),
            (Some("closing"), Some(p)) => Some(format!("Closing, {p:.0}%")),
            (Some("closing"), None) => Some("Closing".to_owned()),
            (_, Some(0.0)) => Some("Closed".to_owned()),
            (_, Some(p)) => Some(format!("Open, {p:.0}%")),
            (Some(st), None) => Some(title_case_word(st)),
            (None, None) => Some(NO_DATA.to_owned()),
        }
    }
}

/// Resolves `(state, position)` for a `cover@1` Thing, falling back gracefully to `state@1`
/// if `cover@1` has not yet been emitted (e.g. before Critical Thing onboarding).
fn cover_state_and_position<'a>(s: &'a State, path: &str) -> (Option<&'a str>, Option<f64>) {
    if let Some(val) = s.latest_value(path, "cover@1") {
        let state = val.get("state").and_then(Value::as_str);
        let pos = val.get("position").and_then(Value::as_f64);
        return (state, pos);
    }
    if let Some(val) = s.latest_value(path, "blind@1") {
        let state = val.get("state").and_then(Value::as_str);
        let pos = val
            .get("position")
            .and_then(Value::as_f64)
            .map(crate::state::normalize_brightness_unit);
        return (state, pos);
    }
    if let Some(val) = s.latest_value(path, "state@1") {
        let state = val.get("state").and_then(Value::as_str);
        let pos = val
            .get("attributes")
            .and_then(|a| a.get("current_position"))
            .and_then(Value::as_f64)
            .map(|raw| (raw / 100.0).clamp(0.0, 1.0))
            .or(match state {
                Some("closed") => Some(0.0),
                Some("open") => Some(1.0),
                _ => None,
            });
        return (state, pos);
    }
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sun_and_forecast_are_home_context_and_still_available_to_routines() {
        let mut s = State { utc_offset_minutes: 60, home_zone: None, ..State::default() };
        let mut weather = s.things.iter().find(|t| t.primary_path == "/astronomy/sun").unwrap().clone();
        assert!(!crate::state::is_home_thing(&weather));
        s.values.insert((weather.primary_path.clone(), "sun@1".into()), serde_json::json!({
            "next_rising": "2026-12-04T06:30:00Z", "next_setting": "2026-12-04T16:00:00Z"
        }));
        weather.primary_path = "/weather/forecast".into();
        weather.schemas_emitted = vec!["weather@1".into()];
        assert!(!crate::state::is_home_thing(&weather));
        s.values.insert((weather.primary_path.clone(), "weather@1".into()), serde_json::json!({
            "temperature_c": 20.2, "condition": "cloudy"
        }));
        s.things.push(weather);
        assert_eq!(overview(&s).as_deref(), Some("Sunrise 7:30 AM, Sunset 5:00 PM, 68°F, Cloudy"));
        let source = crate::routine_choices::condition_sources(&s).into_iter()
            .find(|src| src.path == "/weather/forecast").unwrap();
        let condition = wrath_routines::wire::condition_value(&source.states[0]).unwrap();
        assert_eq!(condition["predicate"]["pointer"], "temperature_c");
    }

    /// `Confirm unlock`: the first word capitalised, the rest as in a sentence.
    fn sentence_case(label: &str) -> bool {
        label.split(' ').skip(1).all(|word| word.chars().next().is_some_and(|c| !c.is_uppercase()))
    }

    #[test]
    fn every_confirm_button_is_in_sentence_case() {
        // devices-hallway-disarm-confirm-dark and devices-workshop-cancel-dark showed
        // "Confirm Disarm" and "Cancel Print" beside "Not now".
        use crate::devices::command::DeviceAction;
        let mut labels: Vec<String> = [
            DeviceAction::AlarmDisarm,
            DeviceAction::PrinterCancel,
            DeviceAction::ValveRun { minutes: 10 },
            DeviceAction::ValveStop,
        ]
            .iter()
            .filter_map(|action| action.confirm_copy("Alarm").map(|(_, label)| label.to_owned()))
            .collect();
        for locked in [true, false] {
            labels.push(lock_confirm_copy("Front Lock", locked).1.to_owned());
        }
        for position in [0.0, 0.5, 1.0] {
            labels.push(cover_confirm_copy("Main Door", position).1.to_owned());
        }
        assert_eq!(labels.len(), 9);
        for label in &labels {
            assert!(sentence_case(label), "{label:?} is in title case");
        }
    }

    fn live(state: Option<&str>, obstruction: bool, fault: Option<&str>) -> CoverLive {
        CoverLive {
            state: state.map(str::to_owned),
            obstruction,
            fault: fault.map(str::to_owned),
        }
    }

    #[test]
    fn obstruction_and_fault_win_over_motion_in_the_status_badge() {
        let mut s = State::default();
        s.values.insert(("/home/door".into(), "cover@1".into()), serde_json::json!({"obstructed":true}));
        assert!(CoverLive::read(&s, "/home/door").obstruction);
        // An obstruction is the most important thing a door can report: it outranks both a
        // fault string and a moving state.
        assert_eq!(
            live(Some("closing"), true, Some("device reported fault code 3"))
                .status_badge(Some(0.5)),
            ("Obstructed".to_owned(), CoverBadgeTone::Critical)
        );
        assert_eq!(
            live(Some("closing"), false, Some("closed_timeout")).status_badge(Some(0.5)),
            ("Fault".to_owned(), CoverBadgeTone::Warning)
        );
        assert_eq!(
            live(Some("opening"), false, None).status_badge(Some(0.5)),
            ("Opening".to_owned(), CoverBadgeTone::Motion)
        );
        assert_eq!(
            live(Some("closing"), false, None).status_badge(Some(0.5)),
            ("Closing".to_owned(), CoverBadgeTone::Motion)
        );
    }

    #[test]
    fn a_resting_door_names_its_end_state_in_the_badge() {
        assert_eq!(
            live(Some("open"), false, None).status_badge(Some(1.0)),
            ("Open".to_owned(), CoverBadgeTone::Resting)
        );
        assert_eq!(
            live(Some("closed"), false, None).status_badge(Some(0.0)),
            ("Closed".to_owned(), CoverBadgeTone::Resting)
        );
        // Before the adapter has reported a state, the position still names the end state.
        assert_eq!(
            live(None, false, None).status_badge(Some(0.0)),
            ("Closed".to_owned(), CoverBadgeTone::Resting)
        );
        assert_eq!(
            live(None, false, None).status_badge(Some(1.0)),
            ("Open".to_owned(), CoverBadgeTone::Resting)
        );
        assert_eq!(
            live(None, false, None).status_badge(None),
            (NO_DATA.to_owned(), CoverBadgeTone::Resting)
        );
    }

    #[test]
    fn a_moving_door_never_reads_as_a_resting_percentage() {
        // A door caught mid-travel reports the midpoint; the subtitle must say it is moving.
        assert_eq!(
            live(Some("closing"), false, None).subtitle(Some(0.5)),
            Some("Closing, 50%".to_owned())
        );
        assert_eq!(
            live(Some("opening"), false, None).subtitle(Some(0.5)),
            Some("Opening, 50%".to_owned())
        );
        assert_eq!(
            live(Some("closing"), false, None).subtitle(None),
            Some("Closing".to_owned())
        );
    }

    #[test]
    fn obstruction_and_fault_replace_the_position_entirely() {
        assert_eq!(
            live(Some("closing"), true, None).subtitle(Some(0.5)),
            Some("Obstructed".to_owned())
        );
        assert_eq!(
            live(Some("closed"), false, Some("device reported fault code 2")).subtitle(Some(0.0)),
            Some("Fault: check the door".to_owned())
        );
    }

    #[test]
    fn a_door_that_stopped_part_way_says_so_in_words() {
        for (state, words) in [
            ("open_timeout", "Didn't finish opening"),
            ("timeout_opening", "Didn't finish opening"),
            ("closed_timeout", "Didn't finish closing"),
            ("timeout_closing", "Didn't finish closing"),
            ("stopped", "Stopped"),
        ] {
            assert_eq!(live(Some(state), false, None).subtitle(None), Some(words.to_owned()), "{state}");
            assert_eq!(
                live(Some(state), false, None).status_badge(None),
                ("Stopped".to_owned(), CoverBadgeTone::Warning),
                "{state}"
            );
        }
        assert_eq!(live(Some("stopped"), false, None).subtitle(Some(0.4)), Some("Stopped, 40%".to_owned()));
    }

    #[test]
    fn a_resting_door_keeps_its_position_subtitle() {
        assert_eq!(
            live(Some("closed"), false, None).subtitle(Some(0.0)),
            Some("Closed".to_owned())
        );
        assert_eq!(
            live(Some("open"), false, None).subtitle(Some(1.0)),
            Some("Open, 100%".to_owned())
        );
        assert_eq!(
            live(Some("unknown"), false, None).subtitle(None),
            Some("Unknown".to_owned())
        );
        assert_eq!(live(None, false, None).subtitle(None), Some(NO_DATA.to_owned()));
    }
}
