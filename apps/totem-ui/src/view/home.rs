//! Consumer-first Home workspace view.
//!
//! Features a 2-column Room Layout Grid (default) with a subtle `Grid | List` toggle,
//! calm inline pending requests at the top, crisp tactile pill controls aligned onto
//! one strict vertical spine, and zero developer clutter.

use rune::{Color, El, ScrollSpec, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, Switch, TextInput};
use rune_theme_opencode::icons;
use serde_json::Value;

use crate::protocol::{ThingRecord, summarize_payload, title_case_word};
use crate::state::{
    HomeLayout, Msg, PendingApproval, Section, State, dispatch, human_room_name, human_thing_name,
};
use crate::view::controls::{
    cover_position_pill, dimmer_pill, pill_action_button, thermostat_pill,
};
use crate::view::{
    GUTTER, error_banner, signal_danger, signal_warn, ty_device_title, ty_mono_strong,
    ty_section_title, workspace_header,
};

const CONTROL_SLOT_GRID: f32 = 184.0;
const CONTROL_SLOT_LIST: f32 = 224.0;

pub(super) fn view(s: &State, k: &Kit, dark: bool) -> El {
    let groups = s.grouped_things();
    let pending = s.filtered_approvals();
    let active_room = s.selected_room.as_deref().map(human_room_name);
    let use_grid =
        s.home_layout == HomeLayout::Grid && s.selected_room.is_none() && groups.len() > 1;

    let layout_toggle = HomeLayout::ALL.into_iter().fold(
        row()
            .key("home-layout-toggle")
            .role("radiogroup")
            .label("Home layout")
            .center_y()
            .gap(2.0)
            .padding(2.0)
            .radius(14.0)
            .fill(k.c.layer_01)
            .border(1.0, k.c.border_muted),
        |r, mode| {
            let active = s.home_layout == mode;
            r.child(
                el().key(format!("home-layout-{}", mode.label()))
                    .role("radio")
                    .label(mode.label())
                    .checked(active)
                    .focusable(true)
                    .h(24.0)
                    .px(11.0)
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
                    .on_press_tx(move |s: &mut State, tx| {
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

    let trailing = row()
        .key("home-hdr-controls")
        .center_y()
        .gap(10.0)
        .child(layout_toggle)
        .child(
            TextInput::new(&s.thing_search)
                .label("Search home")
                .placeholder("Search rooms or devices…")
                .width(Some(212.0))
                .on_edit(|s: &mut State| &mut s.thing_search)
                .build(k)
                .key("home-search"),
        );

    let mut body = col()
        .key("home-body")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .clip_fade(0.0, 0.0, 0.0, 16.0)
        .px(GUTTER)
        .py(20.0)
        .gap(20.0);

    // Calm inline pending request banner at the top of Home.
    if let Some(first) = pending.first() {
        body = body.child(inline_request_banner(k, dark, first, pending.len()));
    }

    if groups.is_empty() {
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
                        .color(k.c.text_muted),
                ),
        );
    } else if use_grid {
        // Balanced 2-column Room Layout Grid (greedily places each room in the shorter column).
        let mut sorted = groups;
        sorted.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));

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
                CONTROL_SLOT_LIST,
            ));
        }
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

fn inline_request_banner(
    k: &Kit,
    dark: bool,
    item: &PendingApproval,
    total_pending: usize,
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
        format!("Review all ({total_pending})")
    } else {
        "Details".to_owned()
    };

    row()
        .key(format!("home-req-banner-{id}"))
        .w_full()
        .px(18.0)
        .py(14.0)
        .center_y()
        .justify_between()
        .gap(18.0)
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_base)
        .child(
            col()
                .grow(1.0)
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
                        .child(
                            text(&item.headline)
                                .font(ty_device_title())
                                .color(k.c.text_base)
                                .truncate()
                                .shrink(),
                        ),
                )
                .child(
                    text(&item.ask.reason)
                        .pl(22.0)
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink(),
                ),
        )
        .child(
            row()
                .center_y()
                .gap(8.0)
                .child(
                    Button::new(review_label)
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Regular)
                        .on_press_tx(|s: &mut State, tx| {
                            dispatch(s, Msg::SelectSection(Section::Requests), tx);
                        })
                        .build(k)
                        .key("home-req-review-all"),
                )
                .child(pill_action_button(
                    k,
                    dark,
                    format!("home-req-dismiss-{id}"),
                    "Dismiss",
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
                ))
                .child(pill_action_button(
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
                )),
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
    let room_name = human_room_name(prefix);
    let mut card = col()
        .key(format!("room-card-{prefix}"))
        .w_full()
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_muted);

    for (idx, thing) in items.iter().enumerate() {
        card = card.child(device_row(s, k, dark, thing, control_slot_w));
        if idx + 1 < items.len() {
            card = card.child(
                el().key(format!("room-sep-{}", thing.thing_id.id))
                    .w_full()
                    .h(1.0)
                    .fill(k.c.border_muted)
                    .a11y_hidden(),
            );
        }
    }

    col()
        .key(format!("room-group-{prefix}"))
        .w_full()
        .gap(8.0)
        .child(
            text(room_name)
                .font(ty_section_title())
                .color(k.c.text_base),
        )
        .child(card)
}

fn device_row(
    s: &State,
    k: &Kit,
    dark: bool,
    thing: &ThingRecord,
    control_slot_w: f32,
) -> El {
    let path = &thing.primary_path;
    let name = human_thing_name(path);
    let subtitle = human_state_subtitle(s, thing);
    let control = project_consumer_control(s, k, dark, thing, &name, control_slot_w);

    row()
        .key(format!("device-row-{path}"))
        .w_full()
        .min_h(58.0)
        .px(16.0)
        .py(11.0)
        .center_y()
        .justify_between()
        .gap(14.0)
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(&name)
                        .font(ty_device_title())
                        .color(k.c.text_base)
                        .truncate()
                        .shrink(),
                )
                .children(subtitle.map(|sub| {
                    text(sub)
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                })),
        )
        // Strict uniform control slot so every slider, stepper, button, toggle, and readout shares one spine.
        .child(
            row()
                .w(control_slot_w)
                .max_w(control_slot_w)
                .min_w(0.0)
                .clip_rounded(0.0)
                .center_y()
                .justify_end()
                .child(control),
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

/// Calm, clean state subtitle under a device title (`"On · 72%"`, `"Off"`, `"Locked"`, `"21.2° · Heating"`).
pub(super) fn human_state_subtitle(s: &State, thing: &ThingRecord) -> Option<String> {
    let path = &thing.primary_path;

    if accepts_schema(thing, "brightness") {
        let on = s
            .latest_value(path, "switch@1")
            .and_then(|v| v.get("on"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let lvl = s
            .latest_value(path, "brightness@1")
            .and_then(|v| v.get("level"))
            .and_then(Value::as_f64);
        return match (on, lvl) {
            (false, _) => Some("Off".to_owned()),
            (true, Some(l)) if (crate::state::normalize_brightness_unit(l) * 100.0).round() as u32 == 0 => {
                Some("Off".to_owned())
            }
            (true, Some(l)) => Some(format!(
                "On · {:.0}%",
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
        let pos = s.cover_drag.get(path).map(|p| f64::from(*p)).or(base_pos);
        return match (state, pos) {
            (_, Some(p)) if (p * 100.0).round() as u32 == 0 => Some("Closed · 0%".to_owned()),
            (_, Some(p)) => Some(format!("Open · {:.0}%", (p.clamp(0.0, 1.0) * 100.0).round())),
            (Some(st), None) => Some(title_case_word(st)),
            (None, None) => Some("Unknown".to_owned()),
        };
    }
    if accepts_schema(thing, "thermostat") {
        let val = s.latest_value(path, "thermostat@1");
        let current = val
            .and_then(|v| v.get("current_celsius").or_else(|| v.get("current_temp")))
            .and_then(Value::as_f64);
        let mode_label = val
            .and_then(|v| v.get("mode"))
            .and_then(Value::as_str)
            .and_then(|m| match m {
                "heat" => Some("Heating"),
                "cool" => Some("Cooling"),
                "auto" => Some("Auto"),
                "off" => Some("Off"),
                _ => None,
            })
            .or_else(|| {
                val.and_then(|v| v.get("target_mode"))
                    .and_then(Value::as_u64)
                    .and_then(|m| match m {
                        0 => Some("Off"),
                        1 => Some("Heating"),
                        2 => Some("Cooling"),
                        3 => Some("Auto"),
                        _ => None,
                    })
            });
        return match (current, mode_label) {
            (Some(c), Some(m)) => Some(format!("{c:.1}° · {m}")),
            (Some(c), None) => Some(format!("{c:.1}°")),
            (None, Some(m)) => Some(m.to_owned()),
            (None, None) => Some("Standby".to_owned()),
        };
    }
    None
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
        let effective = if on { raw_level } else { 0.0 };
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
            .key(format!("switch-{path}"));
    }

    // 3. Lock: clean tactile Unlock / Lock pill button.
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
            false,
            move |s, tx| {
                dispatch(
                    s,
                    Msg::RequestLock {
                        path: path_lock.clone(),
                        locked: !locked,
                    },
                    tx,
                );
            },
        );
    }

    // 4. Garage / Cover / Blinds: clean full-pill position fill-bar slider (matching dimmer geometry).
    if accepts_schema(thing, "cover") || accepts_schema(thing, "blind") {
        let (state, raw_pos) = cover_state_and_position(s, path);
        let base_pos = raw_pos.map(|p| p as f32).unwrap_or_else(|| match state {
            Some("open" | "opening") => 1.0,
            _ => 0.0,
        });
        let pos = s.cover_drag.get(path).copied().unwrap_or(base_pos);
        return cover_position_pill(k, dark, path, name, pos, slot_w);
    }

    // 5. Thermostat: sleek unified pill stepper.
    if accepts_schema(thing, "thermostat") {
        let target = s
            .latest_value(path, "thermostat@1")
            .and_then(|v| v.get("target_celsius").or_else(|| v.get("target_temp")))
            .and_then(Value::as_f64);
        return thermostat_pill(k, dark, path, name, target);
    }

    // 6. Read-only sensors: crisp tabular readout.
    let mut parts: Vec<String> = Vec::new();
    if emits("temperature@1")
        && let Some(c) = s
            .latest_value(path, "temperature@1")
            .and_then(|v| v.get("celsius"))
            .and_then(Value::as_f64)
    {
        parts.push(format!("{c:.1}°"));
    }
    if emits("humidity@1")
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
            .and_then(|sc| s.latest_value(path, sc).map(|v| summarize_payload(sc, v)))
            .unwrap_or_else(|| "—".to_owned());
        parts.push(fallback);
    }

    text(parts.join(" · "))
        .font(ty_mono_strong())
        .color(k.c.text_muted)
        .min_w(0.0)
        .shrink()
        .truncate()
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
