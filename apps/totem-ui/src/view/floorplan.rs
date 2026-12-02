//! Architectural 2D home floorplan for the Home workspace.
//!
//! A calm top-down blueprint: a drafting-grid canvas, elevated room floor fills, warm ambient
//! light glows clipped to their own room, crisp wall / door / window linework, live climate
//! labels and interactive device pins with an inline control popover. Layout editing (drag pins,
//! resize rooms, JSON preview) lives in a quiet panel beneath the canvas.

use std::collections::HashSet;
use std::f32::consts::FRAC_PI_2;

use rune::{
    Color, Drag, El, Icon, Key, KeyEvent, LineCap, Phase, ScrollSpec, Shape, Tx, col, el, icon,
    row, text,
};
use rune_kit::{
    Button, ButtonVariant, ControlSize, IconButton, IconButtonVariant, Kit, Switch, TextInput,
};
use rune_theme_opencode::{icons, scale};
use serde_json::Value;

use crate::floorplan::{FloorplanOpening, FloorplanPin, FloorplanRoom, OpeningKind};
use crate::protocol::{ThingRecord, summarize_payload};
use crate::state::{Msg, State, dispatch, human_room_name, human_thing_name, parent_prefix};
use crate::view::controls::{
    cover_position_pill, dimmer_pill, pill_action_button, pill_action_button_compact,
    thermostat_pill,
};
use crate::view::home::human_state_subtitle;
use crate::view::{ty_device_title, ty_mono_sm, ty_mono_strong, ty_overline, ty_section_title};

/// Stage width in points; the requested architectural canvas.
const STAGE_W: f32 = 998.0;
const STAGE_RADIUS: f32 = 16.0;
const PIN_SIZE: f32 = 34.0;
const PIN_CAPTION_W: f32 = 150.0;
const POPOVER_W: f32 = 268.0;
const POPOVER_H: f32 = 114.0;
/// Distance from the selected pin's center to the nearest popover edge.
const POPOVER_OFFSET: f32 = 26.0;
/// Keep every popover edge this far inside the blueprint frame.
const POPOVER_INSET: f32 = 14.0;
/// How far the popover may slide along its free axis to clear a pin or caption.
const POPOVER_SLIDE_STEP: f32 = 6.0;
const POPOVER_SLIDE_MAX: f32 = 240.0;
/// How close (normalized) an opening must sit to a wall before it cuts that wall.
const OPENING_EPS: f32 = 0.008;
/// Approximate height of a room's name / readout label block, used for popover avoidance.
const ROOM_LABEL_H: f32 = 34.0;

/// Blueprint height for the layout's requested footprint (`998 / 1.90` ≈ `525`).
fn stage_h(s: &State) -> f32 {
    (STAGE_W / s.floorplan.aspect_ratio.max(1.2))
        .round()
        .clamp(440.0, 560.0)
}

/// Home -> Floorplan layout body (the workspace header and gutters are supplied by `home`).
pub(super) fn view(s: &State, k: &Kit, dark: bool) -> El {
    col()
        .key("floorplan-pane")
        .w_full()
        .gap(12.0)
        .child(control_strip(s, k, dark))
        .child(stage(s, k, dark))
        .children(s.floorplan_edit_mode.then(|| edit_layout_panel(s, k, dark)))
}

// ---------------------------------------------------------------------------
// Control strip
// ---------------------------------------------------------------------------

fn control_strip(s: &State, k: &Kit, dark: bool) -> El {
    let mut left = row()
        .key("floorplan-summary")
        .center_y()
        .gap(8.0)
        .shrink()
        .child(
            text(home_summary(s))
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .truncate()
                .shrink(),
        );

    if s.floorplan_edit_mode {
        left = left
            .child(
                text("·")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_faint)
                    .a11y_hidden(),
            )
            .child(
                text("Drag pins to move · Select a room to resize")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_faint)
                    .truncate()
                    .shrink(),
            );
    }

    let mut actions = row().key("floorplan-actions").center_y().gap(6.0);

    if s.floorplan_edit_mode {
        actions = actions
            .child(
                Button::new("JSON")
                    .variant(ButtonVariant::GhostMuted)
                    .pressed(s.floorplan_json_open)
                    .on_press_tx(|s: &mut State, tx| dispatch(s, Msg::ToggleFloorplanJson, tx))
                    .build(k)
                    .key("floorplan-json-toggle"),
            )
            .child(
                Button::new("Reset")
                    .variant(ButtonVariant::GhostMuted)
                    .on_press_tx(|s: &mut State, tx| {
                        dispatch(s, Msg::ResetFloorplanLayout, tx);
                    })
                    .build(k)
                    .key("floorplan-reset"),
            );
    }

    let (mode_label, mode_icon, mode_primary) = if s.floorplan_edit_mode {
        ("Done", &icons::CHECK, true)
    } else {
        ("Edit layout", &icons::EDIT, false)
    };

    actions = actions.child(pill_action_button_compact(
        k,
        dark,
        "floorplan-edit-toggle".to_owned(),
        mode_label,
        Some(mode_icon),
        mode_primary,
        false,
        |s: &mut State, tx| dispatch(s, Msg::ToggleFloorplanEditMode, tx),
    ));

    row()
        .key("floorplan-controls")
        .w_full()
        .h(36.0)
        .center_y()
        .justify_between()
        .gap(12.0)
        .child(left)
        .child(actions)
}

/// `"3 lights on · 21.2° · Front locked"`, omitting anything unavailable.
fn home_summary(s: &State) -> String {
    let mut parts: Vec<String> = Vec::new();

    let lights_on = s
        .things
        .iter()
        .filter(|thing| is_light(thing) && is_lit(light_level(s, thing)))
        .count();
    if lights_on == 1 {
        parts.push("1 light on".to_owned());
    } else if lights_on > 1 {
        parts.push(format!("{lights_on} lights on"));
    }

    if let Some(celsius) = indoor_temperature(s) {
        parts.push(format!("{celsius:.1}°"));
    }

    if let Some(locked) = front_lock_locked(s) {
        parts.push(format!(
            "Front {}",
            if locked { "locked" } else { "unlocked" }
        ));
    }

    if parts.is_empty() {
        "Home ready".to_owned()
    } else {
        parts.join(" · ")
    }
}

fn indoor_temperature(s: &State) -> Option<f64> {
    for thing in &s.things {
        let path = thing.primary_path.as_str();
        if emits(thing, "temperature@1")
            && let Some(celsius) = s
                .latest_value(path, "temperature@1")
                .and_then(|value| value.get("celsius"))
                .and_then(Value::as_f64)
        {
            return Some(celsius);
        }
        if accepts(thing, "thermostat@1")
            && let Some(celsius) = s
                .latest_value(path, "thermostat@1")
                .and_then(|value| value.get("current_celsius"))
                .and_then(Value::as_f64)
        {
            return Some(celsius);
        }
    }
    None
}

fn front_lock_locked(s: &State) -> Option<bool> {
    s.things
        .iter()
        .filter(|thing| accepts(thing, "lock@1"))
        .find_map(|thing| {
            s.latest_value(&thing.primary_path, "lock@1")
                .and_then(|value| value.get("locked"))
                .and_then(Value::as_bool)
        })
}

// ---------------------------------------------------------------------------
// Stage
// ---------------------------------------------------------------------------

fn stage(s: &State, k: &Kit, dark: bool) -> El {
    let h = stage_h(s);
    let mut stage = el()
        .key("floorplan-stage")
        .role("group")
        .label("Home floorplan")
        .w(STAGE_W)
        .h(h)
        .radius(STAGE_RADIUS)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .clip_rounded(STAGE_RADIUS)
        .shadow(2.0, 14.0, k.c.black.alpha(if dark { 0.28 } else { 0.08 }))
        .on_background_press_tx(|s: &mut State, tx| {
            dispatch(s, Msg::SelectFloorplanPin(None), tx);
        })
        // Keyboard users can land on the blueprint and dismiss the popover with Escape.
        .focusable(true)
        .on_key(|s: &mut State, event: &KeyEvent, tx: &mut Tx| {
            if event.key == Key::Escape {
                dispatch(s, Msg::SelectFloorplanPin(None), tx);
                true
            } else {
                false
            }
        })
        .child(
            el().key("floorplan-drafting-grid")
                .absolute(0.0, 0.0)
                .size(STAGE_W, h)
                .shape(drafting_grid(k, dark, h))
                .a11y_hidden(),
        );

    // Floor fills own their room's ambient glows so light never leaves the walls.
    for room in &s.floorplan.rooms {
        stage = stage.child(room_floor(s, k, dark, room, h));
    }

    // One crisp architectural linework layer over rooms and glows.
    stage = stage.child(
        el().key("floorplan-walls")
            .absolute(0.0, 0.0)
            .size(STAGE_W, h)
            .shape(walls_shape(s, k, h))
            .a11y_hidden(),
    );

    for room in &s.floorplan.rooms {
        stage = stage.child(room_label(s, k, room, h));
    }

    for pin in &s.floorplan.pins {
        let selected = s.floorplan_selected_pin.as_deref() == Some(pin.path.as_str());
        if let Some(pin_view) = device_pin(s, k, dark, pin, selected, h) {
            stage = stage.child(pin_view);
        }
    }

    if !s.floorplan_edit_mode
        && let Some(path) = s.floorplan_selected_pin.as_deref()
        && let Some(card) = popover(s, k, dark, path, h)
    {
        stage = stage.child(card);
    }

    stage
}

fn drafting_grid(k: &Kit, dark: bool, h: f32) -> Shape {
    let spacing = 26.0;
    let dot = k.c.border_strong.alpha(if dark { 0.06 } else { 0.07 });
    let mut shape = Shape::new();

    let mut y = spacing;
    while y < h {
        let mut x = spacing;
        while x < STAGE_W {
            shape = shape.rect([x - 0.6, y - 0.6, 1.2, 1.2], dot);
            x += spacing;
        }
        y += spacing;
    }
    shape
}

fn floor_tone(k: &Kit, dark: bool) -> Color {
    if dark { k.c.bg_base } else { k.c.white }
}

fn room_floor(s: &State, k: &Kit, dark: bool, room: &FloorplanRoom, h: f32) -> El {
    let x = room.x * STAGE_W;
    let y = room.y * h;
    let w = room.w * STAGE_W;
    let height = room.h * h;

    let selected_by_rail = s.selected_room.as_deref() == Some(room.prefix.as_str());
    let selected_in_edit =
        s.floorplan_edit_mode && s.floorplan_selected_room.as_deref() == Some(room.id.as_str());
    let highlighted = selected_by_rail || selected_in_edit;

    let accent = scale("cobalt", dark, if dark { 8 } else { 7 });
    let mut floor = el()
        .key(format!("fp-room-{}", room.id))
        .absolute(x, y)
        .size(w, height)
        .radius(3.0)
        .clip_rounded(2.0)
        .fill(floor_tone(k, dark))
        .border(
            if highlighted { 1.5 } else { 0.0 },
            if highlighted {
                accent
            } else {
                Color::TRANSPARENT
            },
        );

    if highlighted {
        floor = floor.child(
            el().key(format!("fp-room-tint-{}", room.id))
                .absolute(0.0, 0.0)
                .size(w, height)
                .radius(3.0)
                .fill(scale("cobalt", dark, if dark { 7 } else { 6 }).alpha(0.06))
                .a11y_hidden(),
        );
    }

    // Ambient glows live inside the room's own clip, in room-local coordinates.
    for glow in room_glows(s, dark, room, h) {
        floor = floor.child(glow);
    }

    if s.floorplan_edit_mode {
        let room_id = room.id.clone();
        floor
            .role("button")
            .label(format!("Select {} room", room.name))
            .checked(selected_in_edit)
            .focusable(true)
            .hover(k.c.hover)
            .on_press_tx(move |s: &mut State, tx| {
                dispatch(s, Msg::SelectFloorplanEditRoom(Some(room_id.clone())), tx);
            })
    } else {
        floor.a11y_hidden()
    }
}

fn room_label(s: &State, k: &Kit, room: &FloorplanRoom, h: f32) -> El {
    let mut label = col()
        .key(format!("fp-room-label-{}", room.id))
        .absolute(room.x * STAGE_W + 14.0, room.y * h + 11.0)
        .gap(3.0)
        .shrink()
        .child(
            text(room.name.to_uppercase())
                .font(ty_overline())
                .color(k.c.text_muted),
        );

    if let Some(readout) = room_climate_readout(s, &room.prefix) {
        label = label.child(text(readout).font(ty_mono_sm()).color(k.c.text_faint));
    }

    label
}

/// `"21.2° · 46%"`: the room's temperature and humidity, gathered across every Thing in it.
fn room_climate_readout(s: &State, prefix: &str) -> Option<String> {
    let mut celsius = None;
    let mut humidity = None;
    let mut thermostat = None;

    for thing in &s.things {
        if parent_prefix(&thing.primary_path) != prefix {
            continue;
        }
        let path = thing.primary_path.as_str();
        if celsius.is_none()
            && emits(thing, "temperature@1")
            && let Some(value) = s
                .latest_value(path, "temperature@1")
                .and_then(|value| value.get("celsius"))
                .and_then(Value::as_f64)
        {
            celsius = Some(value);
        }
        if humidity.is_none()
            && emits(thing, "humidity@1")
            && let Some(value) = s
                .latest_value(path, "humidity@1")
                .and_then(|value| value.get("percent"))
                .and_then(Value::as_f64)
        {
            humidity = Some(value);
        }
        if thermostat.is_none()
            && accepts(thing, "thermostat@1")
            && let Some(value) = s
                .latest_value(path, "thermostat@1")
                .and_then(|value| value.get("current_celsius"))
                .and_then(Value::as_f64)
        {
            thermostat = Some(value);
        }
    }

    let mut parts = Vec::new();
    if let Some(value) = celsius.or(thermostat) {
        parts.push(format!("{value:.1}°"));
    }
    if let Some(percent) = humidity {
        parts.push(format!("{percent:.0}%"));
    }

    (!parts.is_empty()).then(|| parts.join(" · "))
}

// ---------------------------------------------------------------------------
// Ambient light glows
// ---------------------------------------------------------------------------

/// Warm amber glows for the lit lights placed inside `room`, positioned in room-local points.
fn room_glows(s: &State, dark: bool, room: &FloorplanRoom, h: f32) -> Vec<El> {
    let base = scale("amber", dark, if dark { 9 } else { 8 });
    let mut glows = Vec::new();

    for pin in &s.floorplan.pins {
        if !room.contains(pin.x, pin.y) {
            continue;
        }
        let Some(thing) = thing_for(s, &pin.path) else {
            continue;
        };
        if !is_light(thing) {
            continue;
        }
        let level = light_level(s, thing);
        if !is_lit(level) {
            continue;
        }

        let radius = 110.0 + 120.0 * level;
        let peak = if dark {
            0.14 + 0.24 * level
        } else {
            0.10 + 0.20 * level
        };
        let stops = [
            (0.0, base.alpha(peak)),
            (0.32, base.alpha(peak * 0.52)),
            (0.68, base.alpha(peak * 0.16)),
            (1.0, Color::TRANSPARENT),
        ];

        let cx = pin.x * STAGE_W - room.x * STAGE_W;
        let cy = pin.y * h - room.y * h;

        glows.push(
            el().key(format!("fp-glow-{}", pin.path))
                .absolute(cx - radius, cy - radius)
                .size(2.0 * radius, 2.0 * radius)
                .radial_gradient([0.5, 0.5], radius, stops)
                .a11y_hidden(),
        );
    }

    glows
}

// ---------------------------------------------------------------------------
// Walls and openings
// ---------------------------------------------------------------------------

/// One straight run of a room's wall, in normalized floorplan coordinates.
#[derive(Clone, Copy)]
struct WallEdge {
    horizontal: bool,
    /// Normalized `y` of a horizontal edge, or `x` of a vertical one.
    fixed: f32,
    /// Normalized start and end along the edge.
    start: f32,
    end: f32,
}

fn room_edges(room: &FloorplanRoom) -> [WallEdge; 4] {
    let right = room.x + room.w;
    let bottom = room.y + room.h;
    [
        WallEdge {
            horizontal: true,
            fixed: room.y,
            start: room.x,
            end: right,
        },
        WallEdge {
            horizontal: true,
            fixed: bottom,
            start: room.x,
            end: right,
        },
        WallEdge {
            horizontal: false,
            fixed: room.x,
            start: room.y,
            end: bottom,
        },
        WallEdge {
            horizontal: false,
            fixed: right,
            start: room.y,
            end: bottom,
        },
    ]
}

/// The interval `(lo, hi)` an opening cuts out of `edge`, if it rests on that edge.
fn opening_gap(edge: WallEdge, opening: &FloorplanOpening) -> Option<(f32, f32)> {
    let eps = OPENING_EPS;
    let (lo, hi) = if edge.horizontal {
        if (opening.y1 - opening.y2).abs() > eps || (opening.y1 - edge.fixed).abs() > eps {
            return None;
        }
        (
            opening.x1.min(opening.x2).max(edge.start),
            opening.x1.max(opening.x2).min(edge.end),
        )
    } else {
        if (opening.x1 - opening.x2).abs() > eps || (opening.x1 - edge.fixed).abs() > eps {
            return None;
        }
        (
            opening.y1.min(opening.y2).max(edge.start),
            opening.y1.max(opening.y2).min(edge.end),
        )
    };
    (hi - lo > eps).then_some((lo, hi))
}

/// The solid runs of `edge` left once every opening on it is cut out.
fn edge_segments(edge: WallEdge, openings: &[FloorplanOpening]) -> Vec<(f32, f32)> {
    let eps = OPENING_EPS;
    let mut gaps: Vec<(f32, f32)> = openings
        .iter()
        .filter_map(|opening| opening_gap(edge, opening))
        .collect();
    gaps.sort_by(|a, b| a.0.total_cmp(&b.0));

    let mut segments = Vec::new();
    let mut cursor = edge.start;
    for (lo, hi) in gaps {
        if lo > cursor + eps {
            segments.push((cursor, lo.min(edge.end)));
        }
        cursor = cursor.max(hi);
        if cursor >= edge.end {
            break;
        }
    }
    if edge.end > cursor + eps {
        segments.push((cursor, edge.end));
    }
    segments
}

fn edge_points(edge: WallEdge, start: f32, end: f32, h: f32) -> ([f32; 2], [f32; 2]) {
    if edge.horizontal {
        let y = edge.fixed * h;
        ([start * STAGE_W, y], [end * STAGE_W, y])
    } else {
        let x = edge.fixed * STAGE_W;
        ([x, start * h], [x, end * h])
    }
}

fn walls_shape(s: &State, k: &Kit, h: f32) -> Shape {
    let wall = k.c.border_strong;
    let mut shape = Shape::new();

    // Every room edge is split around its openings, so walls stop exactly at each jamb.
    for room in &s.floorplan.rooms {
        for edge in room_edges(room) {
            for (start, end) in edge_segments(edge, &s.floorplan.openings) {
                let (a, b) = edge_points(edge, start, end, h);
                shape = shape.line(a, b, 2.0, LineCap::Butt, wall);
            }
        }
    }

    for opening in &s.floorplan.openings {
        shape = opening_shape(shape, opening, wall, h);
    }

    shape
}

fn opening_shape(mut shape: Shape, opening: &FloorplanOpening, wall: Color, h: f32) -> Shape {
    let ax = opening.x1 * STAGE_W;
    let ay = opening.y1 * h;
    let bx = opening.x2 * STAGE_W;
    let by = opening.y2 * h;

    let horizontal = (opening.y1 - opening.y2).abs() < 1e-4;
    let span = ((bx - ax).powi(2) + (by - ay).powi(2)).sqrt();
    if span <= 1.0 {
        return shape;
    }

    let inward = if horizontal {
        if ay < h * 0.5 { 1.0 } else { -1.0 }
    } else if ax < STAGE_W * 0.5 {
        1.0
    } else {
        -1.0
    };
    let (nx, ny) = if horizontal {
        (0.0, inward)
    } else {
        (inward, 0.0)
    };

    match opening.kind {
        // An open cased passage: the wall break alone, no leaf and no swing.
        OpeningKind::Passage => {}
        OpeningKind::GarageBay => {
            for offset in [3.0, 6.0, 9.0] {
                shape = shape.line(
                    [ax + nx * offset, ay + ny * offset],
                    [bx + nx * offset, by + ny * offset],
                    1.0,
                    LineCap::Butt,
                    wall.alpha(0.65),
                );
            }
        }
        OpeningKind::Window => {
            for offset in [-1.8, 1.8] {
                shape = shape.line(
                    [ax + nx * offset, ay + ny * offset],
                    [bx + nx * offset, by + ny * offset],
                    1.2,
                    LineCap::Butt,
                    wall,
                );
            }
        }
        OpeningKind::ExteriorDoor | OpeningKind::InteriorDoor => {
            let hinge = [ax, ay];
            let tip = [ax + nx * span, ay + ny * span];
            let steps = 10;

            // A compact quarter arc sweeping from the open leaf back to the far jamb.
            let arc: Vec<[f32; 2]> = (0..=steps)
                .map(|i| {
                    let t = FRAC_PI_2 * (i as f32 / steps as f32);
                    if horizontal {
                        [ax + span * t.sin(), ay + inward * span * t.cos()]
                    } else {
                        [ax + inward * span * t.cos(), ay + span * t.sin()]
                    }
                })
                .collect();

            shape = shape
                .line(hinge, tip, 1.4, LineCap::Butt, wall)
                .stroke_with(arc, false, 1.0, LineCap::Butt, wall.alpha(0.5));
        }
    }

    shape
}

// ---------------------------------------------------------------------------
// Device pins
// ---------------------------------------------------------------------------

struct PinLook {
    fill: Color,
    border: Color,
    glyph: Color,
    shadow: Option<Color>,
    dot: Option<Color>,
}

fn device_pin(
    s: &State,
    k: &Kit,
    dark: bool,
    pin: &FloorplanPin,
    selected: bool,
    h: f32,
) -> Option<El> {
    let thing = thing_for(s, &pin.path)?;
    let name = human_thing_name(&pin.path);
    let level = light_level(s, thing);
    let look = pin_look(s, k, dark, thing, level);
    let px = pin.x * STAGE_W;
    let py = pin.y * h;

    let mut button = el()
        .key(format!("fp-pin-{}", pin.path))
        .role("button")
        .label(format!("{name}, {}", pin_caption(s, thing)))
        .checked(selected)
        .focusable(true)
        .absolute(0.0, 0.0)
        .size(PIN_SIZE, PIN_SIZE)
        .radius(PIN_SIZE / 2.0)
        .center()
        .fill(look.fill)
        .border(
            if selected { 2.0 } else { 1.0 },
            if selected { k.c.text_base } else { look.border },
        )
        .hover(k.c.hover)
        .press(k.c.pressed)
        .child(icon(pin_glyph(thing), 15.0).color(look.glyph).a11y_hidden());

    if let Some(shadow) = look.shadow {
        button = button.shadow(3.0, 12.0, shadow);
    }
    if let Some(dot) = look.dot {
        button = button.child(
            el().key(format!("fp-pin-dot-{}", pin.path))
                .absolute(PIN_SIZE - 11.0, PIN_SIZE - 11.0)
                .size(7.0, 7.0)
                .radius(3.5)
                .fill(dot)
                .border(1.5, k.c.layer_01)
                .a11y_hidden(),
        );
    }

    if s.floorplan_edit_mode {
        let path = pin.path.clone();
        button = button.on_drag(move |s: &mut State, drag: &mut Drag, tx: &mut Tx| {
            match drag.phase {
                Phase::Down => {
                    dispatch(s, Msg::BeginFloorplanPinDrag { path: path.clone() }, tx);
                }
                Phase::Move => {
                    // Sub-point jitter never nudges the pin: only real travel moves it.
                    if drag.dx.abs() > 1.0 || drag.dy.abs() > 1.0 {
                        tx.instant();
                        dispatch(
                            s,
                            Msg::DragFloorplanPin {
                                path: path.clone(),
                                dx_norm: drag.dx / STAGE_W,
                                dy_norm: drag.dy / stage_h(s),
                            },
                            tx,
                        );
                    }
                }
                Phase::Up => {
                    dispatch(
                        s,
                        Msg::EndFloorplanPinDrag {
                            cancelled: drag.cancelled(),
                        },
                        tx,
                    );
                }
            }
        });
    } else {
        let path = pin.path.clone();
        button = button.on_press_tx(move |s: &mut State, tx| {
            dispatch(s, Msg::SelectFloorplanPin(Some(path.clone())), tx);
        });
    }

    let caption_fill = if dark {
        k.c.bg_base.alpha(0.84)
    } else {
        k.c.white.alpha(0.88)
    };

    // The popover repeats the selected pin's name and state, so its caption steps aside.
    let caption = (!selected).then(|| {
        row()
            .key(format!("fp-pin-caption-{}", pin.path))
            .absolute(-(PIN_CAPTION_W - PIN_SIZE) / 2.0, PIN_SIZE + 5.0)
            .w(PIN_CAPTION_W)
            .justify_center()
            .child(
                el().h(19.0)
                    .px(7.0)
                    .center()
                    .radius(9.5)
                    .fill(caption_fill)
                    .border(1.0, k.c.border_muted)
                    .shadow(1.0, 4.0, k.c.black.alpha(if dark { 0.24 } else { 0.08 }))
                    .child(
                        text(pin_caption(s, thing))
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .a11y_hidden(),
                    ),
            )
    });

    // Search keeps matching pins crisp and quietly fades everything else.
    let dimmed = !pin_matches_search(s, &pin.path);

    Some(
        el().key(format!("fp-pin-slot-{}", pin.path))
            .absolute(px - PIN_SIZE / 2.0, py - PIN_SIZE / 2.0)
            .size(PIN_SIZE, PIN_SIZE)
            .opacity(if dimmed { 0.30 } else { 1.0 })
            .child(button)
            .children(caption),
    )
}

fn pin_look(s: &State, k: &Kit, dark: bool, thing: &ThingRecord, level: f32) -> PinLook {
    let neutral = PinLook {
        fill: if dark { k.c.layer_03 } else { k.c.white },
        border: k.c.border_base,
        glyph: k.c.icon_base,
        shadow: if dark {
            None
        } else {
            Some(k.c.black.alpha(0.10))
        },
        dot: None,
    };

    if is_light(thing) {
        if !is_lit(level) {
            return neutral;
        }
        return PinLook {
            fill: scale("amber", dark, if dark { 6 } else { 3 }),
            border: scale("amber", dark, if dark { 8 } else { 7 }),
            glyph: scale("amber", dark, 11),
            shadow: Some(scale("amber", dark, 9).alpha(0.22)),
            dot: None,
        };
    }

    if accepts(thing, "cover@1") {
        let position = s
            .latest_value(&thing.primary_path, "cover@1")
            .and_then(|value| value.get("position"))
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        if position > 0.01 {
            return PinLook {
                fill: scale("cobalt", dark, if dark { 6 } else { 3 }),
                border: scale("cobalt", dark, if dark { 8 } else { 7 }),
                glyph: scale("cobalt", dark, 11),
                shadow: Some(scale("cobalt", dark, 9).alpha(0.18)),
                dot: None,
            };
        }
        return neutral;
    }

    if accepts(thing, "lock@1") {
        let locked = s
            .latest_value(&thing.primary_path, "lock@1")
            .and_then(|value| value.get("locked"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        return PinLook {
            dot: locked.then_some(k.c.success.fg),
            ..neutral
        };
    }

    neutral
}

fn pin_glyph(thing: &ThingRecord) -> &'static Icon {
    if accepts(thing, "lock@1") {
        return &icons::LOCK;
    }
    if accepts(thing, "cover@1") {
        return &ICON_COVER;
    }
    if accepts(thing, "thermostat@1") || emits(thing, "temperature@1") {
        return &ICON_THERMOMETER;
    }
    if emits(thing, "motion@1") || emits(thing, "occupancy@1") {
        return &ICON_MOTION;
    }
    if accepts(thing, "brightness@1") {
        return &ICON_BULB;
    }
    &ICON_POWER
}

/// `"Ceiling · 72%"`, `"Front Lock · Locked"`, `"Thermostat · 21.5°"`.
fn pin_caption(s: &State, thing: &ThingRecord) -> String {
    let path = thing.primary_path.as_str();
    let name = human_thing_name(path);

    if accepts(thing, "brightness@1") {
        if !is_lit(light_level(s, thing)) {
            return format!("{name} · Off");
        }
        let pct = (light_level(s, thing) * 100.0).round() as u32;
        return format!("{name} · {pct}%");
    }

    if accepts(thing, "switch@1") {
        let on = s
            .latest_value(path, "switch@1")
            .and_then(|value| value.get("on"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        return format!("{name} · {}", if on { "On" } else { "Off" });
    }

    if accepts(thing, "lock@1") {
        let locked = s
            .latest_value(path, "lock@1")
            .and_then(|value| value.get("locked"))
            .and_then(Value::as_bool);
        return match locked {
            Some(true) => format!("{name} · Locked"),
            Some(false) => format!("{name} · Unlocked"),
            None => name,
        };
    }

    if accepts(thing, "cover@1") {
        let position = s
            .latest_value(path, "cover@1")
            .and_then(|value| value.get("position"))
            .and_then(Value::as_f64);
        return match position {
            Some(p) if p >= 0.99 => format!("{name} · Open"),
            Some(p) if p <= 0.01 => format!("{name} · Closed"),
            Some(p) => format!("{name} · {:.0}%", p.clamp(0.0, 1.0) * 100.0),
            None => name,
        };
    }

    if accepts(thing, "thermostat@1") {
        return s
            .latest_value(path, "thermostat@1")
            .and_then(|value| value.get("target_celsius"))
            .and_then(Value::as_f64)
            .map_or(name.clone(), |target| format!("{name} · {target:.1}°"));
    }

    if emits(thing, "motion@1")
        && let Some(detected) = s
            .latest_value(path, "motion@1")
            .and_then(|value| value.get("detected"))
            .and_then(Value::as_bool)
    {
        return format!("{name} · {}", if detected { "Motion" } else { "Clear" });
    }

    if emits(thing, "temperature@1")
        && let Some(celsius) = s
            .latest_value(path, "temperature@1")
            .and_then(|value| value.get("celsius"))
            .and_then(Value::as_f64)
    {
        return format!("{name} · {celsius:.1}°");
    }

    name
}

// ---------------------------------------------------------------------------
// Inline control popover
// ---------------------------------------------------------------------------

fn popover(s: &State, k: &Kit, dark: bool, path: &str, h: f32) -> Option<El> {
    let thing = thing_for(s, path)?;
    let pin = s.floorplan.pins.iter().find(|pin| pin.path == path)?;

    let [x, y] = popover_rect(s, pin, h);

    let name = human_thing_name(path);
    let room = human_room_name(&parent_prefix(path));
    let state_line = match human_state_subtitle(s, thing) {
        Some(subtitle) => format!("{room} · {subtitle}"),
        None => room,
    };

    let header = row()
        .key("floorplan-popover-header")
        .w_full()
        .center_y()
        .justify_between()
        .gap(8.0)
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(name)
                        .font(ty_device_title())
                        .color(k.c.text_base)
                        .truncate()
                        .shrink(),
                )
                .child(
                    text(state_line)
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink(),
                ),
        )
        .child(
            IconButton::new(&icons::CLOSE)
                .label("Close device control")
                .variant(IconButtonVariant::GhostMuted)
                .control_size(ControlSize::Small)
                .on_press_tx(|s: &mut State, tx| {
                    dispatch(s, Msg::SelectFloorplanPin(None), tx);
                })
                .build(k)
                .key("floorplan-popover-close"),
        );

    Some(
        col()
            .key("floorplan-popover")
            .role("group")
            .label("Device control")
            .absolute(x, y)
            .w(POPOVER_W)
            .gap(10.0)
            .padding(14.0)
            .radius(14.0)
            .fill(if dark { k.c.layer_02 } else { k.c.white })
            .border(1.0, k.c.border_base)
            .shadow(10.0, 26.0, k.c.black.alpha(if dark { 0.45 } else { 0.12 }))
            .shadow(1.0, 3.0, k.c.black.alpha(if dark { 0.35 } else { 0.06 }))
            // The card takes presses itself, so clicking it never dismisses it, and Escape closes.
            .focusable(true)
            .on_key(|s: &mut State, event: &KeyEvent, tx: &mut Tx| {
                if event.key == Key::Escape {
                    dispatch(s, Msg::SelectFloorplanPin(None), tx);
                    true
                } else {
                    false
                }
            })
            .child(header)
            .child(popover_control(s, k, dark, thing)),
    )
}

/// Places the card beside its pin: of the four candidate positions around the pin, the one that
/// covers the least of the blueprint — every room label, every other pin and every caption, plus
/// the selected pin itself. A near miss then slides along its free axis until it covers nothing.
fn popover_rect(s: &State, pin: &FloorplanPin, h: f32) -> [f32; 2] {
    let px = pin.x * STAGE_W;
    let py = pin.y * h;
    let max_x = (STAGE_W - POPOVER_W - POPOVER_INSET).max(POPOVER_INSET);
    let max_y = (h - POPOVER_H - POPOVER_INSET).max(POPOVER_INSET);

    // Left, right, below, above the pin. `slides_x`: a candidate beside the pin may only move
    // vertically, one above or below it only horizontally, so it never jumps across the pin.
    let candidates = [
        (px - POPOVER_OFFSET - POPOVER_W, py - POPOVER_H / 2.0, false),
        (px + POPOVER_OFFSET, py - POPOVER_H / 2.0, false),
        (px - POPOVER_W / 2.0, py + POPOVER_OFFSET, true),
        (px - POPOVER_W / 2.0, py - POPOVER_OFFSET - POPOVER_H, true),
    ];

    let mut obstacles: Vec<[f32; 4]> = Vec::new();
    for room in &s.floorplan.rooms {
        obstacles.push(label_rect(s, room, h));
    }
    for other in &s.floorplan.pins {
        let ox = other.x * STAGE_W;
        let oy = other.y * h;
        obstacles.push([ox - PIN_SIZE / 2.0, oy - PIN_SIZE / 2.0, PIN_SIZE, PIN_SIZE]);
        if other.path != pin.path {
            obstacles.push([
                ox - PIN_CAPTION_W / 2.0,
                oy + PIN_SIZE / 2.0 + 5.0,
                PIN_CAPTION_W,
                19.0,
            ]);
        }
    }

    let clamp = |x: f32, y: f32| [x.clamp(POPOVER_INSET, max_x), y.clamp(POPOVER_INSET, max_y)];

    let mut best = [POPOVER_INSET, POPOVER_INSET];
    let mut best_slides_x = true;
    let mut best_score = f32::INFINITY;
    for (cx, cy, slides_x) in candidates {
        let [x, y] = clamp(cx, cy);
        let score = overlap_score([x, y, POPOVER_W, POPOVER_H], &obstacles);
        if score < best_score {
            best_score = score;
            best = [x, y];
            best_slides_x = slides_x;
        }
    }

    // The best corner of the home can still graze a pin or a caption: nudge until it is clean.
    if best_score > 0.0 {
        let mut offset = POPOVER_SLIDE_STEP;
        'clean: while offset <= POPOVER_SLIDE_MAX {
            for direction in [-1.0, 1.0] {
                let [x, y] = if best_slides_x {
                    clamp(best[0] + direction * offset, best[1])
                } else {
                    clamp(best[0], best[1] + direction * offset)
                };
                if overlap_score([x, y, POPOVER_W, POPOVER_H], &obstacles) == 0.0 {
                    best = [x, y];
                    break 'clean;
                }
            }
            offset += POPOVER_SLIDE_STEP;
        }
    }

    best
}

fn overlap_score(rect: [f32; 4], obstacles: &[[f32; 4]]) -> f32 {
    obstacles
        .iter()
        .map(|obstacle| overlap_area(rect, *obstacle))
        .sum()
}

/// A room label's painted box, close enough to route the popover around.
fn label_rect(s: &State, room: &FloorplanRoom, h: f32) -> [f32; 4] {
    let mut width = room.name.chars().count() as f32 * 7.4 + 18.0;
    if let Some(readout) = room_climate_readout(s, &room.prefix) {
        width = width.max(readout.chars().count() as f32 * 6.9 + 18.0);
    }
    [
        room.x * STAGE_W + 14.0,
        room.y * h + 11.0,
        width,
        ROOM_LABEL_H,
    ]
}

fn overlap_area(a: [f32; 4], b: [f32; 4]) -> f32 {
    let width = (a[0] + a[2]).min(b[0] + b[2]) - a[0].max(b[0]);
    let height = (a[1] + a[3]).min(b[1] + b[3]) - a[1].max(b[1]);
    if width > 0.0 && height > 0.0 {
        width * height
    } else {
        0.0
    }
}

fn popover_control(s: &State, k: &Kit, dark: bool, thing: &ThingRecord) -> El {
    let path = thing.primary_path.as_str();
    let name = human_thing_name(path);

    if accepts(thing, "brightness@1") {
        let level = light_level(s, thing);
        return row()
            .w_full()
            .child(dimmer_pill(k, dark, path, &name, level, 236.0));
    }

    if accepts(thing, "switch@1") {
        let on = s
            .latest_value(path, "switch@1")
            .and_then(|value| value.get("on"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let toggle_path = thing.primary_path.clone();
        return row()
            .w_full()
            .center_y()
            .justify_between()
            .gap(10.0)
            .child(
                row()
                    .center_y()
                    .gap(6.0)
                    .child(text("Power").font(k.ty.ui).color(k.c.text_base))
                    .child(
                        text(if on { "On" } else { "Off" })
                            .font(k.ty.text_xsmall)
                            .color(k.c.text_muted),
                    ),
            )
            .child(
                Switch::new(on)
                    .label(format!("{name} power"))
                    .hide_label()
                    .on_toggle_tx(move |s: &mut State, tx| {
                        dispatch(
                            s,
                            Msg::ToggleSwitch {
                                path: toggle_path.clone(),
                                on: !on,
                            },
                            tx,
                        );
                    })
                    .build(k)
                    .key(format!("fp-pop-switch-{path}")),
            );
    }

    if accepts(thing, "lock@1") {
        let locked = s
            .latest_value(path, "lock@1")
            .and_then(|value| value.get("locked"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let lock_path = thing.primary_path.clone();
        return row().w_full().child(pill_action_button(
            k,
            dark,
            format!("fp-pop-lock-{path}"),
            if locked { "Unlock" } else { "Lock" },
            Some(&icons::LOCK),
            !locked,
            false,
            move |s: &mut State, tx| {
                dispatch(
                    s,
                    Msg::RequestLock {
                        path: lock_path.clone(),
                        locked: !locked,
                    },
                    tx,
                );
            },
        ));
    }

    if accepts(thing, "cover@1") {
        let base = s
            .latest_value(path, "cover@1")
            .and_then(|value| value.get("position"))
            .and_then(Value::as_f64)
            .unwrap_or(0.0) as f32;
        let position = s.cover_drag.get(path).copied().unwrap_or(base);
        return row()
            .w_full()
            .child(cover_position_pill(k, dark, path, &name, position, 236.0));
    }

    if accepts(thing, "thermostat@1") {
        let target = s
            .latest_value(path, "thermostat@1")
            .and_then(|value| value.get("target_celsius"))
            .and_then(Value::as_f64);
        return row()
            .w_full()
            .child(thermostat_pill(k, dark, path, &name, target));
    }

    row()
        .w_full()
        .center_y()
        .justify_between()
        .gap(10.0)
        .child(text("Reading").font(k.ty.text_xsmall).color(k.c.text_muted))
        .child(
            text(sensor_readout(s, thing))
                .font(ty_mono_strong())
                .color(k.c.text_base),
        )
}

fn sensor_readout(s: &State, thing: &ThingRecord) -> String {
    let path = thing.primary_path.as_str();
    let mut parts: Vec<String> = Vec::new();

    if emits(thing, "temperature@1")
        && let Some(celsius) = s
            .latest_value(path, "temperature@1")
            .and_then(|value| value.get("celsius"))
            .and_then(Value::as_f64)
    {
        parts.push(format!("{celsius:.1}°"));
    }
    if emits(thing, "humidity@1")
        && let Some(percent) = s
            .latest_value(path, "humidity@1")
            .and_then(|value| value.get("percent"))
            .and_then(Value::as_f64)
    {
        parts.push(format!("{percent:.0}%"));
    }
    if emits(thing, "contact@1")
        && let Some(open) = s
            .latest_value(path, "contact@1")
            .and_then(|value| value.get("open"))
            .and_then(Value::as_bool)
    {
        parts.push(if open { "Open" } else { "Closed" }.to_owned());
    }
    if emits(thing, "motion@1")
        && let Some(detected) = s
            .latest_value(path, "motion@1")
            .and_then(|value| value.get("detected"))
            .and_then(Value::as_bool)
    {
        parts.push(if detected { "Motion" } else { "Clear" }.to_owned());
    }
    if emits(thing, "occupancy@1")
        && let Some(occupied) = s
            .latest_value(path, "occupancy@1")
            .and_then(|value| value.get("occupied"))
            .and_then(Value::as_bool)
    {
        parts.push(if occupied { "Occupied" } else { "Vacant" }.to_owned());
    }

    if parts.is_empty() {
        parts.push(
            thing
                .schemas_emitted
                .first()
                .and_then(|schema| {
                    s.latest_value(path, schema)
                        .map(|v| summarize_payload(schema, v))
                })
                .unwrap_or_else(|| "—".to_owned()),
        );
    }

    parts.join(" · ")
}

// ---------------------------------------------------------------------------
// Edit layout panel
// ---------------------------------------------------------------------------

fn edit_layout_panel(s: &State, k: &Kit, dark: bool) -> El {
    let selected = s
        .floorplan_selected_room
        .as_deref()
        .and_then(|id| s.floorplan.rooms.iter().find(|room| room.id == id));

    let header = row()
        .key("floorplan-edit-header")
        .w_full()
        .center_y()
        .justify_between()
        .gap(12.0)
        .child(
            col()
                .gap(2.0)
                .child(text("Layout").font(ty_section_title()).color(k.c.text_base))
                .child(
                    text("Move and resize rooms, then place every device.")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted),
                ),
        )
        .child(
            row()
                .center_y()
                .gap(6.0)
                .child(
                    TextInput::new(&s.floorplan_new_room_name)
                        .label("New room name")
                        .placeholder("New room…")
                        .width(Some(180.0))
                        .on_edit(|s: &mut State| &mut s.floorplan_new_room_name)
                        .on_submit(|s: &mut State, tx| {
                            dispatch(s, Msg::AddFloorplanRoom, tx);
                        })
                        .build(k)
                        .key("floorplan-new-room"),
                )
                .child(
                    Button::new("Add room")
                        .icon(&icons::PLUS)
                        .variant(ButtonVariant::Neutral)
                        .on_press_tx(|s: &mut State, tx| {
                            dispatch(s, Msg::AddFloorplanRoom, tx);
                        })
                        .build(k)
                        .key("floorplan-add-room"),
                ),
        );

    let mut room_chips = row()
        .key("floorplan-room-chips")
        .w_full()
        .center_y()
        .flex_wrap()
        .gap(6.0);

    for room in &s.floorplan.rooms {
        let active = s.floorplan_selected_room.as_deref() == Some(room.id.as_str());
        let room_id = room.id.clone();
        room_chips = room_chips.child(
            Button::new(room.name.clone())
                .variant(ButtonVariant::GhostMuted)
                .pressed(active)
                .on_press_tx(move |s: &mut State, tx| {
                    dispatch(s, Msg::SelectFloorplanEditRoom(Some(room_id.clone())), tx);
                })
                .build(k)
                .key(format!("fp-edit-room-{}", room.id)),
        );
    }

    let controls = match selected {
        Some(room) => room_edit_controls(k, room),
        None => text("Select a room on the plan to edit it.")
            .font(k.ty.text_xsmall)
            .color(k.c.text_muted),
    };

    let selected_pin = s
        .floorplan_selected_pin
        .as_deref()
        .filter(|path| s.floorplan.pins.iter().any(|pin| pin.path == *path))
        .map(|path| (path.to_owned(), human_thing_name(path)));

    let mut panel = col()
        .key("floorplan-edit-panel")
        .w_full()
        .gap(12.0)
        .padding(14.0)
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_muted)
        .child(header)
        .child(room_chips)
        .child(controls)
        .children(selected_pin.map(|(path, name)| remove_pin_row(k, path, name)));

    if let Some(place) = unpinned_things(s, k, dark) {
        panel = panel.child(place);
    }
    if s.floorplan_json_open
        && let Some(json) = json_preview(s, k)
    {
        panel = panel.child(json);
    }

    panel
}

/// The selected pin's row, with the one action that removes it from the plan.
fn remove_pin_row(k: &Kit, path: String, name: String) -> El {
    row()
        .key("floorplan-pin-controls")
        .w_full()
        .center_y()
        .justify_between()
        .gap(12.0)
        .child(
            row()
                .center_y()
                .gap(8.0)
                .child(
                    text("PIN")
                        .font(ty_overline())
                        .color(k.c.text_muted)
                        .pr(2.0),
                )
                .child(
                    text(name)
                        .font(k.ty.text_xsmall_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink(),
                ),
        )
        .child(
            Button::new("Remove pin")
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut State, tx| {
                    dispatch(s, Msg::RemoveFloorplanPin(path.clone()), tx);
                })
                .build(k)
                .key("floorplan-remove-pin"),
        )
}

fn room_edit_controls(k: &Kit, room: &FloorplanRoom) -> El {
    let resize = |key: &str, label: &str, dw: f32, dh: f32| {
        let room_id = room.id.clone();
        Button::new(label)
            .variant(ButtonVariant::GhostMuted)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut State, tx| {
                dispatch(
                    s,
                    Msg::ResizeFloorplanRoom {
                        room_id: room_id.clone(),
                        dw,
                        dh,
                    },
                    tx,
                );
            })
            .build(k)
            .key(format!("floorplan-{key}"))
    };

    let move_by = |key: &str, label: &str, dx: f32, dy: f32| {
        let room_id = room.id.clone();
        Button::new(label)
            .variant(ButtonVariant::GhostMuted)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut State, tx| {
                dispatch(
                    s,
                    Msg::MoveFloorplanRoom {
                        room_id: room_id.clone(),
                        dx,
                        dy,
                    },
                    tx,
                );
            })
            .build(k)
            .key(format!("floorplan-{key}"))
    };

    let size_row = row()
        .key("floorplan-room-size")
        .center_y()
        .gap(4.0)
        .child(
            text("SIZE")
                .font(ty_overline())
                .color(k.c.text_muted)
                .pr(2.0),
        )
        .child(resize("resize-w-minus", "W−", -0.02, 0.0))
        .child(resize("resize-w-plus", "W+", 0.02, 0.0))
        .child(resize("resize-h-minus", "H−", 0.0, -0.02))
        .child(resize("resize-h-plus", "H+", 0.0, 0.02));

    let move_row = row()
        .key("floorplan-room-move")
        .center_y()
        .gap(4.0)
        .child(
            text("MOVE")
                .font(ty_overline())
                .color(k.c.text_muted)
                .pr(2.0),
        )
        .child(move_by("move-left", "←", -0.02, 0.0))
        .child(move_by("move-right", "→", 0.02, 0.0))
        .child(move_by("move-up", "↑", 0.0, -0.02))
        .child(move_by("move-down", "↓", 0.0, 0.02));

    let room_id = room.id.clone();
    let remove = Button::new("Remove")
        .variant(ButtonVariant::Danger)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut State, tx| {
            dispatch(s, Msg::RemoveFloorplanRoom(room_id.clone()), tx);
        })
        .build(k)
        .key("floorplan-remove-room");

    row()
        .key("floorplan-room-controls")
        .w_full()
        .center_y()
        .justify_between()
        .gap(12.0)
        .child(row().center_y().gap(16.0).child(size_row).child(move_row))
        .child(remove)
}

fn unpinned_things(s: &State, k: &Kit, dark: bool) -> Option<El> {
    let pinned: HashSet<&str> = s
        .floorplan
        .pins
        .iter()
        .map(|pin| pin.path.as_str())
        .collect();

    let mut chips = Vec::new();
    for thing in &s.things {
        if pinned.contains(thing.primary_path.as_str()) {
            continue;
        }
        let path = thing.primary_path.clone();
        let name = human_thing_name(&path);
        let (x, y) = room_center_for(s, &path);
        let chip_fill = if dark { k.c.layer_02 } else { k.c.white };

        chips.push(
            el().key(format!("fp-place-{path}"))
                .role("button")
                .label(format!("Place {name} on the floorplan"))
                .focusable(true)
                .h(28.0)
                .px(10.0)
                .center()
                .gap(5.0)
                .radius(14.0)
                .fill(chip_fill)
                .border(1.0, k.c.border_muted)
                .hover(k.c.hover)
                .press(k.c.pressed)
                .on_press_tx(move |s: &mut State, tx| {
                    dispatch(
                        s,
                        Msg::MoveFloorplanPin {
                            path: path.clone(),
                            x,
                            y,
                        },
                        tx,
                    );
                })
                .child(icon(&icons::PLUS, 11.0).color(k.c.icon_muted).a11y_hidden())
                .child(
                    text(name)
                        .font(k.ty.text_xsmall_medium)
                        .color(k.c.text_base)
                        .a11y_hidden(),
                ),
        );
    }

    if chips.is_empty() {
        return None;
    }

    let mut place = row()
        .key("floorplan-place-devices")
        .w_full()
        .center_y()
        .flex_wrap()
        .gap(6.0)
        .child(
            text("PLACE DEVICE")
                .font(ty_overline())
                .color(k.c.text_muted)
                .pr(2.0),
        );

    for chip in chips {
        place = place.child(chip);
    }

    Some(place)
}

fn room_center_for(s: &State, path: &str) -> (f32, f32) {
    let prefix = parent_prefix(path);
    s.floorplan
        .rooms
        .iter()
        .find(|room| room.prefix == prefix)
        .map(|room| (room.x + room.w * 0.5, room.y + room.h * 0.55))
        .unwrap_or((0.5, 0.5))
}

fn json_preview(s: &State, k: &Kit) -> Option<El> {
    let json = s.floorplan.to_json_pretty().ok()?;

    Some(
        col()
            .key("floorplan-json")
            .w_full()
            .gap(6.0)
            .child(
                row()
                    .center_y()
                    .gap(6.0)
                    .child(icon(&icons::CODE, 12.0).color(k.c.icon_muted).a11y_hidden())
                    .child(
                        text("LAYOUT JSON")
                            .font(ty_overline())
                            .color(k.c.text_muted),
                    ),
            )
            .child(
                col()
                    .w_full()
                    .h(200.0)
                    .min_h(0.0)
                    .scroll(ScrollSpec::default())
                    .padding(10.0)
                    .fill(k.c.layer_02)
                    .radius(10.0)
                    .border(1.0, k.c.border_muted)
                    .child(
                        text(json)
                            .w_full()
                            .wrap()
                            .font(ty_mono_sm())
                            .color(k.c.text_muted),
                    ),
            ),
    )
}

// ---------------------------------------------------------------------------
// Shared device helpers
// ---------------------------------------------------------------------------

fn thing_for<'a>(s: &'a State, path: &str) -> Option<&'a ThingRecord> {
    s.things.iter().find(|thing| thing.primary_path == path)
}

fn accepts(thing: &ThingRecord, schema: &str) -> bool {
    thing
        .schemas_accepted
        .iter()
        .any(|accepted| accepted == schema)
}

fn emits(thing: &ThingRecord, schema: &str) -> bool {
    thing
        .schemas_emitted
        .iter()
        .any(|emitted| emitted == schema)
}

/// Lights are things that can actually emit light: dimmers and plain switches, never sensors.
fn is_light(thing: &ThingRecord) -> bool {
    accepts(thing, "brightness@1") || accepts(thing, "switch@1")
}

/// One threshold for every "is it on?" decision on the plan.
fn is_lit(level: f32) -> bool {
    level > 0.005
}

fn light_level(s: &State, thing: &ThingRecord) -> f32 {
    let path = thing.primary_path.as_str();
    if accepts(thing, "brightness@1") {
        let on = s
            .latest_value(path, "switch@1")
            .and_then(|value| value.get("on"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let level = s
            .latest_value(path, "brightness@1")
            .and_then(|value| value.get("level"))
            .and_then(Value::as_f64)
            .unwrap_or(0.0) as f32;
        return if on { level.clamp(0.0, 1.0) } else { 0.0 };
    }
    if accepts(thing, "switch@1") {
        let on = s
            .latest_value(path, "switch@1")
            .and_then(|value| value.get("on"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        return if on { 1.0 } else { 0.0 };
    }
    0.0
}

/// Whether a pin survives the Home search box (name, room, path or schema).
fn pin_matches_search(s: &State, path: &str) -> bool {
    let query = s.thing_search.text.trim().to_ascii_lowercase();
    if query.is_empty() {
        return true;
    }
    if human_thing_name(path).to_ascii_lowercase().contains(&query)
        || human_room_name(&parent_prefix(path))
            .to_ascii_lowercase()
            .contains(&query)
        || path.to_ascii_lowercase().contains(&query)
    {
        return true;
    }
    thing_for(s, path).is_some_and(|thing| {
        thing
            .schemas_emitted
            .iter()
            .chain(thing.schemas_accepted.iter())
            .any(|schema| schema.to_ascii_lowercase().contains(&query))
    })
}

// ---------------------------------------------------------------------------
// Icons (16 pt, OpenCode stroke style)
// ---------------------------------------------------------------------------

static ICON_BULB: Icon = Icon {
    name: "floorplan-bulb",
    view: 16.0,
    body: r#"<path d="M8 1.75C5.4 1.75 3.25 3.85 3.25 6.45C3.25 8.05 4.05 9.45 5.4 10.3V12H10.6V10.3C11.95 9.45 12.75 8.05 12.75 6.45C12.75 3.85 10.6 1.75 8 1.75Z" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"/><path d="M6.1 13.9H9.9" stroke="currentColor" stroke-linecap="round"/>"#,
};

static ICON_COVER: Icon = Icon {
    name: "floorplan-cover",
    view: 16.0,
    body: r#"<path d="M1.75 13.75V6L8 2.25L14.25 6V13.75H1.75Z" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"/><path d="M4.75 7.5H11.25M4.75 10.5H11.25" stroke="currentColor" stroke-linecap="round"/>"#,
};

static ICON_THERMOMETER: Icon = Icon {
    name: "floorplan-thermometer",
    view: 16.0,
    body: r#"<path d="M8 13.75C6.6 13.75 5.5 12.65 5.5 11.25C5.5 10.45 5.9 9.7 6.5 9.25V3.25C6.5 2.4 7.15 1.75 8 1.75C8.85 1.75 9.5 2.4 9.5 3.25V9.25C10.1 9.7 10.5 10.45 10.5 11.25C10.5 12.65 9.4 13.75 8 13.75Z" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"/><path d="M8 7V11.75" stroke="currentColor" stroke-linecap="round"/>"#,
};

static ICON_MOTION: Icon = Icon {
    name: "floorplan-motion",
    view: 16.0,
    body: r#"<circle cx="6.4" cy="8" r="1.4" fill="currentColor"/><path d="M9.2 10.8C10.6 9.4 10.6 6.6 9.2 5.2" stroke="currentColor" stroke-linecap="round"/><path d="M11.6 13C13.9 10.9 13.9 5.1 11.6 3" stroke="currentColor" stroke-linecap="round"/>"#,
};

static ICON_POWER: Icon = Icon {
    name: "floorplan-power",
    view: 16.0,
    body: r#"<path d="M8 2.25V7.4" stroke="currentColor" stroke-linecap="round"/><path d="M5.1 4.6C3.9 5.6 3.15 7.1 3.15 8.8C3.15 11.55 5.25 13.75 8 13.75C10.75 13.75 12.85 11.55 12.85 8.8C12.85 7.1 12.1 5.6 10.9 4.6" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"/>"#,
};
