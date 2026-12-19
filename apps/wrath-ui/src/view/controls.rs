//! Shared device faders, switches and actions.

use rune::tok::motion;
use std::time::Duration;

use rune::{Color, Drag, El, Haptic, Icon, ImpactStrength, Key, KeyEvent, Phase, TextStyle, Tx, el, icon, row, text};

use crate::view::{Kit, surface};
use crate::state::{Msg, State, dispatch};

pub(super) fn toggle_switch(
    k: &Kit,
    key: impl Into<String>,
    label: impl Into<String>,
    on: bool,
    disabled: bool,
    toggle: impl Fn(&mut State, &mut Tx) + 'static,
) -> El {
    let target = el()
        .key(key.into())
        .role("switch")
        .checked(on)
        .label(label.into())
        .disabled(disabled)
        .focusable(!disabled)
        .size(k.target_size(38.0), k.target_size(22.0))
        .center_y().justify_end()
        .child(surface::switch_face(on, k.dark));
    if disabled {
        target.opacity(0.48)
    } else {
        target.press_on_return().press_scale(0.97).on_press(move |s: &mut State, tx: &mut Tx| {
            tx.haptic(Haptic::Selection);
            toggle(s, tx);
        })
    }
}

/// Zero brightness switches the light off.
pub fn dimmer_pill(k: &Kit, path: &str, name: &str, level: f32, width: f32) -> El {
    let clamped = level.clamp(0.0, 1.0);
    let pct = (clamped * 100.0).round() as u32;
    let is_on = pct > 0;

    let fill_color = surface::slider_ink(true, k.dark);
    let hit_h = k.hit_h();
    let readout = if is_on { format!("{pct}%") } else { "Off".to_owned() };

    let path_drag = path.to_owned();
    let path_tap = path.to_owned();
    let path_key = path.to_owned();

    let mut track = el()
        .key(format!("dimmer-{path}"))
        .role("slider")
        .label(format!("{name} brightness"))
        .description(readout.clone())
        .focusable(true)
        .h(hit_h)
        .press_brightness(1.05);
    if k.narrow {
        track = track.w_full()
            .on_press(move |s: &mut State, tx: &mut Tx| {
                let next = if clamped > 0.0 { 0.0 } else { 0.75 };
                tx.haptic(Haptic::Impact(ImpactStrength::Light));
                dispatch(
                    s,
                    Msg::SetDimmer { path: path_tap.clone(), level: next, commit: true },
                    tx,
                );
            })
            .long_press_delay(Duration::from_millis(180))
            .on_long_press_drag(move |s: &mut State, d: &mut Drag, tx: &mut Tx| {
                let w = d.w.max(1.0);
                match d.phase {
                    Phase::Down => {
                        d.data = clamped;
                        d.data_xy[0] = (clamped * 10.0).round();
                        s.devices.active_slider = Some(path_drag.clone());
                        tx.haptic(Haptic::Impact(ImpactStrength::Light));
                    }
                    Phase::Move => {
                        let next = (d.data + d.dx / w).clamp(0.0, 1.0);
                        let snapped = if next < 0.04 { 0.0 } else { next };
                        let decile = (snapped * 10.0).round();
                        if (decile - d.data_xy[0]).abs() >= 1.0 {
                            d.data_xy[0] = decile;
                            tx.haptic(Haptic::Selection);
                        }
                        tx.instant();
                        dispatch(
                            s,
                            Msg::SetDimmer { path: path_drag.clone(), level: snapped, commit: false },
                            tx,
                        );
                    }
                    Phase::Up => {
                        s.devices.active_slider = None;
                        if d.cancelled() {
                            dispatch(
                                s,
                                Msg::SetDimmer { path: path_drag.clone(), level: d.data, commit: true },
                                tx,
                            );
                        } else {
                            let next = (d.data + d.dx / w).clamp(0.0, 1.0);
                            let snapped = if next < 0.04 { 0.0 } else { next };
                            tx.haptic(Haptic::Selection);
                            dispatch(
                                s,
                                Msg::SetDimmer { path: path_drag.clone(), level: snapped, commit: true },
                                tx,
                            );
                        }
                    }
                }
            });
    } else {
        track = track.w(width).on_drag(move |s: &mut State, d: &mut Drag, tx: &mut Tx| {
            let w = d.w.max(1.0);
            let frac = (d.x / w).clamp(0.0, 1.0);
            let snapped = if frac < 0.04 { 0.0 } else { frac };
            match d.phase {
                Phase::Down => {
                    d.data = level;
                    dispatch(s, Msg::SetDimmer { path: path_drag.clone(), level: snapped, commit: false }, tx);
                }
                Phase::Move => {
                    tx.instant();
                    dispatch(s, Msg::SetDimmer { path: path_drag.clone(), level: snapped, commit: false }, tx);
                }
                Phase::Up => {
                    let final_level = if d.cancelled() { d.data } else { snapped };
                    dispatch(s, Msg::SetDimmer { path: path_drag.clone(), level: final_level, commit: true }, tx);
                }
            }
        });
    }
    track.child(slider_face(k, "dimmer", path, clamped, fill_color, readout)).on_key(
        move |s: &mut State, ev: &KeyEvent, tx: &mut Tx| {
            let next = match ev.key {
                Key::Right | Key::Up => Some((clamped + 0.05).min(1.0)),
                Key::Left | Key::Down => Some((clamped - 0.05).max(0.0)),
                Key::Enter => Some(if is_on { 0.0 } else { 0.75 }),
                _ => None,
            };
            if let Some(target) = next {
                dispatch(
                    s,
                    Msg::SetDimmer {
                        path: path_key.clone(),
                        level: target,
                        commit: true,
                    },
                    tx,
                );
                true
            } else {
                false
            }
        },
    )
}

/// The end of this span is the knob centre. Reserve half a knob at each edge
/// so even the end stops fit, without changing the scale between them.
pub(super) fn slider_span(level: f32, edge: f32, span: El) -> El {
    row().w_full().h_full()
        .child(span.w_frac(level).min_w(edge).h_full().shrink())
        .child(el().w(edge))
}

fn slider_face(
    k: &Kit,
    prefix: &str,
    path: &str,
    level: f32,
    accent: Color,
    readout: String,
) -> El {
    let dark = k.dark;
    let inset = surface::INSET;
    let (width, height) = if k.narrow { (18.0, 24.0) } else { (16.0, 20.0) };
    let half = width / 2.0;
    let active = (level * 100.0).round() > 0.0;
    let handle = if prefix == "cover" && !active { "rest-handle" } else { "handle" };
    let mut span = el();
    if active {
        let fill = el().key(format!("{prefix}-fill-{path}"))
            .pin(Some(inset), Some(inset), Some(-half), Some(inset));
        span = span.child(surface::style_slider_fill(fill, accent, surface::R_SEGMENT, dark));
    }
    let cap = el().key(format!("{prefix}-{handle}-{path}"))
        .pin(None, Some((k.ctrl_h() - height) / 2.0), Some(-half), None)
        .size(width, height)
        .center()
        .child(el().size(1.0, 10.0).fill(surface::srgba(0, 0, 0, 0.32)));
    span = span.child(surface::style_slider_thumb(cap, surface::R_THUMB, dark));
    let groove = surface::style_slider_track(k.face(k.ctrl_h()), surface::R_TRACK, dark)
        .child(slider_span(level, half + inset, span));

    // Move the readout onto the fill once there is room beside the knob.
    let on_fill = level >= 0.36;
    let ink = if on_fill { surface::primary_ink(dark) } else { k.c.text_base };
    let label = row().w_full().h_full().px(14.0).center_y();
    let label = if on_fill { label.justify_start() } else { label.justify_end() };
    el().w_full().h_full().a11y_hidden().child(groove).child(label.child(
        text(readout).font(k.ty.text_xsmall_medium.features("'tnum' 1")).color(ink),
    ))
}

/// Tone of a live `cover@1` status badge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverBadgeTone {
    /// The door is at rest (`Open` or `Closed`).
    Resting,
    /// The door is moving right now.
    Motion,
    /// The device reported a fault.
    Warning,
    /// The device reported something in the door's path.
    Critical,
}

/// Small live status badge for a `cover@1` Thing (`Open`, `Closed`, `Opening`, `Closing`,
/// `Obstructed`, `Fault`).
///
/// A position alone cannot say whether a door is moving, stuck or blocked, so the state the
/// adapter observed is surfaced next to the control instead of being inferred from the slider.
///
/// The caller supplies the element key: a row may show the live status next to the title and
/// inside the control, and two elements may not share a key.
pub fn cover_status_badge_keyed(k: &Kit, dark: bool, key: String, label: &str, tone: CoverBadgeTone) -> El {
    let (bg, fg) = match tone {
        CoverBadgeTone::Resting | CoverBadgeTone::Motion => (surface::control(dark), k.c.text_muted),
        CoverBadgeTone::Warning => (surface::control(dark), super::signal_warn(k, dark)),
        CoverBadgeTone::Critical => (
            if dark { surface::srgba(176, 68, 62, 0.14) } else { surface::srgba(168, 56, 50, 0.10) },
            surface::crimson(dark),
        ),
    };
    el().key(key)
        .role("status")
        .label(label.to_owned())
        .h(20.0)
        .px(8.0)
        .radius(surface::R_TAG)
        .continuous_corners()
        .border(1.0, if tone == CoverBadgeTone::Critical { fg.alpha(0.24) } else { surface::hairline(dark) })
        .fill(bg)
        .center()
        .child(text(label).font(TextStyle::new(11.0, 560.0).lh(14.0)).color(fg).nowrap())
}

/// Position fader for garage doors and covers (`0%–100%`).
///
/// Shares the exact geometry and visual rhythm of [`dimmer_pill`].
pub fn cover_position_pill(
    k: &Kit,
    dark: bool,
    path: &str,
    name: &str,
    position: f32,
    width: f32,
) -> El {
    let clamped = position.clamp(0.0, 1.0);
    let pct = (clamped * 100.0).round() as u32;
    let is_open = pct > 0;

    let fill_color = surface::slider_ink(false, dark);
    let readout = if pct == 0 {
        "Closed".to_owned()
    } else if pct >= 100 {
        "Open".to_owned()
    } else {
        format!("{pct}%")
    };

    let path_drag = path.to_owned();
    let path_key = path.to_owned();

    // `d.data` is the position this pill rendered when the press landed: the escape hatch that
    // puts the door back if the gesture is cancelled. Rune keeps it in the pointer's drag state
    // for the whole gesture and hands it back on every later phase, so a re-render mid-drag
    // cannot reset it: only `Phase::Down` writes it, and only from the position drawn right now.
    let height = k.hit_h();
    let track = el()
        .key(format!("cover-slider-{path}"))
        .role("slider")
        .label(format!("{name} position"))
        .description(readout.clone())
        .focusable(true)
        .h(height)
        .motion(motion::SNAPPY)
        .touch_drag_axis(true)
        .on_drag(move |s: &mut State, d: &mut Drag, tx: &mut Tx| {
            let w = d.w.max(1.0);
            let frac = (d.x / w).clamp(0.0, 1.0);
            let snapped = if frac < 0.05 { 0.0 } else { frac };
            match d.phase {
                Phase::Down => {
                    d.data = position;
                    dispatch(
                        s,
                        Msg::SetCoverPosition {
                            path: path_drag.clone(),
                            position: snapped,
                            commit: false,
                        },
                        tx,
                    );
                }
                Phase::Move => {
                    tx.instant();
                    dispatch(
                        s,
                        Msg::SetCoverPosition {
                            path: path_drag.clone(),
                            position: snapped,
                            commit: false,
                        },
                        tx,
                    );
                }
                Phase::Up => {
                    // Escape, or anything else that took the gesture away, puts the door back
                    // where it was instead of arming a move.
                    if d.cancelled() {
                        dispatch(
                            s,
                            Msg::CancelCoverDrag {
                                path: path_drag.clone(),
                            },
                            tx,
                        );
                        return;
                    }
                    let target = if snapped >= 0.95 {
                        1.0
                    } else if snapped <= 0.05 {
                        0.0
                    } else {
                        snapped
                    };
                    // A simple click on the current end of the pill toggles open <-> closed so a
                    // garage door can be opened or closed with Click -> Confirm.
                    let final_pos = if (target - d.data).abs() < 0.05 {
                        if d.data > 0.01 { 0.0 } else { 1.0 }
                    } else {
                        target
                    };
                    // Safety-critical covers (`cover@1` / `blind@1`) always arm the inline confirm
                    // strip on pointer release instead of sending immediately.
                    dispatch(
                        s,
                        Msg::SetCoverPosition {
                            path: path_drag.clone(),
                            position: final_pos,
                            commit: false,
                        },
                        tx,
                    );
                    dispatch(
                        s,
                        Msg::ArmCoverConfirm {
                            path: path_drag.clone(),
                            position: final_pos,
                        },
                        tx,
                    );
                }
            }
        })
        .on_key(move |s: &mut State, ev: &KeyEvent, tx: &mut Tx| {
            let next = match ev.key {
                Key::Right | Key::Up => Some((clamped + 0.1).min(1.0)),
                Key::Left | Key::Down => Some((clamped - 0.1).max(0.0)),
                Key::Enter => Some(if is_open { 0.0 } else { 1.0 }),
                _ => None,
            };
            if let Some(target) = next {
                // Keyboard moves arm the same confirm strip as a pointer release, so Enter or an
                // arrow key can never open a garage door without the second step.
                dispatch(
                    s,
                    Msg::SetCoverPosition {
                        path: path_key.clone(),
                        position: target,
                        commit: false,
                    },
                    tx,
                );
                dispatch(
                    s,
                    Msg::ArmCoverConfirm {
                        path: path_key.clone(),
                        position: target,
                    },
                    tx,
                );
                true
            } else {
                false
            }
        });

    let track = if k.narrow { track.w_full() } else { track.w(width) };
    track.child(slider_face(k, "cover", path, clamped, fill_color, readout))
}

/// Standard action button (`Unlock` / `Lock`, `Dismiss` / `Allow`).
#[allow(clippy::too_many_arguments)]
pub fn pill_action_button(
    k: &Kit,
    dark: bool,
    key: String,
    label: &str,
    glyph: Option<&'static Icon>,
    primary: bool,
    disabled: bool,
    on_press: impl Fn(&mut State, &mut Tx) + 'static,
) -> El {
    pill_action_button_sized(k, dark, key, label, glyph, primary, disabled, k.ctrl_h(), on_press)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn pill_action_button_sized(
    k: &Kit,
    dark: bool,
    key: String,
    label: &str,
    glyph: Option<&'static Icon>,
    primary: bool,
    disabled: bool,
    height: f32,
    on_press: impl Fn(&mut State, &mut Tx) + 'static,
) -> El {
    let hit_h = k.target_size(height);
    let emphasized = primary && !disabled;
    let fg = if emphasized { surface::primary_ink(dark) } else { k.c.text_base };

    let mut content = row().center().gap(6.0);
    if let Some(g) = glyph {
        content = content.child(
            icon(g, 13.0)
                .color(if disabled { k.c.icon_faint } else { fg })
                .a11y_hidden(),
        );
    }
    content = content.child(
        text(label)
            .font(k.ty.text_xsmall_medium)
            .color(if disabled { k.c.text_muted } else { fg })
            .nowrap()
            .a11y_hidden(),
    );

    let face = k.face(height);
    let face = if emphasized {
        surface::style_control_primary(face, dark)
    } else {
        surface::style_control_outset(face, false, dark)
    };
    let face = if disabled { face } else { face.hover(k.c.hover).press(k.c.pressed) };
    let mut btn = row().key(key)
        .role("button")
        .label(label)
        .disabled(disabled)
        .focusable(!disabled)
        .min_w(k.min_target())
        .h(hit_h)
        .px(15.0)
        .center()
        .press_scale(0.97)
        .press_brightness(if dark { 1.06 } else { 0.96 })
        .child(face)
        .child(content);
    if !disabled {
        btn = btn.on_press(on_press);
    }
    btn
}
