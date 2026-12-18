//! Shared device faders, switches and actions.

use rune::tok::motion;
use std::time::Duration;

use rune::{Color, Drag, El, Haptic, Icon, ImpactStrength, Key, KeyEvent, Phase, TextStyle, Tx, el, icon, row, text};

use crate::view::{Kit, surface};
use crate::state::{Msg, State, dispatch};

pub const PILL_HEIGHT: f32 = 32.0;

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
        .center()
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

    let fill_color = surface::brass(k.dark);
    let hit_h = k.target_size(PILL_HEIGHT);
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
        .w(width)
        .h(hit_h)
        .press_brightness(1.05);
    if k.narrow {
        track = track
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
        track = track.on_drag(move |s: &mut State, d: &mut Drag, tx: &mut Tx| {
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
    track.child(slider_face(k, "dimmer", path, width, clamped, fill_color, readout)).on_key(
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

/// Share the face only. Covers keep their separate arming and cancellation logic.
fn slider_face(
    k: &Kit,
    prefix: &str,
    path: &str,
    width: f32,
    level: f32,
    accent: Color,
    readout: String,
) -> El {
    let dark = k.dark;
    let height = k.target_size(PILL_HEIGHT);
    let inner = PILL_HEIGHT - 4.0;
    let active = (level * 100.0).round() > 0.0;
    let max_fill = (width - 4.0).max(0.0);
    let thumb = (width - 8.0).clamp(0.0, 16.0);
    let fill = if active { (level * max_fill).max(thumb + 4.0).min(max_fill) } else { 0.0 };
    let x = (fill - thumb).clamp(4.0, (width - thumb - 4.0).max(4.0));
    let mut groove = surface::style_segment_track(
        el().absolute(0.0, (height - PILL_HEIGHT) / 2.0).size(width, PILL_HEIGHT).a11y_hidden(),
        dark,
    );
    if active {
        groove = groove.child(surface::style_slider_fill(
            el().key(format!("{prefix}-fill-{path}")).absolute(2.0, 2.0).size(fill, inner).a11y_hidden(),
            accent,
            6.0,
            dark,
        ));
    }
    for quarter in [0.25, 0.5, 0.75] {
        groove = groove.child(
            el().absolute(width * quarter - 0.5, 13.0)
                .size(1.0, 6.0)
                .fill(surface::hairline(dark))
                .a11y_hidden(),
        );
    }
    let handle = if prefix == "cover" && !active { "rest-handle" } else { "handle" };
    groove = groove.child(
        surface::style_slider_thumb(
            el().key(format!("{prefix}-{handle}-{path}")).absolute(x, 4.0).size(thumb, 24.0).a11y_hidden(),
            surface::R_THUMB,
            dark,
        )
        .center()
        .child(el().size(1.0, 10.0).fill(surface::srgba(0, 0, 0, 0.32))),
    );
    // Place the label in the longer of the two clear spans either side of the cap.
    let on_fill = x > width - x - thumb;
    let label = row().w_full().h_full().px(14.0).center_y();
    let label = if on_fill { label.justify_start() } else { label.justify_end() };
    el().w_full().h_full().a11y_hidden().child(groove).child(label.child(
        text(readout).font(k.ty.text_xsmall_medium.features("'tnum' 1")).color(if on_fill {
            surface::primary_ink(dark)
        } else {
            k.c.text_base
        }),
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

    let fill_color = surface::silver(dark);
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
    let height = k.target_size(PILL_HEIGHT);
    let track = el()
        .key(format!("cover-slider-{path}"))
        .role("slider")
        .label(format!("{name} position"))
        .description(readout.clone())
        .focusable(true)
        .w(width)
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

    track.child(slider_face(k, "cover", path, width, clamped, fill_color, readout))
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
    pill_action_button_sized(
        k,
        dark,
        key,
        label,
        glyph,
        primary,
        disabled,
        surface::H_MD,
        16.0,
        on_press,
    )
}

/// Compact face with a full touch target on phones.
#[allow(clippy::too_many_arguments)]
pub fn pill_action_button_compact(
    k: &Kit,
    dark: bool,
    key: String,
    label: &str,
    glyph: Option<&'static Icon>,
    primary: bool,
    disabled: bool,
    on_press: impl Fn(&mut State, &mut Tx) + 'static,
) -> El {
    pill_action_button_sized(k, dark, key, label, glyph, primary, disabled, surface::H_SM, 13.0, on_press)
}

#[allow(clippy::too_many_arguments)]
fn pill_action_button_sized(
    k: &Kit,
    dark: bool,
    key: String,
    label: &str,
    glyph: Option<&'static Icon>,
    primary: bool,
    disabled: bool,
    height: f32,
    px: f32,
    on_press: impl Fn(&mut State, &mut Tx) + 'static,
) -> El {
    let hit_h = k.target_size(height);
    let compact_touch = k.narrow && height == surface::H_SM;
    let vis_h = if compact_touch { surface::H_SM } else { hit_h };
    let emphasized = primary && !disabled;
    let fg = if emphasized { surface::primary_ink(dark) } else { k.c.text_base };

    let mut content = row().center_y().gap(6.0);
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
            .color(if disabled { k.c.text_faint } else { fg })
            .nowrap()
            .a11y_hidden(),
    );

    let pad_x = if primary { px.max(18.0) } else { px.max(14.0) };
    let make_surface = |n: El| {
        let styled = if emphasized {
            surface::style_control_primary(n, dark)
        } else {
            surface::style_control_outset(n, false, dark)
        };
        if disabled { styled } else { styled.hover(k.c.hover).press(k.c.pressed) }
    };
    let mut btn = if compact_touch {
        let face = make_surface(el().h(vis_h).px(pad_x).center()).child(content);
        el().key(key)
            .role("button")
            .label(label)
            .disabled(disabled)
            .focusable(!disabled)
            .min_w(hit_h)
            .h(hit_h)
            .center()
            .press_scale(0.96)
            .press_brightness(if dark { 1.06 } else { 0.96 })
            .child(face)
    } else {
        make_surface(
            el().key(key)
                .role("button")
                .label(label)
                .disabled(disabled)
                .focusable(!disabled)
                .h(vis_h)
                .px(pad_x)
                .center(),
        )
        .press_scale(0.97)
        .child(content)
    };

    if !disabled {
        btn = btn.on_press(on_press);
    }
    btn
}
