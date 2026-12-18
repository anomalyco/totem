//! Tactile full-pill controls crafted for consumer home control.
//!
//! - Unified light dimmer pill (`0%` = Off, `1%–100%` = On & dimmed; no redundant switch)
//! - Matching cover position fill-bar slider (`0%–100%`, same geometry as dimmer)
//! - Clean 34 pt full-pill action buttons (`Unlock` / `Lock`, `Dismiss` / `Allow`)

use rune::tok::motion;
use rune::{Color, Drag, El, Icon, Key, KeyEvent, Phase, TextStyle, Tx, el, icon, row, text};

use crate::view::Kit;
use crate::state::{Msg, State, dispatch};

pub const PILL_HEIGHT: f32 = 34.0;

/// Unified full-pill light dimmer (`0%` = Off, `1%–100%` = On & dimmed).
pub fn dimmer_pill(k: &Kit, dark: bool, path: &str, name: &str, level: f32, width: f32) -> El {
    let clamped = level.clamp(0.0, 1.0);
    let pct = (clamped * 100.0).round() as u32;
    let is_on = pct > 0;

    let fill_color = rune_theme_opencode::scale("amber", dark, 8);
    let track_bg = if dark { k.c.layer_02 } else { k.c.layer_03 };


    let fill_w = if is_on {
        (clamped * width).max(26.0)
    } else {
        0.0
    };
    let handle_x = (fill_w - 11.0).clamp(8.0, (width - 52.0).max(8.0));
    let handle_color = if dark {
        k.c.white.alpha(0.92)
    } else {
        k.c.black.alpha(0.55)
    };

    let readout = if is_on {
        format!("{pct}%")
    } else {
        "Off".to_owned()
    };

    let path_drag = path.to_owned();
    let path_key = path.to_owned();

    // `d.data` is the level this pill rendered when the press landed: the escape hatch that puts
    // the thumb back if the gesture is cancelled. Rune keeps it in the pointer's drag state for
    // the whole gesture and hands it back on every later phase, so a re-render mid-drag cannot
    // reset it: only `Phase::Down` writes it, and only from the level drawn right now.
    let height = k.target_size(PILL_HEIGHT);
    let mut track = el()
        .key(format!("dimmer-{path}"))
        .role("slider")
        .label(format!("{name} brightness"))
        .description(readout.clone())
        .focusable(true)
        .w(width)
        .h(height)
        .radius(height / 2.0)
        .fill(track_bg)
        .clip_rounded(height / 2.0)
        .motion(motion::SNAPPY)
        .on_drag(move |s: &mut State, d: &mut Drag, tx: &mut Tx| {
            let w = d.w.max(1.0);
            let frac = (d.x / w).clamp(0.0, 1.0);
            let snapped = if frac < 0.04 { 0.0 } else { frac };
            match d.phase {
                Phase::Down => {
                    d.data = level;
                    dispatch(
                        s,
                        Msg::SetDimmer {
                            path: path_drag.clone(),
                            level: snapped,
                            commit: false,
                        },
                        tx,
                    );
                }
                Phase::Move => {
                    tx.instant();
                    dispatch(
                        s,
                        Msg::SetDimmer {
                            path: path_drag.clone(),
                            level: snapped,
                            commit: false,
                        },
                        tx,
                    );
                }
                Phase::Up => {
                    // Escape, or anything else that took the gesture away, puts the light back
                    // where it was instead of committing where the pointer happened to be.
                    let final_level = if d.cancelled() { d.data } else { snapped };
                    dispatch(
                        s,
                        Msg::SetDimmer {
                            path: path_drag.clone(),
                            level: final_level,
                            commit: true,
                        },
                        tx,
                    );
                }
            }
        })
        .on_key(move |s: &mut State, ev: &KeyEvent, tx: &mut Tx| {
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
        });

    if is_on {
        track = track
            .child(
                el().key(format!("dimmer-fill-{path}"))
                    .absolute(0.0, 0.0)
                    .w(fill_w)
                    .h(height)
                    .radius(height / 2.0)
                    .fill(fill_color)
                    .a11y_hidden(),
            )
            .child(
                el().key(format!("dimmer-handle-{path}"))
                    .absolute(handle_x, (height - 16.0) / 2.0)
                    .w(3.0)
                    .h(16.0)
                    .radius(1.5)
                    .fill(handle_color)
                    .a11y_hidden(),
            );
    }

    track.child(
        row()
            .w_full()
            .h_full()
            .px(12.0)
            .center_y()
            .justify_end()
            .child(
                text(readout)
                    .font(TextStyle::new(11.5, 550.0).mono().lh(15.0))
                    .color(k.c.text_base)
                    .a11y_hidden(),
            ),
    )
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
pub fn cover_status_badge_keyed(
    k: &Kit,
    dark: bool,
    key: String,
    label: &str,
    tone: CoverBadgeTone,
) -> El {
    let (bg, _border, fg) = match tone {
        CoverBadgeTone::Resting => (k.c.layer_02, k.c.border_muted, k.c.text_muted),
        CoverBadgeTone::Motion => (k.c.layer_02, k.c.border_base, k.c.text_muted),
        CoverBadgeTone::Warning => (k.c.layer_02, k.c.warning.border, k.c.text_base),
        CoverBadgeTone::Critical => (k.c.danger.bg.alpha(0.14), k.c.danger.border, k.c.text_base),
    };
    let _ = dark;

    el()
        .key(key)
        .role("status")
        .label(label.to_owned())
        .h(20.0)
        .px(8.0)
        .radius(10.0)
        .fill(bg)
        .child(
            row()
                .w_full()
                .h_full()
                .center_y()
                .child(
                    text(label)
                        .font(TextStyle::new(11.0, 600.0).lh(14.0))
                        .color(fg)
                        .nowrap(),
                ),
        )
}

/// Clean full-pill position fill-bar slider for garage doors and covers (`0%–100%`).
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

    let fill_color = rune_theme_opencode::scale("cobalt", dark, if dark { 7 } else { 6 });
    let track_bg = if dark { k.c.layer_02 } else { k.c.layer_03 };


    let fill_w = if is_open {
        (clamped * width).max(26.0)
    } else {
        0.0
    };
    let handle_x = (fill_w - 11.0).clamp(8.0, (width - 56.0).max(8.0));
    let handle_color = if dark {
        k.c.white.alpha(0.92)
    } else {
        k.c.black.alpha(0.55)
    };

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
    let mut track = el()
        .key(format!("cover-slider-{path}"))
        .role("slider")
        .label(format!("{name} position"))
        .description(readout.clone())
        .focusable(true)
        .w(width)
        .h(height)
        .radius(height / 2.0)
        .fill(track_bg)
        .clip_rounded(height / 2.0)
        .motion(motion::SNAPPY)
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

    if is_open {
        track = track
            .child(
                el().key(format!("cover-fill-{path}"))
                    .absolute(0.0, 0.0)
                    .w(fill_w)
                    .h(height)
                    .radius(height / 2.0)
                    .fill(fill_color)
                    .a11y_hidden(),
            )
            .child(
                el().key(format!("cover-handle-{path}"))
                    .absolute(handle_x, (height - 16.0) / 2.0)
                    .w(3.0)
                    .h(16.0)
                    .radius(1.5)
                    .fill(handle_color)
                    .a11y_hidden(),
            );
    } else {
        // Subtle left-end handle resting at 0% so the fill-bar affordance reads immediately.
        track = track.child(
            el().key(format!("cover-rest-handle-{path}"))
                .absolute(10.0, (height - 16.0) / 2.0)
                .w(3.0)
                .h(16.0)
                .radius(1.5)
                .fill(k.c.border_strong)
                .a11y_hidden(),
        );
    }

    track.child(
        row()
            .w_full()
            .h_full()
            .px(12.0)
            .center_y()
            .justify_end()
            .child(
                text(readout)
                    .font(TextStyle::new(11.5, 550.0).mono().lh(15.0))
                    .color(k.c.text_base)
                    .a11y_hidden(),
            ),
    )
}

/// Crisp 34 pt full-pill action button (`Unlock` / `Lock`, `Dismiss` / `Allow`).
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
        PILL_HEIGHT,
        16.0,
        on_press,
    )
}

/// Compact 30 pt full-pill action button (`+ New routine`, `Save routine`, `Set up`).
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
    pill_action_button_sized(k, dark, key, label, glyph, primary, disabled, 30.0, 13.0, on_press)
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
    let compact_touch = k.narrow && height <= 30.0;
    let vis_h = if compact_touch { 34.0 } else { hit_h };
    let radius = vis_h / 2.0;
    let (bg, _border, fg) = if disabled && primary {
        (super::surface::control(dark), Color::TRANSPARENT, k.c.text_faint)
    } else if primary {
        (k.c.bg_inverse, Color::TRANSPARENT, k.c.text_inverse)
    } else {
        (super::surface::control(dark), Color::TRANSPARENT, k.c.text_base)
    };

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

    let mut btn = if compact_touch {
        let visual_pill = super::surface::style_pill_3d(
            el().h(vis_h).px(px.max(14.0)).center().radius(radius),
            bg,
            primary,
            dark,
        )
        .child(content);
        super::surface::tactile_press(
            el().key(key)
                .role("button")
                .label(label)
                .disabled(disabled)
                .focusable(!disabled)
                .min_w(hit_h)
                .h(hit_h)
                .center()
                .child(visual_pill),
            0.96,
            dark,
        )
    } else {
        super::surface::tactile_press(
            super::surface::style_pill_3d(
                el().key(key)
                    .role("button")
                    .label(label)
                    .disabled(disabled)
                    .focusable(!disabled)
                    .h(vis_h)
                    .px(px)
                    .center()
                    .radius(radius),
                bg,
                primary,
                dark,
            )
            .hover(if primary { k.c.contrast_hover } else { k.c.hover })
            .press(if primary { k.c.contrast_pressed } else { k.c.pressed })
            .child(content),
            0.97,
            dark,
        )
    };

    if !disabled {
        btn = btn.on_press(on_press);
    }
    btn
}
