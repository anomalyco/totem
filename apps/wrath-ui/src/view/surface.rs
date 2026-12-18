//! Unified 4-tier materiality palette and home/device iconography.
//!
//! Global overhead key light at 12:00 (top highlights, bottom shadows) across all tiers:
//! - Tier 0: Canvas ground (`style_canvas`).
//! - Tier 1: Quiet elevated container cards (`style_card`) for Settings, Activity, Routines,
//!   and room groups: soft dual-layer shadow and subtle top rim, never a chunky keycap bevel.
//! - Tier 2: Tactile physical controls: reserved strictly for device tiles, machined sliders,
//!   switches, the colour wheel thumb, and high-gravity approval cards.
//! - Tier 3: Native floating translucent iOS tab bar (`WrathTabBar.swift`).
//!
//! Non-instrument chrome (filter chips, segmented controls, row actions, icon buttons, and
//! primary CTAs) stays flat and crisp using 3 visual heights (S=28, M=34, L=44) and capsules.

use rune::{Color, El, Icon, Shadow, Spring};

use crate::devices::model::DeviceKind;

/// Squircle corner radius for top-level container cards and device tiles.
pub(super) const R_PAGE: f32 = 20.0;
/// Squircle corner radius for nested cards, clock groups, and confirm strips.
pub(super) const R_INNER: f32 = 14.0;

/// Strict button and control visual heights (wrapped in 44 pt hit targets on touch).
pub(super) const H_SM: f32 = 28.0;
pub(super) const H_MD: f32 = 34.0;
pub(super) const H_LG: f32 = 44.0;

/// Converts 8-bit sRGB channels with alpha into Rune's linear sRGB `Color`.
pub(super) fn srgba(r: u8, g: u8, b: u8, a: f32) -> Color {
    fn to_lin(v: u8) -> f32 {
        let c = f32::from(v) / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    }
    Color { r: to_lin(r), g: to_lin(g), b: to_lin(b), a }
}

/// Converts opaque 8-bit sRGB channels into Rune's linear sRGB `Color`.
fn srgb(r: u8, g: u8, b: u8) -> Color {
    srgba(r, g, b, 1.0)
}

/// Smoothly interpolates two 8-bit sRGB triples in perceptual sRGB space, then converts to linear.
fn lerp_srgb(a: (u8, u8, u8), b: (u8, u8, u8), t: f32) -> Color {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    srgb(mix(a.0, b.0), mix(a.1, b.1), mix(a.2, b.2))
}

/// Linearly blends two `Color`s in linear space.
pub(super) fn mix_color(a: Color, b: Color, t: f32) -> Color {
    let t = t.clamp(0.0, 1.0);
    Color {
        r: a.r + (b.r - a.r) * t,
        g: a.g + (b.g - a.g) * t,
        b: a.b + (b.b - a.b) * t,
        a: a.a + (b.a - a.a) * t,
    }
}

/// Returns `c` with its alpha replaced.
pub(super) const fn with_alpha(c: Color, a: f32) -> Color {
    Color { r: c.r, g: c.g, b: c.b, a }
}

/// Converts HSV (`hue_deg` in 0..360, `sat` in 0..1, full value) into Rune's linear sRGB `Color`.
pub(super) fn hsv_to_color(hue_deg: f64, sat: f64) -> Color {
    let h = hue_deg.rem_euclid(360.0) / 60.0;
    let s = sat.clamp(0.0, 1.0);
    let c = s;
    let x = c * (1.0 - (h % 2.0 - 1.0).abs());
    let (r1, g1, b1) = match h as i32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let m = 1.0 - c;
    let to_u8 = |v: f64| ((v + m).clamp(0.0, 1.0) * 255.0).round() as u8;
    srgb(to_u8(r1), to_u8(g1), to_u8(b1))
}

/// Tier 0: primary window canvas background.
pub(super) fn canvas(dark: bool) -> Color {
    if dark { srgb(18, 18, 20) } else { srgb(242, 242, 245) }
}

/// Tier 0: subtle overhead vertical tone on the root canvas.
pub(super) fn style_canvas(node: El, dark: bool) -> El {
    if dark {
        node.fill(srgb(17, 17, 19))
            .gradient(srgb(19, 19, 21), srgb(16, 16, 18))
    } else {
        node.fill(srgb(242, 242, 245))
            .gradient(srgb(242, 242, 245), srgb(234, 234, 239))
    }
}

/// Tier 1: quiet elevated container card (Settings, Activity, Routines, expanded/room cards).
///
/// Never attach `clip_rounded()` directly to an element styled with outer shadows.
pub(super) fn style_card(node: El, dark: bool, radius: f32) -> El {
    if dark {
        node.radius(radius)
            .continuous_corners()
            .fill(srgb(30, 30, 34))
            .gradient(srgb(32, 32, 36), srgb(28, 28, 32))
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: srgba(255, 255, 255, 0.055),
                inset: true,
            })
            .box_shadow(Shadow {
                x: 0.0,
                y: 0.0,
                blur: 0.0,
                spread: 1.0,
                color: srgba(255, 255, 255, 0.025),
                inset: true,
            })
            .box_shadow(Shadow {
                x: 0.0,
                y: 2.0,
                blur: 6.0,
                spread: -1.0,
                color: srgba(0, 0, 0, 0.38),
                inset: false,
            })
            .box_shadow(Shadow {
                x: 0.0,
                y: 8.0,
                blur: 20.0,
                spread: -4.0,
                color: srgba(0, 0, 0, 0.28),
                inset: false,
            })
    } else {
        node.radius(radius)
            .continuous_corners()
            .fill(srgb(255, 255, 255))
            .box_shadow(Shadow {
                x: 0.0,
                y: 0.0,
                blur: 0.0,
                spread: 1.0,
                color: srgba(0, 0, 0, 0.045),
                inset: false,
            })
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 3.0,
                spread: 0.0,
                color: srgba(0, 0, 0, 0.05),
                inset: false,
            })
            .box_shadow(Shadow {
                x: 0.0,
                y: 6.0,
                blur: 16.0,
                spread: -4.0,
                color: srgba(0, 0, 0, 0.06),
                inset: false,
            })
    }
}

/// Applies Tier 2 physical 3D keycap bevels strictly for tactile hardware instruments.
fn apply_3d_lift(node: El, bevel_top: Color, dark: bool) -> El {
    node.box_shadow(Shadow {
        x: 0.0,
        y: 1.0,
        blur: 0.5,
        spread: 0.0,
        color: bevel_top,
        inset: true,
    })
    .box_shadow(Shadow {
        x: 0.0,
        y: -1.0,
        blur: 0.5,
        spread: 0.0,
        color: srgba(0, 0, 0, if dark { 0.42 } else { 0.12 }),
        inset: true,
    })
    .box_shadow(Shadow {
        x: 0.0,
        y: 1.0,
        blur: 1.0,
        spread: 0.0,
        color: srgba(0, 0, 0, if dark { 0.32 } else { 0.08 }),
        inset: false,
    })
    .box_shadow(Shadow {
        x: 0.0,
        y: 4.0,
        blur: 10.0,
        spread: -2.0,
        color: srgba(0, 0, 0, if dark { 0.40 } else { 0.08 }),
        inset: false,
    })
}

/// Flat primary CTA contact shadow (never a chunky 3D bevel).
pub(super) fn style_primary_cta(node: El, fill: Color, dark: bool) -> El {
    node.fill(fill).continuous_corners().box_shadow(Shadow {
        x: 0.0,
        y: 1.0,
        blur: 2.0,
        spread: 0.0,
        color: srgba(0, 0, 0, if dark { 0.24 } else { 0.14 }),
        inset: false,
    })
}

/// Tier 2 resting physical device tile on Home.
pub(super) fn style_tile_rest(node: El, dark: bool, radius: f32) -> El {
    if dark {
        apply_3d_lift(
            node.radius(radius)
                .continuous_corners()
                .fill(srgb(34, 34, 39))
                .gradient(srgb(38, 38, 43), srgb(30, 30, 34)),
            srgba(255, 255, 255, 0.08),
            true,
        )
    } else {
        apply_3d_lift(
            node.radius(radius)
                .continuous_corners()
                .fill(srgb(252, 252, 254))
                .gradient(srgb(255, 255, 255), srgb(244, 244, 247)),
            srgba(255, 255, 255, 0.96),
            false,
        )
    }
}

/// Tier 2 active/resting physical device tile surface.
///
/// Active tiles stay calm smoked stone/graphite whose brightness scales smoothly with lamp level,
/// reserving crisp hue for the inset icon well and machined slider fill.
pub(super) fn style_device_surface(
    node: El,
    kind: DeviceKind,
    active: bool,
    climate_mode: Option<&str>,
    intensity: f32,
    dark: bool,
    radius: f32,
) -> El {
    if !active {
        return style_tile_rest(node, dark, radius);
    }
    let t = intensity.clamp(0.08, 1.0);
    let (top, bottom, wash, wash_alpha, bevel) = match kind {
        DeviceKind::Light => if dark {
            (
                lerp_srgb((44, 42, 39), (68, 60, 47), t),
                lerp_srgb((34, 33, 31), (52, 46, 36), t),
                srgb(255, 228, 172),
                0.015 + 0.045 * t,
                srgba(255, 244, 220, 0.08 + 0.05 * t),
            )
        } else {
            (
                lerp_srgb((255, 254, 250), (255, 248, 232), t),
                lerp_srgb((248, 246, 240), (250, 239, 212), t),
                srgb(255, 212, 118),
                0.02 + 0.045 * t,
                srgba(255, 255, 255, 0.96),
            )
        },
        DeviceKind::Fan => if dark {
            (
                lerp_srgb((38, 44, 47), (46, 57, 63), t),
                lerp_srgb((30, 35, 38), (36, 45, 50), t),
                srgb(172, 224, 248),
                0.015 + 0.03 * t,
                srgba(216, 242, 255, 0.085 + 0.03 * t),
            )
        } else {
            (
                lerp_srgb((248, 252, 255), (238, 248, 254), t),
                lerp_srgb((239, 246, 251), (226, 242, 251), t),
                srgb(120, 204, 246),
                0.02 + 0.035 * t,
                srgba(255, 255, 255, 0.96),
            )
        },
        DeviceKind::Switch | DeviceKind::Outlet => if dark {
            (
                srgb(39, 49, 43),
                srgb(31, 39, 34),
                srgb(160, 228, 182),
                0.025,
                srgba(212, 246, 224, 0.085),
            )
        } else {
            (
                srgb(245, 252, 247),
                srgb(234, 247, 238),
                srgb(120, 210, 150),
                0.03,
                srgba(255, 255, 255, 0.96),
            )
        },
        DeviceKind::Lock | DeviceKind::GarageDoor | DeviceKind::Cover | DeviceKind::Blind => if dark {
            (
                srgb(56, 46, 36),
                srgb(44, 36, 28),
                srgb(248, 206, 148),
                0.03,
                srgba(255, 232, 196, 0.095),
            )
        } else {
            (
                srgb(255, 249, 240),
                srgb(250, 240, 224),
                srgb(244, 186, 108),
                0.035,
                srgba(255, 255, 255, 0.96),
            )
        },
        DeviceKind::Thermostat => match climate_mode {
            Some("heat") => if dark {
                (
                    srgb(56, 41, 37),
                    srgb(44, 32, 29),
                    srgb(248, 174, 148),
                    0.03,
                    srgba(255, 218, 204, 0.095),
                )
            } else {
                (
                    srgb(255, 247, 244),
                    srgb(250, 236, 230),
                    srgb(248, 154, 126),
                    0.035,
                    srgba(255, 255, 255, 0.96),
                )
            },
            _ => if dark {
                (
                    srgb(38, 47, 56),
                    srgb(30, 37, 45),
                    srgb(164, 208, 248),
                    0.03,
                    srgba(214, 234, 255, 0.095),
                )
            } else {
                (
                    srgb(245, 250, 255),
                    srgb(234, 243, 252),
                    srgb(126, 188, 248),
                    0.035,
                    srgba(255, 255, 255, 0.96),
                )
            },
        },
        _ => if dark {
            (
                srgb(39, 47, 55),
                srgb(31, 38, 44),
                srgb(168, 208, 248),
                0.025,
                srgba(216, 234, 255, 0.085),
            )
        } else {
            (
                srgb(246, 250, 255),
                srgb(236, 244, 252),
                srgb(132, 190, 248),
                0.03,
                srgba(255, 255, 255, 0.96),
            )
        },
    };
    let styled = node
        .radius(radius)
        .continuous_corners()
        .fill(bottom)
        .gradient(top, bottom)
        .radial_gradient(
            [0.24, 0.24],
            190.0,
            [
                (0.0, with_alpha(wash, wash_alpha)),
                (0.75, with_alpha(wash, wash_alpha * 0.2)),
                (1.0, Color::TRANSPARENT),
            ],
        );
    apply_3d_lift(styled, bevel, dark)
}

/// Tactile physical press-down motion for interactive tiles.
pub(super) fn tactile_press(node: El, scale: f32, dark: bool) -> El {
    node.press_scale(scale)
        .press_offset(0.0, 1.0)
        .press_brightness(if dark { 1.04 } else { 0.985 })
        .press_motion(Spring::new(0.12, 0.0), Spring::new(0.28, 0.12))
}

/// Carved inset circular icon well: recessed into the Tier 2 tile face and softly backlit when on.
pub(super) fn style_badge(
    node: El,
    active: bool,
    kind: DeviceKind,
    intensity: f32,
    climate_mode: Option<&str>,
    dark: bool,
) -> El {
    let t = intensity.clamp(0.12, 1.0);
    let fill = if !active {
        if dark { srgb(20, 20, 23) } else { srgb(226, 226, 232) }
    } else {
        match kind {
            DeviceKind::Light => if dark {
                lerp_srgb((36, 31, 22), (56, 44, 24), t)
            } else {
                lerp_srgb((242, 236, 220), (242, 224, 176), t)
            },
            DeviceKind::Fan => if dark {
                lerp_srgb((24, 34, 38), (29, 46, 54), t)
            } else {
                srgb(212, 234, 246)
            },
            DeviceKind::Switch | DeviceKind::Outlet => if dark {
                srgb(24, 38, 29)
            } else {
                srgb(214, 238, 222)
            },
            DeviceKind::Lock | DeviceKind::GarageDoor | DeviceKind::Cover | DeviceKind::Blind => if dark {
                srgb(44, 34, 22)
            } else {
                srgb(244, 226, 198)
            },
            DeviceKind::Thermostat => match climate_mode {
                Some("heat") => if dark { srgb(44, 29, 24) } else { srgb(246, 222, 212) },
                _ => if dark { srgb(24, 34, 44) } else { srgb(214, 230, 246) },
            },
            _ => if dark { srgb(25, 34, 43) } else { srgb(216, 231, 246) },
        }
    };
    node.continuous_corners()
        .fill(fill)
        .box_shadow(Shadow {
            x: 0.0,
            y: 1.5,
            blur: 3.5,
            spread: 0.0,
            color: srgba(0, 0, 0, if dark { 0.62 } else { 0.16 }),
            inset: true,
        })
        .box_shadow(Shadow {
            x: 0.0,
            y: -1.0,
            blur: 0.5,
            spread: 0.0,
            color: if dark {
                srgba(255, 255, 255, if active { 0.08 + 0.04 * t } else { 0.06 })
            } else {
                srgba(255, 255, 255, 0.92)
            },
            inset: true,
        })
}

/// Tier 2 concave 5-stop machined slider groove (12:00 overhead light: dark top overhang, bright
/// bottom inner bounce, and crisp bottom outer lip on the card plane).
pub(super) fn style_slider_track(node: El, radius: f32, dark: bool) -> El {
    let pi = std::f32::consts::PI;
    if dark {
        node.radius(radius)
            .fill(srgb(16, 16, 19))
            .linear_gradient(
                pi,
                [
                    (0.00, srgb(11, 11, 13)),
                    (0.35, srgb(16, 16, 19)),
                    (0.50, srgb(20, 20, 24)),
                    (0.65, srgb(25, 25, 30)),
                    (1.00, srgb(32, 32, 38)),
                ],
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.5,
                blur: 2.5,
                spread: 0.0,
                color: srgba(0, 0, 0, 0.82),
                inset: true,
            })
            .box_shadow(Shadow {
                x: 0.0,
                y: -1.0,
                blur: 1.5,
                spread: 0.0,
                color: srgba(255, 255, 255, 0.08),
                inset: true,
            })
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: srgba(255, 255, 255, 0.055),
                inset: false,
            })
    } else {
        node.radius(radius)
            .fill(srgb(222, 222, 228))
            .linear_gradient(
                pi,
                [
                    (0.00, srgb(200, 200, 206)),
                    (0.35, srgb(213, 213, 218)),
                    (0.50, srgb(223, 223, 228)),
                    (0.65, srgb(232, 232, 236)),
                    (1.00, srgb(242, 242, 245)),
                ],
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.5,
                blur: 2.0,
                spread: 0.0,
                color: srgba(0, 0, 0, 0.30),
                inset: true,
            })
            .box_shadow(Shadow {
                x: 0.0,
                y: -1.0,
                blur: 1.5,
                spread: 0.0,
                color: srgba(255, 255, 255, 0.90),
                inset: true,
            })
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: srgba(255, 255, 255, 0.85),
                inset: false,
            })
    }
}

/// Tier 2 convex raised active fill bar sitting inside a machined slider groove.
pub(super) fn style_slider_fill(node: El, accent: Color, radius: f32, dark: bool) -> El {
    let pi = std::f32::consts::PI;
    let white = srgb(255, 255, 255);
    let black = srgb(0, 0, 0);
    let top = mix_color(accent, white, 0.18);
    let bottom = mix_color(accent, black, 0.22);
    node.radius(radius)
        .fill(accent)
        .linear_gradient(pi, [(0.0, top), (0.45, accent), (1.0, bottom)])
        .box_shadow(Shadow {
            x: 0.0,
            y: 1.0,
            blur: 0.0,
            spread: 0.0,
            color: srgba(255, 255, 255, if dark { 0.34 } else { 0.50 }),
            inset: true,
        })
        .box_shadow(Shadow {
            x: 0.0,
            y: -1.0,
            blur: 1.0,
            spread: 0.0,
            color: srgba(0, 0, 0, 0.34),
            inset: true,
        })
        .box_shadow(Shadow {
            x: 0.0,
            y: 1.0,
            blur: 1.5,
            spread: 0.0,
            color: srgba(0, 0, 0, 0.38),
            inset: false,
        })
}

/// Tier 2 machined convex fader thumb cap with optional recessed grip ridges and engage lift.
pub(super) fn style_slider_thumb(node: El, radius: f32, engaged: bool, dark: bool) -> El {
    let pi = std::f32::consts::PI;
    let (drop_y, drop_blur, drop_a) = if engaged {
        (5.0, 12.0, if dark { 0.58 } else { 0.28 })
    } else {
        (2.5, 6.0, if dark { 0.50 } else { 0.22 })
    };
    let styled = if dark {
        node.radius(radius)
            .fill(srgb(54, 54, 61))
            .linear_gradient(
                pi,
                [
                    (0.0, srgb(76, 76, 86)),
                    (0.35, srgb(58, 58, 66)),
                    (0.75, srgb(44, 44, 50)),
                    (1.0, srgb(32, 32, 38)),
                ],
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: srgba(255, 255, 255, 0.22),
                inset: true,
            })
            .box_shadow(Shadow {
                x: 0.0,
                y: -1.0,
                blur: 1.0,
                spread: 0.0,
                color: srgba(0, 0, 0, 0.65),
                inset: true,
            })
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 1.0,
                spread: 0.0,
                color: srgba(0, 0, 0, 0.60),
                inset: false,
            })
            .box_shadow(Shadow {
                x: 0.0,
                y: drop_y,
                blur: drop_blur,
                spread: -1.0,
                color: srgba(0, 0, 0, drop_a),
                inset: false,
            })
    } else {
        node.radius(radius)
            .fill(srgb(240, 240, 244))
            .linear_gradient(
                pi,
                [
                    (0.0, srgb(252, 252, 254)),
                    (0.40, srgb(240, 240, 244)),
                    (0.80, srgb(228, 228, 234)),
                    (1.0, srgb(210, 210, 218)),
                ],
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 0.0,
                spread: 0.0,
                color: srgba(255, 255, 255, 0.96),
                inset: true,
            })
            .box_shadow(Shadow {
                x: 0.0,
                y: -1.0,
                blur: 1.0,
                spread: 0.0,
                color: srgba(0, 0, 0, 0.20),
                inset: true,
            })
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 1.0,
                spread: 0.0,
                color: srgba(0, 0, 0, 0.26),
                inset: false,
            })
            .box_shadow(Shadow {
                x: 0.0,
                y: drop_y,
                blur: drop_blur,
                spread: -1.0,
                color: srgba(0, 0, 0, drop_a),
                inset: false,
            })
    };
    if engaged { styled.scale(1.08) } else { styled }
}

/// High-gravity warm Tier 2 card styling for pending approval prompts.
pub(super) fn style_approval_card(node: El, dark: bool, radius: f32) -> El {
    if dark {
        apply_3d_lift(
            node.radius(radius)
                .continuous_corners()
                .fill(srgb(46, 38, 30))
                .gradient(srgb(54, 44, 34), srgb(40, 33, 26)),
            srgba(255, 222, 178, 0.11),
            true,
        )
    } else {
        apply_3d_lift(
            node.radius(radius)
                .continuous_corners()
                .fill(srgb(255, 249, 240))
                .gradient(srgb(255, 251, 245), srgb(252, 241, 224)),
            srgba(255, 255, 255, 0.96),
            false,
        )
    }
}

/// Slightly lifted sidebar/chrome background.
pub(super) fn chrome(dark: bool) -> Color {
    if dark { srgb(24, 24, 27) } else { srgb(235, 235, 242) }
}

/// Resting grouped card or tile surface.
pub(super) fn card(dark: bool) -> Color {
    if dark { srgb(33, 33, 37) } else { srgb(255, 255, 255) }
}

/// Subtle tonal surface for controls, pills, and secondary buttons.
pub(super) fn control(dark: bool) -> Color {
    if dark { srgb(44, 44, 50) } else { srgb(230, 230, 236) }
}

/// Selected/active segment inside a control group.
pub(super) fn control_active(dark: bool) -> Color {
    if dark { srgb(68, 68, 76) } else { srgb(255, 255, 255) }
}

/// Whisper-thin inset divider inside grouped lists.
pub(super) fn hairline(dark: bool) -> Color {
    if dark { srgb(46, 46, 52) } else { srgb(228, 228, 234) }
}

/// Soft amber backing for compact inline warning strips.
pub(super) fn warn_tint(dark: bool) -> Color {
    if dark { srgb(32, 26, 17) } else { srgb(255, 245, 226) }
}

/// Semantic `(tile_fill, badge_fill, icon_color)` for a device tile or row badge.
pub(super) fn device_palette(kind: DeviceKind, active: bool, climate_mode: Option<&str>, dark: bool) -> (Color, Color, Color) {
    if active {
        return match kind {
            DeviceKind::Light => if dark {
                (srgb(42, 34, 18), srgb(68, 52, 22), srgb(245, 192, 86))
            } else {
                (srgb(255, 248, 230), srgb(255, 233, 178), srgb(184, 118, 0))
            },
            DeviceKind::Fan => if dark {
                (srgb(19, 36, 44), srgb(28, 58, 72), srgb(120, 198, 240))
            } else {
                (srgb(232, 248, 255), srgb(196, 236, 254), srgb(0, 126, 176))
            },
            DeviceKind::Switch | DeviceKind::Outlet => if dark {
                (srgb(19, 38, 26), srgb(28, 60, 40), srgb(104, 198, 138))
            } else {
                (srgb(234, 250, 239), srgb(198, 240, 212), srgb(22, 138, 66))
            },
            DeviceKind::Lock | DeviceKind::GarageDoor | DeviceKind::Cover | DeviceKind::Blind => if dark {
                (srgb(40, 30, 18), srgb(66, 48, 24), srgb(238, 168, 82))
            } else {
                (srgb(255, 245, 228), srgb(255, 228, 182), srgb(192, 108, 0))
            },
            DeviceKind::Thermostat => match climate_mode {
                Some("heat") => if dark {
                    (srgb(42, 24, 20), srgb(68, 36, 28), srgb(236, 136, 108))
                } else {
                    (srgb(255, 240, 236), srgb(255, 216, 206), srgb(204, 62, 32))
                },
                _ => if dark {
                    (srgb(19, 32, 46), srgb(28, 50, 74), srgb(118, 184, 242))
                } else {
                    (srgb(234, 245, 255), srgb(198, 226, 255), srgb(0, 108, 218))
                },
            },
            DeviceKind::MediaPlayer | DeviceKind::Camera | DeviceKind::Irrigation | DeviceKind::Valve => if dark {
                (srgb(20, 31, 46), srgb(30, 48, 72), srgb(104, 180, 255))
            } else {
                (srgb(235, 245, 255), srgb(202, 226, 255), srgb(0, 108, 218))
            },
            _ => if dark {
                (srgb(20, 36, 28), srgb(30, 56, 42), srgb(82, 214, 138))
            } else {
                (srgb(234, 250, 241), srgb(198, 240, 216), srgb(22, 138, 66))
            },
        };
    }
    let muted_fg = if dark { srgb(148, 148, 158) } else { srgb(112, 112, 122) };
    (card(dark), control(dark), muted_fg)
}

/// Crisp 20x20 stroke icons (round caps/joins, 1.8 stroke width) tuned for a home app.
pub(super) fn device_icon(kind: DeviceKind, name: &str) -> &'static Icon {
    let lower = name.to_ascii_lowercase();
    if lower.contains("window") {
        return &ICON_WINDOW;
    }
    match kind {
        DeviceKind::Light => &ICON_BULB,
        DeviceKind::Fan => &ICON_FAN,
        DeviceKind::Thermostat => &ICON_THERMOSTAT,
        DeviceKind::Lock => &ICON_LOCK,
        DeviceKind::GarageDoor => &ICON_DOOR,
        DeviceKind::Cover | DeviceKind::Blind => &ICON_WINDOW,
        DeviceKind::Camera => &ICON_CAMERA,
        DeviceKind::Outlet => &ICON_PLUG,
        DeviceKind::Switch | DeviceKind::Button => &ICON_POWER,
        DeviceKind::MediaPlayer => &ICON_SPEAKER,
        DeviceKind::Irrigation | DeviceKind::Valve => &ICON_DROPLET,
        DeviceKind::Alarm => &ICON_SHIELD,
        DeviceKind::Energy => &ICON_BOLT,
        DeviceKind::Sensor => &ICON_SENSOR,
        DeviceKind::Vacuum | DeviceKind::Printer | DeviceKind::Other => &ICON_POWER,
    }
}

pub(super) static ICON_HOME: Icon = Icon {
    name: "wrath-home",
    view: 20.0,
    body: r#"<path d="M3 9.2L10 3.5L17 9.2V16.2C17 16.9 16.4 17.5 15.7 17.5H4.3C3.6 17.5 3 16.9 3 16.2V9.2Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" fill="none"/><path d="M8 17.5V12.5H12V17.5" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" fill="none"/>"#,
};

pub(super) static ICON_CLOCK: Icon = Icon {
    name: "wrath-clock",
    view: 20.0,
    body: r#"<circle cx="10" cy="10" r="7" stroke="currentColor" stroke-width="1.7" fill="none"/><path d="M10 6.2V10L12.6 11.6" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

pub(super) static ICON_BOLT: Icon = Icon {
    name: "wrath-bolt",
    view: 20.0,
    body: r#"<path d="M11.2 2.8L4.8 11H10L8.8 17.2L15.2 9H10L11.2 2.8Z" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

pub(super) static ICON_SEARCH: Icon = Icon {
    name: "wrath-search",
    view: 20.0,
    body: r#"<circle cx="9" cy="9" r="5.5" stroke="currentColor" stroke-width="1.7" fill="none"/><path d="M13.2 13.2L16.8 16.8" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>"#,
};

pub(super) static ICON_BULB: Icon = Icon {
    name: "wrath-bulb",
    view: 20.0,
    body: r#"<path d="M7.5 13.8C6 12.6 5.2 11 5.2 9.1C5.2 6.4 7.3 4.2 10 4.2C12.7 4.2 14.8 6.4 14.8 9.1C14.8 11 14 12.6 12.5 13.8L12.1 15H7.9L7.5 13.8Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" fill="none"/><path d="M8.3 17.2H11.7" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>"#,
};

pub(super) static ICON_FAN: Icon = Icon {
    name: "wrath-fan",
    view: 20.0,
    body: r#"<path d="M9.10 7.90C8.20 4.00 10.80 1.80 13.50 2.90C15.90 3.90 15.20 7.50 12.00 9.00Z" fill="currentColor"/><path d="M12.27 10.27C16.10 11.44 16.70 14.79 14.40 16.58C12.33 18.16 9.57 15.75 9.87 12.23Z" fill="currentColor"/><path d="M8.63 11.83C5.70 14.56 2.50 13.41 2.10 10.52C1.77 7.94 5.23 6.75 8.13 8.77Z" fill="currentColor"/><circle cx="10" cy="10" r="2.2" fill="currentColor"/>"#,
};

pub(super) static ICON_THERMOSTAT: Icon = Icon {
    name: "wrath-thermostat",
    view: 20.0,
    body: r#"<path d="M11.8 11.3V5.2C11.8 4.2 11 3.4 10 3.4C9 3.4 8.2 4.2 8.2 5.2V11.3C7.2 11.9 6.6 13 6.6 14.2C6.6 16.1 8.1 17.6 10 17.6C11.9 17.6 13.4 16.1 13.4 14.2C13.4 13 12.8 11.9 11.8 11.3Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" fill="none"/><circle cx="10" cy="14.2" r="1.4" fill="currentColor"/><path d="M10 10.2V13.2" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>"#,
};

pub(super) static ICON_LOCK: Icon = Icon {
    name: "wrath-lock",
    view: 20.0,
    body: r#"<rect x="4.8" y="9" width="10.4" height="7.8" rx="2" stroke="currentColor" stroke-width="1.7" fill="none"/><path d="M7.2 9V6.8C7.2 5.2 8.4 4 10 4C11.6 4 12.8 5.2 12.8 6.8V9" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" fill="none"/>"#,
};

pub(super) static ICON_DOOR: Icon = Icon {
    name: "wrath-door",
    view: 20.0,
    body: r#"<path d="M3.5 16.8V7.6L10 3.8L16.5 7.6V16.8" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M6.8 16.8V10.5H13.2V16.8M6.8 13.6H13.2" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" fill="none"/>"#,
};

pub(super) static ICON_DOOR_OPEN: Icon = Icon {
    name: "wrath-door-open",
    view: 20.0,
    body: r#"<path d="M3.5 16.8V7.6L10 3.8L16.5 7.6V16.8" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M6.8 16.8V10.5H13.2V16.8" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" fill="none"/>"#,
};

pub(super) static ICON_WINDOW: Icon = Icon {
    name: "wrath-window",
    view: 20.0,
    body: r#"<rect x="4.2" y="3.8" width="11.6" height="12.4" rx="1.8" stroke="currentColor" stroke-width="1.7" fill="none"/><path d="M4.2 10H15.8M10 3.8V16.2" stroke="currentColor" stroke-width="1.5"/>"#,
};

pub(super) static ICON_CAMERA: Icon = Icon {
    name: "wrath-camera",
    view: 20.0,
    body: r#"<rect x="3.2" y="6.2" width="10.2" height="7.6" rx="1.8" stroke="currentColor" stroke-width="1.7" fill="none"/><path d="M13.4 9L17 6.8V13.2L13.4 11" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" fill="none"/>"#,
};

pub(super) static ICON_PLUG: Icon = Icon {
    name: "wrath-plug",
    view: 20.0,
    body: r#"<path d="M8 3.8V7M12 3.8V7M6 7H14V10.2C14 12.4 12.2 14.2 10 14.2C7.8 14.2 6 12.4 6 10.2V7Z" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M10 14.2V17" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>"#,
};

pub(super) static ICON_POWER: Icon = Icon {
    name: "wrath-power",
    view: 20.0,
    body: r#"<path d="M10 3.8V9.5M6.2 5.9C4.6 7.1 3.8 9.1 4.2 11.2C4.8 14.1 7.2 16.1 10 16.1C12.8 16.1 15.2 14.1 15.8 11.2C16.2 9.1 15.4 7.1 13.8 5.9" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" fill="none"/>"#,
};

pub(super) static ICON_SPEAKER: Icon = Icon {
    name: "wrath-speaker",
    view: 20.0,
    body: r#"<rect x="3.5" y="5" width="13" height="9" rx="2" stroke="currentColor" stroke-width="1.7" fill="none"/><path d="M7 16.8H13" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>"#,
};

pub(super) static ICON_DROPLET: Icon = Icon {
    name: "wrath-droplet",
    view: 20.0,
    body: r#"<path d="M10 3.5C10 3.5 5.2 8.7 5.2 12.1C5.2 14.8 7.3 16.8 10 16.8C12.7 16.8 14.8 14.8 14.8 12.1C14.8 8.7 10 3.5 10 3.5Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" fill="none"/>"#,
};

pub(super) static ICON_SHIELD: Icon = Icon {
    name: "wrath-shield",
    view: 20.0,
    body: r#"<path d="M10 3.4L15.8 5.8V10.1C15.8 13.6 13.3 16.1 10 17.2C6.7 16.1 4.2 13.6 4.2 10.1V5.8L10 3.4Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" fill="none"/>"#,
};

pub(super) static ICON_SENSOR: Icon = Icon {
    name: "wrath-sensor",
    view: 20.0,
    body: r#"<circle cx="10" cy="10" r="2.2" fill="currentColor"/><path d="M6.4 13.6C4.4 11.6 4.4 8.4 6.4 6.4M13.6 6.4C15.6 8.4 15.6 11.6 13.6 13.6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" fill="none"/>"#,
};
