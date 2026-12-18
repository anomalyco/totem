//! Shared borderless tonal surface palette and clean home/device iconography.
//!
//! Surfaces separate by luminance step rather than 1 px wireframe outlines. Semantic color is
//! reserved for active device state (warm amber for lit lights, cyan for active fans, blue/coral
//! for climate) and real alerts.

use rune::{Color, El, Icon, Shadow, Spring};

use crate::devices::model::DeviceKind;

/// Converts 8-bit sRGB channels with linear alpha into Rune's linear sRGB `Color`.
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

/// Returns `c` with its alpha scaled/replaced.
pub(super) const fn with_alpha(c: Color, a: f32) -> Color {
    Color { r: c.r, g: c.g, b: c.b, a }
}

/// Primary window canvas: deep true obsidian in dark mode, calm mist in light mode.
pub(super) fn canvas(dark: bool) -> Color {
    if dark { srgb(7, 7, 10) } else { srgb(239, 239, 245) }
}

/// Applies subtle overhead atmospheric lighting to the root window canvas so cards sit in a lit
/// space rather than a flat void.
pub(super) fn style_canvas(node: El, dark: bool) -> El {
    if dark {
        node.fill(srgb(7, 7, 10))
            .gradient(srgb(12, 13, 18), srgb(6, 6, 8))
            .radial_gradient(
                [0.5, 0.0],
                [380.0, 320.0],
                [
                    (0.0, srgba(165, 182, 214, 0.048)),
                    (0.55, srgba(120, 134, 162, 0.014)),
                    (1.0, Color::TRANSPARENT),
                ],
            )
    } else {
        node.fill(srgb(240, 240, 246))
            .gradient(srgb(245, 245, 250), srgb(234, 234, 242))
    }
}

/// Sculpted resting card surface: continuous Apple-style corners, soft vertical tonal gradient,
/// whisper-thin overhead specular rim light (not a wireframe), and dual-layer contact/ambient shadow.
pub(super) fn style_card(node: El, dark: bool, radius: f32) -> El {
    if dark {
        node.radius(radius)
            .continuous_corners()
            .fill(srgb(22, 22, 27))
            .gradient(srgb(28, 28, 35), srgb(18, 18, 23))
            .border_gradient(1.0, srgba(255, 255, 255, 0.028), Color::TRANSPARENT)
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 2.0,
                spread: 0.0,
                color: srgba(0, 0, 0, 0.42),
                inset: false,
            })
            .box_shadow(Shadow {
                x: 0.0,
                y: 8.0,
                blur: 22.0,
                spread: -2.0,
                color: srgba(0, 0, 0, 0.34),
                inset: false,
            })
    } else {
        node.radius(radius)
            .continuous_corners()
            .fill(srgb(255, 255, 255))
            .gradient(srgb(255, 255, 255), srgb(250, 250, 253))
            .border_gradient(1.0, srgba(255, 255, 255, 0.95), srgba(0, 0, 0, 0.045))
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 2.0,
                spread: 0.0,
                color: srgba(15, 18, 30, 0.045),
                inset: false,
            })
            .box_shadow(Shadow {
                x: 0.0,
                y: 6.0,
                blur: 18.0,
                spread: -3.0,
                color: srgba(15, 18, 30, 0.055),
                inset: false,
            })
    }
}

/// Applies illuminated materiality to an active or resting device tile/row. Active tiles emit a
/// soft radial glow centered behind their top-left icon badge, scaled by `intensity` (`0.0..=1.0`).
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
        return style_card(node, dark, radius);
    }
    let level = intensity.clamp(0.25, 1.0);
    let (_, _, icon_fg) = device_palette(kind, true, climate_mode, dark);
    let (top, bottom, rim_top) = match kind {
        DeviceKind::Light => if dark {
            (srgb(52, 41, 21), srgb(24, 20, 13), srgba(255, 224, 150, 0.055 + 0.04 * level))
        } else {
            (srgb(255, 251, 240), srgb(255, 243, 214), srgba(255, 255, 255, 0.95))
        },
        DeviceKind::Fan => if dark {
            (srgb(22, 43, 52), srgb(13, 23, 29), srgba(148, 228, 255, 0.05 + 0.035 * level))
        } else {
            (srgb(240, 251, 255), srgb(220, 244, 254), srgba(255, 255, 255, 0.95))
        },
        DeviceKind::Switch | DeviceKind::Outlet => if dark {
            (srgb(21, 44, 30), srgb(13, 24, 17), srgba(130, 235, 168, 0.06))
        } else {
            (srgb(240, 252, 244), srgb(222, 246, 230), srgba(255, 255, 255, 0.95))
        },
        DeviceKind::Lock | DeviceKind::GarageDoor | DeviceKind::Cover | DeviceKind::Blind => if dark {
            (srgb(50, 35, 19), srgb(25, 19, 13), srgba(255, 196, 112, 0.08))
        } else {
            (srgb(255, 248, 235), srgb(255, 238, 208), srgba(255, 255, 255, 0.95))
        },
        DeviceKind::Thermostat => match climate_mode {
            Some("heat") => if dark {
                (srgb(51, 28, 22), srgb(25, 16, 13), srgba(255, 166, 138, 0.075))
            } else {
                (srgb(255, 244, 240), srgb(255, 229, 220), srgba(255, 255, 255, 0.95))
            },
            _ => if dark {
                (srgb(21, 38, 55), srgb(13, 21, 32), srgba(140, 202, 255, 0.075))
            } else {
                (srgb(240, 248, 255), srgb(220, 237, 255), srgba(255, 255, 255, 0.95))
            },
        },
        _ => if dark {
            (srgb(23, 36, 52), srgb(14, 21, 31), srgba(146, 200, 255, 0.06))
        } else {
            (srgb(241, 248, 255), srgb(223, 238, 255), srgba(255, 255, 255, 0.95))
        },
    };
    let glow_alpha = if dark { 0.11 + 0.14 * level } else { 0.08 + 0.09 * level };
    let glow_mid = glow_alpha * 0.34;
    let rim_bottom = if dark { Color::TRANSPARENT } else { with_alpha(icon_fg, 0.10) };
    node.radius(radius)
        .continuous_corners()
        .fill(bottom)
        .gradient(top, bottom)
        .radial_gradient(
            [0.24, 0.28],
            148.0,
            [
                (0.0, with_alpha(icon_fg, glow_alpha)),
                (0.55, with_alpha(icon_fg, glow_mid)),
                (1.0, Color::TRANSPARENT),
            ],
        )
        .border_gradient(1.0, rim_top, rim_bottom)
        .box_shadow(Shadow {
            x: 0.0,
            y: 1.0,
            blur: 2.0,
            spread: 0.0,
            color: if dark { srgba(0, 0, 0, 0.44) } else { with_alpha(icon_fg, 0.08) },
            inset: false,
        })
        .box_shadow(Shadow {
            x: 0.0,
            y: 8.0,
            blur: 22.0,
            spread: -2.0,
            color: if dark { srgba(0, 0, 0, 0.36) } else { with_alpha(icon_fg, 0.11) },
            inset: false,
        })
}

/// Tactile physical press compression for interactive tiles and cards.
pub(super) fn tactile_press(node: El, scale: f32, dark: bool) -> El {
    node.press_scale(scale)
        .press_brightness(if dark { 1.07 } else { 0.985 })
        .press_motion(Spring::new(0.16, 0.0), Spring::new(0.32, 0.14))
}

/// Circular icon badge: glowing and slightly lifted when active, softly recessed when resting.
pub(super) fn style_badge(node: El, active: bool, icon_fg: Color, badge_bg: Color, dark: bool) -> El {
    if active {
        node.continuous_corners()
            .fill(badge_bg)
            .border_gradient(
                1.0,
                if dark { srgba(255, 255, 255, 0.10) } else { srgba(255, 255, 255, 0.85) },
                Color::TRANSPARENT,
            )
            .box_shadow(Shadow {
                x: 0.0,
                y: 0.0,
                blur: if dark { 14.0 } else { 10.0 },
                spread: 0.0,
                color: with_alpha(icon_fg, if dark { 0.34 } else { 0.22 }),
                inset: false,
            })
    } else {
        node.continuous_corners()
            .fill(badge_bg)
            .box_shadow(Shadow {
                x: 0.0,
                y: 1.0,
                blur: 3.0,
                spread: 0.0,
                color: if dark { srgba(0, 0, 0, 0.44) } else { srgba(15, 18, 30, 0.065) },
                inset: true,
            })
    }
}

/// High-gravity warm card styling for pending approval prompts.
pub(super) fn style_approval_card(node: El, dark: bool, radius: f32) -> El {
    if dark {
        node.radius(radius)
            .continuous_corners()
            .fill(srgb(26, 21, 17))
            .gradient(srgb(38, 29, 21), srgb(22, 18, 15))
            .border_gradient(1.0, srgba(255, 204, 132, 0.075), Color::TRANSPARENT)
            .box_shadow(Shadow {
                x: 0.0,
                y: 10.0,
                blur: 26.0,
                spread: -2.0,
                color: srgba(0, 0, 0, 0.44),
                inset: false,
            })
    } else {
        node.radius(radius)
            .continuous_corners()
            .fill(srgb(255, 248, 238))
            .gradient(srgb(255, 251, 245), srgb(255, 242, 224))
            .border_gradient(1.0, srgba(255, 255, 255, 0.95), srgba(196, 120, 20, 0.14))
            .box_shadow(Shadow {
                x: 0.0,
                y: 8.0,
                blur: 22.0,
                spread: -3.0,
                color: srgba(140, 82, 10, 0.10),
                inset: false,
            })
    }
}

/// Slightly lifted sidebar/chrome background.
pub(super) fn chrome(dark: bool) -> Color {
    if dark { srgb(14, 14, 17) } else { srgb(235, 235, 242) }
}

/// Resting grouped card or tile surface (borderless).
pub(super) fn card(dark: bool) -> Color {
    if dark { srgb(24, 24, 28) } else { srgb(255, 255, 255) }
}

/// Subtle tonal surface for controls, pills, icon badges, and secondary buttons.
pub(super) fn control(dark: bool) -> Color {
    if dark { srgb(38, 38, 44) } else { srgb(232, 232, 238) }
}

/// Selected/active segment inside a control group.
pub(super) fn control_active(dark: bool) -> Color {
    if dark { srgb(62, 62, 70) } else { srgb(255, 255, 255) }
}

/// Whisper-thin inset divider inside grouped lists.
pub(super) fn hairline(dark: bool) -> Color {
    if dark { srgb(38, 38, 44) } else { srgb(228, 228, 234) }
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
                (srgb(42, 34, 18), srgb(68, 52, 22), srgb(255, 198, 76))
            } else {
                (srgb(255, 248, 230), srgb(255, 233, 178), srgb(184, 118, 0))
            },
            DeviceKind::Fan => if dark {
                (srgb(19, 36, 44), srgb(28, 58, 72), srgb(100, 210, 255))
            } else {
                (srgb(232, 248, 255), srgb(196, 236, 254), srgb(0, 126, 176))
            },
            DeviceKind::Switch | DeviceKind::Outlet => if dark {
                (srgb(19, 38, 26), srgb(28, 60, 40), srgb(76, 217, 124))
            } else {
                (srgb(234, 250, 239), srgb(198, 240, 212), srgb(22, 138, 66))
            },
            DeviceKind::Lock | DeviceKind::GarageDoor | DeviceKind::Cover | DeviceKind::Blind => if dark {
                (srgb(40, 30, 18), srgb(66, 48, 24), srgb(255, 170, 58))
            } else {
                (srgb(255, 245, 228), srgb(255, 228, 182), srgb(192, 108, 0))
            },
            DeviceKind::Thermostat => match climate_mode {
                Some("heat") => if dark {
                    (srgb(42, 24, 20), srgb(68, 36, 28), srgb(255, 126, 92))
                } else {
                    (srgb(255, 240, 236), srgb(255, 216, 206), srgb(204, 62, 32))
                },
                _ => if dark {
                    (srgb(19, 32, 46), srgb(28, 50, 74), srgb(96, 182, 255))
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
