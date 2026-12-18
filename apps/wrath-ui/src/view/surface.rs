//! Shared borderless tonal surface palette and clean home/device iconography.
//!
//! Surfaces separate by luminance step rather than 1 px wireframe outlines. Semantic color is
//! reserved for active device state (warm amber for lit lights, cyan for active fans, blue/coral
//! for climate) and real alerts.

use rune::{Color, Icon};

use crate::devices::model::DeviceKind;

/// Converts 8-bit sRGB channels into Rune's linear sRGB `Color`.
fn srgb(r: u8, g: u8, b: u8) -> Color {
    fn to_lin(v: u8) -> f32 {
        let c = f32::from(v) / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    }
    Color { r: to_lin(r), g: to_lin(g), b: to_lin(b), a: 1.0 }
}

/// Primary window canvas: deep true obsidian in dark mode, calm mist in light mode.
pub(super) fn canvas(dark: bool) -> Color {
    if dark { srgb(9, 9, 11) } else { srgb(242, 242, 247) }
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

/// Warm, calm backing for pending approval cards (borderless).
pub(super) fn approval_card(dark: bool) -> Color {
    if dark { srgb(30, 25, 20) } else { srgb(255, 247, 236) }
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
    body: r#"<circle cx="10" cy="10" r="1.8" stroke="currentColor" stroke-width="1.7" fill="none"/><path d="M10 8.2C10 5.6 11.7 3.8 13.6 4.5C15.1 5 14.7 7.6 11.8 9.2" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" fill="none"/><path d="M11.6 10.9C13.9 12.2 14.6 14.6 13 15.8C11.7 16.8 9.7 15.2 9.7 11.8" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" fill="none"/><path d="M8.4 10.9C6.1 12.2 3.7 11.6 3.5 9.6C3.3 8 5.7 7.1 8.6 8.8" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" fill="none"/>"#,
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
