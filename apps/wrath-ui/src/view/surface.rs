//! Overhead light on stone cards, raised controls and shallow recessed tracks.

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
        if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) }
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

/// Keep outer shadows on an unclipped parent when contents need rounded clipping.
fn shadow(y: f32, blur: f32, spread: f32, color: Color, inset: bool) -> Shadow {
    Shadow { x: 0.0, y, blur, spread, color, inset }
}

fn shade(dark: bool, night: f32, day: f32) -> Color {
    srgba(0, 0, 0, if dark { night } else { day })
}

// A muted reflection keeps hairlines soft in linear blending too.
fn sheen(dark: bool, night: f32, day: f32) -> Color {
    if dark { srgba(192, 194, 202, night) } else { srgba(255, 255, 255, day) }
}

pub(super) fn style_canvas(node: El, dark: bool) -> El {
    let (top, bottom) =
        if dark { (srgb(18, 18, 21), srgb(15, 15, 18)) } else { (srgb(241, 241, 245), srgb(234, 234, 239)) };
    node.fill(top).gradient(top, bottom)
}

fn elevated(node: El, dark: bool, radius: f32, top: Color, bottom: Color) -> El {
    node.radius(radius)
        .continuous_corners()
        .fill(bottom)
        .gradient(top, bottom)
        .box_shadow(shadow(1.0, 0.5, 0.0, sheen(dark, 0.06, 0.95), true))
        .box_shadow(shadow(1.0, 2.0, 0.0, shade(dark, 0.22, 0.06), false))
        .box_shadow(shadow(3.0, 8.0, -2.0, shade(dark, 0.20, 0.055), false))
}

pub(super) fn style_card(node: El, dark: bool, radius: f32) -> El {
    let (top, bottom, edge) = if dark {
        (srgb(29, 29, 33), srgb(25, 25, 29), srgba(155, 156, 164, 0.028))
    } else {
        (srgb(255, 255, 255), srgb(251, 251, 253), srgba(0, 0, 0, 0.04))
    };
    elevated(node, dark, radius, top, bottom).box_shadow(shadow(0.0, 0.0, 0.5, edge, true))
}

fn tile(node: El, dark: bool, radius: f32, top: Color, bottom: Color) -> El {
    elevated(node, dark, radius, top, bottom).box_shadow(shadow(
        -1.0,
        0.5,
        0.0,
        shade(dark, 0.20, 0.055),
        true,
    ))
}

pub(super) fn style_tile_rest(node: El, dark: bool, radius: f32) -> El {
    let (top, bottom) =
        if dark { (srgb(35, 35, 40), srgb(29, 29, 34)) } else { (srgb(255, 255, 255), srgb(248, 248, 251)) };
    tile(node, dark, radius, top, bottom)
}

/// Tint the stone sparingly. Most of the colour belongs to the medallion and glyph.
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
    let level = intensity.clamp(0.0, 1.0);
    let (top, bottom) = match (kind, dark) {
        (DeviceKind::Light, true) => {
            (lerp_srgb((41, 40, 40), (62, 58, 52), level), lerp_srgb((33, 32, 33), (50, 47, 43), level))
        }
        (DeviceKind::Light, false) => (
            lerp_srgb((255, 255, 253), (255, 251, 242), level),
            lerp_srgb((249, 248, 245), (252, 243, 222), level),
        ),
        _ => {
            let (tint, _) = device_palette(kind, true, climate_mode, dark);
            if dark {
                (mix_color(srgb(35, 35, 40), tint, 0.30), mix_color(srgb(28, 28, 32), tint, 0.21))
            } else {
                (mix_color(srgb(255, 255, 255), tint, 0.24), mix_color(srgb(249, 249, 251), tint, 0.40))
            }
        }
    };
    tile(node, dark, radius, top, bottom)
}

pub(super) fn style_approval_card(node: El, dark: bool, radius: f32) -> El {
    let (top, bottom) =
        if dark { (srgb(49, 43, 38), srgb(39, 34, 30)) } else { (srgb(255, 251, 245), srgb(252, 243, 230)) };
    tile(node, dark, radius, top, bottom)
}

pub(super) fn tactile_press(node: El, scale: f32, dark: bool) -> El {
    node.press_scale(scale)
        .press_offset(0.0, 1.0)
        .press_brightness(if dark { 1.04 } else { 0.985 })
        .press_motion(Spring::new(0.12, 0.0), Spring::new(0.28, 0.12))
}

/// Small raised surfaces use a single contact shadow.
pub(super) fn style_control_outset(node: El, fill: Color, dark: bool) -> El {
    let light_face = fill.g > 0.45;
    let top = mix_color(fill, srgb(255, 255, 255), if light_face { 0.35 } else { 0.006 });
    let bottom = mix_color(fill, srgb(0, 0, 0), if light_face { 0.045 } else { 0.12 });
    node.fill(fill)
        .gradient(top, bottom)
        .box_shadow(shadow(1.0, 0.5, 0.0, sheen(!light_face, 0.08, 0.9), true))
        .box_shadow(shadow(1.0, 2.5, 0.0, shade(dark, 0.22, 0.09), false))
}

pub(super) fn icon_face(size: f32, dark: bool) -> El {
    style_control_outset(rune::el().size(size, size).radius(size / 2.0).center(), control(dark), dark)
}

pub(super) fn style_medallion(node: El, fill: Color, dark: bool) -> El {
    let top = mix_color(fill, srgb(255, 255, 255), if dark { 0.009 } else { 0.30 });
    let bottom = mix_color(fill, srgb(0, 0, 0), if dark { 0.11 } else { 0.03 });
    node.fill(fill)
        .gradient(top, bottom)
        .box_shadow(shadow(1.0, 0.5, 0.0, sheen(dark, 0.10, 0.90), true))
        .box_shadow(shadow(-0.5, 0.5, 0.0, shade(dark, 0.12, 0.04), true))
        .box_shadow(shadow(1.5, 3.5, 0.0, shade(dark, 0.24, 0.08), false))
}

pub(super) fn style_badge(
    node: El,
    active: bool,
    kind: DeviceKind,
    intensity: f32,
    climate_mode: Option<&str>,
    dark: bool,
) -> El {
    let (mut fill, _) = device_palette(kind, active, climate_mode, dark);
    if active && kind == DeviceKind::Light {
        fill = mix_color(control(dark), fill, 0.5 + 0.5 * intensity.clamp(0.0, 1.0));
    }
    style_medallion(node, fill, dark)
}

/// Shallow recess for text fields and segmented controls.
pub(super) fn style_segment_track(node: El, dark: bool) -> El {
    let (top, bottom) =
        if dark { (srgb(20, 20, 24), srgb(27, 27, 32)) } else { (srgb(225, 225, 231), srgb(235, 235, 240)) };
    node.fill(bottom)
        .gradient(top, bottom)
        .box_shadow(shadow(1.0, 2.5, 0.0, shade(dark, 0.26, 0.075), true))
        .box_shadow(shadow(1.0, 0.5, 0.0, sheen(dark, 0.04, 0.80), false))
}

pub(super) fn style_segment_thumb(node: El, active: bool, dark: bool) -> El {
    if active { style_control_outset(node, control_active(dark), dark) } else { node }
}

pub(super) fn style_slider_track(node: El, radius: f32, dark: bool) -> El {
    let (top, bottom) =
        if dark { (srgb(20, 20, 24), srgb(31, 31, 36)) } else { (srgb(210, 210, 218), srgb(234, 234, 239)) };
    node.radius(radius)
        .fill(bottom)
        .gradient(top, bottom)
        .box_shadow(shadow(1.0, 2.5, 0.0, shade(dark, 0.38, 0.15), true))
        .box_shadow(shadow(1.0, 0.5, 0.0, sheen(dark, 0.045, 0.85), false))
}

pub(super) fn style_slider_fill(node: El, accent: Color, radius: f32, dark: bool) -> El {
    let top = mix_color(accent, srgb(255, 255, 255), 0.10);
    let bottom = mix_color(accent, srgb(0, 0, 0), 0.13);
    node.radius(radius)
        .fill(accent)
        .linear_gradient(std::f32::consts::PI, [(0.0, top), (0.45, accent), (1.0, bottom)])
        .box_shadow(shadow(1.0, 0.5, 0.0, srgba(255, 255, 255, 0.24), true))
        .box_shadow(shadow(1.0, 1.5, 0.0, shade(dark, 0.20, 0.10), false))
}

pub(super) fn style_slider_thumb(node: El, radius: f32, engaged: bool, dark: bool) -> El {
    let (top, bottom) =
        if dark { (srgb(83, 83, 92), srgb(55, 55, 63)) } else { (srgb(255, 255, 255), srgb(235, 235, 241)) };
    let cap = node
        .radius(radius)
        .fill(bottom)
        .gradient(top, bottom)
        .box_shadow(shadow(1.0, 0.5, 0.0, sheen(dark, 0.16, 0.95), true))
        .box_shadow(shadow(1.5, 3.5, 0.0, shade(dark, 0.30, 0.16), false))
        .center()
        .child(rune::el().w(1.5).h(radius * 0.8).radius(0.75).fill(shade(dark, 0.30, 0.15)));
    if engaged { cap.scale(1.04) } else { cap }
}

pub(super) fn chrome(dark: bool) -> Color {
    if dark { srgb(24, 24, 27) } else { srgb(235, 235, 242) }
}

pub(super) fn control(dark: bool) -> Color {
    if dark { srgb(46, 46, 52) } else { srgb(237, 237, 242) }
}

pub(super) fn control_active(dark: bool) -> Color {
    if dark { srgb(57, 57, 65) } else { srgb(255, 255, 255) }
}

pub(super) fn hairline(dark: bool) -> Color {
    if dark { srgb(43, 43, 49) } else { srgb(230, 230, 235) }
}

pub(super) fn warn_tint(dark: bool) -> Color {
    if dark { srgb(32, 26, 17) } else { srgb(255, 245, 226) }
}

/// The second colour also serves as the ink for active state labels.
pub(super) fn device_palette(
    kind: DeviceKind,
    active: bool,
    climate_mode: Option<&str>,
    dark: bool,
) -> (Color, Color) {
    if !active {
        return if dark {
            (srgb(48, 48, 55), srgb(168, 168, 180))
        } else {
            (srgb(237, 237, 243), srgb(94, 94, 105))
        };
    }
    match (kind, dark) {
        (DeviceKind::Light, true) => (srgb(87, 73, 51), srgb(255, 203, 104)),
        (DeviceKind::Light, false) => (srgb(255, 230, 172), srgb(157, 96, 0)),
        (DeviceKind::Fan, true) => (srgb(46, 70, 81), srgb(130, 211, 248)),
        (DeviceKind::Fan, false) => (srgb(193, 233, 249), srgb(0, 109, 154)),
        (DeviceKind::Lock | DeviceKind::GarageDoor | DeviceKind::Cover | DeviceKind::Blind, true) => {
            (srgb(78, 61, 46), srgb(249, 180, 94))
        }
        (DeviceKind::Lock | DeviceKind::GarageDoor | DeviceKind::Cover | DeviceKind::Blind, false) => {
            (srgb(255, 226, 184), srgb(166, 91, 0))
        }
        (DeviceKind::Thermostat, true) if climate_mode == Some("heat") => {
            (srgb(84, 54, 47), srgb(255, 161, 132))
        }
        (DeviceKind::Thermostat, false) if climate_mode == Some("heat") => {
            (srgb(252, 218, 206), srgb(185, 61, 30))
        }
        (
            DeviceKind::Thermostat
            | DeviceKind::MediaPlayer
            | DeviceKind::Camera
            | DeviceKind::Irrigation
            | DeviceKind::Valve,
            true,
        ) => (srgb(44, 63, 82), srgb(133, 197, 255)),
        (
            DeviceKind::Thermostat
            | DeviceKind::MediaPlayer
            | DeviceKind::Camera
            | DeviceKind::Irrigation
            | DeviceKind::Valve,
            false,
        ) => (srgb(205, 228, 253), srgb(0, 94, 189)),
        (_, true) => (srgb(46, 69, 56), srgb(123, 216, 156)),
        (_, false) => (srgb(207, 236, 216), srgb(22, 119, 60)),
    }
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
