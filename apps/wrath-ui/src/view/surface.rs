//! Overhead light on stone cards, raised controls and shallow recessed tracks.

use rune::{Color, El, Icon, Shadow, Spring};

use crate::devices::model::DeviceKind;

pub(super) const R_PAGE: f32 = 16.0;
pub(super) const R_INNER: f32 = 12.0;
pub(super) const R_CTRL: f32 = 11.0;
pub(super) const R_TRACK: f32 = R_CTRL;
pub(super) const INSET: f32 = 3.0;
pub(super) const R_SEGMENT: f32 = R_TRACK - INSET;
pub(super) const R_BADGE: f32 = 10.0;
pub(super) const R_THUMB: f32 = 7.0;
pub(super) const R_TAG: f32 = 6.0;

pub(super) const H_CTRL_NARROW: f32 = 36.0;
pub(super) const H_CTRL_WIDE: f32 = 30.0;
pub(super) const H_TOUCH: f32 = 44.0;
pub(super) const H_FORM: f32 = 42.0;

/// Converts 8-bit sRGB channels with alpha into Rune's linear sRGB `Color`.
pub(super) fn srgba(r: u8, g: u8, b: u8, a: f32) -> Color {
    fn to_lin(v: u8) -> f32 {
        let c = f32::from(v) / 255.0;
        if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) }
    }
    Color { r: to_lin(r), g: to_lin(g), b: to_lin(b), a }
}

/// Converts opaque 8-bit sRGB channels into Rune's linear sRGB `Color`.
pub(super) fn srgb(r: u8, g: u8, b: u8) -> Color {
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
    let (top, bottom) = if dark {
        (srgb(12, 12, 13), srgb(9, 9, 10))
    } else {
        (srgb(235, 234, 230), srgb(230, 228, 223))
    };
    node.fill(top).gradient(top, bottom)
}

fn edge(dark: bool) -> Color {
    if dark { srgba(210, 212, 218, 0.075) } else { srgba(0, 0, 0, 0.085) }
}

fn elevated(node: El, dark: bool, radius: f32, top: Color, bottom: Color) -> El {
    node.radius(radius)
        .continuous_corners()
        .fill(bottom)
        .gradient(top, bottom)
        .box_shadow(shadow(1.0, 0.0, 0.0, sheen(dark, 0.085, 0.94), true))
        .box_shadow(shadow(-1.0, 0.0, 0.0, shade(dark, 0.30, 0.045), true))
        .box_shadow(shadow(0.0, 0.0, 0.5, edge(dark), true))
        .box_shadow(shadow(1.0, 1.5, 0.0, shade(dark, 0.34, 0.065), false))
        .box_shadow(shadow(2.0, 4.0, -1.0, shade(dark, 0.18, 0.03), false))
}

pub(super) fn style_card(node: El, dark: bool, radius: f32) -> El {
    let (top, bottom) = if dark {
        (srgb(23, 23, 25), srgb(19, 19, 21))
    } else {
        (srgb(249, 248, 246), srgb(244, 243, 240))
    };
    elevated(node, dark, radius, top, bottom)
}

pub(super) fn confirmation(node: El, dark: bool) -> El {
    style_card(node, dark, R_INNER).mx(16.0).mb(12.0).pt(12.0)
}

pub(super) fn style_device_surface(
    node: El,
    kind: DeviceKind,
    active: bool,
    intensity: f32,
    dark: bool,
) -> El {
    if !active {
        return style_card(node, dark, R_PAGE);
    }
    let (top, bottom) = match (kind, dark) {
        (DeviceKind::Light, true) => (
            lerp_srgb((27, 26, 24), (42, 37, 30), intensity),
            lerp_srgb((21, 20, 19), (33, 29, 24), intensity),
        ),
        (DeviceKind::Light, false) => (
            lerp_srgb((249, 248, 245), (249, 242, 228), intensity),
            lerp_srgb((244, 243, 239), (243, 234, 214), intensity),
        ),
        (_, true) => (srgb(32, 32, 35), srgb(26, 26, 29)),
        (_, false) => (srgb(254, 254, 252), srgb(250, 249, 246)),
    };
    elevated(node, dark, R_PAGE, top, bottom)
}

pub(super) fn style_approval_card(node: El, dark: bool) -> El {
    style_card(node, dark, R_PAGE).child(
        rune::el()
            .pin(Some(7.0), Some(12.0), None, Some(12.0))
            .w(2.5)
            .radius(1.25)
            .fill(if dark { srgb(193, 133, 81) } else { srgb(161, 93, 53) })
            .a11y_hidden(),
    )
}

pub(super) fn tactile_press(node: El, scale: f32, dark: bool) -> El {
    node.press_scale(scale)
        .press_offset(0.0, 1.0)
        .press_brightness(if dark { 1.04 } else { 0.985 })
        .press_motion(Spring::new(0.12, 0.0), Spring::new(0.28, 0.12))
}

fn raised(node: El, dark: bool, top: Color, bottom: Color, glint: Color) -> El {
    node.continuous_corners()
        .fill(bottom)
        .gradient(top, bottom)
        .box_shadow(shadow(1.0, 0.0, 0.0, glint, true))
        .box_shadow(shadow(0.0, 0.0, 0.5, edge(dark), true))
        .box_shadow(shadow(1.0, 1.5, 0.0, shade(dark, 0.30, 0.06), false))
}

pub(super) fn style_control_outset(node: El, active: bool, dark: bool) -> El {
    let (top, bottom) = match (active, dark) {
        (false, true) => (srgb(34, 34, 37), srgb(28, 28, 31)),
        (false, false) => (srgb(241, 240, 236), srgb(234, 232, 227)),
        (true, true) => (srgb(49, 49, 53), srgb(41, 41, 45)),
        (true, false) => (srgb(253, 253, 251), srgb(248, 247, 244)),
    };
    raised(node.radius(R_CTRL), dark, top, bottom, sheen(dark, 0.10, 0.94))
}

pub(super) fn style_control_primary(node: El, dark: bool) -> El {
    let (top, bottom) = if dark {
        (srgb(232, 229, 222), srgb(218, 214, 206))
    } else {
        (srgb(28, 28, 30), srgb(18, 18, 20))
    };
    raised(node.radius(R_CTRL), dark, top, bottom, sheen(!dark, 0.14, 0.90))
}

pub(super) fn primary_ink(dark: bool) -> Color {
    if dark { srgb(18, 18, 20) } else { srgb(246, 245, 242) }
}

pub(super) fn icon_face(size: f32, dark: bool) -> El {
    style_control_outset(rune::el().size(size, size).center(), false, dark)
}

pub(super) fn badge(kind: DeviceKind, active: bool, dark: bool) -> El {
    let fill = match (active, kind, dark) {
        (true, DeviceKind::Light, true) => srgb(46, 40, 31),
        (true, DeviceKind::Light, false) => srgb(240, 228, 204),
        (true, _, true) => srgb(44, 44, 48),
        (true, _, false) => srgb(232, 231, 226),
        (false, _, _) => control(dark),
    };
    raised(
        rune::el().size(32.0, 32.0).radius(R_BADGE).center(),
        dark, fill, fill, sheen(dark, 0.085, 0.92),
    )
}

pub(super) fn style_segment_track(node: El, dark: bool) -> El {
    well(node, R_TRACK, dark)
}

pub(super) fn style_segment_thumb(node: El, radius: f32, dark: bool) -> El {
    if dark {
        return style_control_outset(node, true, true).radius(radius);
    }
    node.radius(radius)
        .continuous_corners()
        .fill(srgb(253, 253, 251))
        .box_shadow(shadow(0.0, 0.0, 1.0, srgba(0, 0, 0, 0.09), true))
        .box_shadow(shadow(1.0, 2.0, 0.0, srgba(0, 0, 0, 0.08), false))
}

pub(super) fn style_slider_track(node: El, radius: f32, dark: bool) -> El {
    let (top, bottom, edge) = if dark {
        (srgb(40, 40, 45), srgb(46, 46, 52), srgba(255, 255, 255, 0.08))
    } else {
        (srgb(220, 218, 212), srgb(226, 224, 218), srgba(0, 0, 0, 0.08))
    };
    node.radius(radius)
        .continuous_corners()
        .fill(bottom)
        .gradient(top, bottom)
        .box_shadow(shadow(1.0, 0.0, 0.0, shade(dark, 0.36, 0.12), true))
        .box_shadow(shadow(0.0, 0.0, 0.5, edge, true))
}

fn well(node: El, radius: f32, dark: bool) -> El {
    let (top, bottom) = if dark {
        (srgb(13, 13, 15), srgb(16, 16, 18))
    } else {
        (srgb(222, 220, 215), srgb(228, 226, 221))
    };
    node.radius(radius)
        .continuous_corners()
        .fill(bottom)
        .gradient(top, bottom)
        .box_shadow(shadow(1.0, 0.0, 0.0, shade(dark, 0.44, 0.12), true))
        .box_shadow(shadow(0.0, 0.0, 0.5, edge(dark), true))
        .box_shadow(shadow(1.0, 0.0, 0.0, sheen(dark, 0.055, 0.90), false))
}

pub(super) fn switch_face(on: bool, dark: bool) -> El {
    let slot = rune::el().size(38.0, 22.0).radius(11.0);
    let slot = if on {
        slot.fill(if dark { srgb(218, 214, 206) } else { srgb(30, 30, 33) })
            .box_shadow(shadow(1.0, 0.0, 0.0, shade(dark, 0.22, 0.25), true))
    } else {
        well(slot, R_TRACK, dark)
    };
    let thumb = rune::el().absolute(if on { 19.0 } else { 3.0 }, 3.0).size(16.0, 16.0).radius(8.0);
    let thumb = if on {
        thumb.fill(if dark { srgb(22, 22, 24) } else { srgb(248, 247, 244) })
    } else {
        style_slider_thumb(thumb, 8.0, dark)
    };
    slot.child(thumb).a11y_hidden()
}

pub(super) fn style_slider_fill(node: El, accent: Color, radius: f32, dark: bool) -> El {
    let top = mix_color(accent, srgb(255, 255, 255), if dark { 0.04 } else { 0.008 });
    let bottom = mix_color(accent, srgb(0, 0, 0), 0.08);
    node.radius(radius)
        .continuous_corners()
        .fill(accent)
        .gradient(top, bottom)
        .box_shadow(shadow(1.0, 0.0, 0.0, sheen(dark, 0.09, 0.09), true))
}

pub(super) fn style_slider_thumb(node: El, radius: f32, dark: bool) -> El {
    let (top, bottom) = if dark {
        (srgb(119, 119, 121), srgb(73, 73, 76))
    } else {
        (srgb(253, 252, 249), srgb(208, 206, 201))
    };
    raised(node.radius(radius), dark, top, bottom, sheen(dark, 0.38, 0.98))
        .box_shadow(shadow(0.0, 0.0, 0.5, shade(dark, 0.36, 0.20), true))
}

pub(super) fn chrome(dark: bool) -> Color {
    if dark { srgb(15, 15, 17) } else { srgb(240, 239, 235) }
}

pub(super) fn control(dark: bool) -> Color {
    if dark { srgb(31, 31, 34) } else { srgb(237, 236, 231) }
}

pub(super) fn control_active(dark: bool) -> Color {
    if dark { srgb(45, 45, 49) } else { srgb(251, 250, 248) }
}

pub(super) fn hairline(dark: bool) -> Color {
    if dark { srgba(255, 255, 255, 0.06) } else { srgba(0, 0, 0, 0.075) }
}

pub(super) fn amber(dark: bool) -> Color {
    if dark { srgb(204, 158, 86) } else { srgb(150, 106, 38) }
}

pub(super) fn warning_dot(dark: bool) -> El {
    rune::el().size(5.0, 5.0).radius(2.5).fill(amber(dark)).a11y_hidden()
}

pub(super) fn slider_ink(light: bool, dark: bool) -> Color {
    match (light, dark) {
        (true, false) => srgb(176, 132, 58),
        (true, true) => brass(dark),
        (false, true) => srgb(198, 198, 204),
        (false, false) => silver(dark),
    }
}

pub(super) fn brass(dark: bool) -> Color {
    if dark { srgb(222, 184, 118) } else { srgb(154, 112, 46) }
}

pub(super) fn silver(dark: bool) -> Color {
    if dark { srgb(224, 224, 228) } else { srgb(34, 34, 38) }
}

pub(super) fn crimson(dark: bool) -> Color {
    if dark { srgb(220, 126, 118) } else { srgb(156, 48, 42) }
}

pub(super) fn climate_ink(mode: Option<&str>, dark: bool, muted: Color) -> Color {
    match (mode, dark) {
        (Some("heat"), true) => srgb(206, 138, 104),
        (Some("heat"), false) => srgb(152, 82, 48),
        (Some("cool"), true) => srgb(148, 174, 196),
        (Some("cool"), false) => srgb(68, 98, 124),
        _ => muted,
    }
}

pub(super) fn device_ink(kind: DeviceKind, active: bool, dark: bool) -> Color {
    if !active {
        return if dark { srgb(158, 158, 162) } else { srgb(91, 90, 88) };
    }
    match kind {
        DeviceKind::Light => brass(dark),
        DeviceKind::Lock | DeviceKind::GarageDoor | DeviceKind::Cover | DeviceKind::Blind => {
            if dark { srgb(212, 166, 94) } else { srgb(148, 104, 38) }
        }
        _ => silver(dark),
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
