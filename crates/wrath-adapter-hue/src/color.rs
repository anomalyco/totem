//! Pure colour science for Hue lights: CIE 1931 `xy`, colour gamuts, `color@1` hue and
//! saturation, mirek and Kelvin, and the Hue light-level scale.
//!
//! Every type here is a parsed value: a [`CieXy`] is always finite and inside the unit square,
//! a [`ColorGamut`] is always a real triangle, a [`HueSaturation`] is always on the
//! `color@1` scale and a [`Mirek`] is always inside the CLIP v2 range `153..=500`. Code that
//! holds one never checks it again. Nothing here does I/O, keeps state or can panic.

use wrath_adapter_sdk::traits::{ColorCommand, HueDegrees, Kelvin, UnitFloat};

/// Smallest colour temperature a CLIP v2 light accepts, in mirek (about 6536 K).
pub const MIREK_MIN: u32 = crate::clip::DEFAULT_MIREK_MIN;
/// Largest colour temperature a CLIP v2 light accepts, in mirek (2000 K).
pub const MIREK_MAX: u32 = crate::clip::DEFAULT_MIREK_MAX;

/// Largest raw Hue `light_level` accepted from a bridge (the field is 16 bits wide).
pub const LIGHT_LEVEL_MAX: u32 = 65_535;

/// D65 white point, the `xy` a light shows for zero saturation.
const D65_X: f64 = 0.3127;
/// D65 white point, `y` coordinate.
const D65_Y: f64 = 0.3290;

/// Smallest twice-signed-area a gamut triangle may have before it counts as degenerate.
const MIN_GAMUT_AREA: f64 = 1e-6;

/// A point on the CIE 1931 chromaticity diagram, both coordinates finite and in `0.0..=1.0`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CieXy {
    x: f64,
    y: f64,
}

impl CieXy {
    /// Parses a chromaticity point; `None` when either coordinate is not finite or is outside
    /// `0.0..=1.0`.
    pub fn new(x: f64, y: f64) -> Option<Self> {
        let unit = |value: f64| value.is_finite() && (0.0..=1.0).contains(&value);
        if unit(x) && unit(y) {
            Some(Self { x, y })
        } else {
            None
        }
    }

    /// The D65 white point.
    pub fn white() -> Self {
        Self { x: D65_X, y: D65_Y }
    }

    /// `x` coordinate.
    pub fn x(self) -> f64 {
        self.x
    }

    /// `y` coordinate.
    pub fn y(self) -> f64 {
        self.y
    }

    /// Rounds both coordinates to four decimals, the precision a Hue bridge reports.
    pub fn rounded(self) -> Self {
        Self {
            x: round_to(self.x, 10_000.0).clamp(0.0, 1.0),
            y: round_to(self.y, 10_000.0).clamp(0.0, 1.0),
        }
    }
}

/// A light's colour gamut: the triangle of `xy` points its three emitters can mix.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ColorGamut {
    red: CieXy,
    green: CieXy,
    blue: CieXy,
}

impl ColorGamut {
    /// Parses a gamut; `None` when the three corners do not span a real triangle.
    pub fn new(red: CieXy, green: CieXy, blue: CieXy) -> Option<Self> {
        let area = cross(red, green, blue).abs();
        if area.is_finite() && area >= MIN_GAMUT_AREA {
            Some(Self { red, green, blue })
        } else {
            None
        }
    }

    /// Philips gamut A (early LivingColors and Friends of Hue lamps).
    pub fn gamut_a() -> Self {
        Self {
            red: CieXy { x: 0.704, y: 0.296 },
            green: CieXy {
                x: 0.2151,
                y: 0.7106,
            },
            blue: CieXy { x: 0.138, y: 0.08 },
        }
    }

    /// Philips gamut B (first generation Hue bulbs).
    pub fn gamut_b() -> Self {
        Self {
            red: CieXy { x: 0.675, y: 0.322 },
            green: CieXy { x: 0.409, y: 0.518 },
            blue: CieXy { x: 0.167, y: 0.04 },
        }
    }

    /// Philips gamut C (current Hue colour bulbs and strips).
    pub fn gamut_c() -> Self {
        Self {
            red: CieXy {
                x: 0.6915,
                y: 0.3083,
            },
            green: CieXy { x: 0.17, y: 0.7 },
            blue: CieXy {
                x: 0.1532,
                y: 0.0475,
            },
        }
    }

    /// Looks up a named CLIP v2 `gamut_type` (`A`, `B` or `C`).
    pub fn from_gamut_type(name: &str) -> Option<Self> {
        match name {
            "A" => Some(Self::gamut_a()),
            "B" => Some(Self::gamut_b()),
            "C" => Some(Self::gamut_c()),
            _ => None,
        }
    }

    /// The red corner.
    pub fn red(self) -> CieXy {
        self.red
    }

    /// The green corner.
    pub fn green(self) -> CieXy {
        self.green
    }

    /// The blue corner.
    pub fn blue(self) -> CieXy {
        self.blue
    }

    /// Whether `point` lies inside the triangle or on its edge.
    pub fn contains(self, point: CieXy) -> bool {
        let d1 = cross(self.red, self.green, point);
        let d2 = cross(self.green, self.blue, point);
        let d3 = cross(self.blue, self.red, point);
        let has_negative = d1 < 0.0 || d2 < 0.0 || d3 < 0.0;
        let has_positive = d1 > 0.0 || d2 > 0.0 || d3 > 0.0;
        !(has_negative && has_positive)
    }

    /// Moves `point` to the nearest point the light can show: itself when inside, otherwise
    /// the closest point on the triangle's edge.
    pub fn clamp(self, point: CieXy) -> CieXy {
        if self.contains(point) {
            return point;
        }
        let candidates = [
            closest_on_segment(self.red, self.green, point),
            closest_on_segment(self.green, self.blue, point),
            closest_on_segment(self.blue, self.red, point),
        ];
        let mut best = self.red;
        let mut best_distance = f64::INFINITY;
        for candidate in candidates {
            let distance = distance_squared(candidate, point);
            if distance < best_distance {
                best = candidate;
                best_distance = distance;
            }
        }
        best
    }
}

/// A light colour on the `color@1` scale: `hue` in degrees `0.0..360.0`, `saturation` in
/// `0.0..=1.0`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HueSaturation {
    hue: f64,
    saturation: UnitFloat,
}

impl HueSaturation {
    /// Parses a `color@1` colour; `None` when a value is not finite or is off the scale.
    /// A hue of exactly `360.0` is the same colour as `0.0` and is stored as `0.0`.
    pub fn new(hue: f64, saturation: f64) -> Option<Self> {
        Self::resolve(Some(hue), Some(saturation), None)
    }

    /// Partial commands inherit only the missing channel from a known colour.
    pub(crate) fn resolve(
        hue: Option<f64>,
        saturation: Option<f64>,
        fallback: Option<Self>,
    ) -> Option<Self> {
        let hue = hue.map(HueDegrees::try_from).transpose().ok()?;
        let saturation = saturation.map(UnitFloat::try_from).transpose().ok()?;
        let command = match (hue, saturation) {
            (Some(hue), Some(saturation)) => ColorCommand::Hs { hue, saturation },
            (Some(hue), None) => ColorCommand::Hue(hue),
            (None, Some(saturation)) => ColorCommand::Saturation(saturation),
            (None, None) => return None,
        };
        Self::from_command(command, fallback)
    }

    fn from_command(command: ColorCommand, fallback: Option<Self>) -> Option<Self> {
        let (hue, saturation) = match command {
            ColorCommand::Hs { hue, saturation } => (hue.as_f64(), saturation),
            ColorCommand::Hue(hue) => (hue.as_f64(), fallback?.saturation),
            ColorCommand::Saturation(saturation) => (fallback?.hue, saturation),
        };
        Some(Self {
            hue: hue.rem_euclid(360.0),
            saturation,
        })
    }

    /// Hue in degrees, `0.0..360.0`.
    pub fn hue(self) -> f64 {
        self.hue
    }

    /// Saturation, `0.0..=1.0`.
    pub fn saturation(self) -> f64 {
        self.saturation.as_f64()
    }

    /// Rounds hue to two decimals and saturation to four, so a reading does not flicker in
    /// the last bits of a float.
    pub fn rounded(self) -> Self {
        let hue = round_to(self.hue, 100.0);
        let hue = if hue >= 360.0 { 0.0 } else { hue.max(0.0) };
        Self {
            hue,
            saturation: UnitFloat::clamped(round_to(self.saturation(), 10_000.0)),
        }
    }
}

/// A CLIP v2 colour temperature in mirek, always inside `153..=500`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mirek(u32);

impl Mirek {
    /// Parses a mirek reading; `None` outside `153..=500`.
    pub fn new(raw: u32) -> Option<Self> {
        if (MIREK_MIN..=MIREK_MAX).contains(&raw) {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// Clamps any mirek value into `153..=500`.
    pub fn saturating(raw: u32) -> Self {
        Self(raw.clamp(MIREK_MIN, MIREK_MAX))
    }

    /// Round a portable Kelvin request to the nearest supported CLIP mirek.
    pub fn from_kelvin(kelvin: u32) -> Option<Self> {
        let kelvin = Kelvin::try_new(kelvin.try_into().ok()?)?;
        Some(Self::saturating(u32::from(kelvin.to_mireds().as_u16())))
    }

    /// The raw mirek value.
    pub fn get(self) -> u32 {
        self.0
    }

    /// The colour temperature in Kelvin, rounded (`2000..=6536`).
    pub fn to_kelvin(self) -> u32 {
        crate::clip::mirek_to_kelvin(self.0)
    }
}

/// Converts a Hue `light_level` (`10000 * log10(lux) + 1`) to lux, rounded to two decimals.
///
/// `0` means darkness and reads as `0.0` lux. `None` above [`LIGHT_LEVEL_MAX`].
pub fn light_level_to_lux(light_level: u32) -> Option<f64> {
    if light_level > LIGHT_LEVEL_MAX {
        return None;
    }
    if light_level == 0 {
        return Some(0.0);
    }
    let exponent = (f64::from(light_level) - 1.0) / 10_000.0;
    let lux = round_to(10f64.powf(exponent), 100.0);
    if lux.is_finite() {
        Some(lux.max(0.0))
    } else {
        None
    }
}

/// Converts lux to the Hue `light_level` scale, rounded; the inverse of
/// [`light_level_to_lux`]. `None` for a negative or non-finite reading.
pub fn lux_to_light_level(lux: f64) -> Option<u32> {
    if !lux.is_finite() || lux < 0.0 {
        return None;
    }
    if lux < 1.0 {
        return Some(if lux <= 0.0 { 0 } else { 1 });
    }
    let level = (10_000.0 * lux.log10() + 1.0).round();
    let level = float_to_u32(level);
    if level > LIGHT_LEVEL_MAX {
        None
    } else {
        Some(level)
    }
}

/// Converts a chromaticity point to `color@1` hue and saturation.
///
/// The point is taken at full luminance, mapped through the sRGB (D65) primaries, clipped to
/// the displayable range, normalised so the brightest channel is 1 and gamma encoded; hue and
/// saturation are then read the way HSV defines them.
pub fn xy_to_hs(xy: CieXy) -> HueSaturation {
    if xy.y <= 0.0 {
        return HueSaturation {
            hue: 0.0,
            saturation: UnitFloat::clamped(0.0),
        };
    }
    let big_y = 1.0;
    let big_x = xy.x / xy.y;
    let big_z = (1.0 - xy.x - xy.y) / xy.y;
    let r = 3.240_454_2 * big_x - 1.537_138_5 * big_y - 0.498_531_4 * big_z;
    let g = -0.969_266_0 * big_x + 1.876_010_8 * big_y + 0.041_556_0 * big_z;
    let b = 0.055_643_4 * big_x - 0.204_025_9 * big_y + 1.057_225_2 * big_z;
    let (r, g, b) = (r.max(0.0), g.max(0.0), b.max(0.0));
    let peak = r.max(g).max(b);
    if !peak.is_finite() || peak <= 0.0 {
        return HueSaturation {
            hue: 0.0,
            saturation: UnitFloat::clamped(0.0),
        };
    }
    let r = gamma_encode(r / peak);
    let g = gamma_encode(g / peak);
    let b = gamma_encode(b / peak);
    rgb_to_hs(r, g, b)
}

/// Converts 8-bit sRGB channels (`0..=255`) to `color@1` hue and saturation.
pub fn srgb_to_hs(r: u8, g: u8, b: u8) -> HueSaturation {
    rgb_to_hs(
        f64::from(r) / 255.0,
        f64::from(g) / 255.0,
        f64::from(b) / 255.0,
    )
}

/// Converts `color@1` hue and saturation to a chromaticity point; the inverse of
/// [`xy_to_hs`] for every colour the sRGB primaries can show.
pub fn hs_to_xy(color: HueSaturation) -> CieXy {
    let (r, g, b) = hs_to_rgb(color.hue(), color.saturation());
    let (r, g, b) = (gamma_decode(r), gamma_decode(g), gamma_decode(b));
    let big_x = 0.412_456_4 * r + 0.357_576_1 * g + 0.180_437_5 * b;
    let big_y = 0.212_672_9 * r + 0.715_152_2 * g + 0.072_175_0 * b;
    let big_z = 0.019_333_9 * r + 0.119_192_0 * g + 0.950_304_1 * b;
    let sum = big_x + big_y + big_z;
    if !sum.is_finite() || sum <= 0.0 {
        return CieXy::white();
    }
    CieXy::new(big_x / sum, big_y / sum).unwrap_or_else(CieXy::white)
}

fn rgb_to_hs(r: f64, g: f64, b: f64) -> HueSaturation {
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let delta = max - min;
    let saturation = if max <= 0.0 { 0.0 } else { delta / max };
    let hue = if delta <= f64::EPSILON {
        0.0
    } else if (max - r).abs() <= f64::EPSILON {
        60.0 * ((g - b) / delta).rem_euclid(6.0)
    } else if (max - g).abs() <= f64::EPSILON {
        60.0 * ((b - r) / delta + 2.0)
    } else {
        60.0 * ((r - g) / delta + 4.0)
    };
    let hue = hue.rem_euclid(360.0);
    HueSaturation {
        hue: if hue.is_finite() { hue } else { 0.0 },
        saturation: UnitFloat::clamped(saturation),
    }
}

fn hs_to_rgb(hue: f64, saturation: f64) -> (f64, f64, f64) {
    let value = 1.0;
    let chroma = value * saturation;
    let sector = hue.rem_euclid(360.0) / 60.0;
    let second = chroma * (1.0 - (sector.rem_euclid(2.0) - 1.0).abs());
    let (r, g, b) = if sector < 1.0 {
        (chroma, second, 0.0)
    } else if sector < 2.0 {
        (second, chroma, 0.0)
    } else if sector < 3.0 {
        (0.0, chroma, second)
    } else if sector < 4.0 {
        (0.0, second, chroma)
    } else if sector < 5.0 {
        (second, 0.0, chroma)
    } else {
        (chroma, 0.0, second)
    };
    let lift = value - chroma;
    (r + lift, g + lift, b + lift)
}

fn gamma_encode(linear: f64) -> f64 {
    let linear = linear.clamp(0.0, 1.0);
    if linear <= 0.003_130_8 {
        12.92 * linear
    } else {
        1.055 * linear.powf(1.0 / 2.4) - 0.055
    }
}

fn gamma_decode(encoded: f64) -> f64 {
    let encoded = encoded.clamp(0.0, 1.0);
    if encoded <= 0.040_45 {
        encoded / 12.92
    } else {
        ((encoded + 0.055) / 1.055).powf(2.4)
    }
}

/// Twice the signed area of the triangle `a`, `b`, `p`.
fn cross(a: CieXy, b: CieXy, p: CieXy) -> f64 {
    (b.x - a.x) * (p.y - a.y) - (b.y - a.y) * (p.x - a.x)
}

fn closest_on_segment(a: CieXy, b: CieXy, p: CieXy) -> CieXy {
    let dx = b.x - a.x;
    let dy = b.y - a.y;
    let length = dx * dx + dy * dy;
    if length <= 0.0 {
        return a;
    }
    let t = (((p.x - a.x) * dx + (p.y - a.y) * dy) / length).clamp(0.0, 1.0);
    CieXy {
        x: (a.x + t * dx).clamp(0.0, 1.0),
        y: (a.y + t * dy).clamp(0.0, 1.0),
    }
}

fn distance_squared(a: CieXy, b: CieXy) -> f64 {
    let dx = a.x - b.x;
    let dy = a.y - b.y;
    dx * dx + dy * dy
}

fn round_to(value: f64, scale: f64) -> f64 {
    (value * scale).round() / scale
}

/// Converts an already rounded, finite float to `u32`, saturating at both ends.
fn float_to_u32(value: f64) -> u32 {
    if !value.is_finite() || value <= 0.0 {
        return 0;
    }
    if value >= f64::from(u32::MAX) {
        return u32::MAX;
    }
    // In range and integral after rounding, so the cast is exact.
    value as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_color_commands_round_trip_and_keep_the_other_channel() {
        let previous = HueSaturation::new(45.0, 0.25).unwrap();
        for (payload, expected) in [
            (serde_json::json!({"hue": 360.0}), (0.0, 0.25)),
            (serde_json::json!({"saturation": 1.0}), (45.0, 1.0)),
            (
                serde_json::json!({"hue": 120.0, "saturation": 0.0}),
                (120.0, 0.0),
            ),
        ] {
            let command = ColorCommand::from_value(&payload).unwrap();
            assert_eq!(command.to_value(), payload);
            let resolved = HueSaturation::from_command(command, Some(previous)).unwrap();
            assert_eq!((resolved.hue(), resolved.saturation()), expected);
        }
    }

    fn close(a: f64, b: f64, tolerance: f64) -> bool {
        (a - b).abs() <= tolerance
    }

    #[test]
    fn cie_xy_rejects_points_outside_the_unit_square() {
        assert!(CieXy::new(0.3, 0.3).is_some());
        assert!(CieXy::new(0.0, 1.0).is_some());
        assert!(CieXy::new(-0.01, 0.3).is_none());
        assert!(CieXy::new(0.3, 1.01).is_none());
        assert!(CieXy::new(f64::NAN, 0.3).is_none());
        assert!(CieXy::new(0.3, f64::INFINITY).is_none());
    }

    #[test]
    fn hue_saturation_rejects_values_off_the_color_scale() {
        assert!(HueSaturation::new(0.0, 0.0).is_some());
        assert_eq!(HueSaturation::new(360.0, 1.0).map(|c| c.hue()), Some(0.0));
        assert!(HueSaturation::new(-1.0, 0.5).is_none());
        assert!(HueSaturation::new(361.0, 0.5).is_none());
        assert!(HueSaturation::new(10.0, 1.5).is_none());
        assert!(HueSaturation::new(f64::NAN, 0.5).is_none());
    }

    #[test]
    fn hs_to_xy_to_hs_round_trips_across_the_wheel() {
        for step in 0..36 {
            let hue = f64::from(step) * 10.0;
            for saturation in [0.2, 0.5, 0.8, 1.0] {
                let color = HueSaturation::new(hue, saturation).unwrap();
                let back = xy_to_hs(hs_to_xy(color));
                let hue_error = (back.hue() - hue).abs();
                let hue_error = hue_error.min(360.0 - hue_error);
                assert!(
                    hue_error < 0.05,
                    "hue {hue} sat {saturation} came back as {back:?}"
                );
                assert!(
                    close(back.saturation(), saturation, 1e-4),
                    "hue {hue} sat {saturation} came back as {back:?}"
                );
            }
        }
    }

    #[test]
    fn primaries_land_on_the_srgb_corners() {
        let red = hs_to_xy(HueSaturation::new(0.0, 1.0).unwrap());
        assert!(
            close(red.x(), 0.64, 1e-3) && close(red.y(), 0.33, 1e-3),
            "{red:?}"
        );
        let green = hs_to_xy(HueSaturation::new(120.0, 1.0).unwrap());
        assert!(
            close(green.x(), 0.30, 1e-3) && close(green.y(), 0.60, 1e-3),
            "{green:?}"
        );
        let blue = hs_to_xy(HueSaturation::new(240.0, 1.0).unwrap());
        assert!(
            close(blue.x(), 0.15, 1e-3) && close(blue.y(), 0.06, 1e-3),
            "{blue:?}"
        );
        let white = hs_to_xy(HueSaturation::new(0.0, 0.0).unwrap());
        assert!(
            close(white.x(), D65_X, 1e-3) && close(white.y(), D65_Y, 1e-3),
            "{white:?}"
        );
    }

    #[test]
    fn srgb_to_hs_converts_pure_orange_ff6a00_and_primaries() {
        let orange = srgb_to_hs(255, 106, 0);
        assert!(close(orange.hue(), 24.9412, 1e-3), "{orange:?}");
        assert!(close(orange.saturation(), 1.0, 1e-6), "{orange:?}");
        let xy = hs_to_xy(orange).rounded();
        assert!(close(xy.x(), 0.5684, 1e-3) && close(xy.y(), 0.3868, 1e-3), "{xy:?}");
        for gamut in [ColorGamut::gamut_a(), ColorGamut::gamut_b(), ColorGamut::gamut_c()] {
            assert!(gamut.contains(xy), "orange {xy:?} should fit inside {gamut:?}");
        }

        let red = srgb_to_hs(255, 0, 0);
        assert!(close(red.hue(), 0.0, 1e-6) && close(red.saturation(), 1.0, 1e-6));
        let green = srgb_to_hs(0, 255, 0);
        assert!(close(green.hue(), 120.0, 1e-6) && close(green.saturation(), 1.0, 1e-6));
        let blue = srgb_to_hs(0, 0, 255);
        assert!(close(blue.hue(), 240.0, 1e-6) && close(blue.saturation(), 1.0, 1e-6));
        let white = srgb_to_hs(255, 255, 255);
        assert!(close(white.saturation(), 0.0, 1e-6));
        let black = srgb_to_hs(0, 0, 0);
        assert!(close(black.hue(), 0.0, 1e-6) && close(black.saturation(), 0.0, 1e-6));
    }

    #[test]
    fn xy_outside_srgb_still_yields_a_valid_color() {
        // Gamut C green is outside sRGB; the reading must still be on the color@1 scale.
        let hs = xy_to_hs(CieXy::new(0.17, 0.7).unwrap());
        assert!((0.0..360.0).contains(&hs.hue()));
        assert!((0.0..=1.0).contains(&hs.saturation()));
        assert!(hs.hue() > 90.0 && hs.hue() < 150.0, "{hs:?}");
        // A degenerate y of zero reads as white rather than dividing by zero.
        assert_eq!(xy_to_hs(CieXy::new(0.5, 0.0).unwrap()).saturation(), 0.0);
    }

    #[test]
    fn gamut_clamp_moves_outside_points_onto_the_triangle() {
        let gamut = ColorGamut::gamut_b();
        let inside = CieXy::new(0.4, 0.4).unwrap();
        assert!(gamut.contains(inside));
        assert_eq!(gamut.clamp(inside), inside);

        // Deep green is outside gamut B; the clamp lands on its edge, inside the triangle.
        let outside = CieXy::new(0.17, 0.7).unwrap();
        assert!(!gamut.contains(outside));
        let clamped = gamut.clamp(outside);
        assert!(gamut.contains(clamped), "{clamped:?}");
        assert_ne!(clamped, outside);

        // Corners stay put.
        assert_eq!(gamut.clamp(gamut.red()), gamut.red());
    }

    #[test]
    fn degenerate_gamuts_are_refused() {
        let a = CieXy::new(0.3, 0.3).unwrap();
        let b = CieXy::new(0.4, 0.4).unwrap();
        let c = CieXy::new(0.5, 0.5).unwrap();
        assert!(ColorGamut::new(a, b, c).is_none());
        assert!(ColorGamut::new(a, a, a).is_none());
        let c = ColorGamut::gamut_c();
        assert!(ColorGamut::new(c.red(), c.green(), c.blue()).is_some());
        assert_eq!(
            ColorGamut::from_gamut_type("C"),
            Some(ColorGamut::gamut_c())
        );
        assert_eq!(ColorGamut::from_gamut_type("other"), None);
    }

    #[test]
    fn mirek_parses_inside_its_range_and_clamps_requests() {
        assert_eq!(Mirek::new(153).map(Mirek::get), Some(153));
        assert_eq!(Mirek::new(500).map(Mirek::get), Some(500));
        assert!(Mirek::new(152).is_none());
        assert!(Mirek::new(501).is_none());
        assert!(Mirek::new(0).is_none());
        assert!(Mirek::new(u32::MAX).is_none());

        assert_eq!(Mirek::saturating(0).get(), MIREK_MIN);
        assert_eq!(Mirek::saturating(u32::MAX).get(), MIREK_MAX);

        assert_eq!(Mirek::from_kelvin(4000).map(Mirek::get), Some(250));
        assert_eq!(Mirek::from_kelvin(1000).map(Mirek::get), Some(MIREK_MAX));
        assert_eq!(Mirek::from_kelvin(20_000).map(Mirek::get), Some(MIREK_MIN));
        assert_eq!(Mirek::from_kelvin(0), None);

        assert_eq!(Mirek::new(250).unwrap().to_kelvin(), 4000);
        assert_eq!(Mirek::new(500).unwrap().to_kelvin(), 2000);
        assert_eq!(Mirek::new(153).unwrap().to_kelvin(), 6536);
        // Kelvin -> mirek -> Kelvin is stable once inside the range.
        for kelvin in [2000, 2700, 3000, 4000, 5000, 6500] {
            let mirek = Mirek::from_kelvin(kelvin).unwrap();
            let again = Mirek::from_kelvin(mirek.to_kelvin()).unwrap();
            assert_eq!(mirek, again, "{kelvin} K");
        }
    }

    #[test]
    fn light_level_converts_to_lux_and_back() {
        assert_eq!(light_level_to_lux(0), Some(0.0));
        assert_eq!(light_level_to_lux(1), Some(1.0));
        assert_eq!(light_level_to_lux(10_001), Some(10.0));
        assert_eq!(light_level_to_lux(20_001), Some(100.0));
        assert_eq!(light_level_to_lux(30_001), Some(1000.0));
        assert_eq!(light_level_to_lux(LIGHT_LEVEL_MAX + 1), None);
        assert!(light_level_to_lux(LIGHT_LEVEL_MAX).is_some_and(f64::is_finite));

        assert_eq!(lux_to_light_level(0.0), Some(0));
        assert_eq!(lux_to_light_level(1.0), Some(1));
        assert_eq!(lux_to_light_level(100.0), Some(20_001));
        assert_eq!(lux_to_light_level(-1.0), None);
        assert_eq!(lux_to_light_level(f64::NAN), None);
        for level in [1u32, 500, 12_345, 25_000, 40_000] {
            let lux = light_level_to_lux(level).unwrap();
            let back = light_level_to_lux(lux_to_light_level(lux).unwrap()).unwrap();
            assert!(
                (back - lux).abs() <= lux * 1e-3 + 0.01,
                "{level} -> {lux} lux -> {back} lux"
            );
        }
    }
}
