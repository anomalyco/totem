//! Color parsing shared by integrations and clients so a color word means the same
//! thing everywhere. Pure: hex, `rgb(...)`, comma triples and common names.

/// A parsed color carrying HSV hue/saturation and 8-bit sRGB channels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ParsedColor {
    /// Hue in degrees (`0.0..360.0`).
    pub hue: f64,
    /// Saturation (`0.0..=1.0`).
    pub saturation: f64,
    /// Red channel (`0..=255`).
    pub r: u8,
    /// Green channel (`0..=255`).
    pub g: u8,
    /// Blue channel (`0..=255`).
    pub b: u8,
}

impl ParsedColor {
    /// Builds a [`ParsedColor`] from 8-bit sRGB channels.
    #[must_use]
    pub fn from_rgb(r: u8, g: u8, b: u8) -> Self {
        let (hue, saturation) = rgb_to_hs(r, g, b);
        Self { hue, saturation, r, g, b }
    }
}

/// Converts 8-bit sRGB channels to HSV `(hue, saturation)`.
#[must_use]
pub fn rgb_to_hs(r: u8, g: u8, b: u8) -> (f64, f64) {
    let (rf, gf, bf) = (f64::from(r) / 255.0, f64::from(g) / 255.0, f64::from(b) / 255.0);
    let (max, min) = (rf.max(gf).max(bf), rf.min(gf).min(bf));
    let delta = max - min;
    if delta <= 0.0 {
        return (0.0, 0.0);
    }
    let saturation = if max <= 0.0 { 0.0 } else { delta / max };
    let sector = if max == rf {
        ((gf - bf) / delta).rem_euclid(6.0)
    } else if max == gf {
        (bf - rf) / delta + 2.0
    } else {
        (rf - gf) / delta + 4.0
    };
    ((sector * 60.0).rem_euclid(360.0), saturation.clamp(0.0, 1.0))
}

fn parse_hex_rgb(digits: &str) -> Option<(u8, u8, u8)> {
    if !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let expanded: String = match digits.len() {
        3 => digits.chars().flat_map(|c| [c, c]).collect(),
        6 => digits.to_owned(),
        _ => return None,
    };
    let channel = |s: &str| u8::from_str_radix(s, 16).ok();
    Some((channel(&expanded[0..2])?, channel(&expanded[2..4])?, channel(&expanded[4..6])?))
}

fn parse_rgb_triplet(raw: &str) -> Option<(u8, u8, u8)> {
    let mut parts = raw.split(',');
    let rgb = (
        parts.next()?.trim().parse().ok()?,
        parts.next()?.trim().parse().ok()?,
        parts.next()?.trim().parse().ok()?,
    );
    if parts.next().is_some() { None } else { Some(rgb) }
}

fn named_color_rgb(raw: &str) -> Option<(u8, u8, u8)> {
    const NAMED: &[(&str, (u8, u8, u8))] = &[
        ("red", (255, 0, 0)), ("orange", (255, 165, 0)), ("darkorange", (255, 140, 0)),
        ("amber", (255, 191, 0)), ("yellow", (255, 255, 0)), ("gold", (255, 215, 0)),
        ("lime", (0, 255, 0)), ("green", (0, 128, 0)), ("teal", (0, 128, 128)),
        ("cyan", (0, 255, 255)), ("aqua", (0, 255, 255)), ("blue", (0, 0, 255)),
        ("indigo", (75, 0, 130)), ("purple", (128, 0, 128)), ("violet", (238, 130, 238)),
        ("magenta", (255, 0, 255)), ("fuchsia", (255, 0, 255)), ("pink", (255, 192, 203)),
        ("coral", (255, 127, 80)), ("salmon", (250, 128, 114)), ("white", (255, 255, 255)),
        ("warmwhite", (255, 235, 205)), ("coolwhite", (230, 242, 255)), ("black", (0, 0, 0)),
    ];
    let normalized: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-' && *c != '_')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    NAMED.iter().find(|(name, _)| *name == normalized).map(|(_, rgb)| *rgb)
}

/// Parses `#FF6A00`, `FF6A00`, `#f60`, `f60`, `rgb(255, 106, 0)`, `255,106,0`,
/// or a common name such as `orange`, `dark orange` or `warm white`.
pub fn parse_color_str(raw: &str) -> Result<ParsedColor, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("color cannot be empty; use hex (#FF6A00), rgb(255, 106, 0), or a color name".to_string());
    }
    if let Some(hex) = trimmed.strip_prefix('#') {
        let (r, g, b) = parse_hex_rgb(hex)
            .ok_or_else(|| format!("invalid hex color '{trimmed}'; expected #RGB or #RRGGBB"))?;
        return Ok(ParsedColor::from_rgb(r, g, b));
    }
    if trimmed.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("rgb")) {
        let rest = trimmed.get(3..).unwrap_or_default().trim();
        if let Some(inner) = rest.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
            let (r, g, b) = parse_rgb_triplet(inner).ok_or_else(|| {
                format!("invalid rgb color '{trimmed}'; expected rgb(0..255, 0..255, 0..255)")
            })?;
            return Ok(ParsedColor::from_rgb(r, g, b));
        }
    }
    if trimmed.contains(',') {
        let (r, g, b) = parse_rgb_triplet(trimmed).ok_or_else(|| {
            format!("invalid rgb color '{trimmed}'; expected r,g,b with values from 0 to 255")
        })?;
        return Ok(ParsedColor::from_rgb(r, g, b));
    }
    let (r, g, b) = named_color_rgb(trimmed).or_else(|| parse_hex_rgb(trimmed)).ok_or_else(|| {
        format!("unrecognized color '{trimmed}'; use hex (#FF6A00), rgb(255, 106, 0), or a color name like orange")
    })?;
    Ok(ParsedColor::from_rgb(r, g, b))
}

#[cfg(test)]
mod tests {
    use super::parse_color_str;

    #[test]
    fn parse_color_str_parses_hex_rgb_and_named_colors() {
        let orange_hex = parse_color_str("#FF6A00").expect("#FF6A00");
        assert_eq!((orange_hex.r, orange_hex.g, orange_hex.b), (255, 106, 0));
        assert!((orange_hex.hue - 24.94).abs() < 0.01, "hue={}", orange_hex.hue);
        assert!((orange_hex.saturation - 1.0).abs() < 1e-6);
        for raw in ["FF6A00", "rgb(255, 106, 0)", "255,106,0"] {
            let parsed = parse_color_str(raw).expect(raw);
            assert_eq!((parsed.r, parsed.g, parsed.b), (255, 106, 0), "{raw}");
        }
        for raw in ["#f60", "f60"] {
            let parsed = parse_color_str(raw).expect(raw);
            assert_eq!((parsed.r, parsed.g, parsed.b), (255, 102, 0), "{raw}");
            assert!((parsed.hue - 24.0).abs() < 0.01 && (parsed.saturation - 1.0).abs() < 1e-6, "{raw}");
        }
        let named = parse_color_str("orange").expect("orange");
        assert_eq!((named.r, named.g, named.b), (255, 165, 0));
        assert!((named.hue - 38.82).abs() < 0.02 && (named.saturation - 1.0).abs() < 1e-6);
        let names = "red orange darkorange dark-orange amber yellow gold lime green teal cyan aqua blue indigo purple violet magenta pink coral salmon white warmwhite warm-white coolwhite cool-white";
        for name in names.split_whitespace().chain(["dark orange", "warm white", "cool white"]) {
            let parsed = parse_color_str(name).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(parsed.hue.is_finite() && (0.0..=360.0).contains(&parsed.hue), "{name}");
            assert!(parsed.saturation.is_finite() && (0.0..=1.0).contains(&parsed.saturation), "{name}");
        }
        let black = parse_color_str("#000000").expect("black");
        assert_eq!((black.r, black.g, black.b, black.hue, black.saturation), (0, 0, 0, 0.0, 0.0));
        let white = parse_color_str("#FFFFFF").expect("white");
        assert_eq!((white.r, white.g, white.b, white.hue, white.saturation), (255, 255, 255, 0.0, 0.0));
    }

    #[test]
    fn parse_color_str_rejects_invalid_strings() {
        let bad = "# #12 #1234 #12345 #1234567 #GGGGGG #+1+2+3 +1+2+3 #ab+1cd ab+1cd rgb(256,0,0) rgb(-1,0,0) rgb(255,0) rgb(255,0,0,0) 256,0,0 10,20 not-a-color blurple";
        for raw in ["", "   "].into_iter().chain(bad.split_whitespace()) {
            assert!(parse_color_str(raw).is_err(), "expected error for {raw:?}");
        }
    }
}
