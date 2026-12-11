//! Standard reusable Totem Schema descriptors and typed payloads.
//!
//! Sharing canonical versioned schemas across Adapters ensures interoperable Flows
//! and avoids duplicating identical JSON Schema definitions in every Adapter crate.

use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_core::{AdapterContext, CoreError, SafetyClass, Schema, SchemaName};

/// Trait associating a strongly typed Rust payload struct with its versioned Totem [`Schema`].
pub trait TypedSchema: Serialize + DeserializeOwned + Send + Sync + 'static {
    /// Returns the canonical versioned [`SchemaName`] (e.g. `switch@1`).
    fn schema_name() -> SchemaName;

    /// Returns the full [`Schema`] descriptor registered in `totem-core`.
    fn schema_descriptor() -> Schema;
}

/// Canonical schema name for `switch@1`.
pub fn switch() -> SchemaName {
    SchemaName::parse("switch@1").expect("static schema valid")
}

/// Canonical schema name for `brightness@1`.
pub fn brightness() -> SchemaName {
    SchemaName::parse("brightness@1").expect("static schema valid")
}

/// Canonical schema name for `color_temp@1`.
pub fn color_temp() -> SchemaName {
    SchemaName::parse("color_temp@1").expect("static schema valid")
}

/// Canonical schema name for `temperature@1`.
pub fn temperature() -> SchemaName {
    SchemaName::parse("temperature@1").expect("static schema valid")
}

/// Canonical schema name for `humidity@1`.
pub fn humidity() -> SchemaName {
    SchemaName::parse("humidity@1").expect("static schema valid")
}

/// Canonical schema name for `occupancy@1`.
pub fn occupancy() -> SchemaName {
    SchemaName::parse("occupancy@1").expect("static schema valid")
}

/// Canonical schema name for `cover@1` (`SafetyClass::Critical`).
pub fn cover() -> SchemaName {
    SchemaName::parse("cover@1").expect("static schema valid")
}

/// Canonical schema name for `thermostat@1`.
pub fn thermostat() -> SchemaName {
    SchemaName::parse("thermostat@1").expect("static schema valid")
}

/// Canonical schema name for `sun@1`.
pub fn sun() -> SchemaName {
    SchemaName::parse("sun@1").expect("static schema valid")
}

/// Canonical schema name for `clock.tick@1`.
pub fn clock_tick() -> SchemaName {
    SchemaName::parse("clock.tick@1").expect("static schema valid")
}

/// Canonical schema name for `adapter.error@1` (non-retained handler error response).
pub fn adapter_error() -> SchemaName {
    SchemaName::parse("adapter.error@1").expect("static schema valid")
}

/// Canonical schema name for `availability@1` (whether a device or source is answering).
pub fn availability() -> SchemaName {
    SchemaName::parse("availability@1").expect("static schema valid")
}

/// Canonical schema name for `motion@1`.
pub fn motion() -> SchemaName {
    SchemaName::parse("motion@1").expect("static schema valid")
}

/// Canonical schema name for `contact@1` (door or window contact).
pub fn contact() -> SchemaName {
    SchemaName::parse("contact@1").expect("static schema valid")
}

/// Canonical schema name for `illuminance@1`.
pub fn illuminance() -> SchemaName {
    SchemaName::parse("illuminance@1").expect("static schema valid")
}

/// Canonical schema name for `leak@1`.
pub fn leak() -> SchemaName {
    SchemaName::parse("leak@1").expect("static schema valid")
}

/// Canonical schema name for `smoke@1`.
pub fn smoke() -> SchemaName {
    SchemaName::parse("smoke@1").expect("static schema valid")
}

/// Canonical schema name for `co@1` (carbon monoxide).
pub fn co() -> SchemaName {
    SchemaName::parse("co@1").expect("static schema valid")
}

/// Canonical schema name for `fan@1`.
pub fn fan() -> SchemaName {
    SchemaName::parse("fan@1").expect("static schema valid")
}

/// Canonical schema name for `outlet@1` (a switchable socket).
pub fn outlet() -> SchemaName {
    SchemaName::parse("outlet@1").expect("static schema valid")
}

/// Canonical schema name for `power@1` (power with an optional energy role).
pub fn power() -> SchemaName {
    SchemaName::parse("power@1").expect("static schema valid")
}

/// Canonical schema name for `energy@1` (metered energy with an optional energy role).
pub fn energy() -> SchemaName {
    SchemaName::parse("energy@1").expect("static schema valid")
}

/// Canonical schema name for `valve@1` (a water valve or irrigation zone).
pub fn valve() -> SchemaName {
    SchemaName::parse("valve@1").expect("static schema valid")
}

/// Canonical schema name for `security_system@1` (an alarm panel's arm state).
pub fn security_system() -> SchemaName {
    SchemaName::parse("security_system@1").expect("static schema valid")
}

/// Canonical schema name for `battery@1` (a battery's charge, in percent).
pub fn battery() -> SchemaName {
    SchemaName::parse("battery@1").expect("static schema valid")
}

/// Canonical schema name for `lock@1` (a door lock).
pub fn lock() -> SchemaName {
    SchemaName::parse("lock@1").expect("static schema valid")
}

/// Canonical schema name for `energy.kwh@1` (a cumulative energy counter).
pub fn energy_kwh() -> SchemaName {
    SchemaName::parse("energy.kwh@1").expect("static schema valid")
}

/// Canonical schema name for `power.watts@1` (instantaneous active power).
pub fn power_watts() -> SchemaName {
    SchemaName::parse("power.watts@1").expect("static schema valid")
}

/// The kinds of device whose changes a person decides about (`docs/security.md`): a lock,
/// garage door, gate, cover, blind, door, window, valve, the alarm or a 3D printer. A family
/// member's change to one waits for an approval, a routine's own change does too, and a guest's
/// or an assistant's is refused, whichever integration reports it and whatever its schema's
/// safety class (a blind's `blind@1` is Standard, MQTT's lock takes `lock.command.request@1`).
/// Each is the first word of a schema family; a hub gives the list to its bus with
/// `GrantTable::set_protected_kinds`.
pub const PROTECTED_DEVICE_KINDS: [&str; 14] = [
    "lock",
    "cover",
    "blind",
    "door",
    "window",
    "garage",
    "garage_door",
    "gate",
    "valve",
    "irrigation",
    "alarm",
    "security",
    "security_system",
    "printer3d",
];

/// Canonical schema name for `blind@1` (a window blind, shade or curtain).
pub fn blind() -> SchemaName {
    SchemaName::parse("blind@1").expect("static schema valid")
}

/// Descriptor for `blind@1` (retained, `SafetyClass::Standard`).
///
/// One scale and one direction for every integration, the same as `cover@1` and
/// `brightness@1`: `position` and `tilt` are fractions from `0.0` fully closed to `1.0` fully
/// open. An integration whose device counts the other way, or in percent, converts at its own
/// edge; the app, Apple Home, the command line and routines read and write this scale only.
///
/// A request carries `position` or `target_position` (both mean "move to"), `tilt` or
/// `target_tilt`, or `action` (`open`, `close` or `stop`).
///
/// # Why `SafetyClass::Standard`
///
/// A blind, shade or curtain shades a window; it does not keep anyone in or out. Things that
/// do (garage doors, gates, barriers) are `cover@1`, which stays [`SafetyClass::Critical`].
/// Making a blind critical would put every newly added blind behind an approval for no safety
/// gain, and made the same blind behave differently depending on which integration it came
/// from. Who may move it is another matter: a blind is a cover, one of
/// [`PROTECTED_DEVICE_KINDS`], so a family member's change to it waits for an approval and a
/// guest's or an assistant's is refused, as `docs/security.md` says.
pub fn blind_schema() -> Schema {
    let fraction = json!({ "type": "number", "minimum": 0.0, "maximum": 1.0 });
    Schema::new(
        blind(),
        json!({
            "type": "object",
            "properties": {
                "position": fraction,
                "target_position": fraction,
                "tilt": fraction,
                "target_tilt": fraction,
                "vertical_tilt": fraction,
                "target_vertical_tilt": fraction,
                "state": {
                    "type": "string",
                    "enum": ["open", "closed", "opening", "closing", "stopped"]
                },
                "obstructed": { "type": "boolean" },
                "hold_position": { "type": "boolean" },
                "action": { "type": "string", "enum": ["open", "close", "stop"] }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Window blind position and tilt from 0.0 fully closed to 1.0 fully open",
    )
}

/// Canonical schema name for `color@1` (a light's colour as hue and saturation).
pub fn color() -> SchemaName {
    SchemaName::parse("color@1").expect("static schema valid")
}

/// Descriptor for `color@1` (retained, `SafetyClass::Standard`).
///
/// One scale for every integration: `hue` in degrees `0.0..=360.0` and `saturation` from
/// `0.0` (white) to `1.0` (full colour), like `brightness@1`'s level. An integration whose
/// device counts saturation in percent, in a byte or as CIE `xy` converts at its own edge, so
/// the app's colour controls, routines and Apple Home send and read this scale only. An
/// integration that also knows the RGB triple may add `r`, `g` and `b` (`0..=255`).
///
/// A request carries `hue` and `saturation`; one of them alone keeps the other as it is,
/// where the integration can.
pub fn color_schema() -> Schema {
    let channel = json!({ "type": "integer", "minimum": 0, "maximum": 255 });
    Schema::new(
        color(),
        json!({
            "type": "object",
            "properties": {
                "hue": { "type": "number", "minimum": 0.0, "maximum": 360.0 },
                "saturation": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "r": channel,
                "g": channel,
                "b": channel,
                "hex": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Light colour: hue in degrees and saturation from 0.0 to 1.0")
}

/// A parsed color carrying both canonical HSV hue/saturation and 8-bit sRGB channels.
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
        Self {
            hue,
            saturation,
            r,
            g,
            b,
        }
    }
}

/// Converts 8-bit sRGB channels to HSV `(hue, saturation)` with `hue` in `0.0..360.0`
/// and `saturation` in `0.0..=1.0`.
#[must_use]
pub fn rgb_to_hs(r: u8, g: u8, b: u8) -> (f64, f64) {
    let rf = f64::from(r) / 255.0;
    let gf = f64::from(g) / 255.0;
    let bf = f64::from(b) / 255.0;
    let max = rf.max(gf).max(bf);
    let min = rf.min(gf).min(bf);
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
    (
        (sector * 60.0).rem_euclid(360.0),
        saturation.clamp(0.0, 1.0),
    )
}

fn parse_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_rgb(digits: &str) -> Option<(u8, u8, u8)> {
    let bytes = digits.as_bytes();
    match bytes {
        [r, g, b] => {
            let r = parse_hex_nibble(*r)?;
            let g = parse_hex_nibble(*g)?;
            let b = parse_hex_nibble(*b)?;
            Some(((r << 4) | r, (g << 4) | g, (b << 4) | b))
        }
        [r1, r2, g1, g2, b1, b2] => {
            let r = (parse_hex_nibble(*r1)? << 4) | parse_hex_nibble(*r2)?;
            let g = (parse_hex_nibble(*g1)? << 4) | parse_hex_nibble(*g2)?;
            let b = (parse_hex_nibble(*b1)? << 4) | parse_hex_nibble(*b2)?;
            Some((r, g, b))
        }
        _ => None,
    }
}

fn parse_rgb_triplet(raw: &str) -> Option<(u8, u8, u8)> {
    let mut parts = raw.split(',');
    let r = parts.next()?.trim().parse::<u8>().ok()?;
    let g = parts.next()?.trim().parse::<u8>().ok()?;
    let b = parts.next()?.trim().parse::<u8>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((r, g, b))
}

fn named_color_rgb(raw: &str) -> Option<(u8, u8, u8)> {
    let normalized: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-' && *c != '_')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    match normalized.as_str() {
        "red" => Some((255, 0, 0)),
        "orange" => Some((255, 165, 0)),
        "darkorange" => Some((255, 140, 0)),
        "amber" => Some((255, 191, 0)),
        "yellow" => Some((255, 255, 0)),
        "gold" => Some((255, 215, 0)),
        "lime" => Some((0, 255, 0)),
        "green" => Some((0, 128, 0)),
        "teal" => Some((0, 128, 128)),
        "cyan" | "aqua" => Some((0, 255, 255)),
        "blue" => Some((0, 0, 255)),
        "indigo" => Some((75, 0, 130)),
        "purple" => Some((128, 0, 128)),
        "violet" => Some((238, 130, 238)),
        "magenta" | "fuchsia" => Some((255, 0, 255)),
        "pink" => Some((255, 192, 203)),
        "coral" => Some((255, 127, 80)),
        "salmon" => Some((250, 128, 114)),
        "white" => Some((255, 255, 255)),
        "warmwhite" => Some((255, 235, 205)),
        "coolwhite" => Some((230, 242, 255)),
        "black" => Some((0, 0, 0)),
        _ => None,
    }
}

/// Parses a human-friendly color string into [`ParsedColor`].
///
/// Accepts:
/// - Hex strings: `#RRGGBB`, `RRGGBB`, `#RGB`, `RGB`
/// - RGB strings: `rgb(255, 106, 0)` or `255,106,0`
/// - Common color names (case-insensitive, spaces and hyphens ignored): `red`, `orange`,
///   `darkorange`, `amber`, `yellow`, `gold`, `lime`, `green`, `teal`, `cyan`, `aqua`,
///   `blue`, `indigo`, `purple`, `violet`, `magenta`, `pink`, `coral`, `salmon`, `white`,
///   `warmwhite`, `coolwhite`.
pub fn parse_color_str(raw: &str) -> Result<ParsedColor, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "color cannot be empty; use hex (#FF6A00), rgb(255, 106, 0), or a color name"
                .to_string(),
        );
    }

    if let Some(hex) = trimmed.strip_prefix('#') {
        let (r, g, b) = parse_hex_rgb(hex).ok_or_else(|| {
            format!("invalid hex color '{trimmed}'; expected #RGB or #RRGGBB")
        })?;
        return Ok(ParsedColor::from_rgb(r, g, b));
    }

    if trimmed
        .get(..3)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("rgb"))
    {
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

    if let Some((r, g, b)) = named_color_rgb(trimmed) {
        return Ok(ParsedColor::from_rgb(r, g, b));
    }

    if let Some((r, g, b)) = parse_hex_rgb(trimmed) {
        return Ok(ParsedColor::from_rgb(r, g, b));
    }

    Err(format!(
        "unrecognized color '{trimmed}'; use hex (#FF6A00), rgb(255, 106, 0), or a color name like orange"
    ))
}

fn parse_u8_channel(value: &serde_json::Value, name: &str) -> Result<u8, String> {
    let Some(num) = value.as_number() else {
        return Err(format!("color channel '{name}' must be an integer from 0 to 255"));
    };
    let Some(raw) = num.as_u64() else {
        return Err(format!("color channel '{name}' must be an integer from 0 to 255"));
    };
    u8::try_from(raw)
        .map_err(|_| format!("color channel '{name}' must be between 0 and 255, got {raw}"))
}

/// Parses a `color@1` request JSON payload into `(Option<hue>, Option<saturation>)`.
///
/// Accepts:
/// - `{ "hue": 0..=360, "saturation": 0..=1 }` (either or both fields)
/// - `{ "r": 0..=255, "g": 0..=255, "b": 0..=255 }`
/// - `{ "hex": "#FF6A00" }` (any string accepted by [`parse_color_str`])
pub fn parse_color_payload(value: &serde_json::Value) -> Result<(Option<f64>, Option<f64>), String> {
    let Some(obj) = value.as_object() else {
        return Err("color payload must be a JSON object".to_string());
    };

    let hue = match obj.get("hue") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => {
            let Some(h) = v.as_f64() else {
                return Err("color 'hue' must be a number between 0 and 360".to_string());
            };
            if !h.is_finite() || !(0.0..=360.0).contains(&h) {
                return Err(format!("color 'hue' must be between 0 and 360, got {h}"));
            }
            Some(h)
        }
    };

    let saturation = match obj.get("saturation") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => {
            let Some(s) = v.as_f64() else {
                return Err("color 'saturation' must be a number between 0 and 1".to_string());
            };
            if !s.is_finite() || !(0.0..=1.0).contains(&s) {
                return Err(format!(
                    "color 'saturation' must be between 0 and 1, got {s}"
                ));
            }
            Some(s)
        }
    };

    if hue.is_some() || saturation.is_some() {
        return Ok((hue, saturation));
    }

    if let Some(hex_val) = obj.get("hex").filter(|v| !v.is_null()) {
        let Some(raw) = hex_val.as_str() else {
            return Err("color 'hex' must be a string such as #FF6A00".to_string());
        };
        let parsed = parse_color_str(raw)?;
        return Ok((Some(parsed.hue), Some(parsed.saturation)));
    }

    let has_any_rgb = ["r", "g", "b"]
        .iter()
        .any(|k| obj.get(*k).is_some_and(|v| !v.is_null()));
    if has_any_rgb {
        let r = obj
            .get("r")
            .ok_or_else(|| "color RGB payload requires r, g, and b".to_string())
            .and_then(|v| parse_u8_channel(v, "r"))?;
        let g = obj
            .get("g")
            .ok_or_else(|| "color RGB payload requires r, g, and b".to_string())
            .and_then(|v| parse_u8_channel(v, "g"))?;
        let b = obj
            .get("b")
            .ok_or_else(|| "color RGB payload requires r, g, and b".to_string())
            .and_then(|v| parse_u8_channel(v, "b"))?;
        let parsed = ParsedColor::from_rgb(r, g, b);
        return Ok((Some(parsed.hue), Some(parsed.saturation)));
    }

    Err("color@1 payload must provide hue/saturation, r/g/b, or hex".to_string())
}

/// Validated `color@1` request payload parsed from `{ hue, saturation }`, `{ r, g, b }`,
/// or `{ hex }`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct ColorRequest {
    /// Requested hue in degrees (`0.0..=360.0`), if specified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hue: Option<f64>,
    /// Requested saturation (`0.0..=1.0`), if specified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saturation: Option<f64>,
}

impl<'de> Deserialize<'de> for ColorRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        let (hue, saturation) =
            parse_color_payload(&value).map_err(serde::de::Error::custom)?;
        Ok(Self { hue, saturation })
    }
}

impl TypedSchema for ColorRequest {
    fn schema_name() -> SchemaName {
        color()
    }

    fn schema_descriptor() -> Schema {
        color_schema()
    }
}

/// Canonical schema name for `button@1` (a press a remote or a programmable switch reports).
pub fn button() -> SchemaName {
    SchemaName::parse("button@1").expect("static schema valid")
}

/// The words a `button@1` press is reported with when the device tells them apart.
///
/// A remote that names its presses its own way (`brightness_up`, `scene_3`) keeps its word.
pub const BUTTON_ACTIONS: &[&str] = &[
    "press",
    "double_press",
    "triple_press",
    "long_press",
    "hold_press",
    "hold_release",
];

/// Descriptor for `button@1` (not retained, `SafetyClass::Standard`).
///
/// A press is a moment, not a state, so it is never retained. `action` says what kind of
/// press it was, in one of [`BUTTON_ACTIONS`] where the device tells them apart; `button`
/// says which button of a remote with several, counting from 1, when one thing carries them
/// all. Bluetooth, Zigbee and HomeKit remotes all report this shape, so a routine, the app
/// and Apple Home read a press the same way whichever integration it came from.
pub fn button_schema() -> Schema {
    Schema::new(
        button(),
        json!({
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": { "type": "string", "maxLength": 32 },
                "button": { "type": "integer", "minimum": 1, "maximum": 255 }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("A button press: what kind of press, and which button")
}

/// Canonical schema name for `media_player@1` (a speaker, TV or streaming box).
pub fn media_player() -> SchemaName {
    SchemaName::parse("media_player@1").expect("static schema valid")
}

/// Longest free text (a title, an artist, a source) a `media_player@1` payload carries.
pub const MEDIA_TEXT_MAX_CHARS: usize = 256;

/// Descriptor for `media_player@1` (retained, `SafetyClass::Standard`).
///
/// One shape for every player: Sonos, Cast, Apple TV, smart TVs, the generic media
/// integration and HomeKit televisions. A fact carries `state` (`playing`, `paused`, `idle`
/// or `off`), `volume` from `0.0` to `1.0`, `muted` and what is playing; a request carries one
/// `action` (`play`, `pause`, `stop`, `next`, `previous`, `set_volume` with `volume`, `mute`,
/// `unmute`, `select_source` with `source`). An integration whose device counts volume in
/// percent or names its states its own way converts at its edge, so the app's media controls
/// work the same on every player. A player that cannot do an action answers with an error.
pub fn media_player_schema() -> Schema {
    Schema::new(
        media_player(),
        json!({
        "type": "object",
        "title": "media_player@1",
        "description": "Normalized media player state facts and control requests",
        "oneOf": [
            {
                "title": "state",
                "description": "A media_player@1 fact: the normalized state of one player",
                "type": "object",
                "required": ["state"],
                "additionalProperties": false,
                "properties": {
                    "state": {
                        "type": "string",
                        "enum": ["playing", "paused", "idle", "off"]
                    },
                    "volume": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                    "muted": { "type": "boolean" },
                    "title": { "type": "string", "maxLength": MEDIA_TEXT_MAX_CHARS },
                    "artist": { "type": "string", "maxLength": MEDIA_TEXT_MAX_CHARS },
                    "app": { "type": "string", "maxLength": MEDIA_TEXT_MAX_CHARS },
                    "source": { "type": "string", "maxLength": MEDIA_TEXT_MAX_CHARS }
                }
            },
            {
                "title": "command",
                "description": "A media_player@1 request: one action for one player",
                "type": "object",
                "required": ["action"],
                "additionalProperties": false,
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "play",
                            "pause",
                            "stop",
                            "next",
                            "previous",
                            "set_volume",
                            "mute",
                            "unmute",
                            "select_source"
                        ]
                    },
                    "volume": {
                        "description": "Only set_volume accepts this parameter",
                        "type": "number",
                        "minimum": 0.0,
                        "maximum": 1.0
                    },
                    "source": {
                        "description": "Only select_source accepts this parameter",
                        "type": "string",
                        "maxLength": MEDIA_TEXT_MAX_CHARS
                    }
                }
            }
        ]
    }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized media player state and control")
}

/// Canonical schema name for `detection@1` (a camera saw a person, a package, a vehicle or a
/// pet).
pub fn detection() -> SchemaName {
    SchemaName::parse("detection@1").expect("static schema valid")
}

/// Canonical schema name for `doorbell.ring@1` (someone pressed a doorbell).
pub fn doorbell_ring() -> SchemaName {
    SchemaName::parse("doorbell.ring@1").expect("static schema valid")
}

/// What a `detection@1` can say was seen.
pub const DETECTION_KINDS: [&str; 4] = ["person", "package", "vehicle", "pet"];

/// Longest label (a zone, a doorbell button) a camera may attach to a detection or a ring.
pub const CAMERA_LABEL_MAX_CHARS: usize = 64;

/// Whether camera detections and doorbell rings are kept in the hub's history.
///
/// One rule for the whole hub, set once (`[daemon] keep_camera_events`), because the hub
/// accepts one definition per name: every integration that reports `detection@1` or
/// `doorbell.ring@1` (Cameras, Frigate, Nest, UniFi Protect, HomeKit doorbells) registers the
/// definition this rule picks. The default, [`CameraEventHistory::LiveOnly`], registers both
/// `ephemeral`: the hub delivers them to routines, the app and Apple Home as they happen, and
/// never to history or to an assistant, whatever access it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CameraEventHistory {
    /// Delivered live only: never stored, never given to an assistant. The safe default.
    #[default]
    LiveOnly,
    /// Kept in history like any other event.
    Kept,
}

impl CameraEventHistory {
    /// The rule for a hub whose setting says `keep`.
    #[must_use]
    pub fn from_keep(keep: bool) -> Self {
        if keep {
            Self::Kept
        } else {
            Self::LiveOnly
        }
    }

    /// Whether the two names are registered `ephemeral` under this rule.
    #[must_use]
    pub fn ephemeral(self) -> bool {
        self == Self::LiveOnly
    }
}

/// Descriptor for `detection@1` (not retained, `SafetyClass::Standard`, `ephemeral` unless the
/// hub keeps camera events; see [`CameraEventHistory`]).
///
/// A detection is a moment: replaying an old "person detected" to a new subscriber would be a
/// false alarm, so it is never retained. `kind` is one of [`DETECTION_KINDS`], `confidence`
/// runs from `0.0` to `1.0`, `bbox` is the box in the frame as fractions of its width and
/// height, `zone` is the camera's own label and `observed_at` is when the camera saw it.
pub fn detection_schema(history: CameraEventHistory) -> Schema {
    Schema::new(
        detection(),
        json!({
            "type": "object",
            "required": ["kind", "confidence", "observed_at"],
            "properties": {
                "kind": { "type": "string", "enum": DETECTION_KINDS },
                "confidence": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "bbox": {
                    "type": ["object", "null"],
                    "required": ["x", "y", "width", "height"],
                    "properties": {
                        "x": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                        "y": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                        "width": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                        "height": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
                    },
                    "additionalProperties": false
                },
                "zone": { "type": ["string", "null"], "maxLength": CAMERA_LABEL_MAX_CHARS },
                "observed_at": { "type": "string", "format": "date-time" }
            },
            "additionalProperties": false
        }),
    )
    .with_retained(false)
    .with_ephemeral(history.ephemeral())
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Camera analytics detection with class, confidence, optional normalised bounding box and optional zone",
    )
}

/// Descriptor for `doorbell.ring@1` (not retained, `SafetyClass::Standard`, `ephemeral`
/// unless the hub keeps camera events; see [`CameraEventHistory`]).
///
/// One shape for every doorbell: `ring_id` names this press so a repeated report of it can be
/// told apart from a second press, `pressed_at` is when it was pressed and `button` is the
/// doorbell's own label for a doorbell with more than one. A chime's volume and mute are
/// settings of the chime, not part of a ring, so they are not carried here.
pub fn doorbell_ring_schema(history: CameraEventHistory) -> Schema {
    Schema::new(
        doorbell_ring(),
        json!({
            "type": "object",
            "required": ["ring_id", "pressed_at"],
            "properties": {
                "ring_id": { "type": "string", "format": "uuid" },
                "button": { "type": ["string", "null"], "maxLength": CAMERA_LABEL_MAX_CHARS },
                "pressed_at": { "type": "string", "format": "date-time" }
            },
            "additionalProperties": false
        }),
    )
    .with_retained(false)
    .with_ephemeral(history.ephemeral())
    .with_safety(SafetyClass::Standard)
    .with_description("Doorbell button press reported by a camera")
}

/// A `doorbell.ring@1` payload for a press happening now, for a doorbell that reports the
/// press but no id or time of its own (a HomeKit doorbell's switch event).
#[must_use]
pub fn doorbell_ring_now() -> serde_json::Value {
    json!({
        "ring_id": uuid::Uuid::now_v7().to_string(),
        "pressed_at": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    })
}

/// Descriptor for `switch@1` (retained, `SafetyClass::Standard`).
pub fn switch_schema() -> Schema {
    Schema::new(
        switch(),
        json!({
            "type": "object",
            "required": ["on"],
            "properties": {
                "on": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized binary power/switch state and control")
}

/// Descriptor for `brightness@1` (retained, `SafetyClass::Standard`).
pub fn brightness_schema() -> Schema {
    Schema::new(
        brightness(),
        json!({
            "type": "object",
            "required": ["level"],
            "properties": {
                "level": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized luminance level in [0.0, 1.0]")
}

/// Descriptor for `color_temp@1` (retained, `SafetyClass::Standard`).
pub fn color_temp_schema() -> Schema {
    Schema::new(
        color_temp(),
        json!({
            "type": "object",
            "required": ["kelvin"],
            "properties": {
                "kelvin": { "type": "integer", "minimum": 1000, "maximum": 20000 },
                "mireds": { "type": "integer", "minimum": 50, "maximum": 1000 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized correlated color temperature in Kelvin")
}

/// Descriptor for `temperature@1` (retained, `SafetyClass::Standard`).
pub fn temperature_schema() -> Schema {
    Schema::new(
        temperature(),
        json!({
            "type": "object",
            "required": ["celsius"],
            "properties": {
                "celsius": { "type": "number" },
                "raw_value": { "type": "number" },
                "unit": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized temperature reading in degrees Celsius")
}

/// Descriptor for `humidity@1` (retained, `SafetyClass::Standard`).
pub fn humidity_schema() -> Schema {
    Schema::new(
        humidity(),
        json!({
            "type": "object",
            "required": ["percent"],
            "properties": {
                "percent": { "type": "number", "minimum": 0.0, "maximum": 100.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Relative humidity reading in percent")
}

/// Descriptor for `occupancy@1` (retained, `SafetyClass::Standard`).
pub fn occupancy_schema() -> Schema {
    Schema::new(
        occupancy(),
        json!({
            "type": "object",
            "required": ["occupied"],
            "properties": {
                "occupied": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized area occupancy or presence detection reading")
}

/// Descriptor for `cover@1` (retained, **`SafetyClass::Critical`**).
///
/// Classified [`SafetyClass::Critical`] because covers include motorized gates,
/// garage doors, and physical barriers; newly mounted Things matched by a
/// path-glob Grant downgrade to `Ask` until explicitly pinned.
pub fn cover_schema() -> Schema {
    Schema::new(
        cover(),
        json!({
            "type": "object",
            "properties": {
                "position": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "tilt": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "state": { "type": "string" },
                "action": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Critical)
    .with_description("Normalized barrier/cover position and actuation (SafetyClass::Critical)")
}

/// Descriptor for `thermostat@1` (retained, `SafetyClass::Standard`).
pub fn thermostat_schema() -> Schema {
    Schema::new(
        thermostat(),
        json!({
            "type": "object",
            "properties": {
                "mode": { "type": "string" },
                "target_celsius": { "type": "number" },
                "current_celsius": { "type": "number" },
                "hvac_action": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Climate mode and Celsius setpoint state and control")
}

/// Descriptor for `sun@1` (retained, `SafetyClass::Standard`).
pub fn sun_schema() -> Schema {
    Schema::new(
        sun(),
        json!({
            "type": "object",
            "required": ["elevation", "azimuth", "above_horizon"],
            "properties": {
                "elevation": { "type": "number" },
                "azimuth": { "type": "number" },
                "above_horizon": { "type": "boolean" },
                "next_rising": { "type": "string", "format": "date-time" },
                "next_setting": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Solar position and horizon state")
}

/// Descriptor for `clock.tick@1` (non-retained, `SafetyClass::Standard`).
///
/// Matches `totem-adapter-clock`'s schema identically so registration is idempotent.
pub fn clock_tick_schema() -> Schema {
    Schema::new(
        clock_tick(),
        json!({
            "type": "object",
            "required": ["schedule", "interval_ms", "sequence", "emitted_at"],
            "properties": {
                "schedule": { "type": "string" },
                "interval_ms": { "type": "integer", "minimum": 0 },
                "sequence": { "type": "integer", "minimum": 1 },
                "emitted_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(false)
    .with_ephemeral(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Periodic or manually driven clock tick fact event")
}

/// Descriptor for `adapter.error@1` (non-retained, `SafetyClass::Standard`).
pub fn adapter_error_schema() -> Schema {
    Schema::new(
        adapter_error(),
        json!({
            "type": "object",
            "required": ["ok", "code", "message"],
            "properties": {
                "ok": { "type": "boolean" },
                "code": { "type": "string" },
                "message": { "type": "string" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Non-retained correlated error response from an Adapter Request handler")
}

/// Descriptor for `availability@1` (retained, `SafetyClass::Standard`).
///
/// `status` is `up`, `down` or `stale`; a device that announces itself over MQTT says
/// `online` or `offline`, which reads the same.
pub fn availability_schema() -> Schema {
    Schema::new(
        availability(),
        json!({
            "type": "object",
            "required": ["status"]
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Whether a device or source is answering (up, down, stale)")
}

/// Descriptor for `motion@1` (retained, `SafetyClass::Standard`).
pub fn motion_schema() -> Schema {
    Schema::new(
        motion(),
        json!({
            "type": "object",
            "required": ["detected"],
            "properties": {
                "detected": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Motion, occupancy, or presence detection reading")
}

/// Descriptor for `contact@1` (retained, `SafetyClass::Standard`).
///
/// `open` is always there; `contact` (the circuit is closed) when the device reports it too.
pub fn contact_schema() -> Schema {
    Schema::new(
        contact(),
        json!({
            "type": "object",
            "required": ["open"],
            "properties": {
                "open": { "type": "boolean" },
                "contact": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Door or window contact state")
}

/// Descriptor for `illuminance@1` (retained, `SafetyClass::Standard`).
pub fn illuminance_schema() -> Schema {
    Schema::new(
        illuminance(),
        json!({
            "type": "object",
            "required": ["lux"],
            "properties": {
                "lux": { "type": "number", "minimum": 0.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Illuminance reading in lux")
}

/// Descriptor for `leak@1` (retained, `SafetyClass::Standard`).
pub fn leak_schema() -> Schema {
    Schema::new(
        leak(),
        json!({
            "type": "object",
            "required": ["detected"],
            "properties": {
                "detected": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Water or gas leak detection reading")
}

/// Descriptor for `smoke@1` (retained, `SafetyClass::Standard`).
pub fn smoke_schema() -> Schema {
    Schema::new(
        smoke(),
        json!({
            "type": "object",
            "required": ["detected"],
            "properties": {
                "detected": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Smoke detection reading")
}

/// Descriptor for `co@1` (retained, `SafetyClass::Standard`).
///
/// `level` and `peak_level` are in parts per million, when the detector measures them.
pub fn co_schema() -> Schema {
    Schema::new(
        co(),
        json!({
            "type": "object",
            "properties": {
                "detected": { "type": "boolean" },
                "level": { "type": "number", "minimum": 0.0 },
                "peak_level": { "type": "number", "minimum": 0.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Carbon monoxide detection, with the concentration when measured")
}

/// Descriptor for `fan@1` (retained, `SafetyClass::Standard`).
pub fn fan_schema() -> Schema {
    Schema::new(
        fan(),
        json!({
            "type": "object",
            "properties": {
                "on": { "type": "boolean" },
                "speed": { "type": "number", "minimum": 0.0, "maximum": 100.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Fan on or off, and its speed in percent")
}

/// Descriptor for `outlet@1` (retained, `SafetyClass::Standard`).
///
/// `in_use` says something plugged in draws power, when the outlet can tell.
pub fn outlet_schema() -> Schema {
    Schema::new(
        outlet(),
        json!({
            "type": "object",
            "properties": {
                "on": { "type": "boolean" },
                "in_use": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Switchable outlet state and control, with load detection when known")
}

/// The roles a `power@1` or `energy@1` reading can play in a home's energy system.
fn energy_role_schema() -> serde_json::Value {
    json!({
        "type": "string",
        "enum": [
            "grid_import",
            "grid_export",
            "grid_net",
            "solar",
            "battery_charge",
            "battery_discharge",
            "battery_net",
            "ev_charger"
        ]
    })
}

/// Descriptor for `power@1` (retained, `SafetyClass::Standard`).
///
/// `watts` is signed for the `grid_net` and `battery_net` roles (negative is export or
/// discharge). `volts` and `amps` come from a metering plug; `voltage` and `load_pct` from a
/// UPS (its line voltage and how loaded it is).
pub fn power_schema() -> Schema {
    Schema::new(
        power(),
        json!({
            "type": "object",
            "required": ["watts"],
            "properties": {
                "watts": { "type": "number" },
                "role": (energy_role_schema()),
                "volts": { "type": "number", "minimum": 0.0 },
                "amps": { "type": "number", "minimum": 0.0 },
                "voltage": { "type": "number", "minimum": 0.0 },
                "load_pct": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "timestamp": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Instantaneous electrical power in watts, with an optional energy role")
}

/// Descriptor for `energy@1` (retained, `SafetyClass::Standard`).
///
/// `cumulative` (the default) means `kwh` is a counter that only grows until it is reset;
/// `false` means `kwh` is the energy since the previous reading.
pub fn energy_schema() -> Schema {
    Schema::new(
        energy(),
        json!({
            "type": "object",
            "required": ["kwh"],
            "properties": {
                "kwh": { "type": "number", "minimum": 0.0 },
                "cumulative": { "type": "boolean", "default": true },
                "role": (energy_role_schema()),
                "timestamp": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Metered energy in kilowatt-hours, read as a monotonic counter or as a delta")
}

/// Descriptor for `valve@1` (retained, **`SafetyClass::Critical`**).
///
/// A water valve, or one irrigation zone. `active` is true while the valve is open or queued
/// to open and `in_use` only while water flows. The irrigation integration sends the zone and
/// system fields; a HomeKit valve sends `on`, `in_use`, `kind`, `valve_type` and the
/// `*_secs` durations. Critical because opening a valve releases water: an unattended write is
/// a physical actuation.
pub fn valve_schema() -> Schema {
    Schema::new(
        valve(),
        json!({
            "type": "object",
            "properties": {
                "active": { "type": "boolean" },
                "in_use": { "type": "boolean" },
                "on": { "type": "boolean" },
                "valve_type": {
                    "type": "string",
                    "enum": ["irrigation", "shower_head", "water_faucet", "generic"]
                },
                "kind": { "type": "string" },
                "set_duration_secs": { "type": "integer", "minimum": 0 },
                "remaining_duration_secs": { "type": "integer", "minimum": 0 },
                "set_duration": { "type": "integer", "minimum": 0 },
                "remaining_duration": { "type": "integer", "minimum": 0 },
                "program_mode": {
                    "type": "string",
                    "enum": ["none", "no_program", "scheduled", "active"]
                },
                "system_active": { "type": "boolean" },
                "system_in_use": { "type": "boolean" },
                "system_remaining_duration": { "type": "integer", "minimum": 0 },
                "program_id": { "type": "integer", "minimum": 0 },
                "zone_name": { "type": "string" },
                "disabled": { "type": "boolean" },
                "master": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Critical)
    .with_description("Valve or irrigation zone state and control (SafetyClass::Critical)")
}

/// Descriptor for `security_system@1` (retained, **`SafetyClass::Critical`**).
///
/// The alarm integration spells the armed states `armed_home`, `armed_away` and
/// `armed_night`, and adds `mode`, sensors and deadlines; a HomeKit security system spells
/// them `stay_armed`, `away_armed` and `night_armed`. Routines, approvals and the app read
/// both spellings.
pub fn security_system_schema() -> Schema {
    Schema::new(
        security_system(),
        json!({
            "type": "object",
            "properties": {
                "state": {
                    "type": "string",
                    "enum": [
                        "disarmed", "armed_home", "armed_away", "armed_night", "triggered",
                        "stay_armed", "away_armed", "night_armed", "unknown"
                    ]
                },
                "target_state": {
                    "type": "string",
                    "enum": [
                        "disarmed", "armed_home", "armed_away", "armed_night",
                        "stay_armed", "away_armed", "night_armed", "unknown"
                    ]
                },
                "mode": {
                    "type": "string",
                    "enum": [
                        "disarmed", "armed_home", "armed_away", "armed_night",
                        "armed_vacation", "arming", "pending", "triggered", "panic"
                    ]
                },
                "alarm_type": {
                    "type": "string",
                    "enum": [
                        "intrusion", "panic", "smoke", "leak", "co", "arming_failed",
                        "none", "unknown"
                    ]
                },
                "open_sensors": { "type": "array", "items": { "type": "string" } },
                "bypassed_sensors": { "type": "array", "items": { "type": "string" } },
                "exit_deadline_secs": { "type": ["integer", "null"] },
                "entry_deadline_secs": { "type": ["integer", "null"] },
                "changed_by": { "type": ["integer", "null"], "minimum": 1, "maximum": 255 },
                "last_changed_at_secs": { "type": ["integer", "null"] },
                "sequence": { "type": "integer", "minimum": 0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Critical)
    .with_description("Security system arm state and control (SafetyClass::Critical)")
}

/// Descriptor for `battery@1` (retained, `SafetyClass::Standard`).
///
/// `level` is the charge in percent, for a sensor's coin cell and a home battery alike
/// (`percent` repeats it where a home battery sends both). `low`, `charging`, `replace` and
/// `runtime_secs` come when the device reports them, and `watts` for a home battery (positive
/// while charging).
pub fn battery_schema() -> Schema {
    Schema::new(
        battery(),
        json!({
            "type": "object",
            "properties": {
                "level": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "percent": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "low": { "type": "boolean" },
                "charging": { "type": "boolean" },
                "replace": { "type": "boolean" },
                "runtime_secs": { "type": "integer", "minimum": 0 },
                "watts": { "type": "number" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Battery charge in percent, with its low, charging and power state when known")
}

/// Descriptor for `lock@1` (retained, **`SafetyClass::Critical`**).
///
/// `locked` is what every lock reports and what a request sets. `state` says more when the
/// lock knows it: a word (`locked`, `unlocked`, `jammed`, `locking`, `unlocking`), or, from a
/// HomeKit lock, the HomeKit number (`0` unsecured, `1` secured, `2` jammed, `3` unknown). The
/// device model and the app read both. Critical because it opens a door.
pub fn lock_schema() -> Schema {
    Schema::new(
        lock(),
        json!({
            "type": "object",
            "required": ["locked"],
            "properties": {
                "locked": { "type": "boolean" },
                "state": { "type": ["string", "integer"] }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Critical)
    .with_description("Physical lock state and actuation (SafetyClass::Critical)")
}

/// Descriptor for `energy.kwh@1` (retained, `SafetyClass::Standard`).
///
/// A cumulative energy counter in kilowatt-hours, as a metering plug or meter reports it. A
/// device can reset its counter (Shelly's `ResetCounters`, a replaced meter), so a consumer
/// reads a drop as a reset, never as negative energy. Every integration that reports or reads
/// this reading registers this one descriptor.
pub fn energy_kwh_schema() -> Schema {
    Schema::new(
        energy_kwh(),
        json!({
            "type": "object",
            "required": ["kwh"],
            "properties": {
                "kwh": { "type": "number", "minimum": 0.0 },
                "timestamp": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Cumulative energy counter in kilowatt-hours; a drop means the counter was reset")
}

/// Descriptor for `power.watts@1` (retained, `SafetyClass::Standard`).
///
/// Instantaneous active power in watts. It has no lower bound: a meter on a solar or battery
/// circuit reads negative while power flows back. Every integration that reports or reads
/// this reading registers this one descriptor.
pub fn power_watts_schema() -> Schema {
    Schema::new(
        power_watts(),
        json!({
            "type": "object",
            "required": ["watts"],
            "properties": {
                "watts": { "type": "number" },
                "timestamp": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Instantaneous active power in watts")
}

/// Canonical schema name string for `identify.request@1`.
pub const IDENTIFY_REQUEST_SCHEMA: &str = "identify.request@1";

/// Default identify duration, in seconds, when `duration_s` is omitted.
pub const DEFAULT_IDENTIFY_DURATION_S: u16 = 10;

/// Shortest allowed identify duration, in seconds.
pub const MIN_IDENTIFY_DURATION_S: u16 = 1;

/// Longest allowed identify duration, in seconds.
pub const MAX_IDENTIFY_DURATION_S: u16 = 60;

/// Canonical schema name for `identify.request@1` (ask a device to blink, flash or beep).
pub fn identify_request() -> SchemaName {
    SchemaName::parse(IDENTIFY_REQUEST_SCHEMA).expect("static schema valid")
}

/// Descriptor for `identify.request@1` (not retained, `SafetyClass::Standard`).
///
/// Asks a physical device to blink, flash or beep so a person can locate it. `duration_s` is
/// optional, defaults to 10 seconds, and must be an integer between 1 and 60 seconds.
pub fn identify_request_schema() -> Schema {
    Schema::new(
        identify_request(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "duration_s": {
                    "type": "integer",
                    "minimum": MIN_IDENTIFY_DURATION_S,
                    "maximum": MAX_IDENTIFY_DURATION_S,
                    "default": DEFAULT_IDENTIFY_DURATION_S
                }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Ask a physical device to blink, flash or beep so a person can locate it")
}

/// Why an `identify.request@1` duration failed to parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentifyDurationError {
    /// The request payload was not a JSON object.
    #[error("identify request payload must be a JSON object")]
    ExpectedObject,
    /// `duration_s` was present but not an integer (for example a float, string, bool or null).
    #[error("duration_s must be an integer between {MIN_IDENTIFY_DURATION_S} and {MAX_IDENTIFY_DURATION_S} seconds")]
    NotAnInteger,
    /// `duration_s` was an integer outside `1..=60`.
    #[error("duration_s must be between {MIN_IDENTIFY_DURATION_S} and {MAX_IDENTIFY_DURATION_S} seconds, got {0}")]
    OutOfRange(i128),
}

/// Validated duration in seconds (`1..=60`) for `identify.request@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentifyDuration(u16);

impl IdentifyDuration {
    /// Shortest allowed duration, in seconds.
    pub const MIN: u16 = MIN_IDENTIFY_DURATION_S;
    /// Longest allowed duration, in seconds.
    pub const MAX: u16 = MAX_IDENTIFY_DURATION_S;
    /// Default duration when omitted, in seconds.
    pub const DEFAULT_SECONDS: u16 = DEFAULT_IDENTIFY_DURATION_S;

    /// Parses a duration in seconds, refusing anything outside `1..=60`.
    pub const fn new(seconds: u16) -> Result<Self, IdentifyDurationError> {
        if seconds < Self::MIN || seconds > Self::MAX {
            Err(IdentifyDurationError::OutOfRange(seconds as i128))
        } else {
            Ok(Self(seconds))
        }
    }

    /// The duration in seconds.
    #[must_use]
    pub const fn seconds(self) -> u16 {
        self.0
    }

    /// The duration in seconds.
    #[must_use]
    pub const fn as_secs(self) -> u16 {
        self.0
    }

    /// Parses `duration_s` from an `identify.request@1` JSON object payload.
    ///
    /// When `duration_s` is absent, returns [`IdentifyDuration::default`] (`10` seconds).
    /// Rejects non-objects, `0`, values above `60`, negative numbers, floats, nulls, strings
    /// and booleans.
    pub fn from_payload(payload: &serde_json::Value) -> Result<Self, IdentifyDurationError> {
        let Some(obj) = payload.as_object() else {
            return Err(IdentifyDurationError::ExpectedObject);
        };
        let Some(raw) = obj.get("duration_s") else {
            return Ok(Self::default());
        };
        let Some(num) = raw.as_number() else {
            return Err(IdentifyDurationError::NotAnInteger);
        };
        if let Some(u) = num.as_u64() {
            let Ok(secs) = u16::try_from(u) else {
                return Err(IdentifyDurationError::OutOfRange(i128::from(u)));
            };
            Self::new(secs)
        } else if let Some(i) = num.as_i64() {
            Err(IdentifyDurationError::OutOfRange(i128::from(i)))
        } else {
            Err(IdentifyDurationError::NotAnInteger)
        }
    }
}

impl Default for IdentifyDuration {
    fn default() -> Self {
        Self(Self::DEFAULT_SECONDS)
    }
}

impl Serialize for IdentifyDuration {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_u16(self.0)
    }
}

impl<'de> Deserialize<'de> for IdentifyDuration {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct IdentifyDurationVisitor;

        impl serde::de::Visitor<'_> for IdentifyDurationVisitor {
            type Value = IdentifyDuration;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(
                    formatter,
                    "an integer between {} and {}",
                    IdentifyDuration::MIN,
                    IdentifyDuration::MAX
                )
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                let secs = u16::try_from(value).map_err(|_| {
                    E::custom(IdentifyDurationError::OutOfRange(i128::from(value)))
                })?;
                IdentifyDuration::new(secs).map_err(E::custom)
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if value < 0 {
                    return Err(E::custom(IdentifyDurationError::OutOfRange(i128::from(
                        value,
                    ))));
                }
                let secs = u16::try_from(value).map_err(|_| {
                    E::custom(IdentifyDurationError::OutOfRange(i128::from(value)))
                })?;
                IdentifyDuration::new(secs).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(IdentifyDurationVisitor)
    }
}

/// Parses `duration_s` from an `identify.request@1` JSON payload into validated seconds (`1..=60`).
///
/// Defaults to `10` seconds when `duration_s` is absent.
pub fn parse_identify_duration_s(
    payload: &serde_json::Value,
) -> Result<u16, IdentifyDurationError> {
    IdentifyDuration::from_payload(payload).map(IdentifyDuration::seconds)
}

/// Typed payload for `identify.request@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct IdentifyRequest {
    /// How long to identify the device, in seconds (`1..=60`, default `10`).
    #[serde(default)]
    pub duration_s: IdentifyDuration,
}

impl TypedSchema for IdentifyRequest {
    fn schema_name() -> SchemaName {
        identify_request()
    }

    fn schema_descriptor() -> Schema {
        identify_request_schema()
    }
}

/// Returns all standard reusable SDK schema descriptors.
pub fn common_schemas() -> Vec<Schema> {
    vec![
        switch_schema(),
        brightness_schema(),
        color_temp_schema(),
        temperature_schema(),
        humidity_schema(),
        occupancy_schema(),
        cover_schema(),
        thermostat_schema(),
        sun_schema(),
        clock_tick_schema(),
        adapter_error_schema(),
    ]
}

/// Returns the shared definitions of readings several integrations report.
///
/// The hub refuses a second, different definition of a name, so every integration that
/// reports one of these readings registers the descriptor from here, never a copy of its own.
/// Unlike [`common_schemas`], the test harness does not register these up front: an
/// integration's tests still see it register what it reports.
pub fn shared_reading_schemas() -> Vec<Schema> {
    vec![
        energy_kwh_schema(),
        power_watts_schema(),
        availability_schema(),
        motion_schema(),
        contact_schema(),
        illuminance_schema(),
        leak_schema(),
        smoke_schema(),
        co_schema(),
        fan_schema(),
        outlet_schema(),
        power_schema(),
        energy_schema(),
        valve_schema(),
        security_system_schema(),
        battery_schema(),
        lock_schema(),
        blind_schema(),
        color_schema(),
        button_schema(),
        media_player_schema(),
        identify_request_schema(),
    ]
}

/// Registers every standard SDK schema descriptor via [`AdapterContext::register_schema`].
pub fn register_common_schemas(ctx: &AdapterContext) -> Result<(), CoreError> {
    for schema in common_schemas() {
        ctx.register_schema(schema)?;
    }
    Ok(())
}

/// Payload for `switch@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchState {
    pub on: bool,
}

impl TypedSchema for SwitchState {
    fn schema_name() -> SchemaName {
        switch()
    }

    fn schema_descriptor() -> Schema {
        switch_schema()
    }
}

/// Payload for `brightness@1` (`level` normalized to `0.0..=1.0`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrightnessState {
    pub level: f64,
}

impl TypedSchema for BrightnessState {
    fn schema_name() -> SchemaName {
        brightness()
    }

    fn schema_descriptor() -> Schema {
        brightness_schema()
    }
}

/// Payload for `color_temp@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColorTempState {
    pub kelvin: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mireds: Option<u32>,
}

impl TypedSchema for ColorTempState {
    fn schema_name() -> SchemaName {
        color_temp()
    }

    fn schema_descriptor() -> Schema {
        color_temp_schema()
    }
}

/// Payload for `temperature@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TemperatureReading {
    pub celsius: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_value: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

impl TypedSchema for TemperatureReading {
    fn schema_name() -> SchemaName {
        temperature()
    }

    fn schema_descriptor() -> Schema {
        temperature_schema()
    }
}

/// Payload for `humidity@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HumidityReading {
    pub percent: f64,
}

impl TypedSchema for HumidityReading {
    fn schema_name() -> SchemaName {
        humidity()
    }

    fn schema_descriptor() -> Schema {
        humidity_schema()
    }
}

/// Payload for `occupancy@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OccupancyState {
    pub occupied: bool,
}

impl TypedSchema for OccupancyState {
    fn schema_name() -> SchemaName {
        occupancy()
    }

    fn schema_descriptor() -> Schema {
        occupancy_schema()
    }
}

/// Payload for `cover@1` (`SafetyClass::Critical`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct CoverState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tilt: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

impl TypedSchema for CoverState {
    fn schema_name() -> SchemaName {
        cover()
    }

    fn schema_descriptor() -> Schema {
        cover_schema()
    }
}

/// Payload for `thermostat@1`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ThermostatState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_celsius: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_celsius: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hvac_action: Option<String>,
}

impl TypedSchema for ThermostatState {
    fn schema_name() -> SchemaName {
        thermostat()
    }

    fn schema_descriptor() -> Schema {
        thermostat_schema()
    }
}

/// Payload for `sun@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SunPosition {
    pub elevation: f64,
    pub azimuth: f64,
    pub above_horizon: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_rising: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_setting: Option<DateTime<Utc>>,
}

impl TypedSchema for SunPosition {
    fn schema_name() -> SchemaName {
        sun()
    }

    fn schema_descriptor() -> Schema {
        sun_schema()
    }
}

/// Payload for `clock.tick@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockTick {
    pub schedule: String,
    pub interval_ms: u64,
    pub sequence: u64,
    pub emitted_at: DateTime<Utc>,
}

impl TypedSchema for ClockTick {
    fn schema_name() -> SchemaName {
        clock_tick()
    }

    fn schema_descriptor() -> Schema {
        clock_tick_schema()
    }
}

/// Payload for `adapter.error@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterErrorPayload {
    pub ok: bool,
    pub code: String,
    pub message: String,
}

impl AdapterErrorPayload {
    /// Creates a new failure payload with `ok = false`.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            code: code.into(),
            message: message.into(),
        }
    }
}

impl TypedSchema for AdapterErrorPayload {
    fn schema_name() -> SchemaName {
        adapter_error()
    }

    fn schema_descriptor() -> Schema {
        adapter_error_schema()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn identify_request_schema_is_standard_non_retained_and_bounded() {
        assert_eq!(IDENTIFY_REQUEST_SCHEMA, "identify.request@1");
        let schema = identify_request_schema();
        assert_eq!(schema.name.as_str(), "identify.request@1");
        assert_eq!(schema.name, identify_request());
        assert_eq!(schema.safety, SafetyClass::Standard);
        assert!(!schema.retained);
        assert_eq!(IdentifyRequest::schema_name(), identify_request());
        assert_eq!(IdentifyRequest::schema_descriptor(), schema);
        assert!(shared_reading_schemas()
            .iter()
            .any(|s| s.name == identify_request()));
    }

    #[test]
    fn identify_duration_parses_valid_bounds_and_default() {
        assert_eq!(IdentifyDuration::default().seconds(), 10);
        assert_eq!(IdentifyDuration::new(1).unwrap().seconds(), 1);
        assert_eq!(IdentifyDuration::new(10).unwrap().seconds(), 10);
        assert_eq!(IdentifyDuration::new(60).unwrap().seconds(), 60);

        assert_eq!(parse_identify_duration_s(&json!({})).unwrap(), 10);
        assert_eq!(parse_identify_duration_s(&json!({ "duration_s": 1 })).unwrap(), 1);
        assert_eq!(parse_identify_duration_s(&json!({ "duration_s": 15 })).unwrap(), 15);
        assert_eq!(parse_identify_duration_s(&json!({ "duration_s": 60 })).unwrap(), 60);

        let parsed: IdentifyRequest = serde_json::from_value(json!({})).unwrap();
        assert_eq!(parsed.duration_s.seconds(), 10);
        let parsed: IdentifyRequest = serde_json::from_value(json!({ "duration_s": 25 })).unwrap();
        assert_eq!(parsed.duration_s.seconds(), 25);
        assert_eq!(serde_json::to_value(parsed).unwrap(), json!({ "duration_s": 25 }));
    }

    #[test]
    fn identify_duration_rejects_out_of_range_non_integers_and_nan() {
        assert!(IdentifyDuration::new(0).is_err());
        assert!(IdentifyDuration::new(61).is_err());
        assert!(IdentifyDuration::new(u16::MAX).is_err());

        for bad in [
            json!(null),
            json!(10),
            json!([]),
            json!({ "duration_s": 0 }),
            json!({ "duration_s": 61 }),
            json!({ "duration_s": -1 }),
            json!({ "duration_s": 100_000 }),
            json!({ "duration_s": 10.5 }),
            json!({ "duration_s": 10.0 }),
            json!({ "duration_s": f64::NAN }),
            json!({ "duration_s": null }),
            json!({ "duration_s": "10" }),
            json!({ "duration_s": true }),
        ] {
            assert!(
                parse_identify_duration_s(&bad).is_err(),
                "expected error for {bad}"
            );
            assert!(
                IdentifyDuration::from_payload(&bad).is_err(),
                "expected error for {bad}"
            );
        }

        for bad_req in [
            json!({ "duration_s": 0 }),
            json!({ "duration_s": 61 }),
            json!({ "duration_s": -5 }),
            json!({ "duration_s": 5.5 }),
            json!({ "duration_s": null }),
            json!({ "duration_s": "10" }),
        ] {
            assert!(
                serde_json::from_value::<IdentifyRequest>(bad_req.clone()).is_err(),
                "expected serde error for {bad_req}"
            );
        }
    }

    #[test]
    fn parse_color_str_parses_hex_rgb_and_named_colors() {
        let orange_hex = parse_color_str("#FF6A00").expect("#FF6A00");
        assert_eq!((orange_hex.r, orange_hex.g, orange_hex.b), (255, 106, 0));
        assert!((orange_hex.hue - 24.94).abs() < 0.01, "hue={}", orange_hex.hue);
        assert!((orange_hex.saturation - 1.0).abs() < 1e-6);

        let bare_hex = parse_color_str("FF6A00").expect("bare 6-digit hex");
        assert_eq!((bare_hex.r, bare_hex.g, bare_hex.b), (255, 106, 0));

        let short_hex = parse_color_str("#f60").expect("#f60");
        assert_eq!((short_hex.r, short_hex.g, short_hex.b), (255, 102, 0));
        assert!((short_hex.hue - 24.0).abs() < 0.01);
        assert!((short_hex.saturation - 1.0).abs() < 1e-6);

        let short_bare = parse_color_str("f60").expect("f60");
        assert_eq!((short_bare.r, short_bare.g, short_bare.b), (255, 102, 0));

        let rgb_fn = parse_color_str("rgb(255, 106, 0)").expect("rgb(...)");
        assert_eq!((rgb_fn.r, rgb_fn.g, rgb_fn.b), (255, 106, 0));
        assert!((rgb_fn.hue - 24.94).abs() < 0.01);

        let rgb_csv = parse_color_str("255,106,0").expect("255,106,0");
        assert_eq!((rgb_csv.r, rgb_csv.g, rgb_csv.b), (255, 106, 0));

        let named_orange = parse_color_str("orange").expect("orange");
        assert_eq!((named_orange.r, named_orange.g, named_orange.b), (255, 165, 0));
        assert!((named_orange.hue - 38.82).abs() < 0.02);
        assert!((named_orange.saturation - 1.0).abs() < 1e-6);

        for name in [
            "red",
            "orange",
            "darkorange",
            "dark-orange",
            "dark orange",
            "amber",
            "yellow",
            "gold",
            "lime",
            "green",
            "teal",
            "cyan",
            "aqua",
            "blue",
            "indigo",
            "purple",
            "violet",
            "magenta",
            "pink",
            "coral",
            "salmon",
            "white",
            "warmwhite",
            "warm white",
            "warm-white",
            "coolwhite",
            "cool white",
            "cool-white",
        ] {
            let parsed = parse_color_str(name).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(parsed.hue.is_finite() && (0.0..=360.0).contains(&parsed.hue));
            assert!(parsed.saturation.is_finite() && (0.0..=1.0).contains(&parsed.saturation));
        }

        let black = parse_color_str("#000000").expect("black");
        assert_eq!((black.r, black.g, black.b), (0, 0, 0));
        assert_eq!(black.hue, 0.0);
        assert_eq!(black.saturation, 0.0);

        let white = parse_color_str("#FFFFFF").expect("white");
        assert_eq!((white.r, white.g, white.b), (255, 255, 255));
        assert_eq!(white.hue, 0.0);
        assert_eq!(white.saturation, 0.0);
    }

    #[test]
    fn parse_color_str_rejects_invalid_strings() {
        for bad in [
            "",
            "   ",
            "#",
            "#12",
            "#1234",
            "#12345",
            "#1234567",
            "#GGGGGG",
            "rgb(256, 0, 0)",
            "rgb(-1, 0, 0)",
            "rgb(255, 0)",
            "rgb(255, 0, 0, 0)",
            "256,0,0",
            "10,20",
            "not-a-color",
            "blurple",
        ] {
            assert!(
                parse_color_str(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn parse_color_payload_supports_hs_rgb_and_hex() {
        let (h, s) = parse_color_payload(&json!({ "hue": 24.94, "saturation": 1.0 })).unwrap();
        assert_eq!(h, Some(24.94));
        assert_eq!(s, Some(1.0));

        let (h, s) = parse_color_payload(&json!({ "hue": 120.0 })).unwrap();
        assert_eq!(h, Some(120.0));
        assert_eq!(s, None);

        let (h, s) = parse_color_payload(&json!({ "r": 255, "g": 106, "b": 0 })).unwrap();
        assert!((h.unwrap() - 24.94).abs() < 0.01);
        assert!((s.unwrap() - 1.0).abs() < 1e-6);

        let (h, s) = parse_color_payload(&json!({ "hex": "#FF6A00" })).unwrap();
        assert!((h.unwrap() - 24.94).abs() < 0.01);
        assert!((s.unwrap() - 1.0).abs() < 1e-6);

        let req: ColorRequest = serde_json::from_value(json!({ "r": 255, "g": 106, "b": 0 })).unwrap();
        assert!((req.hue.unwrap() - 24.94).abs() < 0.01);
        assert!((req.saturation.unwrap() - 1.0).abs() < 1e-6);

        for bad in [
            json!(null),
            json!([]),
            json!({}),
            json!({ "hue": -1.0 }),
            json!({ "hue": 361.0 }),
            json!({ "saturation": 1.5 }),
            json!({ "r": 255, "g": 106 }),
            json!({ "r": 256, "g": 0, "b": 0 }),
            json!({ "r": 12.5, "g": 0, "b": 0 }),
            json!({ "hex": "not-a-color" }),
        ] {
            assert!(
                parse_color_payload(&bad).is_err(),
                "expected error for {bad}"
            );
        }
    }
}
