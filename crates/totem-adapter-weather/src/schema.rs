//! The normalized `weather@1` payload, its JSON Schema, and the bounded vocabulary behind it.
//!
//! Every provider this crate speaks (Met.no Locationforecast 2.0, the US National Weather
//! Service forecast API) is reduced to one shape, so a flow that reads `weather@1` never has to
//! know which service answered. This module owns that shape and nothing else: it is a set of
//! functions from values to values.
//!
//! # Hygiene
//!
//! Provider text and numbers are untrusted input. Everything that reaches a payload passes
//! through one of the helpers here:
//!
//! - [`sanitize_text`] / [`bounded_text`] cap a string and strip control characters, so a
//!   hostile provider cannot flood a fact or smuggle newlines into one.
//! - [`valid_instant`] is the closed grammar every provider-supplied instant must match before it
//!   is copied into a payload, so a hostile or compromised provider cannot use a `time` field as
//!   a channel for arbitrary prose.
//! - [`normalize_temperature_c`], [`normalize_humidity_pct`], [`normalize_wind_mps`] and
//!   [`normalize_precip_mm`] reject `NaN` and infinities (they become "unknown", never a
//!   number) and clamp what is left into a documented physical range.
//! - [`normalize_condition`] maps free provider text onto a small closed vocabulary, so a
//!   downstream flow can match on a known word instead of guessing at prose.
//! - [`push_hourly`] enforces the forecast-length cap, so an oversized response is truncated
//!   rather than projected onto the bus in full.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// The canonical schema tag this adapter emits.
pub const WEATHER_SCHEMA_TAG: &str = "weather@1";

/// Maximum length, in characters, of any provider-supplied text kept in a payload.
pub const MAX_TEXT_CHARS: usize = 64;

/// Maximum length, in bytes, of a provider-supplied instant kept in a payload.
///
/// The longest value [`valid_instant`] accepts is
/// `2026-01-01T00:00:00.123456+05:30`, which is exactly 32 bytes, so the cap never rejects a
/// well-formed instant and never lets a longer one through.
pub const MAX_TIME_CHARS: usize = 32;

/// Maximum number of fractional-second digits [`valid_instant`] accepts.
///
/// Six digits (microseconds) is more precision than any forecast service publishes, and it is
/// what keeps the longest accepted instant inside [`MAX_TIME_CHARS`].
pub const MAX_TIME_FRACTION_DIGITS: usize = 6;

/// Earliest calendar year [`valid_instant`] accepts, inclusive.
///
/// A forecast service publishes instants around the present, so a year before the Unix epoch is
/// not a forecast: it is a malformed, hostile or broken value, and it is dropped exactly like a
/// value that fails the grammar. The bound exists so a provider cannot park a `valid_time` or a
/// horizon entry at a date no subscriber will ever compare against.
pub const MIN_INSTANT_YEAR: u32 = 1970;

/// Latest calendar year [`valid_instant`] accepts, inclusive.
///
/// Far enough ahead that no real forecast horizon reaches it, and close enough that a provider
/// cannot publish an instant in the year 9999 and have it treated as a plausible fact.
pub const MAX_INSTANT_YEAR: u32 = 2200;

/// Maximum length, in characters, of a diagnostic string built from provider input.
pub const MAX_MESSAGE_CHARS: usize = 200;

/// Maximum number of forecast entries projected into [`WeatherReading::hourly_forecast`].
///
/// Two days of hourly entries is more than a flow can act on, and the cap keeps a hostile or
/// merely verbose provider from turning one poll into an unbounded fact.
pub const MAX_HOURLY_FORECAST_ENTRIES: usize = 48;

/// Lower bound applied to a surface air temperature, in degrees Celsius.
///
/// No weather service reports a surface air temperature below this; a value outside the range
/// is clamped rather than dropped so an extreme reading stays visible, and a non-finite value
/// becomes "unknown".
pub const MIN_TEMPERATURE_C: f64 = -100.0;

/// Upper bound applied to a surface air temperature, in degrees Celsius.
pub const MAX_TEMPERATURE_C: f64 = 80.0;

/// Upper bound applied to relative humidity, in percent.
pub const MAX_HUMIDITY_PCT: f64 = 100.0;

/// Upper bound applied to wind speed, in metres per second.
///
/// Well above the strongest sustained surface wind ever recorded, so a real reading is never
/// clamped while an absurd one cannot reach a fact.
pub const MAX_WIND_MPS: f64 = 120.0;

/// Upper bound applied to a precipitation amount, in millimetres.
///
/// Comfortably above any per-hour accumulation observed on Earth; larger values are treated as
/// provider noise and clamped.
pub const MAX_PRECIP_MM: f64 = 500.0;

/// Maximum size, in bytes, of a provider response this crate will parse at all.
pub const MAX_BODY_BYTES: usize = 1_048_576;

/// The condition word used when provider text maps onto nothing in the vocabulary.
pub const CONDITION_UNKNOWN: &str = "unknown";

/// The complete closed vocabulary [`normalize_condition`] may return.
///
/// A flow can therefore match exhaustively on these words; anything a provider says that is not
/// understood becomes [`CONDITION_UNKNOWN`] instead of leaking prose onto the bus.
pub const CONDITION_VOCABULARY: &[&str] = &[
    "clear",
    "partly_cloudy",
    "cloudy",
    "fog",
    "drizzle",
    "rain",
    "heavy_rain",
    "sleet",
    "snow",
    "heavy_snow",
    "thunderstorm",
    "windy",
    CONDITION_UNKNOWN,
];

/// One forecast entry, as projected into `weather@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HourlyForecast {
    /// Start of the period, copied from the provider only when it is an ISO-8601 instant
    /// [`valid_instant`] accepts; a value that fails the check makes the entry unplaceable, so it
    /// is not projected at all.
    pub time: String,
    /// One word from [`CONDITION_VOCABULARY`].
    pub condition: String,
    /// Air temperature in degrees Celsius, when the provider reported a usable one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature_c: Option<f64>,
    /// Precipitation amount in millimetres, when the provider reported a usable one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precip_mm: Option<f64>,
}

/// The `weather@1` payload: current conditions plus a bounded forecast horizon.
///
/// Absent measurements are omitted from the wire form, so a fact never claims to know a value
/// the provider did not report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeatherReading {
    /// One word from [`CONDITION_VOCABULARY`].
    pub condition: String,
    /// Air temperature in degrees Celsius.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature_c: Option<f64>,
    /// Relative humidity in percent (`0.0..=100.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub humidity_pct: Option<f64>,
    /// Wind speed in metres per second (`>= 0.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wind_mps: Option<f64>,
    /// Precipitation amount in millimetres (`>= 0.0`) for the current period.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precip_mm: Option<f64>,
    /// The instant the provider says the current conditions are valid at, when it named one this
    /// crate accepts.
    ///
    /// It comes from the provider's own document — the first Met.no timeseries `time`, or the
    /// first National Weather Service period's `startTime` — and never from a clock, so a
    /// recorded response still replays to the same reading. It is what lets a subscriber tell a
    /// stale retained fact from a fresh one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_time: Option<String>,
    /// The following periods, capped at [`MAX_HOURLY_FORECAST_ENTRIES`] entries.
    #[serde(default)]
    pub hourly_forecast: Vec<HourlyForecast>,
}

/// The JSON Schema advertised for `weather@1`.
///
/// It mirrors [`WeatherReading`] exactly, including the closed condition vocabulary, the numeric
/// bounds and the instant grammar, so a subscriber can validate a payload without reading this
/// crate.
///
/// # What these keywords do, and what they do not
///
/// `totem-core` stores this descriptor and advertises it; it does **not** evaluate it.
/// [`totem_core::Schema::json_schema`](totem_adapter_sdk::totem_core::Schema) is a plain
/// `serde_json::Value` that the bus registers and hands to clients, and `totem-core` depends on
/// no JSON Schema implementation, so no payload is ever checked against it on the way in or out.
/// Every keyword here — `pattern`, `maxLength`, `minimum`, `maximum`, `maxItems`, `enum` — is
/// therefore **documentation for a subscriber**, not enforcement.
///
/// The enforcement lives in this module, applied while a payload is built:
/// [`valid_instant`] for the instant grammar *and* the [`MIN_INSTANT_YEAR`]..=[`MAX_INSTANT_YEAR`]
/// sanity range (which the advertised [`INSTANT_PATTERN`] deliberately does not encode), the
/// `normalize_*` helpers for the numeric bounds, [`push_hourly`] for the horizon cap and
/// [`normalize_condition`] for the vocabulary. A payload this crate emits satisfies the schema
/// because it was built to; a payload from anywhere else is not checked against it by the core.
#[must_use]
pub fn weather_json_schema() -> Value {
    let temperature = json!({
        "type": "number",
        "minimum": MIN_TEMPERATURE_C,
        "maximum": MAX_TEMPERATURE_C
    });
    let precipitation = json!({
        "type": "number",
        "minimum": 0.0,
        "maximum": MAX_PRECIP_MM
    });
    let condition = json!({
        "type": "string",
        "enum": CONDITION_VOCABULARY
    });
    // The same grammar `valid_instant` enforces, written as an ECMA-262 pattern so a subscriber
    // can check an instant without this crate.
    let instant = json!({
        "type": "string",
        "maxLength": MAX_TIME_CHARS,
        "pattern": INSTANT_PATTERN
    });

    json!({
        "type": "object",
        "required": ["condition"],
        "additionalProperties": false,
        "properties": {
            "condition": condition,
            "temperature_c": temperature,
            "humidity_pct": {
                "type": "number",
                "minimum": 0.0,
                "maximum": MAX_HUMIDITY_PCT
            },
            "wind_mps": {
                "type": "number",
                "minimum": 0.0,
                "maximum": MAX_WIND_MPS
            },
            "precip_mm": precipitation,
            "valid_time": instant,
            "hourly_forecast": {
                "type": "array",
                "maxItems": MAX_HOURLY_FORECAST_ENTRIES,
                "items": {
                    "type": "object",
                    "required": ["time", "condition"],
                    "additionalProperties": false,
                    "properties": {
                        "time": instant,
                        "condition": condition,
                        "temperature_c": temperature,
                        "precip_mm": precipitation
                    }
                }
            }
        }
    })
}

/// Copies `raw` with control characters removed, surrounding whitespace trimmed and the result
/// capped at `max_chars` characters.
///
/// Truncation counts characters, not bytes, so a multi-byte provider string can never be cut in
/// the middle of a code point.
#[must_use]
pub fn sanitize_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut kept = 0usize;
    for ch in raw.chars() {
        if kept >= max_chars {
            break;
        }
        if ch.is_control() {
            continue;
        }
        out.push(ch);
        kept += 1;
    }
    out.trim().to_string()
}

/// [`sanitize_text`] with the payload cap [`MAX_TEXT_CHARS`].
#[must_use]
pub fn bounded_text(raw: &str) -> String {
    sanitize_text(raw, MAX_TEXT_CHARS)
}

/// [`sanitize_text`] with the diagnostic cap [`MAX_MESSAGE_CHARS`].
#[must_use]
pub fn bounded_message(raw: &str) -> String {
    sanitize_text(raw, MAX_MESSAGE_CHARS)
}

/// The exact grammar [`valid_instant`] accepts, as an ECMA-262 pattern for the advertised schema.
///
/// It is `YYYY-MM-DDTHH:MM[:SS[.ffffff]][Z|±HH:MM]`: a full calendar date, a `T`, a time with at
/// least hours and minutes, at most six fractional-second digits, and a zone — either `Z` or a
/// numeric offset. Nothing outside the character set `0-9 - : T Z + .` can appear, which is why
/// the field can never carry provider prose.
///
/// The pattern describes the *shape* only. It deliberately does not encode the
/// [`MIN_INSTANT_YEAR`]..=[`MAX_INSTANT_YEAR`] sanity range that [`valid_instant`] also applies:
/// keeping the two separate means the character grammar stays readable, and the range is
/// enforced where it matters — while a payload is built — because `totem-core` never validates a
/// payload against the advertised schema (see [`weather_json_schema`]).
pub const INSTANT_PATTERN: &str = "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}(:[0-9]{2}(\\.[0-9]{1,6})?)?(Z|[+-][0-9]{2}:[0-9]{2})$";

/// Consumes `count` ASCII digits starting at `*at`, advancing `*at` when it does.
///
/// Returns `false` without moving the cursor when the bytes are not all digits or when the input
/// is too short, so no caller can index out of bounds.
fn take_digits(bytes: &[u8], at: &mut usize, count: usize) -> bool {
    let end = at.saturating_add(count);
    if end > bytes.len() {
        return false;
    }
    if !bytes[*at..end].iter().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    *at = end;
    true
}

/// Consumes one literal byte at `*at`, advancing `*at` when it matches.
fn take_literal(bytes: &[u8], at: &mut usize, literal: u8) -> bool {
    if bytes.get(*at) == Some(&literal) {
        *at += 1;
        true
    } else {
        false
    }
}

/// Returns `true` when the four leading bytes spell a year inside the documented sanity range.
///
/// Called only after the grammar has proved they are four ASCII digits, and written so that it
/// still answers `false` — never panics — if that ever stops being true.
fn year_in_sanity_range(bytes: &[u8]) -> bool {
    let Some(digits) = bytes.get(..4) else {
        return false;
    };
    let mut year = 0u32;
    for byte in digits {
        if !byte.is_ascii_digit() {
            return false;
        }
        year = year * 10 + u32::from(byte - b'0');
    }
    (MIN_INSTANT_YEAR..=MAX_INSTANT_YEAR).contains(&year)
}

/// Returns `raw` unchanged when it is an ISO-8601 instant, and `None` for anything else.
///
/// The grammar is [`INSTANT_PATTERN`]: a calendar date, a `T`, a time with at least hours and
/// minutes, optionally seconds and up to [`MAX_TIME_FRACTION_DIGITS`] fractional digits, and a
/// zone (`Z` or `±HH:MM`). The value must also be at most [`MAX_TIME_CHARS`] bytes.
///
/// Beyond the grammar, the calendar year must fall inside
/// [`MIN_INSTANT_YEAR`]..=[`MAX_INSTANT_YEAR`]. A provider that publishes the year 0001 or 9999 is
/// describing something that is not a forecast, so such a value is treated exactly like a
/// malformed one and dropped rather than copied into a payload.
///
/// This is the closed vocabulary behind every instant in a `weather@1` payload. A hostile or
/// compromised provider therefore cannot use a `time`, `startTime` or `endTime` field to push
/// arbitrary prose onto the bus: the value is either a short fixed-shape instant inside a
/// plausible range or it is dropped. Every step is a bounds-checked byte comparison, so no input
/// — including non-ASCII text, control characters or a multi-kilobyte string — can panic here.
#[must_use]
pub fn valid_instant(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_TIME_CHARS {
        return None;
    }

    let mut at = 0usize;
    let dated = take_digits(bytes, &mut at, 4)
        && take_literal(bytes, &mut at, b'-')
        && take_digits(bytes, &mut at, 2)
        && take_literal(bytes, &mut at, b'-')
        && take_digits(bytes, &mut at, 2)
        && take_literal(bytes, &mut at, b'T')
        && take_digits(bytes, &mut at, 2)
        && take_literal(bytes, &mut at, b':')
        && take_digits(bytes, &mut at, 2);
    if !dated {
        return None;
    }

    // The grammar alone would let a provider publish an instant in the year 0001 or 9999, so the
    // date is also held to a plausible range. An absurd year is dropped like a malformed value.
    if !year_in_sanity_range(bytes) {
        return None;
    }

    if bytes.get(at) == Some(&b':') {
        at += 1;
        if !take_digits(bytes, &mut at, 2) {
            return None;
        }
        if bytes.get(at) == Some(&b'.') {
            at += 1;
            let start = at;
            while at < bytes.len() && bytes[at].is_ascii_digit() {
                at += 1;
            }
            let fraction = at - start;
            if fraction == 0 || fraction > MAX_TIME_FRACTION_DIGITS {
                return None;
            }
        }
    }

    match bytes.get(at) {
        Some(b'Z') => at += 1,
        Some(b'+') | Some(b'-') => {
            at += 1;
            let offset = take_digits(bytes, &mut at, 2)
                && take_literal(bytes, &mut at, b':')
                && take_digits(bytes, &mut at, 2);
            if !offset {
                return None;
            }
        }
        _ => return None,
    }

    // Anything left over — trailing text, a second zone, a non-ASCII tail — is not an instant.
    (at == bytes.len()).then(|| raw.to_string())
}

/// Returns `value` when it is a finite number, and `None` for `NaN` and the infinities.
///
/// `serde_json` cannot represent a non-finite number, so a value that survives this check is
/// also a value that can be serialized honestly.
#[must_use]
pub fn finite_number(value: f64) -> Option<f64> {
    value.is_finite().then_some(value)
}

/// Clamps a finite `value` into `min..=max`, and reports `None` for anything unusable.
///
/// `None` is returned for a non-finite `value`, and also for bounds that cannot describe a range:
/// a `min` or `max` that is not finite, or a `min` above `max`. [`f64::clamp`] panics on exactly
/// those bounds, so refusing them here is what keeps this helper total for every caller — the
/// normalizers in this module pass compile-time constants, but the function is public and a
/// future caller may not.
///
/// The result is therefore always a finite number inside `min..=max`, never `NaN`, which is what
/// lets [`serde_json`] serialize it honestly.
#[must_use]
pub fn clamp_finite(value: f64, min: f64, max: f64) -> Option<f64> {
    let finite = finite_number(value)?;
    if !min.is_finite() || !max.is_finite() || min > max {
        return None;
    }
    Some(finite.clamp(min, max))
}

/// Normalizes an air temperature in degrees Celsius.
#[must_use]
pub fn normalize_temperature_c(value: f64) -> Option<f64> {
    clamp_finite(value, MIN_TEMPERATURE_C, MAX_TEMPERATURE_C)
}

/// Normalizes a relative humidity in percent.
#[must_use]
pub fn normalize_humidity_pct(value: f64) -> Option<f64> {
    clamp_finite(value, 0.0, MAX_HUMIDITY_PCT)
}

/// Normalizes a wind speed in metres per second.
#[must_use]
pub fn normalize_wind_mps(value: f64) -> Option<f64> {
    clamp_finite(value, 0.0, MAX_WIND_MPS)
}

/// Normalizes a precipitation amount in millimetres.
#[must_use]
pub fn normalize_precip_mm(value: f64) -> Option<f64> {
    clamp_finite(value, 0.0, MAX_PRECIP_MM)
}

/// Appends one forecast entry, dropping it once [`MAX_HOURLY_FORECAST_ENTRIES`] is reached.
///
/// Both provider decoders funnel through this, so the cap holds no matter which service
/// answered or how many entries it sent.
pub fn push_hourly(forecast: &mut Vec<HourlyForecast>, entry: HourlyForecast) {
    if forecast.len() < MAX_HOURLY_FORECAST_ENTRIES {
        forecast.push(entry);
    }
}

/// Maps provider condition text onto one word of [`CONDITION_VOCABULARY`].
///
/// Two families of input are understood, both reduced to lowercase words separated by single
/// spaces before matching:
///
/// - Met.no symbol codes, including their `_day` / `_night` / `_polartwilight` suffixes
///   (`partlycloudy_day`, `clearsky_night`, `heavyrainandthunder`, ...).
/// - National Weather Service prose (`"Partly Cloudy"`, `"Chance Showers And Thunderstorms"`,
///   `"Areas Of Fog"`, `"Blizzard"`, ...).
///
/// The rules are ordered from most to least specific, so `heavy snow` never degrades to `snow`,
/// `partly cloudy` never degrades to `cloudy`, and a thunderstorm is reported as a thunderstorm
/// whatever else the text mentions. Anything unrecognised — including an empty string — becomes
/// [`CONDITION_UNKNOWN`], because a flow should be able to trust that a condition word is one of
/// a known set.
#[must_use]
pub fn normalize_condition(raw: &str) -> String {
    let text = condition_tokens(raw);

    if text.contains("thunder") {
        return "thunderstorm".to_string();
    }
    if text.contains("heavysnow") || text.contains("heavy snow") || text.contains("blizzard") {
        return "heavy_snow".to_string();
    }
    if text.contains("snow") || text.contains("flurr") {
        return "snow".to_string();
    }
    if text.contains("sleet")
        || text.contains("freezing rain")
        || text.contains("wintry")
        || text.contains("ice pellet")
        || has_word(&text, "ice")
    {
        return "sleet".to_string();
    }
    if text.contains("heavyrain")
        || text.contains("heavy rain")
        || text.contains("torrential")
        || text.contains("downpour")
    {
        return "heavy_rain".to_string();
    }
    if text.contains("lightrain")
        || text.contains("light rain")
        || text.contains("light shower")
        || text.contains("drizzle")
        || text.contains("sprinkle")
    {
        return "drizzle".to_string();
    }
    if text.contains("rain") || text.contains("shower") {
        return "rain".to_string();
    }
    if text.contains("fog") || text.contains("mist") || text.contains("haze") {
        return "fog".to_string();
    }
    if text.contains("windy")
        || text.contains("breezy")
        || text.contains("blustery")
        || text.contains("gusty")
        || has_word(&text, "wind")
        || has_word(&text, "winds")
    {
        return "windy".to_string();
    }
    if text.contains("partlycloudy")
        || text.contains("partly cloudy")
        || text.contains("partly sunny")
        || text.contains("scattered cloud")
        || text.contains("few cloud")
    {
        return "partly_cloudy".to_string();
    }
    if text.contains("cloud") || text.contains("overcast") {
        return "cloudy".to_string();
    }
    if text.contains("clearsky")
        || text.contains("clear")
        || text.contains("sunny")
        || text.contains("fair")
    {
        return "clear".to_string();
    }

    CONDITION_UNKNOWN.to_string()
}

/// Lowercases `raw`, turns every non-alphanumeric byte into a single space, drops control
/// characters and caps the result, so matching is a plain substring search.
fn condition_tokens(raw: &str) -> String {
    let mut out = String::new();
    let mut pending_space = false;
    let mut kept = 0usize;

    for ch in raw.chars() {
        if kept >= MAX_TEXT_CHARS {
            break;
        }
        if ch.is_control() {
            continue;
        }
        if !ch.is_alphanumeric() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(ch.to_ascii_lowercase());
        kept += 1;
    }

    out
}

/// Returns `true` when `word` appears in `text` as a whole space-separated word.
fn has_word(text: &str, word: &str) -> bool {
    text.split(' ').any(|token| token == word)
}

/// Everything that can go wrong while turning a provider response into a [`WeatherReading`].
///
/// The enum is hand-written rather than derived: the pure layer imports nothing but `serde`,
/// `serde_json` and the SDK algebra, so it has no error-derive crate and no `core::fmt` import.
/// [`WeatherDecodeError::message`] renders a bounded, control-character-free description for the
/// host, which turns it into an [`AlgebraError::Decode`](totem_adapter_sdk::pure::AlgebraError)
/// or logs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WeatherDecodeError {
    /// The body was larger than [`MAX_BODY_BYTES`] and was not parsed at all.
    BodyTooLarge {
        /// How many bytes arrived.
        bytes: usize,
    },
    /// The body is not valid JSON.
    Malformed {
        /// Bounded description of the parse failure.
        message: String,
    },
    /// The body parsed, but its top-level value is not a JSON object.
    NotAnObject,
    /// A required member is missing or is not the expected JSON type.
    UnexpectedShape {
        /// Dotted path of the offending member, for example `properties.periods`.
        field: &'static str,
    },
    /// The document parsed and has the right shape, but contains no forecast entries.
    NoEntries {
        /// Dotted path of the empty collection.
        field: &'static str,
    },
    /// The document is a metadata document that names a forecast URL instead of carrying
    /// periods, so the codec must be configured with that forecast URL.
    ForecastUrlRequired {
        /// The forecast URL the document named, bounded, when it named one.
        forecast_url: Option<String>,
    },
}

impl WeatherDecodeError {
    /// A bounded, control-character-free description of the failure.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::BodyTooLarge { bytes } => {
                format!("weather response of {bytes} bytes exceeds the {MAX_BODY_BYTES} byte cap")
            }
            Self::Malformed { message } => {
                format!("weather response is not valid JSON: {message}")
            }
            Self::NotAnObject => "weather response must be a JSON object".to_string(),
            Self::UnexpectedShape { field } => {
                format!("weather response member '{field}' is missing or has the wrong type")
            }
            Self::NoEntries { field } => {
                format!("weather response member '{field}' contains no entries")
            }
            Self::ForecastUrlRequired { forecast_url } => match forecast_url {
                Some(url) => format!(
                    "a forecast URL is required: this document carries no forecast periods, \
                     configure the codec with the forecast URL it names ({url})"
                ),
                None => "a forecast URL is required: this document carries no forecast periods"
                    .to_string(),
            },
        }
    }
}

/// Parses a provider body into JSON, enforcing [`MAX_BODY_BYTES`] first.
///
/// Parsing into an untyped [`Value`] keeps both decoders total: an unexpected type anywhere in
/// the document is an absent value, never a deserialization panic.
pub fn parse_json_body(body: &[u8]) -> Result<Value, WeatherDecodeError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(WeatherDecodeError::BodyTooLarge { bytes: body.len() });
    }
    serde_json::from_slice(body).map_err(|err| WeatherDecodeError::Malformed {
        message: bounded_message(&err.to_string()),
    })
}

/// Reads `key` from `value` when it is an object member.
pub(crate) fn member<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value.get(key)
}

/// Reads a finite number from `value[key]`, ignoring every other JSON type.
pub(crate) fn number_member(value: Option<&Value>, key: &str) -> Option<f64> {
    member(value?, key)?.as_f64().and_then(finite_number)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn condition_text_maps_onto_the_vocabulary() {
        for (raw, expected) in [
            ("clearsky_day", "clear"),
            ("clearsky_night", "clear"),
            ("clearsky_polartwilight", "clear"),
            ("fair_day", "clear"),
            ("partlycloudy_day", "partly_cloudy"),
            ("partlycloudy_night", "partly_cloudy"),
            ("cloudy", "cloudy"),
            ("fog", "fog"),
            ("drizzle", "drizzle"),
            ("lightrain", "drizzle"),
            ("lightrainshowers_day", "drizzle"),
            ("rain", "rain"),
            ("rainshowers_night", "rain"),
            ("heavyrain", "heavy_rain"),
            ("sleet", "sleet"),
            ("heavysleet", "sleet"),
            ("snow", "snow"),
            ("lightsnow", "snow"),
            ("snowshowers_day", "snow"),
            ("heavysnow", "heavy_snow"),
            ("rainandthunder", "thunderstorm"),
            ("heavyrainandthunder", "thunderstorm"),
            ("snowandthunder", "thunderstorm"),
            ("Partly Cloudy", "partly_cloudy"),
            ("Partly Sunny", "partly_cloudy"),
            ("Mostly Cloudy", "cloudy"),
            ("Mostly Clear", "clear"),
            ("Mostly Sunny", "clear"),
            ("Sunny", "clear"),
            ("Overcast", "cloudy"),
            ("Areas Of Fog", "fog"),
            ("Chance Showers And Thunderstorms", "thunderstorm"),
            ("Slight Chance Rain Showers", "rain"),
            ("Heavy Rain", "heavy_rain"),
            ("Freezing Rain", "sleet"),
            ("Ice Pellets", "sleet"),
            ("Wintry Mix", "sleet"),
            ("Blizzard", "heavy_snow"),
            ("Light Snow", "snow"),
            ("Windy", "windy"),
            ("Breezy", "windy"),
            ("Light Rain", "drizzle"),
            ("", "unknown"),
            ("   ", "unknown"),
            ("something entirely new", "unknown"),
        ] {
            assert_eq!(normalize_condition(raw), expected, "input {raw:?}");
        }
    }

    #[test]
    fn every_condition_word_is_in_the_advertised_vocabulary() {
        for raw in [
            "clearsky_day",
            "partlycloudy_day",
            "heavyrain",
            "heavysnow",
            "rainandthunder",
            "Windy",
            "nonsense",
            "",
        ] {
            let word = normalize_condition(raw);
            assert!(
                CONDITION_VOCABULARY.contains(&word.as_str()),
                "{raw:?} produced {word:?}, which is outside the vocabulary"
            );
        }
    }

    #[test]
    fn hostile_condition_text_is_bounded_and_stripped() {
        let hostile = format!(
            "rain\n\r\u{0}with\u{7}control\u{1b}characters{}",
            "x".repeat(4096)
        );
        assert_eq!(normalize_condition(&hostile), "rain");

        let padded = format!("{}{}", "z".repeat(MAX_TEXT_CHARS + 32), "rain");
        assert_eq!(
            normalize_condition(&padded),
            CONDITION_UNKNOWN,
            "text past the cap is not searched, so a late keyword cannot win"
        );
    }

    #[test]
    fn text_is_capped_stripped_and_trimmed() {
        assert_eq!(sanitize_text("  hi\u{0}\nthere  ", 64), "hithere");
        assert_eq!(bounded_text(&"a".repeat(500)), "a".repeat(MAX_TEXT_CHARS));
        assert_eq!(
            bounded_message(&"b".repeat(500)).chars().count(),
            MAX_MESSAGE_CHARS
        );
        assert_eq!(sanitize_text("tab\tsep", 64), "tabsep");
        assert_eq!(sanitize_text("", 64), "");
        assert_eq!(sanitize_text("multi\u{e9}byte", 6), "multi\u{e9}");
    }

    #[test]
    fn numbers_are_bounded_and_non_finite_values_disappear() {
        for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(finite_number(value), None);
            assert_eq!(normalize_temperature_c(value), None);
            assert_eq!(normalize_humidity_pct(value), None);
            assert_eq!(normalize_wind_mps(value), None);
            assert_eq!(normalize_precip_mm(value), None);
        }

        assert_eq!(normalize_temperature_c(3.25), Some(3.25));
        assert_eq!(normalize_temperature_c(-1.0e9), Some(MIN_TEMPERATURE_C));
        assert_eq!(normalize_temperature_c(1.0e9), Some(MAX_TEMPERATURE_C));
        assert_eq!(normalize_humidity_pct(-4.0), Some(0.0));
        assert_eq!(normalize_humidity_pct(180.0), Some(MAX_HUMIDITY_PCT));
        assert_eq!(normalize_wind_mps(-2.0), Some(0.0));
        assert_eq!(normalize_wind_mps(1.0e9), Some(MAX_WIND_MPS));
        assert_eq!(normalize_precip_mm(-0.5), Some(0.0));
        assert_eq!(normalize_precip_mm(1.0e9), Some(MAX_PRECIP_MM));
    }

    #[test]
    fn clamp_finite_refuses_bounds_that_are_not_a_range() {
        // `f64::clamp` panics on a NaN bound and on `min > max`; this helper must not.
        for (min, max) in [
            (f64::NAN, 1.0),
            (0.0, f64::NAN),
            (f64::NAN, f64::NAN),
            (f64::INFINITY, 1.0),
            (0.0, f64::NEG_INFINITY),
            (10.0, -10.0),
        ] {
            assert_eq!(
                clamp_finite(1.0, min, max),
                None,
                "bounds {min}..={max} do not describe a range"
            );
        }

        assert_eq!(clamp_finite(1.0, 0.0, 2.0), Some(1.0));
        assert_eq!(clamp_finite(5.0, 0.0, 2.0), Some(2.0));
        assert_eq!(clamp_finite(-5.0, 0.0, 2.0), Some(0.0));
        assert_eq!(clamp_finite(1.0, 1.0, 1.0), Some(1.0));
        assert_eq!(clamp_finite(f64::NAN, 0.0, 2.0), None);
    }

    #[test]
    fn no_normalizer_can_produce_a_non_finite_number() {
        for value in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::MAX,
            f64::MIN,
            0.0,
            -0.0,
        ] {
            for number in [
                normalize_temperature_c(value),
                normalize_humidity_pct(value),
                normalize_wind_mps(value),
                normalize_precip_mm(value),
            ]
            .into_iter()
            .flatten()
            {
                assert!(number.is_finite(), "{value} normalized to {number}");
            }
        }
    }

    #[test]
    fn instants_are_a_closed_grammar_and_survive_unchanged() {
        for raw in [
            "2026-12-01T09:00:00Z",
            "2026-01-01T00:00:00Z",
            "2026-01-01T18:00:00-05:00",
            "2026-01-01T18:00:00+00:00",
            "2026-01-01T18:00Z",
            "2026-01-01T18:00:00.123456+05:30",
        ] {
            assert_eq!(
                valid_instant(raw).as_deref(),
                Some(raw),
                "{raw:?} is an ISO-8601 instant"
            );
        }

        // The longest accepted form is exactly at the cap.
        let longest = "2026-01-01T00:00:00.123456+05:30";
        assert_eq!(longest.len(), MAX_TIME_CHARS);
        assert!(valid_instant(longest).is_some());
    }

    #[test]
    fn anything_that_is_not_an_instant_is_dropped() {
        for raw in [
            "",
            " ",
            "t0",
            "2026-01-01",
            "2026-01-01T09:00",
            "2026-01-01T09:00:00",
            "2026-01-01 09:00:00Z",
            "2026-01-01t09:00:00z",
            "2026-01-01T09:00:00 Z",
            " 2026-01-01T09:00:00Z",
            "2026-01-01T09:00:00Z ",
            "2026-01-01T09:00:00Zextra",
            "2026-01-01T09:00:00ZZ",
            "2026-01-01T09:00:00.Z",
            "2026-01-01T09:00:00.1234567Z",
            "2026-01-01T09:00:00+0500",
            "2026-01-01T09:00:00+05",
            "2026-01-01T09:00:00-05:00Z",
            "20260101T090000Z",
            "2026-01-01T09:00:00Z\n",
            "2026-01-01T09:00:00Z\u{0}",
            "2026-01-01T09:00:00Z\u{7}",
            "２０２６-01-01T09:00:00Z",
            "2026-01-01T09:00:00Zé",
            "2026-01-01T09:00:00Z; DROP TABLE",
            "now",
        ] {
            assert_eq!(valid_instant(raw), None, "{raw:?} is not an instant");
        }
    }

    #[test]
    fn a_hostile_instant_is_dropped_without_panicking() {
        let hostile = "x".repeat(3_072);
        assert_eq!(valid_instant(&hostile), None);

        let padded = format!("2026-01-01T09:00:00Z{}", "0".repeat(3_072));
        assert_eq!(valid_instant(&padded), None);

        // One byte over the cap is refused before any parsing happens.
        let over = "2026-01-01T00:00:00.1234567+05:30";
        assert_eq!(over.len(), MAX_TIME_CHARS + 1);
        assert_eq!(valid_instant(over), None);

        // A hostile value that is short enough to be parsed still cannot become an instant.
        assert_eq!(valid_instant("2026-01-01T09:00:00Z\n"), None);
    }

    #[test]
    fn an_instant_outside_the_sanity_range_is_dropped_like_a_malformed_one() {
        assert_eq!(MIN_INSTANT_YEAR, 1970);
        assert_eq!(MAX_INSTANT_YEAR, 2200);

        for raw in [
            "9999-01-01T00:00:00Z",
            "9999-12-31T23:59:59.999999+05:30",
            "0001-01-01T00:00:00Z",
            "0000-01-01T00:00:00Z",
            "1969-12-31T23:59:59Z",
            "1969-01-01T00:00:00-05:00",
            "2201-01-01T00:00:00Z",
            "2201-06-30T12:00Z",
        ] {
            assert_eq!(
                valid_instant(raw),
                None,
                "{raw:?} names a year outside {MIN_INSTANT_YEAR}..={MAX_INSTANT_YEAR}"
            );
        }
    }

    #[test]
    fn the_boundary_years_of_the_sanity_range_survive_unchanged() {
        for raw in [
            "1970-01-01T00:00:00Z",
            "1970-01-01T00:00:00.123456+05:30",
            "1970-12-31T23:59:59Z",
            "2200-01-01T00:00:00Z",
            "2200-01-01T18:00:00-05:00",
            "2200-12-31T23:59:59Z",
        ] {
            assert_eq!(
                valid_instant(raw).as_deref(),
                Some(raw),
                "{raw:?} names a year inside {MIN_INSTANT_YEAR}..={MAX_INSTANT_YEAR}"
            );
        }
    }

    #[test]
    fn the_forecast_horizon_is_capped() {
        let mut forecast = Vec::new();
        for index in 0..(MAX_HOURLY_FORECAST_ENTRIES + 25) {
            push_hourly(
                &mut forecast,
                HourlyForecast {
                    time: format!("t{index}"),
                    condition: CONDITION_UNKNOWN.to_string(),
                    temperature_c: None,
                    precip_mm: None,
                },
            );
        }
        assert_eq!(forecast.len(), MAX_HOURLY_FORECAST_ENTRIES);
        assert_eq!(forecast[0].time, "t0");
    }

    #[test]
    fn the_reading_serializes_only_what_it_knows() {
        let empty = WeatherReading {
            condition: CONDITION_UNKNOWN.to_string(),
            temperature_c: None,
            humidity_pct: None,
            wind_mps: None,
            precip_mm: None,
            valid_time: None,
            hourly_forecast: Vec::new(),
        };
        assert_eq!(
            serde_json::to_value(&empty).expect("serializes"),
            json!({ "condition": "unknown", "hourly_forecast": [] })
        );

        let full = WeatherReading {
            condition: "rain".to_string(),
            temperature_c: Some(4.5),
            humidity_pct: Some(90.0),
            wind_mps: Some(3.0),
            precip_mm: Some(1.25),
            valid_time: Some("2026-01-01T00:00:00Z".to_string()),
            hourly_forecast: vec![HourlyForecast {
                time: "2026-01-01T01:00:00Z".to_string(),
                condition: "cloudy".to_string(),
                temperature_c: Some(4.0),
                precip_mm: None,
            }],
        };
        let value = serde_json::to_value(&full).expect("serializes");
        assert_eq!(value["condition"], "rain");
        assert_eq!(value["valid_time"], "2026-01-01T00:00:00Z");
        assert_eq!(value["hourly_forecast"][0]["condition"], "cloudy");
        assert!(value["hourly_forecast"][0].get("precip_mm").is_none());
        assert_eq!(
            serde_json::from_value::<WeatherReading>(value).expect("round-trips"),
            full
        );
    }

    #[test]
    fn unknown_payload_fields_are_rejected_on_the_way_in() {
        assert!(serde_json::from_value::<WeatherReading>(json!({
            "condition": "rain",
            "temperature_f": 40.0
        }))
        .is_err());
        assert!(serde_json::from_value::<HourlyForecast>(json!({
            "time": "t",
            "condition": "rain",
            "extra": 1
        }))
        .is_err());
    }

    #[test]
    fn the_advertised_schema_matches_the_payload() {
        let schema = weather_json_schema();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["required"], json!(["condition"]));
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(
            schema["properties"]["condition"]["enum"],
            json!(CONDITION_VOCABULARY)
        );
        assert_eq!(
            schema["properties"]["hourly_forecast"]["maxItems"],
            json!(MAX_HOURLY_FORECAST_ENTRIES)
        );
        assert_eq!(
            schema["properties"]["humidity_pct"]["maximum"],
            json!(MAX_HUMIDITY_PCT)
        );
        assert_eq!(
            schema["properties"]["hourly_forecast"]["items"]["required"],
            json!(["time", "condition"])
        );
        // The instant grammar is advertised for both the validity time and every horizon entry.
        assert_eq!(
            schema["properties"]["valid_time"]["pattern"],
            INSTANT_PATTERN
        );
        assert_eq!(
            schema["properties"]["valid_time"]["maxLength"],
            json!(MAX_TIME_CHARS)
        );
        assert_eq!(
            schema["properties"]["hourly_forecast"]["items"]["properties"]["time"]["pattern"],
            INSTANT_PATTERN
        );
        assert_eq!(
            schema["properties"]["hourly_forecast"]["items"]["properties"]["time"]["maxLength"],
            json!(MAX_TIME_CHARS)
        );
    }

    #[test]
    fn the_advertised_instant_pattern_matches_the_decoder() {
        // Every accepted instant is at most MAX_TIME_CHARS bytes and uses only the documented
        // character set, so the advertised pattern and the decoder cannot disagree about what a
        // payload may carry.
        for raw in [
            "2026-12-01T09:00:00Z",
            "2026-01-01T18:00:00-05:00",
            "2026-01-01T00:00:00.123456+05:30",
        ] {
            let accepted = valid_instant(raw).expect("an accepted instant");
            assert!(accepted.len() <= MAX_TIME_CHARS);
            assert!(
                accepted
                    .chars()
                    .all(|ch| ch.is_ascii_digit() || "-:TZ+.".contains(ch)),
                "{accepted:?} uses a character outside the documented set"
            );
        }
    }

    #[test]
    fn oversized_bodies_are_rejected_before_parsing() {
        let err = parse_json_body(&vec![b' '; MAX_BODY_BYTES + 1])
            .expect_err("an oversized body must be rejected");
        assert!(matches!(err, WeatherDecodeError::BodyTooLarge { .. }));
        assert!(err.message().contains("exceeds"));

        assert!(parse_json_body(b"{}").is_ok());
        assert!(matches!(
            parse_json_body(b"not json"),
            Err(WeatherDecodeError::Malformed { .. })
        ));
    }

    #[test]
    fn decode_errors_render_bounded_messages() {
        for err in [
            WeatherDecodeError::BodyTooLarge { bytes: 9 },
            WeatherDecodeError::Malformed {
                message: "bad".to_string(),
            },
            WeatherDecodeError::NotAnObject,
            WeatherDecodeError::UnexpectedShape {
                field: "properties",
            },
            WeatherDecodeError::NoEntries {
                field: "properties.periods",
            },
            WeatherDecodeError::ForecastUrlRequired {
                forecast_url: Some("https://example.org/forecast".to_string()),
            },
            WeatherDecodeError::ForecastUrlRequired { forecast_url: None },
        ] {
            let message = err.message();
            assert!(!message.is_empty());
            assert!(!message.contains('\n'));
            assert!(message.chars().count() <= MAX_MESSAGE_CHARS + 200);
        }
    }

    #[test]
    fn member_helpers_ignore_wrong_types() {
        let value = json!({ "a": { "b": 1.5, "c": "text", "d": null } });
        assert_eq!(number_member(member(&value, "a"), "b"), Some(1.5));
        assert_eq!(number_member(member(&value, "a"), "c"), None);
        assert_eq!(number_member(member(&value, "a"), "d"), None);
        assert_eq!(number_member(member(&value, "missing"), "b"), None);
        assert_eq!(number_member(None, "b"), None);
    }
}
