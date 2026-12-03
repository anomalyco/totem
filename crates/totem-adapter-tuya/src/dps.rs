//! Pure data-point (DPS) codec: the JSON documents a Tuya device speaks, as values.
//!
//! A Tuya device exposes its state as a flat map of numbered *data points*: `{"dps": {"1": true,
//! "2": 50}}`. This module turns that document into a validated map and back, and nothing else in
//! the crate parses device JSON. Three rules keep it safe to feed untrusted bytes:
//!
//! - a data-point id must be a canonical decimal number inside [`MAX_DP_ID`]; anything else is
//!   counted in [`StatusDocument::skipped_keys`] rather than guessed at;
//! - a device-supplied string is stripped of control characters and truncated to
//!   [`MAX_TEXT_BYTES`] before it can reach a diagnostic, a key or a log line;
//! - the number of data points in one document is bounded by [`MAX_DP_COUNT`].
//!
//! # Sources
//!
//! - The data-point document shape, the `devId` / `gwId` identifiers and the gateway form that
//!   nests `dps` under `data`:
//!   <https://github.com/jasonacox/tinytuya/blob/master/PROTOCOL.md>
//! - Public DPS listings show identifiers in the 1..=255 range; this adapter refuses anything
//!   above [`MAX_DP_ID`] rather than assuming a wider space.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::{Map, Value};

/// Largest data-point identifier this adapter accepts.
///
/// No public DPS listing this adapter was written against uses a larger identifier, so a larger
/// one is skipped and reported instead of being folded into the map.
pub const MAX_DP_ID: u16 = 255;

/// Largest number of data points accepted from one document.
pub const MAX_DP_COUNT: usize = 256;

/// Longest device-supplied string kept, in bytes.
pub const MAX_TEXT_BYTES: usize = 256;

/// One data-point value.
///
/// Tuya's own type system is loose — a switch reports a boolean, a dimmer an integer, a colour
/// bulb a hex string — so the enum keeps the four shapes that occur and preserves anything else
/// verbatim rather than losing it.
#[derive(Debug, Clone, PartialEq)]
pub enum DpValue {
    /// A boolean data point.
    Bool(bool),
    /// An integral data point.
    Int(i64),
    /// A textual data point, already sanitized.
    Text(String),
    /// Anything else, kept as parsed JSON.
    Raw(Value),
}

impl DpValue {
    /// Classifies one JSON value.
    #[must_use]
    pub fn from_json(value: &Value) -> Self {
        match value {
            Value::Bool(flag) => Self::Bool(*flag),
            Value::Number(number) => match number.as_i64() {
                Some(integer) => Self::Int(integer),
                None => match number.as_f64() {
                    Some(float) if float.is_finite() && float.fract() == 0.0 => {
                        Self::Int(float as i64)
                    }
                    _ => Self::Raw(value.clone()),
                },
            },
            Value::String(text) => Self::Text(sanitize_text(text)),
            other => Self::Raw(other.clone()),
        }
    }

    /// The JSON form of this value, which is what a control document carries.
    #[must_use]
    pub fn to_json(&self) -> Value {
        match self {
            Self::Bool(flag) => Value::Bool(*flag),
            Self::Int(integer) => Value::from(*integer),
            Self::Text(text) => Value::String(text.clone()),
            Self::Raw(value) => value.clone(),
        }
    }

    /// The integral reading, when this value is one.
    #[must_use]
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(integer) => Some(*integer),
            _ => None,
        }
    }

    /// The boolean reading, when this value is one.
    ///
    /// Some firmware reports a relay as `0`/`1` rather than `false`/`true`, so an integer that is
    /// not zero counts as `true`.
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(flag) => Some(*flag),
            Self::Int(integer) => Some(*integer != 0),
            _ => None,
        }
    }

    /// The textual reading, when this value is one.
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text.as_str()),
            _ => None,
        }
    }
}

/// Everything that can go wrong reading a data-point document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DpsError {
    /// The document was not valid JSON.
    Malformed {
        /// A sanitized description of the parse failure.
        message: String,
    },
    /// The document carried no data-point object at all.
    NoDps,
    /// The data-point object held more entries than [`MAX_DP_COUNT`].
    TooManyDps {
        /// How many entries the document declared.
        count: usize,
    },
}

impl fmt::Display for DpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed { message } => write!(f, "status document is not JSON: {message}"),
            Self::NoDps => f.write_str("status document carries no dps object"),
            Self::TooManyDps { count } => {
                write!(
                    f,
                    "status document carries {count} data points, over the cap"
                )
            }
        }
    }
}

impl std::error::Error for DpsError {}

/// One parsed status document.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct StatusDocument {
    /// The device identifier the document named, sanitized for display only.
    pub device_id: Option<String>,
    /// The data points it reported.
    pub dps: BTreeMap<u16, DpValue>,
    /// How many keys were not usable data-point identifiers.
    pub skipped_keys: usize,
}

/// Strips control characters from `raw` and truncates it to [`MAX_TEXT_BYTES`].
///
/// Every device-supplied string that can reach a diagnostic, a thing key or a log line goes
/// through here first.
#[must_use]
pub fn sanitize_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_TEXT_BYTES));
    for character in raw.chars() {
        if out.len() >= MAX_TEXT_BYTES {
            break;
        }
        if character.is_control() {
            continue;
        }
        out.push(character);
    }
    out
}

/// Parses a canonical decimal data-point identifier: digits only, no leading zeros, in range.
#[must_use]
pub fn parse_dp_id(raw: &str) -> Option<u16> {
    if raw.is_empty() || (raw.len() > 1 && raw.starts_with('0')) {
        return None;
    }
    if !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u16>()
        .ok()
        .filter(|id| *id >= 1 && *id <= MAX_DP_ID)
}

/// Finds the data-point object in a status document.
///
/// A gateway nests it under `data`; a device puts it at the top level.
#[must_use]
pub fn dps_object(document: &Value) -> Option<&Value> {
    if let Some(dps) = document.get("dps") {
        return Some(dps);
    }
    document.get("data").and_then(|data| data.get("dps"))
}

/// Reads a data-point object into a validated map.
///
/// # Errors
///
/// [`DpsError::NoDps`] when the value is not an object and [`DpsError::TooManyDps`] when it holds
/// more than [`MAX_DP_COUNT`] entries.
pub fn parse_dps_map(value: &Value) -> Result<(BTreeMap<u16, DpValue>, usize), DpsError> {
    let Some(object) = value.as_object() else {
        return Err(DpsError::NoDps);
    };
    if object.len() > MAX_DP_COUNT {
        return Err(DpsError::TooManyDps {
            count: object.len(),
        });
    }

    let mut dps = BTreeMap::new();
    let mut skipped = 0usize;
    for (key, raw) in object {
        match parse_dp_id(key) {
            Some(id) => {
                dps.insert(id, DpValue::from_json(raw));
            }
            None => skipped += 1,
        }
    }
    Ok((dps, skipped))
}

/// Parses one decrypted status payload.
///
/// Trailing padding bytes and surrounding whitespace are tolerated, because a device may pad a
/// payload it encrypted.
///
/// # Errors
///
/// [`DpsError::Malformed`], [`DpsError::NoDps`] and [`DpsError::TooManyDps`].
pub fn parse_status_document(bytes: &[u8]) -> Result<StatusDocument, DpsError> {
    let trimmed = trim_payload(bytes);
    let document: Value = serde_json::from_slice(trimmed).map_err(|err| DpsError::Malformed {
        message: sanitize_text(&err.to_string()),
    })?;

    let object = dps_object(&document).ok_or(DpsError::NoDps)?;
    let (dps, skipped_keys) = parse_dps_map(object)?;
    let device_id = document
        .get("devId")
        .or_else(|| document.get("gwId"))
        .and_then(Value::as_str)
        .map(sanitize_text)
        .filter(|text| !text.is_empty());

    Ok(StatusDocument {
        device_id,
        dps,
        skipped_keys,
    })
}

/// Trims leading whitespace and trailing padding from a payload.
fn trim_payload(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    while start < bytes.len()
        && (bytes[start] == b' '
            || bytes[start] == b'\n'
            || bytes[start] == b'\r'
            || bytes[start] == b'\t')
    {
        start += 1;
    }
    let mut end = bytes.len();
    while end > start {
        let byte = bytes[end - 1];
        if byte == 0 || byte == b' ' || byte == b'\n' || byte == b'\r' || byte == b'\t' {
            end -= 1;
        } else {
            break;
        }
    }
    &bytes[start..end]
}

/// Encodes a data-point map as the JSON object a control document carries.
#[must_use]
pub fn encode_dps_map(dps: &BTreeMap<u16, DpValue>) -> Value {
    let mut object = Map::new();
    for (id, value) in dps {
        object.insert(id.to_string(), value.to_json());
    }
    Value::Object(object)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn data_point_identifiers_must_be_canonical_and_in_range() {
        assert_eq!(parse_dp_id("1"), Some(1));
        assert_eq!(parse_dp_id("255"), Some(255));
        assert_eq!(parse_dp_id("0"), None);
        assert_eq!(parse_dp_id("01"), None);
        assert_eq!(parse_dp_id("256"), None);
        assert_eq!(parse_dp_id("-1"), None);
        assert_eq!(parse_dp_id("1.0"), None);
        assert_eq!(parse_dp_id(""), None);
        assert_eq!(parse_dp_id("dp1"), None);
    }

    #[test]
    fn a_status_document_becomes_a_validated_map() {
        let document = parse_status_document(
            br#"{"devId":"abc123","dps":{"1":true,"2":50,"3":"red","4":[1,2]}}"#,
        )
        .unwrap();
        assert_eq!(document.device_id.as_deref(), Some("abc123"));
        assert_eq!(document.dps.len(), 4);
        assert_eq!(document.dps[&1], DpValue::Bool(true));
        assert_eq!(document.dps[&2], DpValue::Int(50));
        assert_eq!(document.dps[&3], DpValue::Text("red".to_string()));
        assert_eq!(document.dps[&4], DpValue::Raw(json!([1, 2])));
        assert_eq!(document.skipped_keys, 0);
    }

    #[test]
    fn a_gateway_document_nests_its_data_points() {
        let document = parse_status_document(
            br#"{"protocol":5,"t":1,"data":{"cid":"sub","dps":{"1":false}}}"#,
        )
        .unwrap();
        assert_eq!(document.dps[&1], DpValue::Bool(false));
        assert_eq!(document.device_id, None);
    }

    #[test]
    fn unusable_keys_are_counted_rather_than_guessed_at() {
        let document =
            parse_status_document(br#"{"dps":{"1":true,"0":false,"999":1,"x":2,"01":3}}"#).unwrap();
        assert_eq!(document.dps.len(), 1);
        assert_eq!(document.skipped_keys, 4);
    }

    #[test]
    fn a_padded_or_whitespace_wrapped_payload_still_parses() {
        let mut payload = b"  {\"dps\":{\"1\":true}}  ".to_vec();
        payload.extend_from_slice(&[0u8; 6]);
        assert_eq!(parse_status_document(&payload).unwrap().dps.len(), 1);
    }

    #[test]
    fn a_document_without_data_points_is_an_error() {
        assert_eq!(
            parse_status_document(br#"{"devId":"abc"}"#),
            Err(DpsError::NoDps)
        );
        assert!(matches!(
            parse_status_document(b"not json"),
            Err(DpsError::Malformed { .. })
        ));
        assert!(matches!(
            parse_status_document(b""),
            Err(DpsError::Malformed { .. })
        ));
    }

    #[test]
    fn an_oversized_document_is_refused() {
        let mut object = Map::new();
        for id in 1..=(MAX_DP_COUNT as u16 + 1) {
            object.insert(id.to_string(), json!(true));
        }
        let document = json!({ "dps": Value::Object(object) });
        let bytes = serde_json::to_vec(&document).unwrap();
        assert!(matches!(
            parse_status_document(&bytes),
            Err(DpsError::TooManyDps { .. })
        ));
    }

    #[test]
    fn text_is_stripped_of_control_characters_and_truncated() {
        assert_eq!(sanitize_text("a\u{0}b\nc"), "abc");
        assert_eq!(
            sanitize_text(&"x".repeat(MAX_TEXT_BYTES + 50)).len(),
            MAX_TEXT_BYTES
        );
        assert_eq!(sanitize_text(""), "");
        // A device string cannot smuggle a newline into a diagnostic.
        assert!(!sanitize_text("line\nbreak").contains('\n'));
    }

    #[test]
    fn values_round_trip_through_their_json_form() {
        let mut dps = BTreeMap::new();
        dps.insert(1u16, DpValue::Bool(true));
        dps.insert(2, DpValue::Int(-7));
        dps.insert(3, DpValue::Text("00ff00".to_string()));
        let encoded = encode_dps_map(&dps);
        assert_eq!(encoded, json!({ "1": true, "2": -7, "3": "00ff00" }));
        let (decoded, skipped) = parse_dps_map(&encoded).unwrap();
        assert_eq!(decoded, dps);
        assert_eq!(skipped, 0);
    }

    #[test]
    fn an_integral_float_reads_as_an_integer() {
        assert_eq!(DpValue::from_json(&json!(50.0)), DpValue::Int(50));
        assert!(matches!(DpValue::from_json(&json!(50.5)), DpValue::Raw(_)));
        assert_eq!(DpValue::Int(0).as_bool(), Some(false));
        assert_eq!(DpValue::Int(3).as_bool(), Some(true));
        assert_eq!(DpValue::Text("x".to_string()).as_int(), None);
    }
}
