//! Pure parsers for the UniFi Protect bootstrap document and update payloads.
//!
//! Two documents matter to this adapter:
//!
//! - `GET /proxy/protect/api/bootstrap` — a snapshot of the installation. This module reads the
//!   `cameras` array and the `lastUpdateId` resume cursor out of it.
//! - the payload frame of an update packet — either the changed subset of a camera's bootstrap
//!   entry, or a whole event item when the action frame's `modelKey` is `event`.
//!
//! Everything here is bounded and validated: identifiers are length-capped and
//! character-allowlisted, text is capped and stripped of control characters, timestamps outside
//! a sane range are dropped rather than trusted, and collections are capped.
//!
//! # Verification status
//!
//! The field names below (`isMotionDetected`, `lastMotion`, `lastRing`, `isSmartDetected`,
//! `smartDetectTypes`, `state`, and the event item's `type`, `camera`, `start`, `end`, `score`)
//! are taken from public reverse-engineering write-ups of the Protect API and are **not** an
//! official Ubiquiti specification; see the crate documentation for the citations. Fields this
//! module does not recognise are ignored, so a console that renames or adds one degrades to
//! "that signal is not reported" instead of to a wrong fact.

use serde_json::Value;
use thiserror::Error;

use crate::packet::is_valid_id;

/// Largest number of cameras accepted from one bootstrap document.
pub const MAX_CAMERAS: usize = 64;

/// Longest camera name accepted, in bytes.
pub const MAX_NAME_LEN: usize = 64;

/// Largest number of smart-detect classes accepted from one camera or event.
pub const MAX_SMART_DETECT_TYPES: usize = 8;

/// Longest event `type` accepted, in bytes.
pub const MAX_EVENT_TYPE_LEN: usize = 32;

/// Longest smart-detect class token accepted, in bytes.
pub const MAX_SMART_DETECT_TOKEN_LEN: usize = 32;

/// Longest zone label accepted from an event, in bytes.
pub const MAX_ZONE_LEN: usize = 64;

/// Earliest timestamp accepted, in milliseconds since the Unix epoch (1970-01-01).
pub const MIN_TIMESTAMP_MS: i64 = 0;

/// Latest timestamp accepted, in milliseconds since the Unix epoch (2100-01-01).
pub const MAX_TIMESTAMP_MS: i64 = 4_102_444_800_000;

/// Every way an untrusted Protect document can be refused.
///
/// Field *content* never fails a document: a name that is too long, a class token that is not
/// modelled, a timestamp outside the sane range and a list beyond its cap are all dropped, so
/// a console that sends something this parser has not seen loses that one field instead of the
/// whole camera. Only a document whose *shape* is wrong is refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtectError {
    /// The body was not valid JSON.
    #[error("protect document is not valid JSON")]
    InvalidJson,
    /// The body was not a JSON object.
    #[error("protect document is not a JSON object")]
    NotAnObject,
    /// The document carried no `cameras` array, so it is not a bootstrap snapshot.
    #[error("protect bootstrap has no cameras array")]
    MissingCameras,
    /// More cameras were present than [`MAX_CAMERAS`].
    #[error("protect bootstrap exceeds the {limit} camera cap")]
    TooManyCameras {
        /// The cap that was exceeded.
        limit: usize,
    },
}

/// The subset of a camera's state this adapter models.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CameraFields {
    /// Bounded display name, when the console reported one.
    pub name: Option<String>,
    /// Whether the camera is connected, when the console reported it.
    pub online: Option<bool>,
    /// Whether motion is currently detected, when the console reported it.
    pub motion_detected: Option<bool>,
    /// Whether a smart detection is currently active, when the console reported it.
    pub smart_detected: Option<bool>,
    /// When motion was last reported, in milliseconds since the Unix epoch.
    pub last_motion_ms: Option<i64>,
    /// When the doorbell button was last pressed, in milliseconds since the Unix epoch.
    pub last_ring_ms: Option<i64>,
    /// Bounded smart-detect class tokens currently active.
    pub smart_detect_types: Vec<String>,
}

/// One camera as the bootstrap document described it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectCamera {
    /// The camera's identifier.
    pub id: String,
    /// The camera's state.
    pub fields: CameraFields,
}

/// A parsed bootstrap snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProtectBootstrap {
    /// Every camera the document described, in document order.
    pub cameras: Vec<ProtectCamera>,
    /// The resume cursor the updates socket expects, when the document carried one.
    pub last_update_id: Option<String>,
}

/// One camera update payload.
pub type CameraUpdate = CameraFields;

/// A smart-detection class as Protect spells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmartKind {
    /// A person.
    Person,
    /// A vehicle.
    Vehicle,
    /// A delivered or waiting package.
    Package,
    /// An animal.
    Animal,
}

/// Maps a Protect smart-detect token to a modelled class.
///
/// Tokens this adapter does not model — a face or a licence plate, for instance — return
/// `None` and are never guessed at.
pub fn smart_kind(token: &str) -> Option<SmartKind> {
    match token {
        "person" => Some(SmartKind::Person),
        "vehicle" => Some(SmartKind::Vehicle),
        "package" => Some(SmartKind::Package),
        "animal" => Some(SmartKind::Animal),
        _ => None,
    }
}

/// One event item from the Protect event list.
#[derive(Debug, Clone, PartialEq)]
pub struct EventItem {
    /// The event's own identifier, when present.
    pub id: Option<String>,
    /// The event's `type`, for example `smartDetectZone`.
    pub event_type: Option<String>,
    /// The camera the event belongs to.
    pub camera_id: Option<String>,
    /// When the event started, in milliseconds since the Unix epoch.
    pub start_ms: Option<i64>,
    /// When the event ended, in milliseconds since the Unix epoch.
    pub end_ms: Option<i64>,
    /// The detector's own score, when the console reported one.
    pub score: Option<f64>,
    /// Bounded smart-detect class tokens for this event.
    pub smart_detect_types: Vec<String>,
    /// Bounded zone label, when the console reported one.
    pub zone: Option<String>,
}

/// Reads bounded text, dropping anything too long or carrying a control character.
///
/// Dropping is deliberate: truncating a hostile string into something that passes a later
/// check would launder it, whereas losing one field costs only that field.
fn bounded_text(value: Option<&Value>, max_len: usize) -> Option<String> {
    let text = value?.as_str()?.trim();
    if text.is_empty() || text.len() > max_len || text.chars().any(char::is_control) {
        return None;
    }
    Some(text.to_string())
}

fn optional_bool(value: Option<&Value>) -> Option<bool> {
    value.and_then(Value::as_bool)
}

/// Reads a millisecond timestamp, dropping anything outside the sane range.
fn timestamp_ms(value: Option<&Value>) -> Option<i64> {
    let millis = value.and_then(Value::as_i64)?;
    if !(MIN_TIMESTAMP_MS..=MAX_TIMESTAMP_MS).contains(&millis) {
        return None;
    }
    Some(millis)
}

/// Reads the smart-detect class tokens, dropping a list beyond its cap and any token that is
/// not a bounded alphanumeric word.
fn smart_detect_types(value: Option<&Value>) -> Vec<String> {
    let Some(array) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    if array.len() > MAX_SMART_DETECT_TYPES {
        return Vec::new();
    }
    array
        .iter()
        .filter_map(Value::as_str)
        .filter(|text| {
            !text.is_empty()
                && text.len() <= MAX_SMART_DETECT_TOKEN_LEN
                && text.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
        .map(str::to_string)
        .collect()
}

/// Reads the modelled camera fields out of one JSON object.
pub fn camera_fields(object: &serde_json::Map<String, Value>) -> CameraFields {
    let online = match optional_bool(object.get("isConnected")) {
        Some(connected) => Some(connected),
        // A numeric `state` of 1 is the value a connected camera reports; anything else is
        // treated as not connected. This mapping is inferred, not documented.
        None => match object.get("state") {
            Some(Value::String(state)) => match state.as_str() {
                "CONNECTED" => Some(true),
                "CONNECTING" | "DISCONNECTED" => Some(false),
                _ => None,
            },
            state => state.and_then(Value::as_i64).map(|n| n == 1),
        },
    };
    CameraFields {
        name: bounded_text(object.get("name"), MAX_NAME_LEN),
        online,
        motion_detected: optional_bool(object.get("isMotionDetected")),
        smart_detected: optional_bool(object.get("isSmartDetected")),
        last_motion_ms: timestamp_ms(object.get("lastMotion")),
        last_ring_ms: timestamp_ms(object.get("lastRing")),
        smart_detect_types: smart_detect_types(object.get("smartDetectTypes")),
    }
}

/// Parses a bootstrap document.
pub fn parse_bootstrap(bytes: &[u8]) -> Result<ProtectBootstrap, ProtectError> {
    parse_snapshot(bytes, false)
}

pub(crate) fn parse_snapshot(bytes: &[u8], integration: bool) -> Result<ProtectBootstrap, ProtectError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| ProtectError::InvalidJson)?;
    let cameras = if integration {
        value.as_array()
    } else {
        value.as_object().ok_or(ProtectError::NotAnObject)?.get("cameras").and_then(Value::as_array)
    }.ok_or(ProtectError::MissingCameras)?;
    if cameras.len() > MAX_CAMERAS {
        return Err(ProtectError::TooManyCameras { limit: MAX_CAMERAS });
    }

    let mut parsed = Vec::with_capacity(cameras.len());
    for entry in cameras {
        let Some(camera) = entry.as_object() else {
            continue;
        };
        let Some(id) = camera.get("id").and_then(Value::as_str) else {
            continue;
        };
        if !is_valid_id(id) {
            continue;
        }
        let fields = camera_fields(camera);
        let fields = if integration {
            let Some(online) = fields.online else { continue };
            CameraFields { name: fields.name, online: Some(online), ..Default::default() }
        } else {
            fields
        };
        parsed.push(ProtectCamera { id: id.to_string(), fields });
    }

    let last_update_id = match value.get("lastUpdateId") {
        Some(Value::String(text)) if is_valid_id(text) => Some(text.clone()),
        _ => None,
    };

    Ok(ProtectBootstrap {
        cameras: parsed,
        last_update_id,
    })
}

/// Reads the modelled fields out of a camera update payload.
pub fn parse_camera_update(payload: &Value) -> Result<CameraUpdate, ProtectError> {
    let object = payload.as_object().ok_or(ProtectError::NotAnObject)?;
    Ok(camera_fields(object))
}

/// Reads the modelled fields out of an event item payload.
pub fn parse_event_item(payload: &Value) -> Result<EventItem, ProtectError> {
    let object = payload.as_object().ok_or(ProtectError::NotAnObject)?;

    // An event `type` this parser does not recognise is dropped rather than guessed at.
    let event_type = bounded_text(object.get("type"), MAX_EVENT_TYPE_LEN)
        .filter(|text| text.bytes().all(|byte| byte.is_ascii_alphanumeric()));

    let id = match object.get("id") {
        Some(Value::String(text)) if is_valid_id(text) => Some(text.clone()),
        _ => None,
    };
    let camera_id = match object.get("camera") {
        Some(Value::String(text)) if is_valid_id(text) => Some(text.clone()),
        _ => None,
    };

    let score = object
        .get("score")
        .and_then(Value::as_f64)
        .filter(|value| value.is_finite());

    Ok(EventItem {
        id,
        event_type,
        camera_id,
        start_ms: timestamp_ms(object.get("start")),
        end_ms: timestamp_ms(object.get("end")),
        score,
        smart_detect_types: smart_detect_types(object.get("smartDetectTypes")),
        zone: bounded_text(object.get("zone"), MAX_ZONE_LEN),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_a_bootstrap_snapshot() {
        let body = json!({
            "lastUpdateId": "abc123",
            "cameras": [
                {
                    "id": "camera-1",
                    "name": "Front Door",
                    "state": 1,
                    "isMotionDetected": false,
                    "lastMotion": 1_700_000_000_000i64,
                    "lastRing": 1_700_000_001_000i64,
                    "smartDetectTypes": ["person"]
                },
                { "id": "camera-2", "name": "Garden", "state": 0 }
            ]
        });
        let bootstrap = parse_bootstrap(body.to_string().as_bytes()).expect("parses");
        assert_eq!(bootstrap.last_update_id.as_deref(), Some("abc123"));
        assert_eq!(bootstrap.cameras.len(), 2);
        let first = &bootstrap.cameras[0];
        assert_eq!(first.id, "camera-1");
        assert_eq!(first.fields.name.as_deref(), Some("Front Door"));
        assert_eq!(first.fields.online, Some(true));
        assert_eq!(first.fields.last_ring_ms, Some(1_700_000_001_000));
        assert_eq!(first.fields.smart_detect_types, vec!["person".to_string()]);
        assert_eq!(bootstrap.cameras[1].fields.online, Some(false));
    }

    #[test]
    fn a_document_without_cameras_is_refused() {
        let body = json!({ "lastUpdateId": "abc" });
        assert_eq!(
            parse_bootstrap(body.to_string().as_bytes()),
            Err(ProtectError::MissingCameras)
        );
    }

    #[test]
    fn unusable_camera_rows_are_skipped() {
        let body = json!({
            "cameras": [
                { "name": "no id" },
                { "id": "bad id with spaces", "name": "x" },
                { "id": "camera-3", "name": "ok" }
            ]
        });
        let bootstrap = parse_bootstrap(body.to_string().as_bytes()).expect("parses");
        assert_eq!(bootstrap.cameras.len(), 1);
        assert_eq!(bootstrap.cameras[0].id, "camera-3");
    }

    #[test]
    fn out_of_range_timestamps_are_dropped() {
        let body = json!({
            "cameras": [{ "id": "camera-1", "lastMotion": -5, "lastRing": 99_999_999_999_999i64 }]
        });
        let bootstrap = parse_bootstrap(body.to_string().as_bytes()).expect("parses");
        let fields = &bootstrap.cameras[0].fields;
        assert_eq!(fields.last_motion_ms, None);
        assert_eq!(fields.last_ring_ms, None);
    }

    #[test]
    fn hostile_names_and_token_lists_lose_the_field_not_the_camera() {
        let long_name = "x".repeat(MAX_NAME_LEN + 1);
        let body = json!({ "cameras": [{ "id": "camera-1", "name": long_name }] });
        let bootstrap = parse_bootstrap(body.to_string().as_bytes()).expect("parses");
        assert_eq!(bootstrap.cameras.len(), 1, "the camera is still tracked");
        assert_eq!(
            bootstrap.cameras[0].fields.name, None,
            "an over-long name is dropped rather than truncated"
        );

        let tokens: Vec<String> = (0..(MAX_SMART_DETECT_TYPES + 1))
            .map(|index| format!("t{index}"))
            .collect();
        let body = json!({ "cameras": [{ "id": "camera-1", "smartDetectTypes": tokens }] });
        let bootstrap = parse_bootstrap(body.to_string().as_bytes()).expect("parses");
        assert_eq!(bootstrap.cameras.len(), 1);
        assert!(bootstrap.cameras[0].fields.smart_detect_types.is_empty());

        let body = json!({
            "cameras": [{ "id": "camera-1", "smartDetectTypes": ["person", "not a token", 7] }]
        });
        let bootstrap = parse_bootstrap(body.to_string().as_bytes()).expect("parses");
        assert_eq!(
            bootstrap.cameras[0].fields.smart_detect_types,
            vec!["person".to_string()],
            "only the usable tokens survive"
        );
    }

    #[test]
    fn parses_an_event_item() {
        let payload = json!({
            "id": "event-1",
            "type": "smartDetectZone",
            "camera": "camera-1",
            "start": 1_700_000_000_000i64,
            "end": 1_700_000_005_000i64,
            "score": 0.75,
            "smartDetectTypes": ["person", "vehicle"],
            "zone": "Driveway"
        });
        let item = parse_event_item(&payload).expect("parses");
        assert_eq!(item.id.as_deref(), Some("event-1"));
        assert_eq!(item.event_type.as_deref(), Some("smartDetectZone"));
        assert_eq!(item.camera_id.as_deref(), Some("camera-1"));
        assert_eq!(item.start_ms, Some(1_700_000_000_000));
        assert_eq!(item.score, Some(0.75));
        assert_eq!(item.smart_detect_types.len(), 2);
        assert_eq!(item.zone.as_deref(), Some("Driveway"));
    }

    #[test]
    fn an_event_type_with_punctuation_is_dropped() {
        let payload = json!({ "type": "smart detect", "camera": "camera-1" });
        let item = parse_event_item(&payload).expect("parses");
        assert_eq!(item.event_type, None);
        assert_eq!(item.camera_id.as_deref(), Some("camera-1"));
    }

    #[test]
    fn a_payload_that_is_not_an_object_is_refused() {
        assert_eq!(
            parse_event_item(&json!([1, 2, 3])),
            Err(ProtectError::NotAnObject)
        );
        assert_eq!(
            parse_camera_update(&json!("text")),
            Err(ProtectError::NotAnObject)
        );
    }

    #[test]
    fn maps_only_the_modelled_smart_classes() {
        assert_eq!(smart_kind("person"), Some(SmartKind::Person));
        assert_eq!(smart_kind("vehicle"), Some(SmartKind::Vehicle));
        assert_eq!(smart_kind("package"), Some(SmartKind::Package));
        assert_eq!(smart_kind("animal"), Some(SmartKind::Animal));
        assert_eq!(smart_kind("face"), None);
        assert_eq!(smart_kind("licensePlate"), None);
        assert_eq!(smart_kind(""), None);
    }

    #[test]
    fn fuzzed_documents_parse_or_error() {
        let mut state = 0xdead_beef_cafe_f00du64;
        for length in 0..64usize {
            let mut bytes = Vec::with_capacity(length);
            for _ in 0..length {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                bytes.push((state & 0xff) as u8);
            }
            let _ = parse_bootstrap(&bytes);
        }
    }
}
