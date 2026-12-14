//! Pure Frigate NVR codecs: HTTP documents, MQTT topics and the requests that fetch them.
//!
//! Everything here is bytes or text in, validated values out. There is no socket, no broker,
//! no clock and no credential, so a recorded Frigate document or MQTT message replays to
//! exactly the same values.
//!
//! # What is read, and what is deliberately not
//!
//! Frigate's tracked-object document carries fields this adapter must never put on a bus:
//! `sub_label` (a recognised person's name), `recognized_license_plate`,
//! `recognized_license_plate_score`, `attributes` and `current_attributes` (face scores). They
//! are **not parsed at all** — [`FrigateEvent`] has no field that could carry them — so a
//! recording of a Frigate event can never become a face or plate database. See
//! `tests/pure_codec.rs`, which asserts a document carrying both is reduced to a detection
//! with neither.
//!
//! # Bounding
//!
//! Every document is size-capped before it is parsed, every collection is capped, and every
//! string that could reach a path or a URL is validated. A camera id or label that is not a
//! safe token is rejected rather than sanitised into something that would pass a check.
//!
//! # Sources
//!
//! - Frigate MQTT topics, the `frigate/events` payload shape, `frigate/<camera>/motion` and
//!   `frigate/<camera>/<object>` object counts:
//!   <https://docs.frigate.video/integrations/mqtt/>
//! - Frigate's HTTP API (`/api/config`, `/api/stats`, `/api/events`):
//!   <https://docs.frigate.video/integrations/api/frigate-http-api>
//! - Frigate authentication (bearer token on the authenticated port, unauthenticated internal
//!   port): <https://docs.frigate.video/configuration/authentication>
//! - Frigate's default tracked objects, which is where the label allowlist below comes from:
//!   <https://docs.frigate.video/configuration/objects>
//!
//! Nothing in this file is copied from another project.

use std::fmt;

use serde_json::Value;

use crate::wire::{RequestPurpose, WireRequest};

/// Largest document this module will parse, in bytes.
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Largest number of cameras a configuration document may name.
pub const MAX_CAMERAS: usize = 64;

/// Largest number of events an event list may carry.
pub const MAX_EVENTS: usize = 256;

/// Largest number of zones one event may name.
pub const MAX_ZONES: usize = 8;

/// Longest camera id, event id or label accepted, in bytes.
pub const MAX_ID_BYTES: usize = 96;

/// Largest detection-frame dimension accepted, in pixels.
pub const MAX_FRAME_DIMENSION: u32 = 16_384;

/// Default MQTT topic prefix Frigate publishes under.
pub const DEFAULT_TOPIC_PREFIX: &str = "frigate";

/// Longest MQTT topic accepted, in bytes.
pub const MAX_TOPIC_BYTES: usize = 256;

/// Largest number of `/`-separated segments an accepted topic may have.
pub const MAX_TOPIC_SEGMENTS: usize = 6;

/// Path of Frigate's configuration document.
pub const CONFIG_PATH: &str = "/api/config";

/// Path of Frigate's statistics document.
pub const STATS_PATH: &str = "/api/stats";

/// Path of Frigate's tracked-object event list.
pub const EVENTS_PATH: &str = "/api/events";

/// File name of a camera's latest snapshot.
pub const LATEST_SNAPSHOT_FILE: &str = "latest.jpg";

/// Third-segment keys Frigate documents that are **not** object labels.
///
/// `frigate/<camera>/<object>` publishes an object count, and the same position carries control
/// and state topics (`ptz`, `audio`, `enabled`, …). A topic whose third segment is one of these
/// is [`FrigateTopic::Unknown`] rather than a misread object count, so a command topic can never
/// produce a diagnostic storm.
///
/// Source: <https://docs.frigate.video/integrations/mqtt/>
pub const RESERVED_TOPIC_SEGMENTS: &[&str] = &[
    "ptz",
    "ptz_autotracker",
    "audio",
    "audio_transcription",
    "enabled",
    "detect",
    "recordings",
    "snapshots",
    "improve_contrast",
    "motion_threshold",
    "motion_contour_area",
    "birdseye",
    "notifications",
    "review_status",
    "review_alerts",
    "review_detections",
    "review_descriptions",
    "object_descriptions",
    "classification",
    "motion_mask",
    "object_mask",
    "zone",
    "status",
];

/// Returns `true` for a third topic segment that is a documented control or state key rather
/// than an object label.
#[must_use]
pub fn is_reserved_topic_segment(segment: &str) -> bool {
    RESERVED_TOPIC_SEGMENTS.contains(&segment)
}

/// Largest number of events one poll may ask for.
pub const MAX_EVENT_LIMIT: u32 = 100;

/// Everything that can go wrong reading a Frigate document or MQTT message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrigateError {
    /// The document exceeded [`MAX_BODY_BYTES`].
    #[error("frigate document exceeds {MAX_BODY_BYTES} bytes")]
    BodyTooLarge,
    /// The document was not JSON, or not the shape this module reads.
    #[error("frigate document is not a readable JSON document")]
    Malformed,
    /// A required field was absent.
    #[error("frigate document is missing {0}")]
    MissingField(&'static str),
    /// The document named more cameras than [`MAX_CAMERAS`].
    #[error("frigate document names more than {MAX_CAMERAS} cameras")]
    TooManyCameras,
    /// The document carried more events than [`MAX_EVENTS`].
    #[error("frigate document carries more than {MAX_EVENTS} events")]
    TooManyEvents,
    /// The MQTT topic was empty, too long or had too many segments.
    #[error("mqtt topic is empty, too long or has too many segments")]
    InvalidTopic,
    /// The MQTT payload was not readable for the topic it arrived on.
    #[error("mqtt payload is not readable for this topic")]
    InvalidPayload,
}

/// One camera as Frigate's configuration document describes it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FrigateCamera {
    /// The camera id, which is also the key Frigate publishes under.
    pub id: String,
    /// The human-facing name, when the configuration names one.
    pub friendly_name: Option<String>,
    /// Width of the detection frame in pixels, when configured.
    pub detect_width: Option<u32>,
    /// Height of the detection frame in pixels, when configured.
    pub detect_height: Option<u32>,
    /// Whether the camera is enabled, when the configuration says so.
    pub enabled: Option<bool>,
}

/// One camera's entry in Frigate's statistics document.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FrigateCameraStats {
    /// The camera id.
    pub id: String,
    /// Frames per second the detect pipeline is producing, when reported.
    pub detection_fps: Option<f64>,
    /// Frames per second the camera stream is delivering, when reported.
    pub camera_fps: Option<f64>,
}

impl FrigateCameraStats {
    /// Whether this camera's detection pipeline is reported as running.
    ///
    /// `None` means the document said nothing, which must never suppress a detection.
    #[must_use]
    pub fn detecting(&self) -> Option<bool> {
        self.detection_fps
            .map(|fps| fps.is_finite() && fps > 0.0)
    }
}

/// One tracked object, reduced to the fields this adapter is allowed to publish.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FrigateEvent {
    /// Frigate's event id, used to deduplicate repeated reports.
    pub id: String,
    /// The camera the object was seen on.
    pub camera: String,
    /// The object label, for example `person`.
    pub label: String,
    /// The detector score for the current frame, when reported.
    pub score: Option<f64>,
    /// The best score seen for this object, when reported.
    pub top_score: Option<f64>,
    /// The pixel box `[x1, y1, x2, y2]` in the detection frame, when reported.
    pub box_px: Option<[f64; 4]>,
    /// The zones the object is currently in, in the order Frigate listed them.
    pub zones: Vec<String>,
    /// When tracking started, in milliseconds since the Unix epoch.
    pub start_time_ms: Option<i64>,
    /// When tracking ended, in milliseconds since the Unix epoch.
    pub end_time_ms: Option<i64>,
    /// Whether Frigate marked the object a false positive.
    pub false_positive: bool,
    /// Whether Frigate holds a snapshot for this event.
    pub has_snapshot: bool,
    /// The MQTT message type (`new`, `update` or `end`), when the message carried one.
    pub message_type: Option<String>,
}

impl FrigateEvent {
    /// The confidence this event should be published with.
    ///
    /// The current frame's `score` is preferred, then `top_score`. `None` means Frigate
    /// reported neither, which the caller turns into the documented "no score reported"
    /// confidence rather than inventing a number.
    #[must_use]
    pub fn confidence(&self) -> Option<f64> {
        self.score
            .filter(|value| value.is_finite())
            .or_else(|| self.top_score.filter(|value| value.is_finite()))
    }
}

/// A parsed MQTT topic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrigateTopic {
    /// `<prefix>/events`: one changed tracked object.
    Events,
    /// `<prefix>/available`: Frigate's own availability.
    Available,
    /// `<prefix>/<camera>/motion`: whether the camera currently sees motion.
    Motion {
        /// The camera id.
        camera: String,
    },
    /// `<prefix>/<camera>/<label>` or `<prefix>/<camera>/<label>/active`: an object count.
    ObjectCount {
        /// The camera id.
        camera: String,
        /// The object label, or `all`.
        label: String,
        /// Whether the count is of active (moving) objects only.
        active: bool,
    },
    /// `<prefix>/<camera>/status/<role>`: the health of one pipeline role.
    CameraStatus {
        /// The camera id.
        camera: String,
        /// The role, for example `detect`.
        role: String,
    },
    /// A topic this adapter does not read.
    Unknown,
}

/// One decoded MQTT message.
#[derive(Debug, Clone, PartialEq)]
pub enum MqttMessage {
    /// A tracked-object event.
    Event(FrigateEvent),
    /// A motion state change.
    Motion {
        /// The camera id.
        camera: String,
        /// Whether motion is currently detected.
        on: bool,
    },
    /// An object count.
    ObjectCount {
        /// The camera id.
        camera: String,
        /// The object label, or `all`.
        label: String,
        /// How many objects Frigate reports.
        count: u32,
        /// Whether the count is of active objects only.
        active: bool,
    },
    /// Frigate's own availability message.
    Available {
        /// `online`, `stopped` or `offline`.
        state: String,
    },
    /// One pipeline role's health.
    CameraStatus {
        /// The camera id.
        camera: String,
        /// The role.
        role: String,
        /// `online`, `offline` or `disabled`.
        state: String,
    },
}

/// Returns `true` for a camera id, event id or label that is a safe token.
///
/// The allowlist is `[A-Za-z0-9_.-]`, 1 to [`MAX_ID_BYTES`] bytes, with no leading dot, so an id
/// can never carry a slash, a space, a control byte or a `..` segment into a path or a URL.
#[must_use]
pub fn is_safe_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID_BYTES
        && !value.starts_with('.')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

fn parse_json(body: &[u8]) -> Result<Value, FrigateError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(FrigateError::BodyTooLarge);
    }
    serde_json::from_slice(body).map_err(|_| FrigateError::Malformed)
}

fn object_field<'a>(value: &'a Value, key: &str) -> Option<&'a serde_json::Map<String, Value>> {
    value.get(key).and_then(Value::as_object)
}

fn array_field<'a>(value: &'a Value, key: &str) -> Option<&'a Vec<Value>> {
    value.get(key).and_then(Value::as_array)
}

fn string_field(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

fn number_field(value: &Value, key: &str) -> Option<f64> {
    value
        .get(key)
        .and_then(Value::as_f64)
        .filter(|number| number.is_finite())
}

fn bool_field(value: &Value, key: &str) -> Option<bool> {
    value.get(key).and_then(Value::as_bool)
}

fn dimension_field(value: &Value, key: &str) -> Option<u32> {
    let raw = value.get(key).and_then(Value::as_u64)?;
    if raw == 0 || raw > u64::from(MAX_FRAME_DIMENSION) {
        return None;
    }
    u32::try_from(raw).ok()
}

/// Converts a Frigate timestamp in fractional seconds into milliseconds.
fn millis_from_seconds(seconds: f64) -> Option<i64> {
    if !seconds.is_finite() {
        return None;
    }
    let millis = (seconds * 1000.0).round();
    if millis.abs() > 9.0e15 {
        return None;
    }
    Some(millis as i64)
}

fn zone_list(value: &Value) -> Vec<String> {
    let mut zones: Vec<String> = Vec::new();
    for key in ["current_zones", "zones", "entered_zones"] {
        let Some(entries) = array_field(value, key) else {
            continue;
        };
        for entry in entries {
            if zones.len() >= MAX_ZONES {
                return zones;
            }
            let Some(text) = entry.as_str() else {
                continue;
            };
            if !is_safe_id(text) || zones.iter().any(|known| known == text) {
                continue;
            }
            zones.push(text.to_string());
        }
        if !zones.is_empty() {
            break;
        }
    }
    zones
}

fn box_field(value: &Value) -> Option<[f64; 4]> {
    let entries = array_field(value, "box")?;
    if entries.len() != 4 {
        return None;
    }
    let mut corners = [0.0f64; 4];
    for (index, entry) in entries.iter().enumerate() {
        let number = entry.as_f64().filter(|value| value.is_finite())?;
        let slot = corners.get_mut(index)?;
        *slot = number;
    }
    Some(corners)
}

/// Reads one tracked-object document, whether it came from `/api/events` or from MQTT.
///
/// # Errors
///
/// [`FrigateError::MissingField`] when `id`, `camera` or `label` is absent or is not a safe
/// token, and
/// [`FrigateError::Malformed`] when the value is not an object.
pub fn parse_event_object(value: &Value) -> Result<FrigateEvent, FrigateError> {
    if !value.is_object() {
        return Err(FrigateError::Malformed);
    }
    let id = string_field(value, "id").ok_or(FrigateError::MissingField("id"))?;
    let camera = string_field(value, "camera").ok_or(FrigateError::MissingField("camera"))?;
    let label = string_field(value, "label").ok_or(FrigateError::MissingField("label"))?;
    if !is_safe_id(&id) || !is_safe_id(&camera) || !is_safe_id(&label) {
        return Err(FrigateError::Malformed);
    }
    Ok(FrigateEvent {
        id,
        camera,
        label,
        score: number_field(value, "score"),
        top_score: number_field(value, "top_score"),
        box_px: box_field(value),
        zones: zone_list(value),
        start_time_ms: number_field(value, "start_time").and_then(millis_from_seconds),
        end_time_ms: number_field(value, "end_time").and_then(millis_from_seconds),
        false_positive: bool_field(value, "false_positive").unwrap_or(false),
        has_snapshot: bool_field(value, "has_snapshot").unwrap_or(false),
        message_type: None,
    })
}

/// Reads Frigate's configuration document and returns the cameras it names.
///
/// A camera whose id is not a safe token is skipped rather than renamed, and at most
/// [`MAX_CAMERAS`] cameras are returned.
///
/// # Errors
///
/// [`FrigateError::BodyTooLarge`], [`FrigateError::Malformed`] when the document is not JSON or
/// has no `cameras` object, and [`FrigateError::TooManyCameras`].
pub fn parse_config(body: &[u8]) -> Result<Vec<FrigateCamera>, FrigateError> {
    let document = parse_json(body)?;
    let cameras = object_field(&document, "cameras").ok_or(FrigateError::MissingField("cameras"))?;
    if cameras.len() > MAX_CAMERAS {
        return Err(FrigateError::TooManyCameras);
    }
    let mut out: Vec<FrigateCamera> = Vec::new();
    for (id, entry) in cameras {
        if !is_safe_id(id) {
            continue;
        }
        let detect = entry.get("detect");
        out.push(FrigateCamera {
            id: id.clone(),
            friendly_name: string_field(entry, "friendly_name"),
            detect_width: detect.and_then(|detect| dimension_field(detect, "width")),
            detect_height: detect.and_then(|detect| dimension_field(detect, "height")),
            enabled: bool_field(entry, "enabled"),
        });
    }
    out.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(out)
}

/// Reads Frigate's statistics document and returns one entry per camera it reports.
///
/// # Errors
///
/// [`FrigateError::BodyTooLarge`], [`FrigateError::Malformed`] and
/// [`FrigateError::TooManyCameras`].
pub fn parse_stats(body: &[u8]) -> Result<Vec<FrigateCameraStats>, FrigateError> {
    let document = parse_json(body)?;
    let cameras = object_field(&document, "cameras").ok_or(FrigateError::MissingField("cameras"))?;
    if cameras.len() > MAX_CAMERAS {
        return Err(FrigateError::TooManyCameras);
    }
    let mut out: Vec<FrigateCameraStats> = Vec::new();
    for (id, entry) in cameras {
        if !is_safe_id(id) {
            continue;
        }
        out.push(FrigateCameraStats {
            id: id.clone(),
            detection_fps: number_field(entry, "detection_fps"),
            camera_fps: number_field(entry, "camera_fps"),
        });
    }
    out.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(out)
}

/// Reads Frigate's event list.
///
/// # Errors
///
/// [`FrigateError::BodyTooLarge`], [`FrigateError::Malformed`] when the body is not a JSON array,
/// [`FrigateError::TooManyEvents`] and [`FrigateError::MissingField`] when an entry is unusable.
pub fn parse_events(body: &[u8]) -> Result<Vec<FrigateEvent>, FrigateError> {
    let document = parse_json(body)?;
    let entries = document.as_array().ok_or(FrigateError::Malformed)?;
    if entries.len() > MAX_EVENTS {
        return Err(FrigateError::TooManyEvents);
    }
    let mut out: Vec<FrigateEvent> = Vec::with_capacity(entries.len());
    for entry in entries {
        out.push(parse_event_object(entry)?);
    }
    Ok(out)
}

/// Reads one `frigate/events` MQTT payload.
///
/// The message carries `before` and `after` snapshots of the same tracked object; `after` is
/// the current state and is preferred, with `before` as the fallback for a message that has
/// only one of them.
///
/// # Errors
///
/// [`FrigateError::BodyTooLarge`], [`FrigateError::Malformed`] and
/// [`FrigateError::MissingField`].
pub fn parse_mqtt_event(payload: &[u8]) -> Result<FrigateEvent, FrigateError> {
    let document = parse_json(payload)?;
    let message_type = string_field(&document, "type");
    let chosen = document
        .get("after")
        .filter(|value| value.is_object())
        .or_else(|| document.get("before").filter(|value| value.is_object()))
        .ok_or(FrigateError::MissingField("after"))?;
    let mut event = parse_event_object(chosen)?;
    event.message_type = message_type;
    Ok(event)
}

/// Classifies one MQTT topic under `prefix`.
///
/// Total: an unreadable or unknown topic is [`FrigateTopic::Unknown`], never an error, so a
/// broker that republishes a topic this adapter does not model cannot break the feed.
#[must_use]
pub fn parse_topic(prefix: &str, topic: &str) -> FrigateTopic {
    if topic.is_empty() || topic.len() > MAX_TOPIC_BYTES {
        return FrigateTopic::Unknown;
    }
    let segments: Vec<&str> = topic.split('/').collect();
    if segments.len() > MAX_TOPIC_SEGMENTS || segments.iter().any(|segment| segment.is_empty()) {
        return FrigateTopic::Unknown;
    }
    let Some(head) = segments.first().copied() else {
        return FrigateTopic::Unknown;
    };
    if head != prefix {
        return FrigateTopic::Unknown;
    }
    match segments.len() {
        2 => match segments.get(1).copied() {
            Some("events") => FrigateTopic::Events,
            Some("available") => FrigateTopic::Available,
            _ => FrigateTopic::Unknown,
        },
        3 => {
            let Some(camera) = segments.get(1).copied() else {
                return FrigateTopic::Unknown;
            };
            let Some(third) = segments.get(2).copied() else {
                return FrigateTopic::Unknown;
            };
            if !is_safe_id(camera) {
                return FrigateTopic::Unknown;
            }
            match third {
                "motion" => FrigateTopic::Motion {
                    camera: camera.to_string(),
                },
                label if !is_reserved_topic_segment(label) && is_safe_id(label) => {
                    FrigateTopic::ObjectCount {
                        camera: camera.to_string(),
                        label: label.to_string(),
                        active: false,
                    }
                }
                _ => FrigateTopic::Unknown,
            }
        }
        4 => {
            let Some(camera) = segments.get(1).copied() else {
                return FrigateTopic::Unknown;
            };
            let Some(third) = segments.get(2).copied() else {
                return FrigateTopic::Unknown;
            };
            let Some(fourth) = segments.get(3).copied() else {
                return FrigateTopic::Unknown;
            };
            if !is_safe_id(camera) || !is_safe_id(third) || !is_safe_id(fourth) {
                return FrigateTopic::Unknown;
            }
            if third == "status" {
                return FrigateTopic::CameraStatus {
                    camera: camera.to_string(),
                    role: fourth.to_string(),
                };
            }
            if fourth == "active" && !is_reserved_topic_segment(third) {
                return FrigateTopic::ObjectCount {
                    camera: camera.to_string(),
                    label: third.to_string(),
                    active: true,
                };
            }
            FrigateTopic::Unknown
        }
        _ => FrigateTopic::Unknown,
    }
}

fn on_off(payload: &[u8]) -> Option<bool> {
    let text = std::str::from_utf8(payload).ok()?.trim();
    if text.eq_ignore_ascii_case("ON") {
        return Some(true);
    }
    if text.eq_ignore_ascii_case("OFF") {
        return Some(false);
    }
    None
}

fn count_payload(payload: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(payload).ok()?.trim();
    if text.is_empty() || text.len() > 10 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<u32>().ok()
}

fn word_payload(payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?.trim();
    if text.is_empty() || text.len() > MAX_ID_BYTES || !is_safe_id(text) {
        return None;
    }
    Some(text.to_string())
}

/// Decodes one MQTT message for the topic it arrived on.
///
/// # Errors
///
/// [`FrigateError::InvalidTopic`] for a topic this adapter does not read, and
/// [`FrigateError::InvalidPayload`] for a payload that is not readable for that topic.
pub fn decode_mqtt(prefix: &str, topic: &str, payload: &[u8]) -> Result<MqttMessage, FrigateError> {
    if payload.len() > MAX_BODY_BYTES {
        return Err(FrigateError::BodyTooLarge);
    }
    match parse_topic(prefix, topic) {
        FrigateTopic::Unknown => Err(FrigateError::InvalidTopic),
        FrigateTopic::Events => parse_mqtt_event(payload).map(MqttMessage::Event),
        FrigateTopic::Available => word_payload(payload)
            .map(|state| MqttMessage::Available { state })
            .ok_or(FrigateError::InvalidPayload),
        FrigateTopic::Motion { camera } => on_off(payload)
            .map(|on| MqttMessage::Motion { camera, on })
            .ok_or(FrigateError::InvalidPayload),
        FrigateTopic::ObjectCount {
            camera,
            label,
            active,
        } => count_payload(payload)
            .map(|count| MqttMessage::ObjectCount {
                camera,
                label,
                count,
                active,
            })
            .ok_or(FrigateError::InvalidPayload),
        FrigateTopic::CameraStatus { camera, role } => word_payload(payload)
            .map(|state| MqttMessage::CameraStatus {
                camera,
                role,
                state,
            })
            .ok_or(FrigateError::InvalidPayload),
    }
}

/// The request that fetches Frigate's configuration document.
#[must_use]
pub fn config_request() -> WireRequest {
    WireRequest::get(RequestPurpose::FrigateConfig, CONFIG_PATH)
}

/// The request that fetches Frigate's statistics document.
#[must_use]
pub fn stats_request() -> WireRequest {
    WireRequest::get(RequestPurpose::FrigateStats, STATS_PATH)
}

/// The request that fetches tracked-object events that started at or after `after_secs`.
///
/// `limit` is clamped to `1..=`[`MAX_EVENT_LIMIT`], and thumbnails are never requested: this
/// adapter never carries an image.
#[must_use]
pub fn events_request(after_secs: i64, limit: u32) -> WireRequest {
    let bounded = limit.clamp(1, MAX_EVENT_LIMIT);
    WireRequest::get(RequestPurpose::FrigateEvents, EVENTS_PATH)
        .with_query("after", after_secs.max(0).to_string())
        .with_query("limit", bounded.to_string())
        .with_query("include_thumbnails", "0")
}

/// The relative path of a camera's latest snapshot, or `None` for a camera id that is not a
/// safe token.
///
/// The result is a path only: no host, no query string and no credential, so publishing it is
/// not publishing a key.
#[must_use]
pub fn latest_snapshot_path(camera_id: &str) -> Option<String> {
    if !is_safe_id(camera_id) {
        return None;
    }
    Some(format!("/api/{camera_id}/{LATEST_SNAPSHOT_FILE}"))
}

impl fmt::Display for FrigateTopic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Events => formatter.write_str("events"),
            Self::Available => formatter.write_str("available"),
            Self::Motion { camera } => write!(formatter, "{camera}/motion"),
            Self::ObjectCount {
                camera,
                label,
                active,
            } => {
                if *active {
                    write!(formatter, "{camera}/{label}/active")
                } else {
                    write!(formatter, "{camera}/{label}")
                }
            }
            Self::CameraStatus { camera, role } => write!(formatter, "{camera}/status/{role}"),
            Self::Unknown => formatter.write_str("unknown"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = r#"{
        "cameras": {
            "front_door": {
                "enabled": true,
                "friendly_name": "Front Door",
                "detect": { "width": 1280, "height": 720 }
            },
            "back_yard": { "enabled": false }
        },
        "mqtt": { "enabled": true }
    }"#;

    const STATS: &str = r#"{
        "cameras": {
            "front_door": { "camera_fps": 5.1, "detection_fps": 5.0, "process_fps": 5.0 },
            "back_yard": { "camera_fps": 0.0, "detection_fps": 0.0 }
        }
    }"#;

    #[test]
    fn reads_cameras_and_detect_geometry_from_the_config() {
        let cameras = parse_config(CONFIG.as_bytes()).expect("parses");
        assert_eq!(cameras.len(), 2);
        let front = cameras
            .iter()
            .find(|camera| camera.id == "front_door")
            .expect("front door");
        assert_eq!(front.friendly_name.as_deref(), Some("Front Door"));
        assert_eq!(front.detect_width, Some(1280));
        assert_eq!(front.detect_height, Some(720));
        assert_eq!(front.enabled, Some(true));

        let back = cameras
            .iter()
            .find(|camera| camera.id == "back_yard")
            .expect("back yard");
        assert_eq!(back.detect_width, None);
        assert_eq!(back.enabled, Some(false));
    }

    #[test]
    fn a_camera_id_that_is_not_a_safe_token_is_skipped_rather_than_renamed() {
        let document = r#"{"cameras": {"../etc/passwd": {}, "ok_cam": {}}}"#;
        let cameras = parse_config(document.as_bytes()).expect("parses");
        assert_eq!(cameras.len(), 1);
        assert_eq!(cameras[0].id, "ok_cam");
    }

    #[test]
    fn stats_report_whether_a_pipeline_is_running() {
        let stats = parse_stats(STATS.as_bytes()).expect("parses");
        let front = stats
            .iter()
            .find(|entry| entry.id == "front_door")
            .expect("front door");
        assert_eq!(front.detecting(), Some(true));
        let back = stats
            .iter()
            .find(|entry| entry.id == "back_yard")
            .expect("back yard");
        assert_eq!(back.detecting(), Some(false));

        let silent = parse_stats(br#"{"cameras": {"quiet": {}}}"#).expect("parses");
        assert_eq!(silent[0].detecting(), None);
    }

    #[test]
    fn reads_an_event_list() {
        let body = r#"[
            {
                "id": "1607123955.475377-mxklsc",
                "camera": "front_door",
                "label": "person",
                "score": 0.78,
                "top_score": 0.95,
                "box": [424, 500, 536, 712],
                "zones": ["driveway"],
                "start_time": 1607123955.475377,
                "end_time": null,
                "false_positive": false,
                "has_snapshot": true
            }
        ]"#;
        let events = parse_events(body.as_bytes()).expect("parses");
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.camera, "front_door");
        assert_eq!(event.label, "person");
        assert_eq!(event.confidence(), Some(0.78));
        assert_eq!(event.box_px, Some([424.0, 500.0, 536.0, 712.0]));
        assert_eq!(event.zones, vec!["driveway".to_string()]);
        assert_eq!(event.start_time_ms, Some(1_607_123_955_475));
        assert_eq!(event.end_time_ms, None);
        assert!(event.has_snapshot);
    }

    #[test]
    fn a_person_name_and_a_plate_never_reach_a_parsed_event() {
        let body = r#"{
            "type": "update",
            "after": {
                "id": "event-1",
                "camera": "front_door",
                "label": "car",
                "score": 0.9,
                "sub_label": ["John Smith", 0.79],
                "recognized_license_plate": "ABC12345",
                "recognized_license_plate_score": 0.93,
                "attributes": { "face": 0.86 }
            }
        }"#;
        let event = parse_mqtt_event(body.as_bytes()).expect("parses");
        let rendered = format!("{event:?}");
        assert!(!rendered.contains("John Smith"));
        assert!(!rendered.contains("ABC12345"));
        assert!(!rendered.contains("face"));
        assert_eq!(event.message_type.as_deref(), Some("update"));
        assert_eq!(event.label, "car");
    }

    #[test]
    fn an_mqtt_event_prefers_after_and_falls_back_to_before() {
        let both = r#"{"type":"new","before":{"id":"e","camera":"c","label":"person"},"after":{"id":"e","camera":"c","label":"person","score":0.5}}"#;
        let event = parse_mqtt_event(both.as_bytes()).expect("parses");
        assert_eq!(event.confidence(), Some(0.5));

        let only_before = r#"{"type":"end","before":{"id":"e","camera":"c","label":"person"}}"#;
        let event = parse_mqtt_event(only_before.as_bytes()).expect("parses");
        assert_eq!(event.id, "e");
        assert_eq!(event.message_type.as_deref(), Some("end"));
    }

    #[test]
    fn zones_prefer_current_zones_and_are_bounded() {
        let body = r#"{"id":"e","camera":"c","label":"person",
            "current_zones":["driveway","yard"],"entered_zones":["front"]}"#;
        let event = parse_event_object(&serde_json::from_str(body).expect("json")).expect("event");
        assert_eq!(event.zones, vec!["driveway".to_string(), "yard".to_string()]);

        let many: Vec<String> = (0..40).map(|index| format!("zone{index}")).collect();
        let document = serde_json::json!({
            "id": "e", "camera": "c", "label": "person", "current_zones": many
        });
        let event = parse_event_object(&document).expect("event");
        assert_eq!(event.zones.len(), MAX_ZONES);
    }

    #[test]
    fn an_event_without_identity_fields_is_refused() {
        for body in [
            r#"{"camera":"c","label":"person"}"#,
            r#"{"id":"e","label":"person"}"#,
            r#"{"id":"e","camera":"c"}"#,
            r#"{"id":"../x","camera":"c","label":"person"}"#,
        ] {
            let value: Value = serde_json::from_str(body).expect("json");
            assert!(
                parse_event_object(&value).is_err(),
                "{body} must be refused"
            );
        }
    }

    #[test]
    fn oversized_and_malformed_documents_are_refused() {
        assert_eq!(
            parse_config(&vec![b' '; MAX_BODY_BYTES + 1]),
            Err(FrigateError::BodyTooLarge)
        );
        assert_eq!(parse_config(b"not json"), Err(FrigateError::Malformed));
        assert_eq!(
            parse_config(br#"{"mqtt":{}}"#),
            Err(FrigateError::MissingField("cameras"))
        );
        assert_eq!(parse_events(b"{}"), Err(FrigateError::Malformed));
    }

    #[test]
    fn topics_are_classified_and_bounded() {
        assert_eq!(
            parse_topic("frigate", "frigate/events"),
            FrigateTopic::Events
        );
        assert_eq!(
            parse_topic("frigate", "frigate/available"),
            FrigateTopic::Available
        );
        assert_eq!(
            parse_topic("frigate", "frigate/front_door/motion"),
            FrigateTopic::Motion {
                camera: "front_door".to_string()
            }
        );
        assert_eq!(
            parse_topic("frigate", "frigate/front_door/person"),
            FrigateTopic::ObjectCount {
                camera: "front_door".to_string(),
                label: "person".to_string(),
                active: false
            }
        );
        assert_eq!(
            parse_topic("frigate", "frigate/front_door/person/active"),
            FrigateTopic::ObjectCount {
                camera: "front_door".to_string(),
                label: "person".to_string(),
                active: true
            }
        );
        assert_eq!(
            parse_topic("frigate", "frigate/front_door/status/detect"),
            FrigateTopic::CameraStatus {
                camera: "front_door".to_string(),
                role: "detect".to_string()
            }
        );
    }

    #[test]
    fn unknown_and_hostile_topics_are_unknown() {
        for topic in [
            "",
            "frigate",
            "other/events",
            "frigate//motion",
            "frigate/front door/motion",
            "frigate/../events",
            "frigate/a/b/c/d/e/f",
            "frigate/front_door/motion/set",
            "frigate/front_door/ptz",
            "frigate/front_door/audio/all",
            "frigate/front_door/ptz_autotracker/active",
            "frigate/front_door/enabled/state",
        ] {
            assert_eq!(
                parse_topic("frigate", topic),
                FrigateTopic::Unknown,
                "{topic:?} must not be read"
            );
        }
        assert_eq!(
            parse_topic("frigate", &"a".repeat(MAX_TOPIC_BYTES + 1)),
            FrigateTopic::Unknown
        );
    }

    #[test]
    fn mqtt_payloads_decode_per_topic() {
        assert_eq!(
            decode_mqtt("frigate", "frigate/front_door/motion", b"ON"),
            Ok(MqttMessage::Motion {
                camera: "front_door".to_string(),
                on: true
            })
        );
        assert_eq!(
            decode_mqtt("frigate", "frigate/front_door/motion", b"off"),
            Ok(MqttMessage::Motion {
                camera: "front_door".to_string(),
                on: false
            })
        );
        assert_eq!(
            decode_mqtt("frigate", "frigate/front_door/person", b"2"),
            Ok(MqttMessage::ObjectCount {
                camera: "front_door".to_string(),
                label: "person".to_string(),
                count: 2,
                active: false
            })
        );
        assert_eq!(
            decode_mqtt("frigate", "frigate/available", b"online"),
            Ok(MqttMessage::Available {
                state: "online".to_string()
            })
        );
    }

    #[test]
    fn an_unreadable_payload_is_refused() {
        for (topic, payload) in [
            ("frigate/front_door/motion", &b"MAYBE"[..]),
            ("frigate/front_door/person", &b"-1"[..]),
            ("frigate/front_door/person", &b"1.5"[..]),
            ("frigate/available", &b"on line"[..]),
            ("frigate/front_door/status/detect", &b"on line"[..]),
        ] {
            assert_eq!(
                decode_mqtt("frigate", topic, payload),
                Err(FrigateError::InvalidPayload),
                "{topic} with {payload:?} must be refused"
            );
        }
        assert!(
            decode_mqtt("frigate", "frigate/events", b"{").is_err(),
            "a truncated event payload must be refused"
        );
        assert_eq!(
            decode_mqtt("frigate", "frigate/nope", b"ON"),
            Err(FrigateError::InvalidTopic)
        );
    }

    #[test]
    fn requests_are_bounded_and_credential_free() {
        let events = events_request(1_700_000_000, 1_000);
        assert_eq!(events.purpose, RequestPurpose::FrigateEvents);
        assert_eq!(
            events.target(),
            "/api/events?after=1700000000&limit=100&include_thumbnails=0"
        );
        assert!(events.validate().is_ok());
        assert_eq!(events_request(-5, 0).target(), "/api/events?after=0&limit=1&include_thumbnails=0");
        assert_eq!(config_request().path, "/api/config");
        assert_eq!(stats_request().path, "/api/stats");
        assert_eq!(
            latest_snapshot_path("front_door").as_deref(),
            Some("/api/front_door/latest.jpg")
        );
        assert_eq!(latest_snapshot_path("../secret"), None);
    }
}
