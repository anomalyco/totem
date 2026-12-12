//! The pure decision layer: every path, schema, fact and request this adapter produces.
//!
//! # Split of responsibility
//!
//! - [`crate::frigate`] and [`crate::reolink`] are codecs: bytes or text in, validated values
//!   out. [`crate::wire`], [`crate::http`] and [`crate::net_policy`] describe and bound the wire.
//! - **This module owns every decision.** Given the policy and one input — a response body, an
//!   MQTT message, a poll tick, a failure — [`reduce`] returns the next [`FrigateState`] and the
//!   [`FrigateEffect`]s that state implies. It holds no socket, no clock, no lock, no random
//!   source and no credential, and it cannot abort the process.
//! - [`crate::adapter`] and [`crate::transport`] perform those effects and nothing else.
//!
//! Time enters only as data: every input carries `at_ms`, the caller's own millisecond clock, so
//! a recorded sequence of inputs replays to exactly the same facts. Secrets never enter this
//! module at all: a request carries no credential, and the shell attaches one.
//!
//! # Totem surface
//!
//! | Path | Schemas | Meaning |
//! | --- | --- | --- |
//! | `<prefix>/source` | `availability@1` | whether this adapter's NVR or camera source is answering |
//! | `<prefix>/cameras/<camera>` | `motion@1`, `detection@1`, `doorbell.ring@1`, `camera.snapshot@1` | one camera |
//!
//! # What is deliberately not modelled
//!
//! - **No actuation.** This adapter accepts no Request. It reads.
//! - **No video and no image.** Nothing here carries a frame, a stream URL or a credential; a
//!   snapshot is published as a credential-free location only.
//! - **No identity.** Frigate's `sub_label` (a recognised person's name),
//!   `recognized_license_plate`, face attributes and Reolink's `face` alarm class are dropped,
//!   not mapped. A face alarm is a biometric signal and `detection@1` has no class for it.
//! - **No guessing.** A label this adapter does not model is dropped with a diagnostic rather
//!   than mapped to the nearest class, and a field the device did not report stays unknown.

use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use uuid::{Builder as UuidBuilder, Uuid};

use crate::frigate::{self, FrigateEvent, MqttMessage};
use crate::reolink::{self, AlarmState};
use crate::schemas::{CameraSnapshot, FrigateSchema};
use crate::wire::{RequestPurpose, WireRequest};

use totem_adapter_camera::schemas::{
    is_valid_label, Availability, BoundingBox, Detection, DetectionKind, DoorbellRing, MotionEvent,
};
use totem_adapter_vault::secret::{is_valid_secret_name, SECRET_SCHEME_PREFIX};

/// Largest number of cameras this adapter tracks.
pub const MAX_CAMERAS: usize = 64;

/// Longest path segment this adapter builds, in bytes.
pub const MAX_PATH_SEGMENT_LEN: usize = 48;

/// How many times a colliding camera slug is retried with a suffix before the camera is
/// refused a path.
pub const MAX_SLUG_COLLISION_ATTEMPTS: usize = 8;

/// How many event memos one camera remembers, so a repeated report is not re-published.
pub const MAX_RECENT_EVENTS: usize = 128;

/// Largest number of camera ids a policy may allowlist.
pub const MAX_CAMERA_ALLOWLIST: usize = 32;

/// Longest MQTT topic prefix a policy may name, in bytes.
pub const MAX_TOPIC_PREFIX_LEN: usize = 32;

/// Longest `secret://` handle accepted, in bytes.
pub const MAX_SECRET_HANDLE_LEN: usize = 192;

/// Upper bound on the event lookback window: 24 hours, in seconds.
pub const MAX_LOOKBACK_SECS: i64 = 86_400;

/// Default event lookback window, in seconds.
///
/// Frigate's `/api/events` is queried for events that started inside this window, so a poll
/// interval well below it never misses an event and a restart re-reads a bounded slice.
pub const DEFAULT_LOOKBACK_SECS: i64 = 60;

/// Default number of events one poll asks for.
pub const DEFAULT_MAX_EVENTS_PER_POLL: u32 = 50;

/// Consecutive source failures before availability is reported `down`.
pub const AVAILABILITY_FAILURE_THRESHOLD: u32 = 3;

/// Confidence reported for a detection the device scored nothing for.
///
/// `detection@1` requires a confidence. A Reolink AI alarm and a Frigate object-count topic
/// carry no score at all, so `0.0` here means "the device reported no score", never "the
/// detector was unsure". It is a documented constant rather than a number invented per reading.
pub const UNSCORED_DETECTION_CONFIDENCE: f64 = 0.0;

/// Longest diagnostic message this module emits, in bytes.
pub const MAX_DIAGNOSTIC_BYTES: usize = 160;

/// Path segment used for the source Thing.
pub const SOURCE_SEGMENT: &str = "source";

/// Path segment used under the prefix for cameras.
pub const CAMERA_SEGMENT: &str = "cameras";

/// Which device family this adapter instance talks to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Backend {
    /// A Frigate NVR, over its local HTTP API and optionally its MQTT topics.
    Frigate,
    /// A Reolink camera or NVR channel, over its local CGI JSON API.
    Reolink,
}

impl Backend {
    /// A stable lowercase name, used in adapter names and diagnostics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Frigate => "frigate",
            Self::Reolink => "reolink",
        }
    }
}

impl fmt::Display for Backend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Why a source interaction failed, in terms that carry no address and no secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// The source could not be reached.
    Unreachable,
    /// The source refused the credential.
    Unauthorized,
    /// The source answered with something this adapter cannot read.
    Payload,
    /// The source did not answer in time.
    Timeout,
}

impl FailureKind {
    /// A bounded, address-free explanation suitable for an `availability@1` reason.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::Unreachable => "camera source could not be reached",
            Self::Unauthorized => "camera source refused the credential",
            Self::Payload => "camera source answered with an unreadable payload",
            Self::Timeout => "camera source did not answer in time",
        }
    }
}

/// Every way a policy can be refused before anything is sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// The owned prefix is not an absolute path of safe segments.
    #[error("owned prefix must be an absolute path with no empty segment")]
    InvalidPrefix,
    /// The Reolink channel index is out of range.
    #[error("channel must be at most {limit}")]
    InvalidChannel {
        /// The cap that was exceeded.
        limit: u32,
    },
    /// The camera allowlist is too long, names an id that is not a safe token, or repeats one.
    #[error("camera allowlist must name at most {limit} unique safe camera ids")]
    InvalidAllowlist {
        /// The cap that was exceeded.
        limit: usize,
    },
    /// The MQTT topic prefix is empty, too long or carries a disallowed character.
    #[error("topic prefix must be 1 to {MAX_TOPIC_PREFIX_LEN} characters of [A-Za-z0-9_-]")]
    InvalidTopicPrefix,
    /// The event lookback window is not positive or is longer than a day.
    #[error("event lookback must be between 1 and {MAX_LOOKBACK_SECS} seconds")]
    InvalidLookback,
    /// The per-poll event limit is zero or above what Frigate will answer.
    #[error("max events per poll must be between 1 and {limit}")]
    InvalidEventLimit {
        /// The cap that was exceeded.
        limit: u32,
    },
}

/// Everything the pure core needs to decide, with no I/O and no secret in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrigatePolicy {
    /// The path prefix this adapter owns.
    pub owned_prefix: String,
    /// Which device family is addressed.
    pub backend: Backend,
    /// The Reolink channel index; ignored for Frigate.
    pub channel: u32,
    /// Camera ids to track. Empty means every camera the source names.
    pub camera_allowlist: Vec<String>,
    /// The MQTT topic prefix Frigate publishes under.
    pub topic_prefix: String,
    /// How far back an event poll looks, in seconds.
    pub event_lookback_secs: i64,
    /// How many events one poll asks for.
    pub max_events_per_poll: u32,
    /// Whether a snapshot needs a credential the adapter holds.
    pub snapshot_requires_auth: bool,
}

impl FrigatePolicy {
    /// Builds a Frigate policy owning `owned_prefix`.
    #[must_use]
    pub fn new(owned_prefix: impl Into<String>) -> Self {
        Self {
            owned_prefix: owned_prefix.into(),
            backend: Backend::Frigate,
            channel: 0,
            camera_allowlist: Vec::new(),
            topic_prefix: frigate::DEFAULT_TOPIC_PREFIX.to_string(),
            event_lookback_secs: DEFAULT_LOOKBACK_SECS,
            max_events_per_poll: DEFAULT_MAX_EVENTS_PER_POLL,
            snapshot_requires_auth: false,
        }
    }

    /// Builds a Reolink policy owning `owned_prefix` for one channel.
    #[must_use]
    pub fn reolink(owned_prefix: impl Into<String>, channel: u32) -> Self {
        Self {
            backend: Backend::Reolink,
            channel,
            ..Self::new(owned_prefix)
        }
    }

    /// Selects the backend.
    #[must_use]
    pub fn with_backend(mut self, backend: Backend) -> Self {
        self.backend = backend;
        self
    }

    /// Sets the Reolink channel index.
    #[must_use]
    pub fn with_channel(mut self, channel: u32) -> Self {
        self.channel = channel;
        self
    }

    /// Replaces the camera allowlist.
    #[must_use]
    pub fn with_camera_allowlist<I, S>(mut self, ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.camera_allowlist = ids.into_iter().map(Into::into).collect();
        self
    }

    /// Overrides the MQTT topic prefix.
    #[must_use]
    pub fn with_topic_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.topic_prefix = prefix.into();
        self
    }

    /// Overrides the event lookback window.
    #[must_use]
    pub fn with_lookback_secs(mut self, seconds: i64) -> Self {
        self.event_lookback_secs = seconds;
        self
    }

    /// Overrides how many events one poll asks for.
    #[must_use]
    pub fn with_max_events_per_poll(mut self, limit: u32) -> Self {
        self.max_events_per_poll = limit;
        self
    }

    /// Declares whether a snapshot needs a credential the adapter holds.
    #[must_use]
    pub fn with_snapshot_requires_auth(mut self, requires: bool) -> Self {
        self.snapshot_requires_auth = requires;
        self
    }

    /// Refuses a policy that could produce a bad path, a bad request or unbounded state.
    ///
    /// # Errors
    ///
    /// The [`PolicyError`] naming the rule that was broken.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if !is_valid_owned_prefix(&self.owned_prefix) {
            return Err(PolicyError::InvalidPrefix);
        }
        if self.channel > reolink::MAX_CHANNEL {
            return Err(PolicyError::InvalidChannel {
                limit: reolink::MAX_CHANNEL,
            });
        }
        if self.camera_allowlist.len() > MAX_CAMERA_ALLOWLIST {
            return Err(PolicyError::InvalidAllowlist {
                limit: MAX_CAMERA_ALLOWLIST,
            });
        }
        let mut seen: BTreeMap<&str, ()> = BTreeMap::new();
        for id in &self.camera_allowlist {
            if !frigate::is_safe_id(id) || seen.insert(id.as_str(), ()).is_some() {
                return Err(PolicyError::InvalidAllowlist {
                    limit: MAX_CAMERA_ALLOWLIST,
                });
            }
        }
        if !is_valid_topic_prefix(&self.topic_prefix) {
            return Err(PolicyError::InvalidTopicPrefix);
        }
        if !(1..=MAX_LOOKBACK_SECS).contains(&self.event_lookback_secs) {
            return Err(PolicyError::InvalidLookback);
        }
        if self.max_events_per_poll == 0 || self.max_events_per_poll > frigate::MAX_EVENT_LIMIT {
            return Err(PolicyError::InvalidEventLimit {
                limit: frigate::MAX_EVENT_LIMIT,
            });
        }
        Ok(())
    }

    /// Whether a camera with this id and slug is tracked.
    ///
    /// An empty allowlist tracks everything the source names.
    #[must_use]
    pub fn camera_allowed(&self, id: &str, slug: &str) -> bool {
        self.camera_allowlist.is_empty()
            || self
                .camera_allowlist
                .iter()
                .any(|allowed| allowed == id || allowed == slug)
    }
}

/// Returns `true` for an absolute prefix with safe, non-empty segments.
#[must_use]
pub fn is_valid_owned_prefix(prefix: &str) -> bool {
    if !prefix.starts_with('/') || prefix.len() > 128 || prefix.ends_with('/') {
        return false;
    }
    let mut segments = 0usize;
    for segment in prefix.split('/').skip(1) {
        if segment.is_empty() || !is_safe_path_segment(segment) {
            return false;
        }
        segments = segments.saturating_add(1);
    }
    segments >= 1
}

fn is_safe_path_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= MAX_PATH_SEGMENT_LEN
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Returns `true` for a bounded MQTT topic prefix.
#[must_use]
pub fn is_valid_topic_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix.len() <= MAX_TOPIC_PREFIX_LEN
        && prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// Returns `true` for a `secret://` handle whose every segment the vault would accept.
///
/// The prefix and the per-segment rule both come from `totem-adapter-vault`, so this adapter
/// cannot invent a handle shape the vault would not resolve. `.` and `..` segments are refused
/// even though the vault's character rule allows dots.
#[must_use]
pub fn is_valid_secret_handle(handle: &str) -> bool {
    let Some(rest) = handle.strip_prefix(SECRET_SCHEME_PREFIX) else {
        return false;
    };
    if rest.is_empty() || rest.len() > MAX_SECRET_HANDLE_LEN {
        return false;
    }
    let mut segments = 0usize;
    for segment in rest.split('/') {
        if segment == "." || segment == ".." || !is_valid_secret_name(segment) {
            return false;
        }
        segments = segments.saturating_add(1);
    }
    segments >= 1
}

/// Turns arbitrary text into one safe path segment.
///
/// The result is 1 to [`MAX_PATH_SEGMENT_LEN`] bytes of `[a-z0-9-]`, never starts or ends with
/// a dash, and can therefore never contain a slash, a dot segment or a traversal.
#[must_use]
pub fn slugify_segment(input: &str) -> String {
    let mut out = String::with_capacity(MAX_PATH_SEGMENT_LEN);
    let mut pending_dash = false;
    for ch in input.chars() {
        if out.len() >= MAX_PATH_SEGMENT_LEN {
            break;
        }
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            pending_dash = false;
            out.push(lower);
        } else {
            pending_dash = true;
        }
    }
    if out.is_empty() {
        return "camera".to_string();
    }
    out
}

/// Converts a millisecond timestamp into a UTC instant, refusing one no calendar can hold.
#[must_use]
pub fn timestamp(millis: i64) -> Option<DateTime<Utc>> {
    DateTime::<Utc>::from_timestamp_millis(millis)
}

/// Derives a stable identifier from two values, so the same press always carries the same id.
///
/// This is a custom (version 8) identifier built from two independent FNV-1a passes; it is
/// deliberately not random, because a repeated report of the same press must deduplicate and a
/// recorded session must replay to the same facts.
#[must_use]
pub fn deterministic_uuid(seed: &str, number: i64) -> Uuid {
    let text = format!("{seed}:{number}");
    let mut first: u64 = 0xcbf2_9ce4_8422_2325;
    let mut second: u64 = 0x0000_0100_0000_01b3;
    for byte in text.bytes() {
        first ^= u64::from(byte);
        first = first.wrapping_mul(0x0000_0100_0000_01b3);
        second ^= u64::from(byte).wrapping_add(0x9e);
        second = second.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut bytes = [0u8; 16];
    for (index, byte) in first
        .to_be_bytes()
        .iter()
        .chain(second.to_be_bytes().iter())
        .enumerate()
    {
        if let Some(slot) = bytes.get_mut(index) {
            *slot = *byte;
        }
    }
    UuidBuilder::from_custom_bytes(bytes).into_uuid()
}

/// Maps a Frigate object label onto a canonical `detection@1` class.
///
/// The allowlist is explicit: `person`; `car`, `truck`, `bus`, `motorcycle` and `bicycle` as
/// vehicles; `dog` and `cat` as pets; `package`. Every other label Frigate can track — `bird`,
/// `horse`, `cow`, `bear`, `zebra`, `giraffe`, `license_plate` and anything a custom model
/// adds — is dropped with a diagnostic rather than mapped to the nearest class.
#[must_use]
pub fn frigate_kind(label: &str) -> Option<DetectionKind> {
    match label {
        "person" => Some(DetectionKind::Person),
        "car" | "truck" | "bus" | "motorcycle" | "bicycle" => Some(DetectionKind::Vehicle),
        "dog" | "cat" => Some(DetectionKind::Pet),
        "package" => Some(DetectionKind::Package),
        _ => None,
    }
}

/// Normalises a Frigate pixel box into the `0.0..=1.0` box `detection@1` carries.
///
/// Returns `None` when the frame size is unknown or the box would not validate, so an invalid
/// box is dropped rather than clamped into one that would pass.
#[must_use]
pub fn normalize_box(corners: [f64; 4], width: u32, height: u32) -> Option<BoundingBox> {
    if width == 0 || height == 0 {
        return None;
    }
    let [x1, y1, x2, y2] = corners;
    if ![x1, y1, x2, y2].iter().all(|value| value.is_finite()) {
        return None;
    }
    let frame_width = f64::from(width);
    let frame_height = f64::from(height);
    let left = x1.min(x2);
    let top = y1.min(y2);
    let bbox = BoundingBox {
        x: left / frame_width,
        y: top / frame_height,
        width: (x1.max(x2) - left) / frame_width,
        height: (y1.max(y2) - top) / frame_height,
    };
    if bbox.validate().is_err() {
        return None;
    }
    Some(bbox)
}

/// Caps a diagnostic message and strips control characters.
fn bounded_diagnostic(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(MAX_DIAGNOSTIC_BYTES));
    for ch in text.chars() {
        if out.len() >= MAX_DIAGNOSTIC_BYTES {
            break;
        }
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    out
}

/// What this adapter remembered about one event, so a repeat is not re-published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventMemo {
    /// The label last published for this event.
    pub label: String,
    /// The zone set last published for this event.
    pub zones: Vec<String>,
}

/// The parts of a snapshot payload a change is detected on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotKey {
    /// The relative path.
    pub path: String,
    /// The credential-free query pairs.
    pub query: Vec<String>,
    /// Whether a credential is needed.
    pub requires_auth: bool,
    /// Whether the device reports its detection pipeline as running.
    pub detecting: Option<bool>,
}

/// One tracked camera.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameraTrack {
    /// The camera id, as the source names it.
    pub id: String,
    /// The safe path segment this camera is mounted under.
    pub slug: String,
    /// The path this camera's Thing is mounted at.
    pub path: String,
    /// Whether the Thing has been mounted.
    pub mounted: bool,
    /// The human-facing name, when the source reported one.
    pub name: Option<String>,
    /// Detection-frame width in pixels, when known.
    pub detect_width: Option<u32>,
    /// Detection-frame height in pixels, when known.
    pub detect_height: Option<u32>,
    /// Whether the source reports the detection pipeline as running.
    pub detecting: Option<bool>,
    /// The last motion state published.
    pub motion: Option<bool>,
    /// Whether the doorbell button was active at the last poll.
    pub visitor: bool,
    /// The last alarm state of each AI class.
    pub ai: BTreeMap<String, bool>,
    /// The last object count published for each label.
    pub counts: BTreeMap<String, u32>,
    /// What was last published for each event id.
    pub events: BTreeMap<String, EventMemo>,
    /// The snapshot payload last published.
    pub last_snapshot: Option<SnapshotKey>,
}

impl CameraTrack {
    fn new(id: String, slug: String, path: String) -> Self {
        Self {
            id,
            slug,
            path,
            mounted: false,
            name: None,
            detect_width: None,
            detect_height: None,
            detecting: None,
            motion: None,
            visitor: false,
            ai: BTreeMap::new(),
            counts: BTreeMap::new(),
            events: BTreeMap::new(),
            last_snapshot: None,
        }
    }
}

/// The whole reducer state: bounded, ordered and comparable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrigateState {
    source_path: String,
    source_mounted: bool,
    available: Option<bool>,
    failures: u32,
    cameras: BTreeMap<String, CameraTrack>,
    path_owners: BTreeMap<String, String>,
    config_seen: bool,
    device_known: bool,
    answered_otherwise: bool,
}

impl FrigateState {
    /// Builds the initial state for `policy`: nothing mounted, nothing known.
    #[must_use]
    pub fn new(policy: &FrigatePolicy) -> Self {
        let source_path = format!("{}/{SOURCE_SEGMENT}", policy.owned_prefix);
        let mut path_owners = BTreeMap::new();
        path_owners.insert(source_path.clone(), SOURCE_SEGMENT.to_string());
        Self {
            source_path,
            source_mounted: false,
            available: None,
            failures: 0,
            cameras: BTreeMap::new(),
            path_owners,
            config_seen: false,
            device_known: false,
            answered_otherwise: false,
        }
    }

    /// Whether the last answer was not one the type entered gives (a web page where a Frigate
    /// recorder was entered).
    #[must_use]
    pub fn answered_otherwise(&self) -> bool {
        self.answered_otherwise
    }

    /// Path of the source Thing.
    #[must_use]
    pub fn source_path(&self) -> &str {
        &self.source_path
    }

    /// Whether the source is answering, when that has ever been established.
    #[must_use]
    pub fn available(&self) -> Option<bool> {
        self.available
    }

    /// Consecutive source failures so far.
    #[must_use]
    pub fn failures(&self) -> u32 {
        self.failures
    }

    /// Every tracked camera, keyed by camera id.
    #[must_use]
    pub fn cameras(&self) -> &BTreeMap<String, CameraTrack> {
        &self.cameras
    }

    /// Path of one camera's Thing.
    #[must_use]
    pub fn path_for_camera(&self, camera_id: &str) -> Option<&str> {
        self.cameras.get(camera_id).map(|track| track.path.as_str())
    }

    /// Whether a Frigate configuration document has been folded in.
    #[must_use]
    pub fn config_seen(&self) -> bool {
        self.config_seen
    }

    /// Whether a Reolink device identity has been folded in.
    #[must_use]
    pub fn device_known(&self) -> bool {
        self.device_known
    }
}

/// Everything the outside world can hand the pure core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrigateInput {
    /// A periodic tick: plan the next requests.
    PollTick {
        /// The caller's millisecond clock.
        at_ms: i64,
    },
    /// The body of a Frigate `/api/config` response.
    FrigateConfigBody {
        /// The raw response body.
        body: Vec<u8>,
        /// The caller's millisecond clock.
        at_ms: i64,
    },
    /// The body of a Frigate `/api/stats` response.
    FrigateStatsBody {
        /// The raw response body.
        body: Vec<u8>,
        /// The caller's millisecond clock.
        at_ms: i64,
    },
    /// The body of a Frigate `/api/events` response.
    FrigateEventsBody {
        /// The raw response body.
        body: Vec<u8>,
        /// The caller's millisecond clock.
        at_ms: i64,
    },
    /// The body of one combined Reolink poll response.
    ReolinkBody {
        /// The raw response body.
        body: Vec<u8>,
        /// The caller's millisecond clock.
        at_ms: i64,
    },
    /// One MQTT message, topic and payload.
    MqttMessage {
        /// The topic it arrived on.
        topic: String,
        /// The raw payload.
        payload: Vec<u8>,
        /// The caller's millisecond clock.
        at_ms: i64,
    },
    /// A request failed.
    Failure {
        /// Which request failed, when the shell knows.
        purpose: Option<RequestPurpose>,
        /// Why it failed.
        kind: FailureKind,
        /// The caller's millisecond clock.
        at_ms: i64,
    },
    /// A mount failed, so the path must stop being believed.
    Forget {
        /// The path that failed to mount.
        path: String,
    },
}

/// A fact this adapter publishes.
#[derive(Debug, Clone, PartialEq)]
pub enum FrigateFact {
    /// `motion@1` for one camera.
    Motion(MotionEvent),
    /// `detection@1` for one camera.
    Detection(Detection),
    /// `doorbell.ring@1` for one camera.
    DoorbellRing(DoorbellRing),
    /// `camera.snapshot@1` for one camera.
    Snapshot(CameraSnapshot),
    /// `availability@1` for the source.
    Availability(Availability),
}

/// Something the shell must do. Effects are data; the shell performs them in order.
#[derive(Debug, Clone, PartialEq)]
pub enum FrigateEffect {
    /// Mount a Thing at `path` publishing `schemas`.
    MountThing {
        /// The path to mount.
        path: String,
        /// The schemas the Thing publishes.
        schemas: Vec<FrigateSchema>,
    },
    /// Publish one fact at `path`.
    EmitFact {
        /// The path to publish at.
        path: String,
        /// The fact.
        fact: FrigateFact,
    },
    /// Perform one request.
    SendRequest {
        /// The request.
        request: WireRequest,
    },
    /// Report something the operator should know about, carrying no address and no secret.
    Diagnostic {
        /// A stable machine-readable code.
        code: &'static str,
        /// A bounded, control-character-free explanation.
        message: String,
    },
}

impl fmt::Display for FrigateEffect {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MountThing { path, schemas } => {
                write!(formatter, "mount {path} ({} schemas)", schemas.len())
            }
            Self::EmitFact { path, .. } => write!(formatter, "fact at {path}"),
            Self::SendRequest { request } => write!(formatter, "request {}", request.purpose),
            Self::Diagnostic { code, .. } => write!(formatter, "diagnostic {code}"),
        }
    }
}

fn mount(
    path: &str,
    mounted: &mut bool,
    schemas: Vec<FrigateSchema>,
    effects: &mut Vec<FrigateEffect>,
) {
    if *mounted {
        return;
    }
    effects.push(FrigateEffect::MountThing {
        path: path.to_string(),
        schemas,
    });
    *mounted = true;
}

fn diagnostic(code: &'static str, message: &str, effects: &mut Vec<FrigateEffect>) {
    effects.push(FrigateEffect::Diagnostic {
        code,
        message: bounded_diagnostic(message),
    });
}

fn ensure_source(next: &mut FrigateState, effects: &mut Vec<FrigateEffect>) {
    let path = next.source_path.clone();
    mount(
        &path,
        &mut next.source_mounted,
        vec![FrigateSchema::Availability],
        effects,
    );
}

fn source_ok(next: &mut FrigateState, effects: &mut Vec<FrigateEffect>) {
    next.failures = 0;
    if next.available == Some(true) {
        return;
    }
    next.available = Some(true);
    ensure_source(next, effects);
    effects.push(FrigateEffect::EmitFact {
        path: next.source_path.clone(),
        fact: FrigateFact::Availability(Availability::up()),
    });
}

fn source_failed(next: &mut FrigateState, kind: FailureKind, effects: &mut Vec<FrigateEffect>) {
    next.failures = next.failures.saturating_add(1);
    if next.failures < AVAILABILITY_FAILURE_THRESHOLD {
        return;
    }
    if next.available == Some(false) {
        return;
    }
    next.available = Some(false);
    ensure_source(next, effects);
    effects.push(FrigateEffect::EmitFact {
        path: next.source_path.clone(),
        fact: FrigateFact::Availability(Availability::down(kind.reason())),
    });
}

fn short_id(id: &str) -> String {
    let mut out = String::with_capacity(6);
    for ch in id.chars() {
        if out.len() >= 6 {
            break;
        }
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
        }
    }
    if out.is_empty() {
        return "id".to_string();
    }
    out
}

fn assign_camera_path(
    next: &FrigateState,
    policy: &FrigatePolicy,
    id: &str,
    name: Option<&str>,
) -> Option<(String, String)> {
    let base = slugify_segment(name.unwrap_or(id));
    for attempt in 0..MAX_SLUG_COLLISION_ATTEMPTS {
        let segment = if attempt == 0 {
            base.clone()
        } else {
            format!("{base}-{}-{attempt}", short_id(id))
        };
        let candidate = format!("{}/{CAMERA_SEGMENT}/{segment}", policy.owned_prefix);
        match next.path_owners.get(&candidate) {
            None => return Some((segment, candidate)),
            Some(owner) if owner == id => return Some((segment, candidate)),
            Some(_) => continue,
        }
    }
    None
}

/// The schemas one camera Thing publishes.
fn camera_schemas() -> Vec<FrigateSchema> {
    vec![
        FrigateSchema::Motion,
        FrigateSchema::Detection,
        FrigateSchema::DoorbellRing,
        FrigateSchema::Snapshot,
    ]
}

/// Ensures a camera track exists and its Thing is mounted, returning its path.
fn upsert_camera(
    next: &mut FrigateState,
    policy: &FrigatePolicy,
    id: &str,
    name: Option<&str>,
    effects: &mut Vec<FrigateEffect>,
) -> Option<String> {
    if next.cameras.contains_key(id) {
        // A camera that already exists keeps its path. It may still need mounting again, because
        // a host that failed to mount it told the reducer to forget the path.
        let path = next.cameras.get(id)?.path.clone();
        next.path_owners.insert(path.clone(), id.to_string());
        if let Some(track) = next.cameras.get_mut(id) {
            mount(&path, &mut track.mounted, camera_schemas(), effects);
        }
        return Some(path);
    }
    if next.cameras.len() >= MAX_CAMERAS {
        diagnostic(
            "camera_limit",
            "the source names more cameras than this adapter tracks",
            effects,
        );
        return None;
    }
    let (slug, path) = assign_camera_path(next, policy, id, name)?;
    if !policy.camera_allowed(id, &slug) {
        return None;
    }
    next.path_owners.insert(path.clone(), id.to_string());
    next.cameras.insert(
        id.to_string(),
        CameraTrack::new(id.to_string(), slug, path.clone()),
    );
    let track = next.cameras.get_mut(id)?;
    if let Some(name) = name {
        track.name = Some(name.to_string());
    }
    mount(&path, &mut track.mounted, camera_schemas(), effects);
    Some(path)
}

fn emit_motion(track: &mut CameraTrack, detected: bool, effects: &mut Vec<FrigateEffect>) {
    if track.motion == Some(detected) {
        return;
    }
    track.motion = Some(detected);
    effects.push(FrigateEffect::EmitFact {
        path: track.path.clone(),
        fact: FrigateFact::Motion(MotionEvent { detected }),
    });
}

fn emit_detection(
    track: &CameraTrack,
    kind: DetectionKind,
    confidence: f64,
    bbox: Option<BoundingBox>,
    zone: Option<String>,
    observed_at: DateTime<Utc>,
    effects: &mut Vec<FrigateEffect>,
) {
    let payload = Detection {
        kind,
        confidence,
        bbox,
        zone,
        observed_at,
    };
    if payload.validate().is_err() {
        diagnostic(
            "invalid_detection",
            "a detection payload failed validation and was dropped",
            effects,
        );
        return;
    }
    effects.push(FrigateEffect::EmitFact {
        path: track.path.clone(),
        fact: FrigateFact::Detection(payload),
    });
}

fn emit_ring(track: &CameraTrack, at_ms: i64, effects: &mut Vec<FrigateEffect>) {
    let Some(pressed_at) = timestamp(at_ms) else {
        return;
    };
    let ring = DoorbellRing {
        ring_id: deterministic_uuid(&format!("{}:ring", track.id), at_ms),
        button: None,
        pressed_at,
    };
    if ring.validate().is_err() {
        return;
    }
    effects.push(FrigateEffect::EmitFact {
        path: track.path.clone(),
        fact: FrigateFact::DoorbellRing(ring),
    });
}

fn snapshot_for(track: &CameraTrack, policy: &FrigatePolicy) -> Option<CameraSnapshot> {
    let (path, query) = match policy.backend {
        Backend::Frigate => (frigate::latest_snapshot_path(&track.id)?, Vec::new()),
        Backend::Reolink => (
            reolink::CGI_PATH.to_string(),
            reolink::snapshot_query(policy.channel),
        ),
    };
    let payload = CameraSnapshot {
        camera: track.slug.clone(),
        path,
        kind: "jpeg".to_string(),
        query,
        requires_auth: policy.snapshot_requires_auth,
        detecting: track.detecting,
        observed_at: timestamp(0)?,
    };
    if payload.validate().is_err() {
        return None;
    }
    Some(payload)
}

fn emit_snapshot(
    track: &mut CameraTrack,
    policy: &FrigatePolicy,
    at_ms: i64,
    effects: &mut Vec<FrigateEffect>,
) {
    let Some(mut payload) = snapshot_for(track, policy) else {
        diagnostic(
            "invalid_snapshot",
            "a snapshot location failed validation and was dropped",
            effects,
        );
        return;
    };
    let Some(observed_at) = timestamp(at_ms) else {
        return;
    };
    payload.observed_at = observed_at;
    let key = SnapshotKey {
        path: payload.path.clone(),
        query: payload.query.clone(),
        requires_auth: payload.requires_auth,
        detecting: payload.detecting,
    };
    if track.last_snapshot.as_ref() == Some(&key) {
        return;
    }
    track.last_snapshot = Some(key);
    effects.push(FrigateEffect::EmitFact {
        path: track.path.clone(),
        fact: FrigateFact::Snapshot(payload),
    });
}

fn apply_event(
    track: &mut CameraTrack,
    event: &FrigateEvent,
    at_ms: i64,
    effects: &mut Vec<FrigateEffect>,
) {
    if event.false_positive {
        return;
    }
    let Some(kind) = frigate_kind(&event.label) else {
        diagnostic(
            "unmapped_label",
            &format!("object label {} is not modelled", event.label),
            effects,
        );
        return;
    };
    if let Some(memo) = track.events.get(&event.id) {
        if memo.label == event.label && memo.zones == event.zones {
            return;
        }
    }
    let observed_at = event
        .start_time_ms
        .and_then(timestamp)
        .or_else(|| timestamp(at_ms));
    let Some(observed_at) = observed_at else {
        return;
    };
    let bbox = match (event.box_px, track.detect_width, track.detect_height) {
        (Some(corners), Some(width), Some(height)) => normalize_box(corners, width, height),
        _ => None,
    };
    let zone = event
        .zones
        .iter()
        .find(|zone| is_valid_label(zone))
        .cloned();

    if track.events.len() >= MAX_RECENT_EVENTS {
        // Frigate event ids begin with a Unix timestamp, so the lexicographically smallest id
        // is the oldest one; evicting it keeps the table bounded and deterministic.
        if let Some(oldest) = track.events.keys().next().cloned() {
            track.events.remove(&oldest);
        }
    }
    track.events.insert(
        event.id.clone(),
        EventMemo {
            label: event.label.clone(),
            zones: event.zones.clone(),
        },
    );

    emit_detection(
        track,
        kind,
        event.confidence().unwrap_or(UNSCORED_DETECTION_CONFIDENCE),
        bbox,
        zone,
        observed_at,
        effects,
    );
}

fn apply_count(
    track: &mut CameraTrack,
    label: &str,
    count: u32,
    active: bool,
    at_ms: i64,
    effects: &mut Vec<FrigateEffect>,
) {
    let key = if active {
        format!("{label}/active")
    } else {
        label.to_string()
    };
    let previous = track.counts.insert(key, count).unwrap_or(0);
    if previous > 0 || count == 0 {
        return;
    }
    let Some(kind) = frigate_kind(label) else {
        diagnostic(
            "unmapped_label",
            &format!("object count label {label} is not modelled"),
            effects,
        );
        return;
    };
    let Some(observed_at) = timestamp(at_ms) else {
        return;
    };
    emit_detection(
        track,
        kind,
        UNSCORED_DETECTION_CONFIDENCE,
        None,
        None,
        observed_at,
        effects,
    );
}

fn apply_alarm(
    track: &mut CameraTrack,
    key: &str,
    state: AlarmState,
    at_ms: i64,
    effects: &mut Vec<FrigateEffect>,
) {
    if !state.supported {
        return;
    }
    let previous = track.ai.insert(key.to_string(), state.alarm).unwrap_or(false);
    if previous || !state.alarm {
        return;
    }
    let Some(kind) = reolink::ai_kind(key) else {
        diagnostic(
            "unmapped_label",
            &format!("AI class {key} is not modelled"),
            effects,
        );
        return;
    };
    let Some(observed_at) = timestamp(at_ms) else {
        return;
    };
    emit_detection(
        track,
        kind,
        UNSCORED_DETECTION_CONFIDENCE,
        None,
        None,
        observed_at,
        effects,
    );
}

fn apply_config(
    next: &mut FrigateState,
    policy: &FrigatePolicy,
    body: &[u8],
    at_ms: i64,
    effects: &mut Vec<FrigateEffect>,
) {
    let cameras = match frigate::parse_config(body) {
        Ok(cameras) => cameras,
        Err(err) => {
            diagnostic("config_unreadable", &err.to_string(), effects);
            next.answered_otherwise = true;
            source_failed(next, FailureKind::Payload, effects);
            return;
        }
    };
    next.answered_otherwise = false;
    next.config_seen = true;
    source_ok(next, effects);
    for camera in cameras {
        let Some(path) = upsert_camera(
            next,
            policy,
            &camera.id,
            camera.friendly_name.as_deref(),
            effects,
        ) else {
            continue;
        };
        let _ = path;
        let Some(track) = next.cameras.get_mut(&camera.id) else {
            continue;
        };
        if camera.detect_width.is_some() {
            track.detect_width = camera.detect_width;
        }
        if camera.detect_height.is_some() {
            track.detect_height = camera.detect_height;
        }
        if camera.friendly_name.is_some() {
            track.name = camera.friendly_name;
        }
        emit_snapshot(track, policy, at_ms, effects);
    }
}

fn apply_stats(
    next: &mut FrigateState,
    policy: &FrigatePolicy,
    body: &[u8],
    at_ms: i64,
    effects: &mut Vec<FrigateEffect>,
) {
    let stats = match frigate::parse_stats(body) {
        Ok(stats) => stats,
        Err(err) => {
            diagnostic("stats_unreadable", &err.to_string(), effects);
            source_failed(next, FailureKind::Payload, effects);
            return;
        }
    };
    source_ok(next, effects);
    for entry in stats {
        let Some(track) = next.cameras.get_mut(&entry.id) else {
            continue;
        };
        let detecting = entry.detecting();
        if track.detecting == detecting {
            continue;
        }
        track.detecting = detecting;
        emit_snapshot(track, policy, at_ms, effects);
    }
}

fn apply_events(
    next: &mut FrigateState,
    body: &[u8],
    at_ms: i64,
    effects: &mut Vec<FrigateEffect>,
) {
    let events = match frigate::parse_events(body) {
        Ok(events) => events,
        Err(err) => {
            diagnostic("events_unreadable", &err.to_string(), effects);
            source_failed(next, FailureKind::Payload, effects);
            return;
        }
    };
    source_ok(next, effects);
    for event in &events {
        let Some(track) = next.cameras.get_mut(&event.camera) else {
            diagnostic(
                "unknown_camera",
                &format!("an event named camera {}", event.camera),
                effects,
            );
            continue;
        };
        apply_event(track, event, at_ms, effects);
    }
}

fn apply_reolink(
    next: &mut FrigateState,
    policy: &FrigatePolicy,
    body: &[u8],
    at_ms: i64,
    effects: &mut Vec<FrigateEffect>,
) {
    let poll = match reolink::parse_poll_response(body) {
        Ok(poll) => poll,
        Err(err) => {
            diagnostic("poll_unreadable", &err.to_string(), effects);
            next.answered_otherwise = true;
            source_failed(next, FailureKind::Payload, effects);
            return;
        }
    };
    next.answered_otherwise = false;
    source_ok(next, effects);

    let camera_id = format!("channel{}", policy.channel);
    let device_name = poll.device.as_ref().and_then(|device| device.name.clone());
    let Some(_) = upsert_camera(next, policy, &camera_id, device_name.as_deref(), effects) else {
        return;
    };
    if poll.device.is_some() {
        next.device_known = true;
    }

    let Some(track) = next.cameras.get_mut(&camera_id) else {
        return;
    };
    if let Some(motion) = poll.motion {
        emit_motion(track, motion, effects);
    }
    if let Some(visitor) = poll.visitor {
        let active = visitor.is_active();
        let rising = active && !track.visitor;
        track.visitor = active;
        if rising {
            emit_ring(track, at_ms, effects);
        }
    }
    for (key, state) in &poll.ai {
        apply_alarm(track, key, *state, at_ms, effects);
    }
    emit_snapshot(track, policy, at_ms, effects);
}

fn apply_mqtt(
    next: &mut FrigateState,
    policy: &FrigatePolicy,
    topic: &str,
    payload: &[u8],
    at_ms: i64,
    effects: &mut Vec<FrigateEffect>,
) {
    let message = match frigate::decode_mqtt(&policy.topic_prefix, topic, payload) {
        Ok(message) => message,
        Err(frigate::FrigateError::InvalidTopic) => return,
        Err(err) => {
            diagnostic("mqtt_unreadable", &err.to_string(), effects);
            return;
        }
    };
    match message {
        MqttMessage::Event(event) => {
            let Some(_) = upsert_camera(next, policy, &event.camera, None, effects) else {
                return;
            };
            let Some(track) = next.cameras.get_mut(&event.camera) else {
                return;
            };
            apply_event(track, &event, at_ms, effects);
        }
        MqttMessage::Motion { camera, on } => {
            let Some(_) = upsert_camera(next, policy, &camera, None, effects) else {
                return;
            };
            let Some(track) = next.cameras.get_mut(&camera) else {
                return;
            };
            emit_motion(track, on, effects);
        }
        MqttMessage::ObjectCount {
            camera,
            label,
            count,
            active,
        } => {
            let Some(_) = upsert_camera(next, policy, &camera, None, effects) else {
                return;
            };
            let Some(track) = next.cameras.get_mut(&camera) else {
                return;
            };
            apply_count(track, &label, count, active, at_ms, effects);
        }
        MqttMessage::CameraStatus {
            camera,
            role,
            state,
        } => {
            if role != "detect" {
                return;
            }
            let Some(_) = upsert_camera(next, policy, &camera, None, effects) else {
                return;
            };
            let Some(track) = next.cameras.get_mut(&camera) else {
                return;
            };
            let detecting = match state.as_str() {
                "online" => Some(true),
                "offline" | "disabled" => Some(false),
                _ => None,
            };
            if track.detecting == detecting {
                return;
            }
            track.detecting = detecting;
            emit_snapshot(track, policy, at_ms, effects);
        }
        MqttMessage::Available { state } => {
            // `availability@1` reports whether *this adapter* could reach the source. Frigate's
            // own availability message is surfaced as a diagnostic and never overrides it, so a
            // healthy broker cannot make an unreachable source look healthy.
            diagnostic(
                "source_reported_availability",
                &format!("the source reported itself {state}"),
                effects,
            );
        }
    }
}

fn forget(next: &mut FrigateState, path: &str) {
    if path == next.source_path {
        next.source_mounted = false;
        next.path_owners.remove(path);
        return;
    }
    let mut target: Option<String> = None;
    for (id, track) in &next.cameras {
        if track.path == path {
            target = Some(id.clone());
            break;
        }
    }
    let Some(id) = target else {
        return;
    };
    next.path_owners.remove(path);
    if let Some(track) = next.cameras.get_mut(&id) {
        track.mounted = false;
    }
}

fn plan_poll(
    next: &FrigateState,
    policy: &FrigatePolicy,
    at_ms: i64,
    effects: &mut Vec<FrigateEffect>,
) {
    match policy.backend {
        Backend::Frigate => {
            if !next.config_seen {
                effects.push(FrigateEffect::SendRequest {
                    request: frigate::config_request(),
                });
            }
            effects.push(FrigateEffect::SendRequest {
                request: frigate::stats_request(),
            });
            if next.config_seen {
                let now_secs = at_ms.div_euclid(1_000);
                let after = now_secs.saturating_sub(policy.event_lookback_secs);
                effects.push(FrigateEffect::SendRequest {
                    request: frigate::events_request(after, policy.max_events_per_poll),
                });
            }
        }
        Backend::Reolink => {
            effects.push(FrigateEffect::SendRequest {
                request: reolink::poll_request(policy.channel, !next.device_known),
            });
        }
    }
}

/// Folds one input into the state and returns the effects it implies.
///
/// Total: every input produces a next state and a list of effects. A malformed document is a
/// diagnostic plus a source failure, never a panic and never a partially applied update.
#[must_use]
pub fn reduce(
    state: &FrigateState,
    policy: &FrigatePolicy,
    input: FrigateInput,
) -> (FrigateState, Vec<FrigateEffect>) {
    let mut next = state.clone();
    let mut effects: Vec<FrigateEffect> = Vec::new();

    match input {
        FrigateInput::PollTick { at_ms } => plan_poll(&next, policy, at_ms, &mut effects),
        FrigateInput::FrigateConfigBody { body, at_ms } => {
            apply_config(&mut next, policy, &body, at_ms, &mut effects)
        }
        FrigateInput::FrigateStatsBody { body, at_ms } => {
            apply_stats(&mut next, policy, &body, at_ms, &mut effects)
        }
        FrigateInput::FrigateEventsBody { body, at_ms } => {
            apply_events(&mut next, &body, at_ms, &mut effects)
        }
        FrigateInput::ReolinkBody { body, at_ms } => {
            apply_reolink(&mut next, policy, &body, at_ms, &mut effects)
        }
        FrigateInput::MqttMessage {
            topic,
            payload,
            at_ms,
        } => apply_mqtt(&mut next, policy, &topic, &payload, at_ms, &mut effects),
        FrigateInput::Failure { kind, .. } => source_failed(&mut next, kind, &mut effects),
        FrigateInput::Forget { path } => forget(&mut next, &path),
    }

    (next, effects)
}

/// A stateful wrapper around [`reduce`], for a shell that owns one long-lived state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrigateReducer {
    policy: FrigatePolicy,
    state: FrigateState,
}

impl FrigateReducer {
    /// Builds a reducer for `policy`, starting from nothing.
    #[must_use]
    pub fn new(policy: FrigatePolicy) -> Self {
        let state = FrigateState::new(&policy);
        Self { policy, state }
    }

    /// The policy this reducer decides with.
    #[must_use]
    pub fn policy(&self) -> &FrigatePolicy {
        &self.policy
    }

    /// The current state.
    #[must_use]
    pub fn state(&self) -> &FrigateState {
        &self.state
    }

    /// The recorder or camera the person entered, mounted before it answers so it is listed at
    /// once: the source, which says whether it answers. Its cameras follow when it answers.
    pub fn entered_mounts(&mut self) -> Vec<FrigateEffect> {
        let mut effects = Vec::new();
        // Each SDK run needs fresh mounts and retained facts. Keep edge history
        // (visitor, alarms, counts and event ids) until the source changes it.
        self.state.source_mounted = false;
        self.state.available = None;
        self.state.config_seen = false;
        self.state.device_known = false;
        ensure_source(&mut self.state, &mut effects);
        for track in self.state.cameras.values_mut() {
            track.mounted = false;
            track.motion = None;
            track.last_snapshot = None;
            mount(&track.path, &mut track.mounted, camera_schemas(), &mut effects);
        }
        effects
    }

    /// Folds one input in and returns the effects it implies.
    pub fn reduce(&mut self, input: FrigateInput) -> Vec<FrigateEffect> {
        let (next, effects) = reduce(&self.state, &self.policy, input);
        self.state = next;
        effects
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> FrigatePolicy {
        FrigatePolicy::new("/frigate")
    }

    fn reolink_policy() -> FrigatePolicy {
        FrigatePolicy::reolink("/reolink", 0).with_snapshot_requires_auth(true)
    }

    const CONFIG: &str = r#"{"cameras":{
        "front_door":{"friendly_name":"Front Door","detect":{"width":1000,"height":1000}}
    }}"#;

    const STATS: &str = r#"{"cameras":{"front_door":{"detection_fps":5.0}}}"#;

    fn event(id: &str, label: &str, score: f64, zones: &[&str]) -> String {
        serde_json::json!({
            "id": id,
            "camera": "front_door",
            "label": label,
            "score": score,
            "box": [100, 200, 400, 600],
            "current_zones": zones,
            "start_time": 1_700_000_000.0
        })
        .to_string()
    }

    fn facts(effects: &[FrigateEffect]) -> Vec<&FrigateFact> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                FrigateEffect::EmitFact { fact, .. } => Some(fact),
                _ => None,
            })
            .collect()
    }

    fn has_fact(effects: &[FrigateEffect], predicate: impl Fn(&FrigateFact) -> bool) -> bool {
        facts(effects).into_iter().any(predicate)
    }

    fn count_facts(effects: &[FrigateEffect], predicate: impl Fn(&FrigateFact) -> bool) -> usize {
        facts(effects)
            .into_iter()
            .filter(|fact| predicate(fact))
            .count()
    }

    #[test]
    fn a_policy_validates_and_refuses_bad_values() {
        assert_eq!(policy().validate(), Ok(()));
        assert_eq!(
            FrigatePolicy::new("frigate").validate(),
            Err(PolicyError::InvalidPrefix)
        );
        assert_eq!(
            FrigatePolicy::new("/Frigate").validate(),
            Err(PolicyError::InvalidPrefix)
        );
        assert_eq!(
            FrigatePolicy::reolink("/reolink", 99).validate(),
            Err(PolicyError::InvalidChannel {
                limit: reolink::MAX_CHANNEL
            })
        );
        assert_eq!(
            policy().with_lookback_secs(0).validate(),
            Err(PolicyError::InvalidLookback)
        );
        assert_eq!(
            policy().with_max_events_per_poll(0).validate(),
            Err(PolicyError::InvalidEventLimit {
                limit: frigate::MAX_EVENT_LIMIT
            })
        );
        assert_eq!(
            policy().with_topic_prefix("bad/prefix").validate(),
            Err(PolicyError::InvalidTopicPrefix)
        );
        assert_eq!(
            policy()
                .with_camera_allowlist(["front_door", "front_door"])
                .validate(),
            Err(PolicyError::InvalidAllowlist {
                limit: MAX_CAMERA_ALLOWLIST
            })
        );
        assert_eq!(
            policy().with_camera_allowlist(["../etc"]).validate(),
            Err(PolicyError::InvalidAllowlist {
                limit: MAX_CAMERA_ALLOWLIST
            })
        );
    }

    #[test]
    fn a_secret_handle_is_validated_against_the_vault_rule() {
        assert!(is_valid_secret_handle("secret://frigate/token"));
        assert!(is_valid_secret_handle("secret://reolink/doorbell"));
        assert!(!is_valid_secret_handle("hunter2"));
        assert!(!is_valid_secret_handle("secret://"));
        assert!(!is_valid_secret_handle("secret://bad name"));
        assert!(!is_valid_secret_handle("secret://a/../b"));
    }

    #[test]
    fn the_first_tick_plans_config_and_stats_only() {
        let mut reducer = FrigateReducer::new(policy());
        let effects = reducer.reduce(FrigateInput::PollTick { at_ms: 1_000 });
        let purposes: Vec<RequestPurpose> = effects
            .iter()
            .filter_map(|effect| match effect {
                FrigateEffect::SendRequest { request } => Some(request.purpose),
                _ => None,
            })
            .collect();
        assert_eq!(
            purposes,
            vec![RequestPurpose::FrigateConfig, RequestPurpose::FrigateStats]
        );
    }

    #[test]
    fn config_mounts_a_camera_and_publishes_a_snapshot_location() {
        let mut reducer = FrigateReducer::new(policy());
        let effects = reducer.reduce(FrigateInput::FrigateConfigBody {
            body: CONFIG.as_bytes().to_vec(),
            at_ms: 1_000,
        });
        assert!(effects.iter().any(|effect| matches!(
            effect,
            FrigateEffect::MountThing { path, .. } if path == "/frigate/cameras/front-door"
        )));
        let snapshots: Vec<&CameraSnapshot> = facts(&effects)
            .into_iter()
            .filter_map(|fact| match fact {
                FrigateFact::Snapshot(snapshot) => Some(snapshot),
                _ => None,
            })
            .collect();
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].path, "/api/front_door/latest.jpg");
        assert!(snapshots[0].query.is_empty());
        assert_eq!(snapshots[0].camera, "front-door");

        let availability: Vec<&Availability> = facts(&effects)
            .into_iter()
            .filter_map(|fact| match fact {
                FrigateFact::Availability(availability) => Some(availability),
                _ => None,
            })
            .collect();
        assert_eq!(availability.len(), 1);
        assert_eq!(availability[0].status, "up");
    }

    #[test]
    fn an_event_becomes_a_detection_with_a_normalised_box_and_a_zone() {
        let mut reducer = FrigateReducer::new(policy());
        reducer.reduce(FrigateInput::FrigateConfigBody {
            body: CONFIG.as_bytes().to_vec(),
            at_ms: 1_000,
        });
        let body = format!("[{}]", event("e1", "person", 0.8, &["driveway"]));
        let effects = reducer.reduce(FrigateInput::FrigateEventsBody {
            body: body.into_bytes(),
            at_ms: 2_000,
        });
        let detections: Vec<&Detection> = facts(&effects)
            .into_iter()
            .filter_map(|fact| match fact {
                FrigateFact::Detection(detection) => Some(detection),
                _ => None,
            })
            .collect();
        assert_eq!(detections.len(), 1);
        let detection = detections[0];
        assert_eq!(detection.kind, DetectionKind::Person);
        assert_eq!(detection.confidence, 0.8);
        assert_eq!(detection.zone.as_deref(), Some("driveway"));
        let bbox = detection.bbox.as_ref().expect("bbox");
        assert!((bbox.x - 0.1).abs() < 1e-9);
        assert!((bbox.y - 0.2).abs() < 1e-9);
        assert!((bbox.width - 0.3).abs() < 1e-9);
        assert!((bbox.height - 0.4).abs() < 1e-9);
    }

    #[test]
    fn a_repeated_event_is_not_republished_but_a_zone_change_is() {
        let mut reducer = FrigateReducer::new(policy());
        reducer.reduce(FrigateInput::FrigateConfigBody {
            body: CONFIG.as_bytes().to_vec(),
            at_ms: 1_000,
        });
        let first = reducer.reduce(FrigateInput::FrigateEventsBody {
            body: format!("[{}]", event("e1", "person", 0.8, &["driveway"])).into_bytes(),
            at_ms: 2_000,
        });
        assert_eq!(facts(&first).len(), 1);

        let repeat = reducer.reduce(FrigateInput::FrigateEventsBody {
            body: format!("[{}]", event("e1", "person", 0.9, &["driveway"])).into_bytes(),
            at_ms: 3_000,
        });
        assert!(
            !has_fact(&repeat, |fact| matches!(fact, FrigateFact::Detection(_))),
            "an unchanged event must not be republished"
        );

        let moved = reducer.reduce(FrigateInput::FrigateEventsBody {
            body: format!("[{}]", event("e1", "person", 0.9, &["yard"])).into_bytes(),
            at_ms: 4_000,
        });
        assert_eq!(
            count_facts(&moved, |fact| matches!(fact, FrigateFact::Detection(_))),
            1
        );
    }

    #[test]
    fn an_unmodelled_label_is_dropped_with_a_diagnostic() {
        let mut reducer = FrigateReducer::new(policy());
        reducer.reduce(FrigateInput::FrigateConfigBody {
            body: CONFIG.as_bytes().to_vec(),
            at_ms: 1_000,
        });
        let effects = reducer.reduce(FrigateInput::FrigateEventsBody {
            body: format!("[{}]", event("e1", "bird", 0.8, &[])).into_bytes(),
            at_ms: 2_000,
        });
        assert!(!has_fact(&effects, |fact| matches!(
            fact,
            FrigateFact::Detection(_)
        )));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            FrigateEffect::Diagnostic { code, .. } if *code == "unmapped_label"
        )));
    }

    #[test]
    fn stats_flip_the_detecting_flag_and_republish_the_snapshot() {
        let mut reducer = FrigateReducer::new(policy());
        reducer.reduce(FrigateInput::FrigateConfigBody {
            body: CONFIG.as_bytes().to_vec(),
            at_ms: 1_000,
        });
        let effects = reducer.reduce(FrigateInput::FrigateStatsBody {
            body: STATS.as_bytes().to_vec(),
            at_ms: 2_000,
        });
        let snapshots: Vec<&CameraSnapshot> = facts(&effects)
            .into_iter()
            .filter_map(|fact| match fact {
                FrigateFact::Snapshot(snapshot) => Some(snapshot),
                _ => None,
            })
            .collect();
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].detecting, Some(true));
    }

    #[test]
    fn an_mqtt_motion_topic_publishes_motion_once_per_change() {
        let mut reducer = FrigateReducer::new(policy());
        let on = reducer.reduce(FrigateInput::MqttMessage {
            topic: "frigate/front_door/motion".to_string(),
            payload: b"ON".to_vec(),
            at_ms: 1_000,
        });
        assert_eq!(
            count_facts(&on, |fact| matches!(
                fact,
                FrigateFact::Motion(MotionEvent { detected: true })
            )),
            1
        );
        let again = reducer.reduce(FrigateInput::MqttMessage {
            topic: "frigate/front_door/motion".to_string(),
            payload: b"ON".to_vec(),
            at_ms: 2_000,
        });
        assert!(facts(&again).is_empty());

        let off = reducer.reduce(FrigateInput::MqttMessage {
            topic: "frigate/front_door/motion".to_string(),
            payload: b"OFF".to_vec(),
            at_ms: 3_000,
        });
        assert_eq!(
            count_facts(&off, |fact| matches!(
                fact,
                FrigateFact::Motion(MotionEvent { detected: false })
            )),
            1
        );
    }

    #[test]
    fn an_object_count_publishes_a_detection_on_the_rising_edge_only() {
        let mut reducer = FrigateReducer::new(policy());
        let rising = reducer.reduce(FrigateInput::MqttMessage {
            topic: "frigate/front_door/person".to_string(),
            payload: b"2".to_vec(),
            at_ms: 1_000,
        });
        assert_eq!(
            count_facts(&rising, |fact| matches!(fact, FrigateFact::Detection(_))),
            1
        );
        let steady = reducer.reduce(FrigateInput::MqttMessage {
            topic: "frigate/front_door/person".to_string(),
            payload: b"3".to_vec(),
            at_ms: 2_000,
        });
        assert!(facts(&steady).is_empty());
        let cleared = reducer.reduce(FrigateInput::MqttMessage {
            topic: "frigate/front_door/person".to_string(),
            payload: b"0".to_vec(),
            at_ms: 3_000,
        });
        assert!(facts(&cleared).is_empty());
    }

    #[test]
    fn an_unknown_topic_is_ignored_without_a_diagnostic() {
        let mut reducer = FrigateReducer::new(policy());
        let effects = reducer.reduce(FrigateInput::MqttMessage {
            topic: "frigate/front_door/ptz".to_string(),
            payload: b"STOP".to_vec(),
            at_ms: 1_000,
        });
        assert!(effects.is_empty());
    }

    #[test]
    fn a_reolink_poll_publishes_motion_a_ring_and_a_detection() {
        let mut reducer = FrigateReducer::new(reolink_policy());
        let body = r#"[
            { "cmd": "GetDevInfo", "code": 0, "value": { "DevInfo": { "name": "Front door" } } },
            { "cmd": "GetEvents", "code": 0, "value": {
                "md": { "alarm_state": 1, "support": 1 },
                "visitor": { "alarm_state": 1, "support": 1 },
                "ai": { "people": { "alarm_state": 1, "support": 1 } }
            } }
        ]"#;
        let effects = reducer.reduce(FrigateInput::ReolinkBody {
            body: body.as_bytes().to_vec(),
            at_ms: 1_000,
        });
        assert_eq!(reducer.state().path_for_camera("channel0"), Some("/reolink/cameras/front-door"));
        assert!(has_fact(&effects, |fact| matches!(
            fact,
            FrigateFact::Motion(MotionEvent { detected: true })
        )));
        assert!(has_fact(&effects, |fact| matches!(
            fact,
            FrigateFact::DoorbellRing(_)
        )));
        assert!(has_fact(&effects, |fact| matches!(
            fact,
            FrigateFact::Detection(Detection {
                kind: DetectionKind::Person,
                ..
            })
        )));
        let snapshots: Vec<&CameraSnapshot> = facts(&effects)
            .into_iter()
            .filter_map(|fact| match fact {
                FrigateFact::Snapshot(snapshot) => Some(snapshot),
                _ => None,
            })
            .collect();
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].path, "/cgi-bin/api.cgi");
        assert_eq!(snapshots[0].query, vec!["cmd=Snap", "channel=0"]);
        assert!(snapshots[0].requires_auth);

        // A second identical poll publishes nothing new.
        let again = reducer.reduce(FrigateInput::ReolinkBody {
            body: body.as_bytes().to_vec(),
            at_ms: 2_000,
        });
        assert!(facts(&again).is_empty());
    }

    #[test]
    fn a_reolink_face_alarm_is_never_published() {
        let mut reducer = FrigateReducer::new(reolink_policy());
        let body = r#"[{ "cmd": "GetAiState", "code": 0, "value": {
            "face": { "alarm_state": 1, "support": 1 }
        } }]"#;
        let effects = reducer.reduce(FrigateInput::ReolinkBody {
            body: body.as_bytes().to_vec(),
            at_ms: 1_000,
        });
        assert!(!has_fact(&effects, |fact| matches!(
            fact,
            FrigateFact::Detection(_)
        )));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            FrigateEffect::Diagnostic { code, .. } if *code == "unmapped_label"
        )));
    }

    #[test]
    fn availability_flips_down_after_the_threshold_and_back_up() {
        let mut reducer = FrigateReducer::new(policy());
        for at_ms in [1_000, 2_000] {
            let effects = reducer.reduce(FrigateInput::Failure {
                purpose: Some(RequestPurpose::FrigateStats),
                kind: FailureKind::Unreachable,
                at_ms,
            });
            assert!(facts(&effects).is_empty(), "no availability before the threshold");
        }
        let third = reducer.reduce(FrigateInput::Failure {
            purpose: Some(RequestPurpose::FrigateStats),
            kind: FailureKind::Unreachable,
            at_ms: 3_000,
        });
        let availability: Vec<&Availability> = facts(&third)
            .into_iter()
            .filter_map(|fact| match fact {
                FrigateFact::Availability(availability) => Some(availability),
                _ => None,
            })
            .collect();
        assert_eq!(availability.len(), 1);
        assert_eq!(availability[0].status, "down");

        let recovered = reducer.reduce(FrigateInput::FrigateStatsBody {
            body: STATS.as_bytes().to_vec(),
            at_ms: 4_000,
        });
        assert!(has_fact(&recovered, |fact| matches!(
            fact,
            FrigateFact::Availability(availability) if availability.status == "up"
        )));
    }

    #[test]
    fn an_unreadable_document_is_a_diagnostic_and_a_source_failure() {
        let mut reducer = FrigateReducer::new(policy());
        let effects = reducer.reduce(FrigateInput::FrigateConfigBody {
            body: b"not json".to_vec(),
            at_ms: 1_000,
        });
        assert!(effects.iter().any(|effect| matches!(
            effect,
            FrigateEffect::Diagnostic { code, .. } if *code == "config_unreadable"
        )));
        assert!(!reducer.state().config_seen());
    }

    #[test]
    fn a_failed_mount_makes_the_path_available_again() {
        let mut reducer = FrigateReducer::new(policy());
        reducer.reduce(FrigateInput::FrigateConfigBody {
            body: CONFIG.as_bytes().to_vec(),
            at_ms: 1_000,
        });
        let effects = reducer.reduce(FrigateInput::Forget {
            path: "/frigate/cameras/front-door".to_string(),
        });
        assert!(effects.is_empty());
        let track = reducer
            .state()
            .cameras()
            .get("front_door")
            .expect("track survives a forgotten mount");
        assert!(!track.mounted);

        let again = reducer.reduce(FrigateInput::FrigateConfigBody {
            body: CONFIG.as_bytes().to_vec(),
            at_ms: 2_000,
        });
        assert!(again.iter().any(|effect| matches!(
            effect,
            FrigateEffect::MountThing { path, .. } if path == "/frigate/cameras/front-door"
        )));
    }

    #[test]
    fn a_camera_allowlist_hides_every_other_camera() {
        let mut reducer =
            FrigateReducer::new(policy().with_camera_allowlist(["back_yard"]));
        reducer.reduce(FrigateInput::FrigateConfigBody {
            body: CONFIG.as_bytes().to_vec(),
            at_ms: 1_000,
        });
        assert!(reducer.state().cameras().is_empty());
    }

    #[test]
    fn slugify_never_produces_a_traversal() {
        for hostile in [
            "../../etc/passwd",
            "/absolute",
            "a/b/c",
            "..",
            ".",
            "nul\u{0}byte",
            "percent%2fencoded",
            "question?mark",
            "hash#tag",
            "space separated",
            "💡",
        ] {
            let slug = slugify_segment(hostile);
            assert!(!slug.is_empty());
            assert!(slug
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-'));
            assert!(!slug.contains(".."));
        }
        assert_eq!(slugify_segment("Front Door"), "front-door");
    }

    #[test]
    fn a_box_outside_the_frame_is_dropped_rather_than_clamped() {
        assert!(normalize_box([0.0, 0.0, 100.0, 100.0], 100, 100).is_some());
        assert_eq!(normalize_box([0.0, 0.0, 100.0, 100.0], 0, 100), None);
        assert_eq!(normalize_box([0.0, 0.0, 200.0, 100.0], 100, 100), None);
        assert_eq!(normalize_box([50.0, 50.0, 50.0, 50.0], 100, 100), None);
        assert_eq!(normalize_box([0.0, 0.0, f64::NAN, 100.0], 100, 100), None);
    }

    #[test]
    fn a_deterministic_ring_id_is_stable_for_the_same_press() {
        let first = deterministic_uuid("channel0:ring", 1_000);
        let second = deterministic_uuid("channel0:ring", 1_000);
        let other = deterministic_uuid("channel0:ring", 2_000);
        assert_eq!(first, second);
        assert_ne!(first, other);
    }

    #[test]
    fn replaying_a_recorded_session_is_deterministic() {
        let inputs = vec![
            FrigateInput::PollTick { at_ms: 1_000 },
            FrigateInput::FrigateConfigBody {
                body: CONFIG.as_bytes().to_vec(),
                at_ms: 2_000,
            },
            FrigateInput::FrigateStatsBody {
                body: STATS.as_bytes().to_vec(),
                at_ms: 3_000,
            },
            FrigateInput::FrigateEventsBody {
                body: format!("[{}]", event("e1", "person", 0.8, &["driveway"])).into_bytes(),
                at_ms: 4_000,
            },
            FrigateInput::MqttMessage {
                topic: "frigate/front_door/motion".to_string(),
                payload: b"ON".to_vec(),
                at_ms: 5_000,
            },
            FrigateInput::Failure {
                purpose: Some(RequestPurpose::FrigateEvents),
                kind: FailureKind::Timeout,
                at_ms: 6_000,
            },
            FrigateInput::PollTick { at_ms: 7_000 },
        ];
        let mut first = FrigateReducer::new(policy());
        let mut second = FrigateReducer::new(policy());
        for input in inputs {
            assert_eq!(first.reduce(input.clone()), second.reduce(input));
        }
        assert_eq!(first.state(), second.state());
    }

    #[test]
    fn reducing_never_mutates_the_state_it_was_given() {
        let policy = policy();
        let state = FrigateState::new(&policy);
        let snapshot = state.clone();
        let (next, _effects) = reduce(
            &state,
            &policy,
            FrigateInput::FrigateConfigBody {
                body: CONFIG.as_bytes().to_vec(),
                at_ms: 1_000,
            },
        );
        assert_eq!(state, snapshot);
        assert_ne!(next, snapshot);
    }
}
