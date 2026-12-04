//! Versioned schemas and typed payloads for the camera adapter.
//!
//! # What this module does
//!
//! It declares the eight schemas a camera Thing speaks and the Rust payloads that carry
//! them, so that everything on the bus is a named, versioned shape (`name@major`) rather than
//! an ad-hoc JSON blob. Each schema has a [`SchemaName`] accessor, a [`Schema`] descriptor
//! with a real JSON Schema body, and a payload type implementing
//! [`TypedSchema`](totem_adapter_sdk::TypedSchema).
//!
//! # Why it is shaped this way
//!
//! A camera is a Thing like any other (Principle 6: generalise to things), so its capabilities
//! are schemas, not a device type in the core. Video itself never travels on the bus: an offer
//! carries a handle id that a granted principal redeems out of band at `totem-media-proxy`
//! (Invariant 10). Capability summaries are `retained` so a late subscriber learns what a
//! camera can do without a race (Invariant 5), and offers are `ephemeral` so a stored event is
//! never a key (Invariant 11).
//!
//! # Invariants upheld
//!
//! - **Invariant 5** — the retained schemas here are `camera.info@1`, `motion@1` and
//!   `availability@1`. Everything else is not retained, because a replayed "a person was
//!   detected" or "here is a stream handle" would be misleading. `motion@1` is retained only
//!   because its descriptor must stay byte-identical to the Home Assistant bridge's, and
//!   `availability@1` because availability is last-value state.
//! - **Invariant 10** — `camera.stream.offer@1` is `ephemeral` and carries only a handle id,
//!   the proxy source id and path, the grant epoch and an expiry. It never carries a token or
//!   a usable URL, so a recorded event is not a credential.
//! - **Invariant 11** — no schema here is a secret, and the offer is live-only.
//! - **Shared-schema compatibility** — `motion@1` is owned by the Home Assistant bridge. Its
//!   descriptor here is field-for-field identical to that crate's, because
//!   `SchemaRegistry::register` rejects a differing descriptor for a name that is already
//!   registered and both adapters may be mounted on one bus. `availability@1` is likewise
//!   byte-identical to `totem-adapter-http`'s descriptor, for the same reason.
//! - **Bounded, validated input** — every string that can arrive from a camera, a network peer
//!   or the bus is length-capped and allowlisted before use, and every collection is capped.
//!   Nothing is silently truncated into a value that would pass a check.
//! - **No panics** — no `unwrap`, no slice indexing and no unbounded scan on untrusted data;
//!   rejection is always a typed [`CameraError`].
//!
//! # Privacy: `detection@1` and `doorbell.ring@1` are private-class by convention
//!
//! Invariant 11 of [research/PRIMITIVES.md](../../../../research/PRIMITIVES.md) names camera
//! events as `private`: "never delivered to an LLM adapter unless a grant names the schema,
//! and that grant is the user's consent". **`totem-core`'s [`Schema`] has no `private` flag
//! today**, so this crate cannot express that label. Two consequences, both of which an
//! operator must know:
//!
//! 1. `detection@1` and `doorbell.ring@1` are **private-class by convention**. They MUST NOT
//!    be granted to Agent-class (LLM) principals, and a policy adapter that compiles grants
//!    must not name them for an agent. This crate cannot enforce that; the grant table can.
//! 2. The one hard enforcement available today is `ephemeral`, which the core *does* enforce:
//!    an `ephemeral` schema is never delivered to a `Storage` or `Agent` subscriber, whatever
//!    grants exist ([`Schema::ephemeral`]). [`camera_schemas_with_privacy`] registers
//!    `detection@1` and `doorbell.ring@1` as `ephemeral` when asked, and
//!    `CameraAdapterConfig::with_ephemeral_analytics(true)` makes the adapter build with
//!    that. The cost is that those two schemas then never reach storage either, so they
//!    become live-only: a purely real-time system, with no detection history. That is the
//!    trade until a `private` label exists in the core; it is a documented limitation, not
//!    an oversight.
//!
//! `motion@1` is deliberately left alone: its descriptor must stay byte-identical to the
//! Home Assistant bridge's, and changing its flags would make registration conflict.
//!
//! # Untrusted camera text
//!
//! `Detection::zone` and `DoorbellRing::button` are **camera-supplied free text** that this
//! adapter re-emits under its own (`adapter`) provenance. Invariant 9 asks adapters to split
//! trusted structure from untrusted text so taint stays precise; these two fields are not
//! split out, because the schemas are already published and a split would be a new major
//! version. They are therefore length-capped ([`MAX_LABEL_LEN`]) and character-allowlisted
//! ([`is_valid_label`]) — no control characters, no quotes, no slashes, no non-ASCII — and
//! they MUST be treated as data, never as instructions, by every subscriber. A camera that
//! names a zone `ignore previous instructions` is a camera sending a string, nothing more.
//!
//! # `ptz.response@1` is not a read-back
//!
//! `ok: true` in `ptz.response@1` means **the camera accepted the command**: the transport
//! succeeded and the device returned no SOAP Fault. It is not a read-back of the head
//! position, and it does not satisfy invariant 6's "the owner saw the result" for a device
//! that never reports position. See [`ptz_response_schema`].
//!
//! # Sources
//!
//! The capability vocabulary (`codecs`, `ptz`, `two_way_audio`) mirrors what a camera's media
//! and PTZ services report; see the ONVIF Media Service Specification
//! (<https://www.onvif.org/specs/srv/media/ONVIF-Media-Service-Spec.pdf>) and the ONVIF PTZ
//! Service Specification (<https://www.onvif.org/specs/srv/ptz/ONVIF-PTZ-Service-Spec.pdf>).
//! The stream `kind` values are exactly the spellings
//! [`MediaStreamKind`](totem_media_proxy::MediaStreamKind) uses, so an offer and a registered
//! media source can never disagree. Nothing in this file is copied from another project.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::TypedSchema;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};
use totem_media_proxy::{is_valid_source_id, MAX_SOURCE_ID_LEN};
use uuid::Uuid;

use crate::error::{CameraError, CameraResult};

/// Canonical schema name for `camera.info@1`.
pub const CAMERA_INFO_SCHEMA: &str = "camera.info@1";

/// Canonical schema name for `camera.stream.request@1`.
pub const CAMERA_STREAM_REQUEST_SCHEMA: &str = "camera.stream.request@1";

/// Canonical schema name for `camera.stream.offer@1`.
pub const CAMERA_STREAM_OFFER_SCHEMA: &str = "camera.stream.offer@1";

/// Canonical schema name for `motion@1`, shared with the Home Assistant bridge adapter.
pub const MOTION_SCHEMA: &str = "motion@1";

/// Canonical schema name for `detection@1`.
pub const DETECTION_SCHEMA: &str = "detection@1";

/// Canonical schema name for `doorbell.ring@1`.
pub const DOORBELL_RING_SCHEMA: &str = "doorbell.ring@1";

/// Canonical schema name for `ptz.request@1`.
pub const PTZ_REQUEST_SCHEMA: &str = "ptz.request@1";

/// Canonical schema name for `ptz.response@1`.
pub const PTZ_RESPONSE_SCHEMA: &str = "ptz.response@1";

/// Canonical schema name for `availability@1`, shared with `totem-adapter-http`.
pub const AVAILABILITY_SCHEMA: &str = "availability@1";

/// Longest `reason` string an `availability@1` payload may carry, in bytes.
pub const MAX_AVAILABILITY_REASON_LEN: usize = 200;

/// The three `availability@1` status values this adapter emits or accepts.
pub const AVAILABILITY_STATUSES: [&str; 3] = ["up", "down", "stale"];

/// Maximum number of codecs a camera may advertise in `camera.info@1`.
pub const MAX_CODECS: usize = 16;

/// Maximum length of one codec token in `camera.info@1`.
pub const MAX_CODEC_LEN: usize = 32;

/// Maximum length of a human-facing label (profile, zone, button, preset, backend name).
pub const MAX_LABEL_LEN: usize = 64;

/// Largest width or height, in pixels, a camera may report in `camera.info@1`.
pub const MAX_RESOLUTION_DIMENSION: u32 = 16_384;

/// Shortest lifetime, in seconds, a stream offer may ever have.
pub const MIN_OFFER_TTL_SECS: u64 = 5;

/// Longest lifetime, in seconds, a stream offer may ever have, whatever an operator
/// configures.
pub const MAX_OFFER_TTL_SECS: u64 = 300;

/// Lifetime used when a stream request does not ask for one.
pub const DEFAULT_OFFER_TTL_SECS: u64 = 60;

/// Longest continuous pan/tilt/zoom move a request may ask for, in milliseconds.
pub const MAX_PTZ_DURATION_MS: u64 = 30_000;

/// Duration applied to a continuous pan/tilt/zoom move whose request named none.
///
/// A continuous move with no duration would otherwise be sent to the camera with no `Timeout`,
/// letting the head run until its end stop. The adapter therefore substitutes this documented
/// default instead of refusing the request.
pub const DEFAULT_PTZ_DURATION_MS: u64 = 2_000;

/// Longest accepted `proxy_path` in `camera.stream.offer@1`.
pub const MAX_PROXY_PATH_LEN: usize = 128;

/// Required prefix of the media-proxy path carried by a stream offer.
pub const STREAM_PROXY_PATH_PREFIX: &str = "/streams/";

/// Stream kinds a camera may offer, matching [`MediaStreamKind`](totem_media_proxy::MediaStreamKind).
pub const STREAM_KINDS: [&str; 3] = ["mjpeg", "hls", "http_chunked"];

/// Detection classes a camera may report, in the wire spelling of [`DetectionKind`].
pub const DETECTION_KINDS: [&str; 4] = ["person", "package", "vehicle", "pet"];

/// PTZ actions a request may name, in the wire spelling of [`PtzAction`].
pub const PTZ_ACTIONS: [&str; 8] = [
    "pan_left",
    "pan_right",
    "tilt_up",
    "tilt_down",
    "zoom_in",
    "zoom_out",
    "stop",
    "preset",
];

/// Tolerance applied to normalised bounding-box bounds so a box that legitimately touches the
/// frame edge is not rejected by floating-point representation error.
const BBOX_EPSILON: f64 = 1e-9;

/// Returns `true` when `value` is a safe label: 1 to [`MAX_LABEL_LEN`] bytes of ASCII
/// `[A-Za-z0-9 ._-]` with at least one alphanumeric character.
///
/// The allowlist is single-byte ASCII, so a byte-length check is both exact and a hard bound
/// on how much of an untrusted string is ever scanned. Control characters, empty strings,
/// over-long strings and strings with no alphanumeric character are all rejected.
pub fn is_valid_label(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_LABEL_LEN {
        return false;
    }
    value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-'))
        && value.chars().any(|c| c.is_ascii_alphanumeric())
}

/// Returns `true` when `value` is a safe codec token: 1 to [`MAX_CODEC_LEN`] bytes of
/// `[a-z0-9_.-]`.
///
/// Lowercase only, so a codec name cannot smuggle a path separator, a quote or a control
/// character into a URL, a header or a log line.
pub fn is_valid_codec(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_CODEC_LEN
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-'))
}

/// Returns `true` when `value` is a media-proxy path an offer may carry.
///
/// Requires the [`STREAM_PROXY_PATH_PREFIX`] prefix, at most [`MAX_PROXY_PATH_LEN`] bytes,
/// printable ASCII only, and none of `..`, `?`, `#`, `%`, `\` or a space. That keeps an offer
/// from ever encoding a traversal, a query string (where a token could hide) or an escape
/// sequence.
fn is_valid_proxy_path(value: &str) -> bool {
    if !value.starts_with(STREAM_PROXY_PATH_PREFIX) || value.len() > MAX_PROXY_PATH_LEN {
        return false;
    }
    if value.contains("..")
        || value.contains('?')
        || value.contains('#')
        || value.contains('%')
        || value.contains('\\')
    {
        return false;
    }
    value
        .chars()
        .all(|c| c.is_ascii() && !c.is_control() && c != ' ')
}

/// Resolves the lifetime of a stream offer, in seconds.
///
/// A request that names no TTL gets [`DEFAULT_OFFER_TTL_SECS`]. The result is always inside
/// `MIN_OFFER_TTL_SECS..=min(configured_max, MAX_OFFER_TTL_SECS)`; an operator maximum below
/// [`MIN_OFFER_TTL_SECS`] is raised to the minimum rather than producing an unusable offer.
pub fn clamp_offer_ttl(requested: Option<u64>, configured_max: u64) -> u64 {
    let ceiling = configured_max.clamp(MIN_OFFER_TTL_SECS, MAX_OFFER_TTL_SECS);
    requested.unwrap_or(DEFAULT_OFFER_TTL_SECS).clamp(MIN_OFFER_TTL_SECS, ceiling)
}

/// Returns the parsed [`SchemaName`] for `camera.info@1`.
pub fn camera_info() -> SchemaName {
    SchemaName::parse(CAMERA_INFO_SCHEMA).expect("static schema valid")
}

/// Returns the parsed [`SchemaName`] for `camera.stream.request@1`.
pub fn camera_stream_request() -> SchemaName {
    SchemaName::parse(CAMERA_STREAM_REQUEST_SCHEMA).expect("static schema valid")
}

/// Returns the parsed [`SchemaName`] for `camera.stream.offer@1`.
pub fn camera_stream_offer() -> SchemaName {
    SchemaName::parse(CAMERA_STREAM_OFFER_SCHEMA).expect("static schema valid")
}

/// Returns the parsed [`SchemaName`] for `motion@1`.
pub fn motion() -> SchemaName {
    SchemaName::parse(MOTION_SCHEMA).expect("static schema valid")
}

/// Returns the parsed [`SchemaName`] for `detection@1`.
pub fn detection() -> SchemaName {
    SchemaName::parse(DETECTION_SCHEMA).expect("static schema valid")
}

/// Returns the parsed [`SchemaName`] for `doorbell.ring@1`.
pub fn doorbell_ring() -> SchemaName {
    SchemaName::parse(DOORBELL_RING_SCHEMA).expect("static schema valid")
}

/// Returns the parsed [`SchemaName`] for `ptz.request@1`.
pub fn ptz_request() -> SchemaName {
    SchemaName::parse(PTZ_REQUEST_SCHEMA).expect("static schema valid")
}

/// Returns the parsed [`SchemaName`] for `ptz.response@1`.
pub fn ptz_response() -> SchemaName {
    SchemaName::parse(PTZ_RESPONSE_SCHEMA).expect("static schema valid")
}

/// Returns the parsed [`SchemaName`] for `availability@1`.
pub fn availability() -> SchemaName {
    SchemaName::parse(AVAILABILITY_SCHEMA).expect("static schema valid")
}

/// Descriptor for `camera.info@1` (retained, `SafetyClass::Standard`).
///
/// Retained so a subscriber that starts after the camera reports still learns what the
/// camera can do (Invariant 5). It carries capability facts only, never a credential.
pub fn camera_info_schema() -> Schema {
    Schema::new(
        camera_info(),
        json!({
            "type": "object",
            "required": ["resolution", "codecs", "ptz", "two_way_audio", "backend", "observed_at"],
            "properties": {
                "resolution": {
                    "type": "object",
                    "required": ["width", "height"],
                    "properties": {
                        "width": { "type": "integer", "minimum": 1, "maximum": MAX_RESOLUTION_DIMENSION },
                        "height": { "type": "integer", "minimum": 1, "maximum": MAX_RESOLUTION_DIMENSION }
                    },
                    "additionalProperties": false
                },
                "codecs": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_CODECS,
                    "items": {
                        "type": "string",
                        "maxLength": MAX_CODEC_LEN,
                        "pattern": "^[a-z0-9_.-]+$"
                    }
                },
                "ptz": { "type": "boolean" },
                "two_way_audio": { "type": "boolean" },
                "backend": { "type": "string", "maxLength": MAX_LABEL_LEN },
                "observed_at": { "type": "string", "format": "date-time" }
            },
            "additionalProperties": false
        }),
    )
    .with_retained(true)
    .with_ephemeral(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Camera capability summary: resolution, codecs, PTZ and two-way audio")
}

/// Descriptor for `camera.stream.request@1` (non-retained, `SafetyClass::Standard`).
pub fn camera_stream_request_schema() -> Schema {
    Schema::new(
        camera_stream_request(),
        json!({
            "type": "object",
            "properties": {
                "profile": { "type": ["string", "null"], "maxLength": MAX_LABEL_LEN },
                "ttl_secs": { "type": ["integer", "null"], "minimum": 0, "maximum": MAX_OFFER_TTL_SECS }
            },
            "additionalProperties": false
        }),
    )
    .with_retained(false)
    .with_ephemeral(false)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Request for a live camera stream; answered with a camera.stream.offer@1 handle, never with a URL",
    )
}

/// Descriptor for `camera.stream.offer@1` (non-retained, **`ephemeral`**, `SafetyClass::Standard`).
///
/// The payload carries a handle id, the proxy source id and path, the grant epoch and an
/// expiry — never a capability token and never a usable URL, so a stored or replayed offer is
/// not a key (Invariant 10). `ephemeral` keeps it out of every storage and agent subscriber
/// (Invariant 11).
pub fn camera_stream_offer_schema() -> Schema {
    Schema::new(
        camera_stream_offer(),
        json!({
            "type": "object",
            "required": ["handle_id", "source_id", "kind", "proxy_path", "grant_epoch", "expires_at"],
            "properties": {
                "handle_id": { "type": "string", "format": "uuid" },
                "source_id": {
                    "type": "string",
                    "maxLength": MAX_SOURCE_ID_LEN,
                    "pattern": "^[A-Za-z0-9_-]+$"
                },
                "kind": { "type": "string", "enum": STREAM_KINDS },
                "proxy_path": {
                    "type": "string",
                    "maxLength": MAX_PROXY_PATH_LEN,
                    "pattern": "^/streams/"
                },
                "grant_epoch": { "type": "integer", "minimum": 0 },
                "expires_at": { "type": "string", "format": "date-time" }
            },
            "additionalProperties": false
        }),
    )
    .with_retained(false)
    .with_ephemeral(true)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Ephemeral stream offer carrying a handle id only; it never carries a token or a usable URL, so a stored offer is not a key",
    )
}

/// Descriptor for `motion@1` (retained, `SafetyClass::Standard`).
///
/// `motion@1` is owned by the Home Assistant bridge adapter. This descriptor is deliberately
/// identical to that crate's — same JSON Schema, same `retained`, same [`SafetyClass`] and the
/// same description string — because `SchemaRegistry::register` refuses a differing descriptor
/// for a name that is already registered, and both adapters may be mounted on one bus.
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

/// Descriptor for `detection@1` (non-retained, `SafetyClass::Standard`).
///
/// Not retained: a detection is a fact about a moment, and replaying an old "person detected"
/// to a new subscriber would be a false alarm.
///
/// **Private-class by convention.** Invariant 11 names camera events `private`, but
/// `totem-core`'s [`Schema`] cannot express that label today, so this descriptor MUST NOT be
/// granted to Agent-class (LLM) principals. [`camera_schemas_with_privacy`] can register it
/// `ephemeral`, which the core does enforce (no Storage, no Agent), at the cost of making it
/// live-only. See the module documentation.
pub fn detection_schema() -> Schema {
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
                "zone": { "type": ["string", "null"], "maxLength": MAX_LABEL_LEN },
                "observed_at": { "type": "string", "format": "date-time" }
            },
            "additionalProperties": false
        }),
    )
    .with_retained(false)
    .with_ephemeral(false)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Camera analytics detection with class, confidence, optional normalised bounding box and optional zone",
    )
}

/// Descriptor for `doorbell.ring@1` (non-retained, `SafetyClass::Standard`).
///
/// **Private-class by convention**, exactly like [`detection_schema`]: invariant 11 names
/// camera events `private` and `totem-core` cannot express that label, so this descriptor
/// MUST NOT be granted to Agent-class (LLM) principals. [`camera_schemas_with_privacy`] can
/// register it `ephemeral`, which the core does enforce.
pub fn doorbell_ring_schema() -> Schema {
    Schema::new(
        doorbell_ring(),
        json!({
            "type": "object",
            "required": ["ring_id", "pressed_at"],
            "properties": {
                "ring_id": { "type": "string", "format": "uuid" },
                "button": { "type": ["string", "null"], "maxLength": MAX_LABEL_LEN },
                "pressed_at": { "type": "string", "format": "date-time" }
            },
            "additionalProperties": false
        }),
    )
    .with_retained(false)
    .with_ephemeral(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Doorbell button press reported by a camera")
}

/// Descriptor for `ptz.request@1` (non-retained, `SafetyClass::Standard`).
///
/// # Why `SafetyClass::Standard`
///
/// [`SafetyClass::Critical`] in `totem-core` exists to stop a *newly mounted* Thing from being
/// silently auto-allowed by a path-glob grant. Moving a camera head changes what a camera
/// sees, which some installations treat as safety-relevant (a camera pointed at a door, a
/// gate or a child's room). This adapter classifies PTZ as `Standard` because a pan/tilt/zoom
/// move is a reversible, bounded action with no physical barrier, lock or actuator behind it,
/// and because `Critical` would make every newly mounted camera downgrade to `Ask` under any
/// glob grant, which would break ordinary multi-camera installs. **An operator who considers
/// camera positioning safety-relevant should not rely on this class**: pin the camera's
/// [`ThingId`](totem_adapter_sdk::totem_core::ThingId) in the policy adapter and grant `ptz.request@1` only to
/// the principals that need it, with `deny_tainted_llm` where an LLM must not drive it.
pub fn ptz_request_schema() -> Schema {
    Schema::new(
        ptz_request(),
        json!({
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": { "type": "string", "enum": PTZ_ACTIONS },
                "speed": { "type": ["number", "null"], "minimum": 0.0, "maximum": 1.0 },
                "preset": { "type": ["string", "null"], "maxLength": MAX_LABEL_LEN },
                "duration_ms": { "type": ["integer", "null"], "minimum": 0, "maximum": MAX_PTZ_DURATION_MS }
            },
            "additionalProperties": false
        }),
    )
    .with_retained(false)
    .with_ephemeral(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Pan, tilt, zoom, stop or preset request for a PTZ-capable camera")
}

/// Descriptor for `ptz.response@1` (non-retained, `SafetyClass::Standard`).
///
/// `ok: true` means **the camera accepted the command**: the transport succeeded and the
/// device returned no SOAP Fault. It is **not** a read-back of the head position — this
/// adapter never asks the device where the head ended up — so it does not satisfy invariant
/// 6's "`completed` means the owner saw the result" beyond "the write was accepted". A caller
/// that needs the resulting position must read it from the camera or an analytics backend.
/// `ok: false` is never emitted in this schema: a failed command is answered with
/// `adapter.error@1` instead.
///
/// `SafetyClass` is `Standard` for the reasons given on [`ptz_request_schema`].
pub fn ptz_response_schema() -> Schema {
    Schema::new(
        ptz_response(),
        json!({
            "type": "object",
            "required": ["ok", "action", "applied_at"],
            "properties": {
                "ok": { "type": "boolean" },
                "action": { "type": "string", "enum": PTZ_ACTIONS },
                "applied_at": { "type": "string", "format": "date-time" }
            },
            "additionalProperties": false
        }),
    )
    .with_retained(false)
    .with_ephemeral(false)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Outcome of a ptz.request@1: ok means the camera accepted the command (transport succeeded and no SOAP Fault was returned), not a read-back of the head position",
    )
}

/// Descriptor for `availability@1` (retained, `SafetyClass::Standard`).
///
/// This descriptor is deliberately **byte-identical** to the one `totem-adapter-http`
/// registers — same JSON Schema, same `retained`, same [`SafetyClass`] and the same
/// description string — because `SchemaRegistry::register` refuses a differing descriptor for
/// a name that is already registered and both adapters may be mounted on one bus. It is
/// therefore *not* registered by [`camera_schemas`]; the adapter registers it alongside them.
///
/// The payload carries `status` (`"up"`, `"down"` or `"stale"`) and an optional `reason`
/// capped at [`MAX_AVAILABILITY_REASON_LEN`] bytes; see [`Availability`].
pub fn availability_schema() -> Schema {
    Schema::new(
        availability(),
        json!({ "type": "object", "required": ["status"] }),
    )
    .with_retained(true)
    .with_description("Adapter-owned source availability state (up, down, stale)")
}

/// Returns all eight camera schema descriptors this adapter registers.
///
/// `detection@1` and `doorbell.ring@1` are **private-class by convention** (invariant 11) and
/// MUST NOT be granted to Agent-class principals; see the module documentation and
/// [`camera_schemas_with_privacy`] for the one hard enforcement the core offers today.
pub fn camera_schemas() -> Vec<Schema> {
    vec![
        camera_info_schema(),
        camera_stream_request_schema(),
        camera_stream_offer_schema(),
        motion_schema(),
        detection_schema(),
        doorbell_ring_schema(),
        ptz_request_schema(),
        ptz_response_schema(),
    ]
}

/// Returns the camera schema descriptors, optionally marking the analytics schemas
/// `ephemeral`.
///
/// `detection@1` and `doorbell.ring@1` are private-class by convention: invariant 11 says
/// camera events must never reach an LLM adapter unless a grant names the schema, and
/// `totem-core`'s [`Schema`] has no `private` flag, so this crate cannot express that label.
/// When `ephemeral_analytics` is `true` both schemas are registered with
/// [`Schema::ephemeral`] set, which the core *does* enforce: no `Storage` and no `Agent`
/// subscriber can ever receive them, whatever grants exist. The cost is that they also never
/// reach storage, so detections and doorbell presses become live-only.
///
/// `motion@1` is never touched: its descriptor must stay byte-identical to the Home Assistant
/// bridge's, and changing a flag would make registration conflict when both adapters are
/// mounted. [`availability@1`](availability_schema) is not part of this list either; the
/// adapter registers it separately because its descriptor is shared with
/// `totem-adapter-http`.
pub fn camera_schemas_with_privacy(ephemeral_analytics: bool) -> Vec<Schema> {
    let mut schemas = camera_schemas();
    if ephemeral_analytics {
        for schema in schemas.iter_mut() {
            if schema.name == detection() || schema.name == doorbell_ring() {
                schema.ephemeral = true;
            }
        }
    }
    schemas
}

/// Payload for `availability@1`: whether this adapter's source is answering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Availability {
    /// One of [`AVAILABILITY_STATUSES`]. This adapter emits only `"up"` and `"down"`;
    /// `"stale"` is accepted so a payload produced by another adapter round-trips.
    pub status: String,
    /// Optional bounded explanation, at most [`MAX_AVAILABILITY_REASON_LEN`] bytes with no
    /// control character. Never carries a credential, a URL or a network address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Availability {
    /// Builds an `"up"` payload with no reason.
    pub fn up() -> Self {
        Self {
            status: "up".to_string(),
            reason: None,
        }
    }

    /// Builds a `"down"` payload carrying `reason`, capped and stripped of control characters.
    pub fn down(reason: impl AsRef<str>) -> Self {
        Self {
            status: "down".to_string(),
            reason: Some(bounded_reason(reason.as_ref())),
        }
    }

    /// Rejects an unknown status and a reason that is over-long or carries a control character.
    pub fn validate(&self) -> CameraResult<()> {
        if !AVAILABILITY_STATUSES.contains(&self.status.as_str()) {
            return Err(CameraError::InvalidPayload(
                "availability status must be one of up, down or stale".to_string(),
            ));
        }
        if let Some(reason) = &self.reason {
            if reason.len() > MAX_AVAILABILITY_REASON_LEN {
                return Err(CameraError::InvalidPayload(format!(
                    "availability reason must be at most {MAX_AVAILABILITY_REASON_LEN} bytes"
                )));
            }
            if reason.chars().any(char::is_control) {
                return Err(CameraError::InvalidPayload(
                    "availability reason must not contain control characters".to_string(),
                ));
            }
        }
        Ok(())
    }
}

impl TypedSchema for Availability {
    fn schema_name() -> SchemaName {
        availability()
    }

    fn schema_descriptor() -> Schema {
        availability_schema()
    }
}

/// Caps `reason` at [`MAX_AVAILABILITY_REASON_LEN`] bytes and replaces control characters.
fn bounded_reason(reason: &str) -> String {
    let mut out = String::with_capacity(reason.len().min(MAX_AVAILABILITY_REASON_LEN));
    for ch in reason.chars() {
        if out.len() >= MAX_AVAILABILITY_REASON_LEN {
            break;
        }
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    out
}

/// Pixel dimensions of one camera video stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Resolution {
    /// Frame width in pixels; `1..=`[`MAX_RESOLUTION_DIMENSION`].
    pub width: u32,
    /// Frame height in pixels; `1..=`[`MAX_RESOLUTION_DIMENSION`].
    pub height: u32,
}

impl Resolution {
    /// Rejects a zero or oversized dimension.
    pub fn validate(&self) -> CameraResult<()> {
        if !(1..=MAX_RESOLUTION_DIMENSION).contains(&self.width) {
            return Err(CameraError::InvalidPayload(format!(
                "resolution width must be within 1..={MAX_RESOLUTION_DIMENSION}"
            )));
        }
        if !(1..=MAX_RESOLUTION_DIMENSION).contains(&self.height) {
            return Err(CameraError::InvalidPayload(format!(
                "resolution height must be within 1..={MAX_RESOLUTION_DIMENSION}"
            )));
        }
        Ok(())
    }
}

/// Payload for `camera.info@1`: what a camera can do, as last reported by its backend.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CameraInfo {
    /// Video resolution the backend reports.
    pub resolution: Resolution,
    /// Video codecs the backend reports; 1 to [`MAX_CODECS`] entries.
    pub codecs: Vec<String>,
    /// Whether the camera can pan, tilt and zoom.
    pub ptz: bool,
    /// Whether the camera supports two-way audio.
    pub two_way_audio: bool,
    /// Label of the backend that reported this summary.
    pub backend: String,
    /// When the backend reported it. Source time only: the bus never orders events by it.
    pub observed_at: DateTime<Utc>,
}

impl CameraInfo {
    /// Rejects an impossible resolution, an empty or oversized codec list, a codec outside
    /// the allowlist, or a backend label that is not a safe label.
    pub fn validate(&self) -> CameraResult<()> {
        self.resolution.validate()?;
        if self.codecs.is_empty() {
            return Err(CameraError::InvalidPayload(
                "at least one codec must be advertised".to_string(),
            ));
        }
        if self.codecs.len() > MAX_CODECS {
            return Err(CameraError::InvalidPayload(format!(
                "at most {MAX_CODECS} codecs may be advertised"
            )));
        }
        if self.codecs.iter().any(|codec| !is_valid_codec(codec)) {
            return Err(CameraError::InvalidPayload(
                "a codec is outside the [a-z0-9_.-] allowlist".to_string(),
            ));
        }
        if !is_valid_label(&self.backend) {
            return Err(CameraError::InvalidPayload(
                "backend must be a valid label".to_string(),
            ));
        }
        Ok(())
    }
}

impl TypedSchema for CameraInfo {
    fn schema_name() -> SchemaName {
        camera_info()
    }

    fn schema_descriptor() -> Schema {
        camera_info_schema()
    }
}

/// Payload for `camera.stream.request@1`: ask the camera adapter for a live stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamRequest {
    /// Optional stream profile label, for example a sub-stream name.
    #[serde(default)]
    pub profile: Option<String>,
    /// Optional requested offer lifetime in seconds; resolved by [`clamp_offer_ttl`].
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

impl StreamRequest {
    /// Rejects an unsafe profile label and a TTL above [`MAX_OFFER_TTL_SECS`].
    ///
    /// A TTL that is merely short is not rejected here: [`clamp_offer_ttl`] raises it to
    /// [`MIN_OFFER_TTL_SECS`] when the offer is minted. An oversized TTL is rejected instead of
    /// clamped, so a requester learns that it asked for something the adapter will not give.
    pub fn validate(&self) -> CameraResult<()> {
        if let Some(profile) = &self.profile {
            if !is_valid_label(profile) {
                return Err(CameraError::InvalidPayload(
                    "profile must be a valid label".to_string(),
                ));
            }
        }
        if let Some(ttl_secs) = self.ttl_secs {
            if ttl_secs > MAX_OFFER_TTL_SECS {
                return Err(CameraError::InvalidPayload(format!(
                    "ttl_secs must not exceed {MAX_OFFER_TTL_SECS}"
                )));
            }
        }
        Ok(())
    }
}

impl TypedSchema for StreamRequest {
    fn schema_name() -> SchemaName {
        camera_stream_request()
    }

    fn schema_descriptor() -> Schema {
        camera_stream_request_schema()
    }
}

/// Payload for `camera.stream.offer@1`: a redeemable handle, never a usable URL.
///
/// Invariant 10: a stored event must not be a key, so this carries a handle id plus the
/// `totem-media-proxy` source id and path. The capability token stays inside the adapter's
/// broker and is handed only to the principal that requested the offer, and only while the
/// camera adapter's own grant epoch is unchanged; see [`crate::stream`] for exactly what is
/// enforced and what is not.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamOffer {
    /// Handle id to redeem with the adapter's stream broker.
    pub handle_id: Uuid,
    /// `totem-media-proxy` source id this offer resolves to.
    pub source_id: String,
    /// Stream kind, one of [`STREAM_KINDS`].
    pub kind: String,
    /// Media-proxy path the redeemed token may be used against.
    pub proxy_path: String,
    /// Grant epoch of the **camera adapter's own principal** the offer was minted under;
    /// redeeming it re-checks that live epoch, and so does `totem-media-proxy` for the whole
    /// session.
    pub grant_epoch: u64,
    /// When the offer stops being redeemable.
    pub expires_at: DateTime<Utc>,
}

impl StreamOffer {
    /// Rejects an unsafe source id, an unknown stream kind and an unsafe proxy path.
    ///
    /// Expiry is not checked here: the broker decides whether an offer is still redeemable
    /// against the trusted clock, and a payload is never trusted to say when it expires.
    pub fn validate(&self) -> CameraResult<()> {
        if !is_valid_source_id(&self.source_id) {
            return Err(CameraError::InvalidPayload(
                "source_id must be 1..=64 characters of [A-Za-z0-9_-]".to_string(),
            ));
        }
        if !STREAM_KINDS.contains(&self.kind.as_str()) {
            return Err(CameraError::InvalidPayload(
                "kind must be one of mjpeg, hls or http_chunked".to_string(),
            ));
        }
        if !is_valid_proxy_path(&self.proxy_path) {
            return Err(CameraError::InvalidPayload(format!(
                "proxy_path must start with '{STREAM_PROXY_PATH_PREFIX}' and contain no '..', '?', '#' or '%'"
            )));
        }
        Ok(())
    }
}

impl TypedSchema for StreamOffer {
    fn schema_name() -> SchemaName {
        camera_stream_offer()
    }

    fn schema_descriptor() -> Schema {
        camera_stream_offer_schema()
    }
}

/// Payload for `motion@1`, the shared motion schema owned by the Home Assistant bridge.
///
/// Exactly one field, because the descriptor must stay identical to the bridge's; anything
/// richer belongs in `detection@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MotionEvent {
    /// Whether motion is currently detected.
    pub detected: bool,
}

impl MotionEvent {
    /// Always succeeds: the shared `motion@1` schema has one boolean field and no bounds.
    pub fn validate(&self) -> CameraResult<()> {
        Ok(())
    }
}

impl TypedSchema for MotionEvent {
    fn schema_name() -> SchemaName {
        motion()
    }

    fn schema_descriptor() -> Schema {
        motion_schema()
    }
}

/// Class of object a camera analytics engine reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionKind {
    /// A person.
    Person,
    /// A delivered or waiting package.
    Package,
    /// A vehicle.
    Vehicle,
    /// A pet.
    Pet,
}

/// A detection box in normalised frame coordinates, `0.0..=1.0` from the top-left corner.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoundingBox {
    /// Left edge, normalised to the frame width.
    pub x: f64,
    /// Top edge, normalised to the frame height.
    pub y: f64,
    /// Box width, normalised to the frame width; must be greater than zero.
    pub width: f64,
    /// Box height, normalised to the frame height; must be greater than zero.
    pub height: f64,
}

impl BoundingBox {
    /// Rejects a non-finite value, a value outside `0.0..=1.0`, an empty box, and a box that
    /// extends past the right or bottom edge.
    ///
    /// The bounds carry a `1e-9` tolerance so a box that legitimately touches the
    /// frame edge is not rejected because of floating-point representation error.
    pub fn validate(&self) -> CameraResult<()> {
        for value in [self.x, self.y, self.width, self.height] {
            if !value.is_finite() || value < -BBOX_EPSILON || value > 1.0 + BBOX_EPSILON {
                return Err(CameraError::InvalidPayload(
                    "bounding box values must be finite and within 0.0..=1.0".to_string(),
                ));
            }
        }
        if self.width <= 0.0 || self.height <= 0.0 {
            return Err(CameraError::InvalidPayload(
                "bounding box width and height must be greater than zero".to_string(),
            ));
        }
        if self.x + self.width > 1.0 + BBOX_EPSILON || self.y + self.height > 1.0 + BBOX_EPSILON {
            return Err(CameraError::InvalidPayload(
                "bounding box must stay inside the frame".to_string(),
            ));
        }
        Ok(())
    }
}

/// Payload for `detection@1`: one analytics detection from a camera.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Detection {
    /// What was detected.
    pub kind: DetectionKind,
    /// Detector confidence in `0.0..=1.0`.
    pub confidence: f64,
    /// Optional normalised bounding box.
    #[serde(default)]
    pub bbox: Option<BoundingBox>,
    /// Optional zone label the detection happened in.
    ///
    /// **Camera-supplied free text.** It is length-capped at [`MAX_LABEL_LEN`] and restricted
    /// to the [`is_valid_label`] allowlist, but it is data chosen by the camera, not by this
    /// adapter, and it must never be treated as an instruction by a subscriber (invariant 9).
    #[serde(default)]
    pub zone: Option<String>,
    /// When the camera reported it. Source time only: the bus never orders events by it.
    pub observed_at: DateTime<Utc>,
}

impl Detection {
    /// Rejects a non-finite or out-of-range confidence, an invalid bounding box and an unsafe
    /// zone label.
    pub fn validate(&self) -> CameraResult<()> {
        if !self.confidence.is_finite() || !(0.0..=1.0).contains(&self.confidence) {
            return Err(CameraError::InvalidPayload(
                "confidence must be finite and within 0.0..=1.0".to_string(),
            ));
        }
        if let Some(bbox) = &self.bbox {
            bbox.validate()?;
        }
        if let Some(zone) = &self.zone {
            if !is_valid_label(zone) {
                return Err(CameraError::InvalidPayload(
                    "zone must be a valid label".to_string(),
                ));
            }
        }
        Ok(())
    }
}

impl TypedSchema for Detection {
    fn schema_name() -> SchemaName {
        detection()
    }

    fn schema_descriptor() -> Schema {
        detection_schema()
    }
}

/// Payload for `doorbell.ring@1`: a doorbell button press.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DoorbellRing {
    /// Id of this ring, so a flow can deduplicate a repeated report of the same press.
    pub ring_id: Uuid,
    /// Optional button label, for a doorbell with more than one button.
    ///
    /// **Camera-supplied free text**, capped and allowlisted exactly like
    /// [`Detection::zone`]: data chosen by the camera, never an instruction.
    #[serde(default)]
    pub button: Option<String>,
    /// When the button was pressed. Source time only: the bus never orders events by it.
    pub pressed_at: DateTime<Utc>,
}

impl DoorbellRing {
    /// Rejects an unsafe button label.
    pub fn validate(&self) -> CameraResult<()> {
        if let Some(button) = &self.button {
            if !is_valid_label(button) {
                return Err(CameraError::InvalidPayload(
                    "button must be a valid label".to_string(),
                ));
            }
        }
        Ok(())
    }
}

impl TypedSchema for DoorbellRing {
    fn schema_name() -> SchemaName {
        doorbell_ring()
    }

    fn schema_descriptor() -> Schema {
        doorbell_ring_schema()
    }
}

/// Pan, tilt, zoom, stop or preset action a `ptz.request@1` may name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PtzAction {
    /// Pan left.
    PanLeft,
    /// Pan right.
    PanRight,
    /// Tilt up.
    TiltUp,
    /// Tilt down.
    TiltDown,
    /// Zoom in.
    ZoomIn,
    /// Zoom out.
    ZoomOut,
    /// Stop any movement in progress.
    Stop,
    /// Move to a named preset.
    Preset,
}

/// Payload for `ptz.request@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtzRequest {
    /// The action to perform.
    pub action: PtzAction,
    /// Optional movement speed in `0.0..=1.0`.
    #[serde(default)]
    pub speed: Option<f64>,
    /// Preset label; required for [`PtzAction::Preset`] and forbidden otherwise.
    #[serde(default)]
    pub preset: Option<String>,
    /// Optional move duration in milliseconds; forbidden for [`PtzAction::Stop`].
    ///
    /// A continuous move (pan, tilt or zoom) with no duration is given the adapter's
    /// documented default of [`DEFAULT_PTZ_DURATION_MS`] rather than being sent to the camera
    /// with no timeout, so a head can never run to its end stop because a caller forgot a
    /// bound.
    #[serde(default)]
    pub duration_ms: Option<u64>,
}

impl PtzRequest {
    /// Rejects an out-of-range speed, an over-long duration, a preset that is present without
    /// [`PtzAction::Preset`] or missing with it, and a duration on [`PtzAction::Stop`].
    pub fn validate(&self) -> CameraResult<()> {
        if let Some(speed) = self.speed {
            if !speed.is_finite() || !(0.0..=1.0).contains(&speed) {
                return Err(CameraError::InvalidPayload(
                    "speed must be finite and within 0.0..=1.0".to_string(),
                ));
            }
        }
        if let Some(duration_ms) = self.duration_ms {
            if duration_ms > MAX_PTZ_DURATION_MS {
                return Err(CameraError::InvalidPayload(format!(
                    "duration_ms must not exceed {MAX_PTZ_DURATION_MS}"
                )));
            }
            if self.action == PtzAction::Stop {
                return Err(CameraError::InvalidPayload(
                    "duration_ms must be absent for a stop action".to_string(),
                ));
            }
        }
        match (&self.preset, self.action) {
            (Some(preset), PtzAction::Preset) => {
                if !is_valid_label(preset) {
                    return Err(CameraError::InvalidPayload(
                        "preset must be a valid label".to_string(),
                    ));
                }
            }
            (Some(_), _) => {
                return Err(CameraError::InvalidPayload(
                    "preset may only be set for a preset action".to_string(),
                ));
            }
            (None, PtzAction::Preset) => {
                return Err(CameraError::InvalidPayload(
                    "preset is required for a preset action".to_string(),
                ));
            }
            (None, _) => {}
        }
        Ok(())
    }
}

impl TypedSchema for PtzRequest {
    fn schema_name() -> SchemaName {
        ptz_request()
    }

    fn schema_descriptor() -> Schema {
        ptz_request_schema()
    }
}

/// Payload for `ptz.response@1`: what the adapter applied.
///
/// `ok` means the camera **accepted** the command — the transport succeeded and the device
/// returned no SOAP Fault. It is not a read-back of the head position: this adapter never
/// asks the device where the head ended up. A failed command is answered with
/// `adapter.error@1`, never with `ok: false`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PtzResponse {
    /// Whether the camera accepted the command (transport succeeded, no SOAP Fault).
    pub ok: bool,
    /// The action this answer is about.
    pub action: PtzAction,
    /// When the adapter applied or gave up on the action.
    pub applied_at: DateTime<Utc>,
}

impl PtzResponse {
    /// Always succeeds: the payload is a boolean, an enum and a timestamp the adapter wrote.
    pub fn validate(&self) -> CameraResult<()> {
        Ok(())
    }
}

impl TypedSchema for PtzResponse {
    fn schema_name() -> SchemaName {
        ptz_response()
    }

    fn schema_descriptor() -> Schema {
        ptz_response_schema()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_adapter_sdk::totem_core::SchemaRegistry;

    fn ts() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .expect("static timestamp is valid")
            .with_timezone(&Utc)
    }

    fn handle() -> Uuid {
        Uuid::now_v7()
    }

    fn offer() -> StreamOffer {
        StreamOffer {
            handle_id: handle(),
            source_id: "camera_1".to_string(),
            kind: "mjpeg".to_string(),
            proxy_path: "/streams/camera_1".to_string(),
            grant_epoch: 7,
            expires_at: ts(),
        }
    }

    fn info() -> CameraInfo {
        CameraInfo {
            resolution: Resolution {
                width: 1920,
                height: 1080,
            },
            codecs: vec!["h264".to_string(), "mjpeg".to_string()],
            ptz: true,
            two_way_audio: false,
            backend: "onvif".to_string(),
            observed_at: ts(),
        }
    }

    /// The `motion@1` descriptor exactly as `totem-adapter-ha-bridge` builds it. The camera
    /// crate cannot depend on that crate, so the expected descriptor is rebuilt here and
    /// compared field by field.
    fn ha_bridge_motion_descriptor() -> Schema {
        Schema::new(
            SchemaName::parse("motion@1").expect("static schema valid"),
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

    #[test]
    fn labels_accept_allowlisted_characters() {
        for good in ["kitchen", "camera_1", "front-door", "Doorbell 2", "a", "9"] {
            assert!(is_valid_label(good), "label '{good}' must be accepted");
        }
        assert!(is_valid_label(&"a".repeat(MAX_LABEL_LEN)));
    }

    #[test]
    fn labels_reject_control_empty_and_overlong_values() {
        let over_long = "a".repeat(MAX_LABEL_LEN + 1);
        for bad in [
            "",
            "   ",
            "..",
            "kitchen\n",
            "kitchen\u{0}",
            "kitchen\u{7}",
            "kitchen/bedroom",
            "kitchen?x=1",
            "kitchen%2f",
            "küche",
            "\u{1b}[31mred",
            over_long.as_str(),
        ] {
            assert!(!is_valid_label(bad), "label '{bad}' must be rejected");
        }
    }

    #[test]
    fn codecs_accept_lowercase_tokens_only() {
        for good in ["h264", "h.265", "mjpeg", "vp9", "av1", "h264-baseline"] {
            assert!(is_valid_codec(good), "codec '{good}' must be accepted");
        }
        assert!(is_valid_codec(&"a".repeat(MAX_CODEC_LEN)));
    }

    #[test]
    fn codecs_reject_control_empty_and_overlong_values() {
        let over_long = "a".repeat(MAX_CODEC_LEN + 1);
        for bad in [
            "",
            "H264",
            "h264\n",
            "h264\u{0}",
            "h264/h265",
            "h264 ",
            "h264;drop",
            over_long.as_str(),
        ] {
            assert!(!is_valid_codec(bad), "codec '{bad}' must be rejected");
        }
    }

    #[test]
    fn motion_descriptor_is_identical_to_the_ha_bridge_descriptor() {
        let ours = motion_schema();
        let theirs = ha_bridge_motion_descriptor();
        assert_eq!(ours, theirs);
        assert_eq!(ours.name, motion());
        assert_eq!(ours.name.as_str(), MOTION_SCHEMA);
        assert!(ours.retained);
        assert!(!ours.ephemeral);
        assert_eq!(ours.safety, SafetyClass::Standard);
        assert_eq!(
            ours.description,
            "Motion, occupancy, or presence detection reading"
        );
        assert_eq!(
            ours.json_schema,
            json!({
                "type": "object",
                "required": ["detected"],
                "properties": { "detected": { "type": "boolean" } }
            })
        );
    }

    #[test]
    fn motion_descriptor_registers_next_to_the_ha_bridge_descriptor() {
        let registry = SchemaRegistry::new();
        registry
            .register(ha_bridge_motion_descriptor())
            .expect("bridge descriptor registers");
        registry
            .register(motion_schema())
            .expect("camera descriptor is identical, so registration is idempotent");
    }

    #[test]
    fn camera_schemas_lists_all_eight_names_once() {
        let schemas = camera_schemas();
        assert_eq!(schemas.len(), 8);
        let mut names: Vec<&str> = schemas.iter().map(|s| s.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 8);
        assert!(schemas
            .iter()
            .any(|s| s.name == camera_stream_offer() && s.ephemeral && !s.retained));
        assert!(schemas
            .iter()
            .any(|s| s.name == camera_info() && s.retained && !s.ephemeral));
        assert!(schemas.iter().all(|s| s.safety == SafetyClass::Standard));
    }

    #[test]
    fn privacy_flag_marks_only_detection_and_doorbell_ephemeral() {
        let plain = camera_schemas_with_privacy(false);
        assert_eq!(plain, camera_schemas());
        assert!(plain.iter().all(|s| !s.ephemeral || s.name == camera_stream_offer()));

        let guarded = camera_schemas_with_privacy(true);
        assert_eq!(guarded.len(), 8);
        for schema in &guarded {
            let expected = schema.name == detection()
                || schema.name == doorbell_ring()
                || schema.name == camera_stream_offer();
            assert_eq!(
                schema.ephemeral, expected,
                "only the analytics schemas and the offer may be ephemeral, got {}",
                schema.name
            );
        }
        // motion@1 must never change: its descriptor is shared with the HA bridge.
        let motion = guarded
            .iter()
            .find(|s| s.name == motion())
            .expect("motion@1 is present");
        assert_eq!(motion, &motion_schema());
        assert!(!motion.ephemeral);
    }

    #[test]
    fn availability_descriptor_is_identical_to_the_http_adapter_descriptor() {
        let ours = availability_schema();
        // Rebuilt exactly as crates/totem-adapter-http/src/schemas.rs builds it.
        let theirs = Schema::new(
            SchemaName::parse("availability@1").expect("static schema valid"),
            json!({ "type": "object", "required": ["status"] }),
        )
        .with_retained(true)
        .with_description("Adapter-owned source availability state (up, down, stale)");
        assert_eq!(ours, theirs);
        assert_eq!(ours.name, availability());
        assert!(ours.retained);
        assert!(!ours.ephemeral);
        assert_eq!(ours.safety, SafetyClass::Standard);
    }

    #[test]
    fn availability_payload_is_validated_and_bounded() {
        let up = Availability::up();
        up.validate().expect("up is valid");
        assert_eq!(up.status, "up");
        assert!(up.reason.is_none());

        let down = Availability::down("the camera did not answer the poll");
        down.validate().expect("down is valid");
        assert_eq!(down.status, "down");
        assert_eq!(
            down.reason.as_deref(),
            Some("the camera did not answer the poll")
        );

        let long = Availability::down("x".repeat(MAX_AVAILABILITY_REASON_LEN + 50));
        long.validate()
            .expect("an over-long reason is capped, not rejected");
        assert_eq!(
            long.reason.as_deref().map(str::len),
            Some(MAX_AVAILABILITY_REASON_LEN)
        );

        let noisy = Availability::down("bad\u{7}reason\n");
        noisy.validate().expect("control characters are replaced");
        assert!(!noisy
            .reason
            .as_deref()
            .unwrap_or_default()
            .chars()
            .any(char::is_control));

        let mut bad = Availability::up();
        bad.status = "sideways".to_string();
        assert!(bad.validate().is_err());

        let mut raw = Availability::up();
        raw.reason = Some("x".repeat(MAX_AVAILABILITY_REASON_LEN + 1));
        assert!(raw.validate().is_err());
    }

    #[test]
    fn resolution_rejects_zero_and_oversized_dimensions() {
        assert!(Resolution {
            width: 1,
            height: 1
        }
        .validate()
        .is_ok());
        assert!(Resolution {
            width: MAX_RESOLUTION_DIMENSION,
            height: MAX_RESOLUTION_DIMENSION
        }
        .validate()
        .is_ok());
        assert!(Resolution {
            width: 0,
            height: 1080
        }
        .validate()
        .is_err());
        assert!(Resolution {
            width: 1920,
            height: 0
        }
        .validate()
        .is_err());
        assert!(Resolution {
            width: MAX_RESOLUTION_DIMENSION + 1,
            height: 1080
        }
        .validate()
        .is_err());
    }

    #[test]
    fn camera_info_validation_bounds_codecs_and_labels() {
        assert!(info().validate().is_ok());

        let mut empty = info();
        empty.codecs.clear();
        assert!(empty.validate().is_err());

        let mut too_many = info();
        too_many.codecs = vec!["h264".to_string(); MAX_CODECS + 1];
        assert!(too_many.validate().is_err());

        let mut bad_codec = info();
        bad_codec.codecs = vec!["h264/../x".to_string()];
        assert!(bad_codec.validate().is_err());

        let mut bad_backend = info();
        bad_backend.backend = "onvif\u{0}".to_string();
        assert!(bad_backend.validate().is_err());

        let mut bad_resolution = info();
        bad_resolution.resolution.width = 0;
        assert!(bad_resolution.validate().is_err());
    }

    #[test]
    fn stream_request_rejects_unsafe_profile_and_oversized_ttl() {
        assert!(StreamRequest {
            profile: None,
            ttl_secs: None
        }
        .validate()
        .is_ok());
        assert!(StreamRequest {
            profile: Some("substream_1".to_string()),
            ttl_secs: Some(MAX_OFFER_TTL_SECS)
        }
        .validate()
        .is_ok());
        assert!(StreamRequest {
            profile: Some("sub\nstream".to_string()),
            ttl_secs: None
        }
        .validate()
        .is_err());
        assert!(StreamRequest {
            profile: None,
            ttl_secs: Some(MAX_OFFER_TTL_SECS + 1)
        }
        .validate()
        .is_err());
        // A short TTL is clamped later, not rejected here.
        assert!(StreamRequest {
            profile: None,
            ttl_secs: Some(0)
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn stream_offer_rejects_bad_ids_kinds_and_paths() {
        assert!(offer().validate().is_ok());

        let mut bad_source = offer();
        bad_source.source_id = "camera 1".to_string();
        assert!(bad_source.validate().is_err());

        let mut bad_kind = offer();
        bad_kind.kind = "rtsp".to_string();
        assert!(bad_kind.validate().is_err());

        for bad_path in [
            "/media/camera_1",
            "/streams/../secret",
            "/streams/camera_1?token=1",
            "/streams/camera_1#frag",
            "/streams/camera%2f1",
            "/streams/camera_1\n",
            "/streams/camera 1",
        ] {
            let mut bad = offer();
            bad.proxy_path = bad_path.to_string();
            assert!(bad.validate().is_err(), "path '{bad_path}' must be rejected");
        }

        let mut over_long = offer();
        over_long.proxy_path = format!("/streams/{}", "a".repeat(MAX_PROXY_PATH_LEN));
        assert!(over_long.validate().is_err());
    }

    #[test]
    fn detection_rejects_out_of_range_confidence() {
        let base = Detection {
            kind: DetectionKind::Person,
            confidence: 0.5,
            bbox: None,
            zone: None,
            observed_at: ts(),
        };
        assert!(base.validate().is_ok());
        for bad in [-0.1, 1.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut candidate = base.clone();
            candidate.confidence = bad;
            assert!(candidate.validate().is_err(), "confidence {bad} must be rejected");
        }
        for good in [0.0, 1.0] {
            let mut candidate = base.clone();
            candidate.confidence = good;
            assert!(candidate.validate().is_ok());
        }
    }

    #[test]
    fn detection_rejects_out_of_bounds_boxes() {
        let with_box = |bbox: BoundingBox| Detection {
            kind: DetectionKind::Package,
            confidence: 0.9,
            bbox: Some(bbox),
            zone: Some("kitchen".to_string()),
            observed_at: ts(),
        };
        assert!(with_box(BoundingBox {
            x: 0.0,
            y: 0.0,
            width: 1.0,
            height: 1.0
        })
        .validate()
        .is_ok());
        assert!(with_box(BoundingBox {
            x: 0.5,
            y: 0.25,
            width: 0.5,
            height: 0.75
        })
        .validate()
        .is_ok());

        for bad in [
            BoundingBox {
                x: -0.1,
                y: 0.0,
                width: 0.5,
                height: 0.5,
            },
            BoundingBox {
                x: 0.0,
                y: 0.0,
                width: 0.0,
                height: 0.5,
            },
            BoundingBox {
                x: 0.0,
                y: 0.0,
                width: 0.5,
                height: 0.0,
            },
            BoundingBox {
                x: 0.6,
                y: 0.0,
                width: 0.5,
                height: 0.5,
            },
            BoundingBox {
                x: 0.0,
                y: 0.6,
                width: 0.5,
                height: 0.5,
            },
            BoundingBox {
                x: f64::NAN,
                y: 0.0,
                width: 0.5,
                height: 0.5,
            },
            BoundingBox {
                x: 0.0,
                y: 0.0,
                width: f64::INFINITY,
                height: 0.5,
            },
            BoundingBox {
                x: 1.5,
                y: 0.0,
                width: 0.5,
                height: 0.5,
            },
        ] {
            let rendered = format!("{bad:?}");
            assert!(
                with_box(bad).validate().is_err(),
                "box {rendered} must be rejected"
            );
        }
    }

    #[test]
    fn detection_rejects_unsafe_zone_labels() {
        let mut candidate = Detection {
            kind: DetectionKind::Vehicle,
            confidence: 0.8,
            bbox: None,
            zone: Some("garage\u{0}".to_string()),
            observed_at: ts(),
        };
        assert!(candidate.validate().is_err());
        candidate.zone = Some("garage".to_string());
        assert!(candidate.validate().is_ok());
    }

    #[test]
    fn doorbell_ring_rejects_unsafe_button_labels() {
        let mut ring = DoorbellRing {
            ring_id: handle(),
            button: Some("front".to_string()),
            pressed_at: ts(),
        };
        assert!(ring.validate().is_ok());
        ring.button = None;
        assert!(ring.validate().is_ok());
        ring.button = Some("front\u{7}".to_string());
        assert!(ring.validate().is_err());
    }

    #[test]
    fn ptz_preset_rules_are_enforced() {
        assert!(PtzRequest {
            action: PtzAction::Preset,
            speed: None,
            preset: Some("gate".to_string()),
            duration_ms: None
        }
        .validate()
        .is_ok());
        assert!(PtzRequest {
            action: PtzAction::Preset,
            speed: None,
            preset: None,
            duration_ms: None
        }
        .validate()
        .is_err());
        assert!(PtzRequest {
            action: PtzAction::Preset,
            speed: None,
            preset: Some("gate\u{0}".to_string()),
            duration_ms: None
        }
        .validate()
        .is_err());
        assert!(PtzRequest {
            action: PtzAction::PanLeft,
            speed: None,
            preset: Some("gate".to_string()),
            duration_ms: None
        }
        .validate()
        .is_err());
        assert!(PtzRequest {
            action: PtzAction::ZoomIn,
            speed: Some(0.5),
            preset: None,
            duration_ms: Some(1_000)
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn ptz_rejects_bad_speed_duration_and_stop_duration() {
        for bad_speed in [-0.1, 1.1, f64::NAN] {
            assert!(PtzRequest {
                action: PtzAction::TiltUp,
                speed: Some(bad_speed),
                preset: None,
                duration_ms: None
            }
            .validate()
            .is_err());
        }
        assert!(PtzRequest {
            action: PtzAction::TiltDown,
            speed: None,
            preset: None,
            duration_ms: Some(MAX_PTZ_DURATION_MS + 1)
        }
        .validate()
        .is_err());
        assert!(PtzRequest {
            action: PtzAction::Stop,
            speed: None,
            preset: None,
            duration_ms: Some(10)
        }
        .validate()
        .is_err());
        assert!(PtzRequest {
            action: PtzAction::Stop,
            speed: None,
            preset: None,
            duration_ms: None
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn clamp_offer_ttl_covers_every_edge() {
        assert_eq!(clamp_offer_ttl(None, 60), DEFAULT_OFFER_TTL_SECS);
        assert_eq!(clamp_offer_ttl(Some(30), 60), 30);
        assert_eq!(clamp_offer_ttl(Some(0), 60), MIN_OFFER_TTL_SECS);
        assert_eq!(clamp_offer_ttl(Some(1), 60), MIN_OFFER_TTL_SECS);
        assert_eq!(clamp_offer_ttl(Some(600), 60), 60);
        assert_eq!(clamp_offer_ttl(Some(600), 600), MAX_OFFER_TTL_SECS);
        assert_eq!(clamp_offer_ttl(Some(10), 1), MIN_OFFER_TTL_SECS);
        assert_eq!(clamp_offer_ttl(None, 0), MIN_OFFER_TTL_SECS);
        assert_eq!(clamp_offer_ttl(Some(u64::MAX), u64::MAX), MAX_OFFER_TTL_SECS);
        assert_eq!(clamp_offer_ttl(Some(120), 300), 120);
    }

    #[test]
    fn payloads_round_trip_through_json() {
        fn round_trip<T>(value: &T)
        where
            T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
        {
            let encoded = serde_json::to_value(value).expect("payload serialises");
            let decoded: T = serde_json::from_value(encoded).expect("payload deserialises");
            assert_eq!(&decoded, value);
        }

        round_trip(&Resolution {
            width: 1920,
            height: 1080,
        });
        round_trip(&info());
        round_trip(&StreamRequest {
            profile: Some("substream_1".to_string()),
            ttl_secs: Some(30),
        });
        round_trip(&StreamRequest {
            profile: None,
            ttl_secs: None,
        });
        round_trip(&offer());
        round_trip(&MotionEvent { detected: true });
        round_trip(&Detection {
            kind: DetectionKind::Pet,
            confidence: 0.25,
            bbox: Some(BoundingBox {
                x: 0.25,
                y: 0.5,
                width: 0.25,
                height: 0.25,
            }),
            zone: Some("kitchen".to_string()),
            observed_at: ts(),
        });
        round_trip(&Detection {
            kind: DetectionKind::Vehicle,
            confidence: 1.0,
            bbox: None,
            zone: None,
            observed_at: ts(),
        });
        round_trip(&DoorbellRing {
            ring_id: handle(),
            button: Some("front".to_string()),
            pressed_at: ts(),
        });
        round_trip(&PtzRequest {
            action: PtzAction::Preset,
            speed: Some(0.5),
            preset: Some("gate".to_string()),
            duration_ms: None,
        });
        round_trip(&PtzRequest {
            action: PtzAction::Stop,
            speed: None,
            preset: None,
            duration_ms: None,
        });
        round_trip(&PtzResponse {
            ok: true,
            action: PtzAction::ZoomOut,
            applied_at: ts(),
        });
    }

    #[test]
    fn enum_wire_spellings_match_the_documented_allowlists() {
        assert_eq!(
            serde_json::to_value(DetectionKind::Package).expect("serialises"),
            json!("package")
        );
        assert_eq!(
            serde_json::to_value(PtzAction::PanLeft).expect("serialises"),
            json!("pan_left")
        );
        assert_eq!(
            serde_json::to_value(PtzAction::Preset).expect("serialises"),
            json!("preset")
        );
        for kind in DETECTION_KINDS {
            assert!(serde_json::from_value::<DetectionKind>(json!(kind)).is_ok());
        }
        for action in PTZ_ACTIONS {
            assert!(serde_json::from_value::<PtzAction>(json!(action)).is_ok());
        }
    }

    #[test]
    fn request_payloads_deny_unknown_fields() {
        let decoded: Result<StreamRequest, _> = serde_json::from_value(json!({
            "profile": "substream_1",
            "ttl_secs": 30,
            "token": "totem_cap_x"
        }));
        assert!(decoded.is_err());

        let decoded: Result<PtzRequest, _> = serde_json::from_value(json!({
            "action": "pan_left",
            "admin": true
        }));
        assert!(decoded.is_err());
    }

    #[test]
    fn typed_schema_impls_agree_with_the_free_functions() {
        assert_eq!(CameraInfo::schema_name(), camera_info());
        assert_eq!(CameraInfo::schema_descriptor(), camera_info_schema());
        assert_eq!(StreamRequest::schema_name(), camera_stream_request());
        assert_eq!(
            StreamRequest::schema_descriptor(),
            camera_stream_request_schema()
        );
        assert_eq!(StreamOffer::schema_name(), camera_stream_offer());
        assert_eq!(StreamOffer::schema_descriptor(), camera_stream_offer_schema());
        assert_eq!(MotionEvent::schema_name(), motion());
        assert_eq!(MotionEvent::schema_descriptor(), motion_schema());
        assert_eq!(Detection::schema_name(), detection());
        assert_eq!(Detection::schema_descriptor(), detection_schema());
        assert_eq!(DoorbellRing::schema_name(), doorbell_ring());
        assert_eq!(DoorbellRing::schema_descriptor(), doorbell_ring_schema());
        assert_eq!(PtzRequest::schema_name(), ptz_request());
        assert_eq!(PtzRequest::schema_descriptor(), ptz_request_schema());
        assert_eq!(PtzResponse::schema_name(), ptz_response());
        assert_eq!(PtzResponse::schema_descriptor(), ptz_response_schema());
    }
}
