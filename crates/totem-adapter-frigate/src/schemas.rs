//! Versioned Totem schema descriptors and typed payloads this adapter publishes.
//!
//! # Reuse, not redefinition
//!
//! Four of the five schemas here already exist in this workspace, and a schema name may only
//! ever be registered with one descriptor: `SchemaRegistry::register` refuses a second
//! descriptor for a name it already knows, and two adapters may be mounted on one bus. So this
//! module *delegates* rather than redeclares:
//!
//! | Schema | Owner | Descriptor used here |
//! | --- | --- | --- |
//! | `motion@1` | `totem-adapter-camera` (shared with the HA bridge) | [`totem_adapter_camera::schemas::motion_schema`] |
//! | `detection@1` | `totem-adapter-camera` | [`totem_adapter_camera::schemas::detection_schema`] |
//! | `doorbell.ring@1` | `totem-adapter-camera` | [`totem_adapter_camera::schemas::doorbell_ring_schema`] |
//! | `availability@1` | `totem-adapter-camera` (shared with `totem-adapter-http`) | [`totem_adapter_camera::schemas::availability_schema`] |
//!
//! Because the descriptors are the owners' own functions, byte-identity is structural rather
//! than a promise: there is no second copy that can drift.
//!
//! # The one schema this crate owns
//!
//! `camera.snapshot@1` is new here: no crate in this workspace registers it today, and a
//! snapshot *location* is neither `camera.info@1` (a capability summary) nor
//! `camera.stream.offer@1` (a redeemable handle minted by `totem-adapter-camera`'s broker).
//!
//! **What it carries, and what it must never carry.** A `camera.snapshot@1` payload is a
//! relative path plus credential-free query pairs — never a host, never a session token, never
//! a URL. Invariant 10 of [research/PRIMITIVES.md](../../../../research/PRIMITIVES.md) says a
//! stored event must not be a key, and a snapshot URL with a Reolink `token=` in it would be
//! exactly that. `requires_auth` says whether the adapter holds a credential for it, so a
//! subscriber knows a granted proxy is needed without being handed the credential.
//!
//! # Safety classification
//!
//! Every schema this adapter publishes is [`SafetyClass::Standard`]. This adapter is read-only:
//! it accepts no Request, exposes no actuator and never moves a camera head, so there is nothing
//! here for [`SafetyClass::Critical`] to protect.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::TypedSchema;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

use totem_adapter_camera::schemas::is_valid_label;

/// Descriptor functions of the shared schemas, re-exported so a caller can register them
/// without depending on the crate that owns them.
pub use totem_adapter_camera::schemas::{
    availability_schema, detection_schema, doorbell_ring_schema, motion_schema,
};

/// Name accessors of the shared schemas, re-exported so a caller can name a schema without
/// depending on the crate that owns it.
pub use totem_adapter_camera::schemas::{availability, detection, doorbell_ring, motion};

/// Canonical schema name constants of the shared schemas.
pub use totem_adapter_camera::schemas::{
    AVAILABILITY_SCHEMA, DETECTION_SCHEMA, DOORBELL_RING_SCHEMA, MOTION_SCHEMA,
};

/// Payload types of the shared schemas, re-exported so a caller of this crate does not have to
/// depend on the owning crate just to name a payload.
pub use totem_adapter_camera::schemas::{
    Availability, BoundingBox, Detection, DetectionKind, DoorbellRing, MotionEvent,
};

/// Canonical schema name for `camera.snapshot@1`.
pub const CAMERA_SNAPSHOT_SCHEMA: &str = "camera.snapshot@1";

/// The safety class of every schema this adapter publishes.
pub const FRIGATE_SAFETY_CLASS: SafetyClass = SafetyClass::Standard;

/// The only snapshot kind this adapter describes.
pub const SNAPSHOT_KINDS: [&str; 1] = ["jpeg"];

/// Longest snapshot path a payload may carry, in bytes.
pub const MAX_SNAPSHOT_PATH_LEN: usize = 128;

/// Largest number of query pairs a snapshot payload may carry.
pub const MAX_SNAPSHOT_QUERY_PAIRS: usize = 4;

/// Longest query pair a snapshot payload may carry, in bytes.
pub const MAX_SNAPSHOT_QUERY_LEN: usize = 64;

/// Canonical name for `camera.snapshot@1`.
#[must_use]
pub fn camera_snapshot() -> SchemaName {
    SchemaName::parse(CAMERA_SNAPSHOT_SCHEMA).expect("static schema valid")
}

/// Descriptor for `camera.snapshot@1` (retained, [`SafetyClass::Standard`]).
///
/// Retained because a snapshot location is last-value state: a subscriber that arrives late
/// must learn where a camera's latest frame is without waiting for the next poll.
#[must_use]
pub fn camera_snapshot_schema() -> Schema {
    Schema::new(
        camera_snapshot(),
        json!({
            "type": "object",
            "required": ["camera", "path", "kind", "requires_auth", "observed_at"],
            "properties": {
                "camera": { "type": "string", "maxLength": 64 },
                "path": {
                    "type": "string",
                    "maxLength": MAX_SNAPSHOT_PATH_LEN,
                    "pattern": "^/"
                },
                "kind": { "type": "string", "enum": SNAPSHOT_KINDS },
                "query": {
                    "type": "array",
                    "maxItems": MAX_SNAPSHOT_QUERY_PAIRS,
                    "items": { "type": "string", "maxLength": MAX_SNAPSHOT_QUERY_LEN }
                },
                "requires_auth": { "type": "boolean" },
                "detecting": { "type": ["boolean", "null"] },
                "observed_at": { "type": "string", "format": "date-time" }
            },
            "additionalProperties": false
        }),
    )
    .with_retained(true)
    .with_ephemeral(false)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Where a camera's latest still frame can be fetched: a relative path and credential-free query pairs, never a host, a token or a usable URL",
    )
}

/// Everything that can make a snapshot payload unusable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotError {
    /// The camera label was not a safe label.
    #[error("snapshot camera must be a valid label")]
    InvalidCamera,
    /// The path was relative, too long, or carried a traversal, a query, a fragment or a space.
    #[error("snapshot path must be absolute and free of '..', '?', '#', '%', '\\' and spaces")]
    InvalidPath,
    /// The kind was not one of [`SNAPSHOT_KINDS`].
    #[error("snapshot kind must be jpeg")]
    InvalidKind,
    /// A query pair was too long, too numerous or carried a disallowed byte.
    #[error("snapshot query pairs must be at most {MAX_SNAPSHOT_QUERY_PAIRS} entries of [A-Za-z0-9_=-]")]
    InvalidQuery,
}

/// Payload for `camera.snapshot@1`: where a camera's latest still frame lives.
///
/// The path is relative to the device origin and the query pairs are credential-free, so the
/// payload is a location, not a key. `requires_auth` tells a subscriber whether the adapter
/// holds a credential for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CameraSnapshot {
    /// The camera this snapshot belongs to.
    pub camera: String,
    /// Path relative to the device origin, always beginning with `/`.
    pub path: String,
    /// The image kind, one of [`SNAPSHOT_KINDS`].
    pub kind: String,
    /// Credential-free query pairs, in order, each spelled `name=value`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query: Vec<String>,
    /// Whether fetching the snapshot needs a credential the adapter holds.
    pub requires_auth: bool,
    /// Whether the device reports its detection pipeline as running, when it said anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detecting: Option<bool>,
    /// When this location was observed.
    pub observed_at: DateTime<Utc>,
}

impl CameraSnapshot {
    /// Refuses a payload that could carry a traversal, a query string or a credential.
    ///
    /// # Errors
    ///
    /// The [`SnapshotError`] naming the rule that was broken.
    pub fn validate(&self) -> Result<(), SnapshotError> {
        if !is_valid_label(&self.camera) {
            return Err(SnapshotError::InvalidCamera);
        }
        if !is_valid_snapshot_path(&self.path) {
            return Err(SnapshotError::InvalidPath);
        }
        if !SNAPSHOT_KINDS.contains(&self.kind.as_str()) {
            return Err(SnapshotError::InvalidKind);
        }
        if self.query.len() > MAX_SNAPSHOT_QUERY_PAIRS {
            return Err(SnapshotError::InvalidQuery);
        }
        for pair in &self.query {
            if !is_valid_snapshot_query(pair) {
                return Err(SnapshotError::InvalidQuery);
            }
        }
        Ok(())
    }
}

/// Returns `true` for a snapshot path that is a location and nothing more.
#[must_use]
pub fn is_valid_snapshot_path(path: &str) -> bool {
    if !path.starts_with('/') || path.len() > MAX_SNAPSHOT_PATH_LEN {
        return false;
    }
    if path.contains("..")
        || path.contains('?')
        || path.contains('#')
        || path.contains('%')
        || path.contains('\\')
        || path.contains(' ')
    {
        return false;
    }
    path.bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b'"')
}

/// Query parameter names that would make a snapshot location a key.
///
/// A payload carrying any of these is refused outright, so a future device or a careless
/// configuration cannot turn a retained fact into a credential.
pub const FORBIDDEN_QUERY_NAMES: &[&str] = &[
    "token",
    "password",
    "passwd",
    "user",
    "username",
    "auth",
    "authorization",
    "key",
    "apikey",
    "api_key",
    "secret",
    "session",
    "sid",
    "cookie",
];

/// Returns `true` for a credential-free `name=value` query pair.
#[must_use]
pub fn is_valid_snapshot_query(pair: &str) -> bool {
    if pair.is_empty() || pair.len() > MAX_SNAPSHOT_QUERY_LEN {
        return false;
    }
    let Some((name, value)) = pair.split_once('=') else {
        return false;
    };
    if name.is_empty() || value.is_empty() {
        return false;
    }
    if FORBIDDEN_QUERY_NAMES
        .iter()
        .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
    {
        return false;
    }
    pair.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'=' | b'-' | b'.'))
}

impl TypedSchema for CameraSnapshot {
    fn schema_name() -> SchemaName {
        camera_snapshot()
    }

    fn schema_descriptor() -> Schema {
        camera_snapshot_schema()
    }
}

/// Every schema this adapter can emit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FrigateSchema {
    /// `motion@1`, shared with the Home Assistant bridge.
    Motion,
    /// `detection@1`, a tracked-object detection.
    Detection,
    /// `doorbell.ring@1`, a doorbell press.
    DoorbellRing,
    /// `camera.snapshot@1`, owned by this crate.
    Snapshot,
    /// `availability@1`, this adapter's own source availability.
    Availability,
}

/// The canonical name of `schema`.
#[must_use]
pub fn schema_name(schema: FrigateSchema) -> SchemaName {
    match schema {
        FrigateSchema::Motion => motion(),
        FrigateSchema::Detection => detection(),
        FrigateSchema::DoorbellRing => doorbell_ring(),
        FrigateSchema::Snapshot => camera_snapshot(),
        FrigateSchema::Availability => availability(),
    }
}

/// The descriptor of `schema`, taken from the crate that owns it.
#[must_use]
pub fn schema_descriptor(schema: FrigateSchema) -> Schema {
    match schema {
        FrigateSchema::Motion => motion_schema(),
        FrigateSchema::Detection => detection_schema(),
        FrigateSchema::DoorbellRing => doorbell_ring_schema(),
        FrigateSchema::Snapshot => camera_snapshot_schema(),
        FrigateSchema::Availability => availability_schema(),
    }
}

/// Every schema descriptor this adapter registers on startup.
#[must_use]
pub fn frigate_schemas() -> Vec<Schema> {
    frigate_schemas_with_privacy(false)
}

/// Every schema name this adapter emits.
#[must_use]
pub fn frigate_schema_names() -> Vec<SchemaName> {
    frigate_schemas()
        .into_iter()
        .map(|schema| schema.name)
        .collect()
}

/// Every schema descriptor, optionally marking the analytics schemas `ephemeral`.
///
/// `detection@1` and `doorbell.ring@1` are **private-class by convention**, exactly as
/// `totem-adapter-camera` documents them: invariant 11 names camera events `private`, and
/// `totem-core`'s `Schema` has no `private` flag, so they must not be granted to Agent-class
/// principals. The one hard enforcement the core does offer is `ephemeral`, which keeps them
/// away from `Storage` and `Agent` subscribers whatever the grants say — at the cost of making
/// detections and rings live-only. `motion@1` is never touched here: its descriptor must stay
/// identical to the Home Assistant bridge's.
#[must_use]
pub fn frigate_schemas_with_privacy(ephemeral_analytics: bool) -> Vec<Schema> {
    let mut schemas = vec![
        motion_schema(),
        detection_schema(),
        doorbell_ring_schema(),
        camera_snapshot_schema(),
        availability_schema(),
    ];
    if ephemeral_analytics {
        for schema in schemas.iter_mut() {
            if schema.name == detection() || schema.name == doorbell_ring() {
                schema.ephemeral = true;
            }
        }
    }
    schemas
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot() -> CameraSnapshot {
        CameraSnapshot {
            camera: "front_door".to_string(),
            path: "/api/front_door/latest.jpg".to_string(),
            kind: "jpeg".to_string(),
            query: Vec::new(),
            requires_auth: true,
            detecting: Some(true),
            observed_at: DateTime::<Utc>::from_timestamp_millis(1_700_000_000_000)
                .expect("timestamp"),
        }
    }

    #[test]
    fn the_four_shared_descriptors_are_the_owners_own() {
        assert_eq!(schema_descriptor(FrigateSchema::Motion), motion_schema());
        assert_eq!(
            schema_descriptor(FrigateSchema::Detection),
            detection_schema()
        );
        assert_eq!(
            schema_descriptor(FrigateSchema::DoorbellRing),
            doorbell_ring_schema()
        );
        assert_eq!(
            schema_descriptor(FrigateSchema::Availability),
            availability_schema()
        );
    }

    #[test]
    fn registers_the_five_schemas_this_adapter_publishes() {
        let names: Vec<String> = frigate_schema_names()
            .into_iter()
            .map(|name| name.as_str().to_string())
            .collect();
        assert_eq!(
            names,
            vec![
                MOTION_SCHEMA.to_string(),
                DETECTION_SCHEMA.to_string(),
                DOORBELL_RING_SCHEMA.to_string(),
                CAMERA_SNAPSHOT_SCHEMA.to_string(),
                AVAILABILITY_SCHEMA.to_string(),
            ]
        );
        for schema in frigate_schemas() {
            assert_eq!(schema.safety, FRIGATE_SAFETY_CLASS);
        }
    }

    #[test]
    fn camera_snapshot_is_retained_standard_and_typed() {
        let schema = camera_snapshot_schema();
        assert_eq!(schema.name.as_str(), CAMERA_SNAPSHOT_SCHEMA);
        assert!(schema.retained);
        assert!(!schema.ephemeral);
        assert_eq!(schema.safety, SafetyClass::Standard);

        let payload = snapshot();
        assert_eq!(CameraSnapshot::schema_name().as_str(), CAMERA_SNAPSHOT_SCHEMA);
        assert_eq!(payload.validate(), Ok(()));
        let value = serde_json::to_value(&payload).expect("serializes");
        assert_eq!(value["path"], json!("/api/front_door/latest.jpg"));
        assert_eq!(value["requires_auth"], json!(true));
        assert!(value.get("query").is_none());
        let back: CameraSnapshot = serde_json::from_value(value).expect("deserializes");
        assert_eq!(back, payload);
    }

    #[test]
    fn a_snapshot_payload_refuses_everything_that_could_be_a_key() {
        let mut payload = snapshot();
        for hostile in [
            "/api/../secret",
            "api/front/latest.jpg",
            "/api/front/latest.jpg?token=abc",
            "/api/front/latest.jpg#frag",
            "/api/front%2flatest.jpg",
            "/api/front\\latest.jpg",
            "/api/front latest.jpg",
        ] {
            payload.path = hostile.to_string();
            assert_eq!(
                payload.validate(),
                Err(SnapshotError::InvalidPath),
                "{hostile:?} must be refused"
            );
        }

        let mut payload = snapshot();
        for hostile in ["token=abc", "Token=abc", "password=x", "user=admin"] {
            payload.query = vec![hostile.to_string()];
            assert_eq!(
                payload.validate(),
                Err(SnapshotError::InvalidQuery),
                "{hostile:?} must never appear in a snapshot payload"
            );
        }
        payload.query = vec!["cmd=Snap".to_string(), "channel=0".to_string()];
        assert_eq!(payload.validate(), Ok(()));

        payload.query = vec!["cmd=Snap&token=x".to_string()];
        assert_eq!(payload.validate(), Err(SnapshotError::InvalidQuery));

        payload.query = vec!["cmd".to_string()];
        assert_eq!(payload.validate(), Err(SnapshotError::InvalidQuery));

        let mut payload = snapshot();
        payload.kind = "png".to_string();
        assert_eq!(payload.validate(), Err(SnapshotError::InvalidKind));

        let mut payload = snapshot();
        payload.camera = "bad/camera".to_string();
        assert_eq!(payload.validate(), Err(SnapshotError::InvalidCamera));
    }

    #[test]
    fn privacy_mode_marks_only_the_analytics_schemas_ephemeral() {
        let schemas = frigate_schemas_with_privacy(true);
        for schema in &schemas {
            let ephemeral = schema.name == detection() || schema.name == doorbell_ring();
            assert_eq!(schema.ephemeral, ephemeral, "{}", schema.name.as_str());
        }
        let plain = frigate_schemas();
        assert!(plain.iter().all(|schema| !schema.ephemeral));
    }

    #[test]
    fn typed_payloads_round_trip() {
        let motion_payload = MotionEvent { detected: true };
        assert_eq!(
            serde_json::to_value(&motion_payload).expect("serializes")["detected"],
            json!(true)
        );
        let availability = Availability::down("frigate did not answer");
        assert_eq!(availability.status, "down");
        assert!(availability.validate().is_ok());

        let detection_payload = Detection {
            kind: DetectionKind::Person,
            confidence: 0.5,
            bbox: None,
            zone: None,
            observed_at: DateTime::<Utc>::from_timestamp_millis(1_700_000_000_000)
                .expect("timestamp"),
        };
        assert!(detection_payload.validate().is_ok());

        let ring = DoorbellRing {
            ring_id: uuid::Uuid::from_bytes([1; 16]),
            button: None,
            pressed_at: DateTime::<Utc>::from_timestamp_millis(1_700_000_000_000)
                .expect("timestamp"),
        };
        assert!(ring.validate().is_ok());
    }
}
