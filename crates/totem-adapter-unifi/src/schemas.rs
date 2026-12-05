//! Versioned Totem schema descriptors and typed payloads this adapter publishes.
//!
//! # Reuse, not redefinition
//!
//! Five of the six schemas here already exist in this workspace, and a schema name may only
//! ever be registered with one descriptor: `SchemaRegistry::register` refuses a second
//! descriptor for a name it already knows, and two adapters may be mounted on one bus. So this
//! module *delegates* rather than redeclares:
//!
//! | Schema | Owner | Descriptor used here |
//! | --- | --- | --- |
//! | `presence@1` | `totem-adapter-presence` | [`totem_adapter_presence::schemas::presence_schema`] |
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
//! `camera.status@1` is new here: no crate in this workspace registers it today, and a
//! UniFi Protect camera's connection state plus its last motion and doorbell times do not fit
//! `camera.info@1` (a capability summary) or `availability@1` (this adapter's own source).
//!
//! # Safety classification
//!
//! Every schema this adapter publishes is [`SafetyClass::Standard`]. This adapter is
//! read-only: it accepts no Request, exposes no actuator, and never moves a camera head, so
//! there is nothing here for [`SafetyClass::Critical`] to protect.

use totem_adapter_sdk::schemas::CameraEventHistory;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_camera::schemas::{
    availability_schema, detection_schema, doorbell_ring_schema, motion_schema,
};
use totem_adapter_presence::schemas::presence_schema;
use totem_adapter_sdk::TypedSchema;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

/// Name accessors of the shared schemas, re-exported so a caller can name a schema without
/// depending on the crate that owns it.
pub use totem_adapter_camera::schemas::{availability, detection, doorbell_ring, motion};
pub use totem_adapter_presence::schemas::presence;

/// Canonical schema name for `camera.status@1`.
pub const CAMERA_STATUS_SCHEMA: &str = "camera.status@1";

/// Canonical schema name for `presence@1`.
pub const PRESENCE_SCHEMA: &str = "presence@1";

/// Canonical schema name for `motion@1`.
pub const MOTION_SCHEMA: &str = "motion@1";

/// Canonical schema name for `detection@1`.
pub const DETECTION_SCHEMA: &str = "detection@1";

/// Canonical schema name for `doorbell.ring@1`.
pub const DOORBELL_RING_SCHEMA: &str = "doorbell.ring@1";

/// Canonical schema name for `availability@1`.
pub const AVAILABILITY_SCHEMA: &str = "availability@1";

/// The safety class of every schema this adapter publishes.
pub const UNIFI_SAFETY_CLASS: SafetyClass = SafetyClass::Standard;

/// Canonical name for `camera.status@1`.
pub fn camera_status() -> SchemaName {
    SchemaName::parse(CAMERA_STATUS_SCHEMA).expect("static schema valid")
}

/// Descriptor for `camera.status@1` (retained, [`SafetyClass::Standard`]).
///
/// Retained because it is last-value state: a subscriber that arrives late must learn whether
/// a camera is connected without waiting for the next update.
pub fn camera_status_schema() -> Schema {
    Schema::new(
        camera_status(),
        json!({
            "type": "object",
            "required": ["online", "updated_at"],
            "properties": {
                "online": { "type": "boolean" },
                "motion_detected": { "type": ["boolean", "null"] },
                "smart_detected": { "type": ["boolean", "null"] },
                "last_motion_at": { "type": ["string", "null"], "format": "date-time" },
                "last_ring_at": { "type": ["string", "null"], "format": "date-time" },
                "updated_at": { "type": "string", "format": "date-time" }
            },
            "additionalProperties": false
        }),
    )
    .with_retained(true)
    .with_ephemeral(false)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Whether a UniFi Protect camera is connected, whether motion or a smart detection is active, and when motion and the doorbell button were last reported",
    )
}

/// Payload for `camera.status@1`.
///
/// `online` is required and is never guessed from silence: it is what the console last said.
/// The three optional flags are `None` when the console did not report them, which is
/// different from `false`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CameraStatus {
    /// Whether the camera is connected.
    pub online: bool,
    /// Whether motion is currently detected, when the console reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub motion_detected: Option<bool>,
    /// Whether a smart detection is currently active, when the console reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smart_detected: Option<bool>,
    /// When motion was last reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_motion_at: Option<DateTime<Utc>>,
    /// When the doorbell button was last pressed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ring_at: Option<DateTime<Utc>>,
    /// When this status was derived.
    pub updated_at: DateTime<Utc>,
}

impl TypedSchema for CameraStatus {
    fn schema_name() -> SchemaName {
        camera_status()
    }

    fn schema_descriptor() -> Schema {
        camera_status_schema()
    }
}

/// Every schema this adapter can emit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnifiSchema {
    /// `presence@1`, for one tracked person's Wi-Fi presence.
    Presence,
    /// `motion@1`, shared with the Home Assistant bridge.
    Motion,
    /// `detection@1`, a smart detection.
    Detection,
    /// `doorbell.ring@1`, a doorbell press.
    DoorbellRing,
    /// `camera.status@1`, owned by this crate.
    CameraStatus,
    /// `availability@1`, this adapter's own source availability.
    Availability,
}

/// The canonical name of `schema`.
pub fn schema_name(schema: UnifiSchema) -> SchemaName {
    match schema {
        UnifiSchema::Presence => presence(),
        UnifiSchema::Motion => motion(),
        UnifiSchema::Detection => detection(),
        UnifiSchema::DoorbellRing => doorbell_ring(),
        UnifiSchema::CameraStatus => camera_status(),
        UnifiSchema::Availability => availability(),
    }
}

/// The descriptor of `schema`, taken from the crate that owns it.
pub fn schema_descriptor(schema: UnifiSchema) -> Schema {
    match schema {
        UnifiSchema::Presence => presence_schema(),
        UnifiSchema::Motion => motion_schema(),
        UnifiSchema::Detection => detection_schema(),
        UnifiSchema::DoorbellRing => doorbell_ring_schema(),
        UnifiSchema::CameraStatus => camera_status_schema(),
        UnifiSchema::Availability => availability_schema(),
    }
}

/// Every schema descriptor this adapter registers on startup.
pub fn unifi_schemas() -> Vec<Schema> {
    unifi_schemas_with_history(CameraEventHistory::default())
}

/// Every schema name this adapter emits.
pub fn unifi_schema_names() -> Vec<SchemaName> {
    unifi_schemas()
        .into_iter()
        .map(|schema| schema.name)
        .collect()
}

/// Every schema descriptor, with `detection@1` and `doorbell.ring@1` kept in history or not
/// as the hub's one rule says.
///
/// Cameras, Frigate, Nest and UniFi Protect all report these two under one definition, so
/// whether they are kept is decided once for the hub ([`CameraEventHistory`]), never per
/// integration. Live only (the default) registers them `ephemeral`, which keeps them away
/// from `Storage` and `Agent` subscribers whatever the grants say. `motion@1` is never
/// touched here: its descriptor is the shared one.
pub fn unifi_schemas_with_history(history: CameraEventHistory) -> Vec<Schema> {
    let mut schemas = vec![
        presence_schema(),
        motion_schema(),
        detection_schema(),
        doorbell_ring_schema(),
        camera_status_schema(),
        availability_schema(),
    ];
    for schema in schemas.iter_mut() {
        if schema.name == detection() || schema.name == doorbell_ring() {
            schema.ephemeral = history.ephemeral();
        }
    }
    schemas
}

/// Payload types of the shared schemas, re-exported so a caller of this crate does not have to
/// depend on the owning crates just to name a payload.
pub use totem_adapter_camera::schemas::Availability;
pub use totem_adapter_camera::schemas::BoundingBox;
pub use totem_adapter_camera::schemas::Detection;
pub use totem_adapter_camera::schemas::DetectionKind;
pub use totem_adapter_camera::schemas::DoorbellRing;
pub use totem_adapter_camera::schemas::MotionEvent;
pub use totem_adapter_presence::schemas::PresenceSourceContribution;
pub use totem_adapter_presence::schemas::PresenceSourceKind;
pub use totem_adapter_presence::schemas::PresenceState;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_five_shared_descriptors_are_the_owners_own() {
        assert_eq!(schema_descriptor(UnifiSchema::Presence), presence_schema());
        assert_eq!(schema_descriptor(UnifiSchema::Motion), motion_schema());
        assert_eq!(
            schema_descriptor(UnifiSchema::Detection),
            detection_schema()
        );
        assert_eq!(
            schema_descriptor(UnifiSchema::DoorbellRing),
            doorbell_ring_schema()
        );
        assert_eq!(
            schema_descriptor(UnifiSchema::Availability),
            availability_schema()
        );
    }

    #[test]
    fn registers_the_six_schemas_this_adapter_owns() {
        let names: Vec<String> = unifi_schema_names()
            .into_iter()
            .map(|name| name.as_str().to_string())
            .collect();
        assert_eq!(
            names,
            vec![
                PRESENCE_SCHEMA.to_string(),
                MOTION_SCHEMA.to_string(),
                DETECTION_SCHEMA.to_string(),
                DOORBELL_RING_SCHEMA.to_string(),
                CAMERA_STATUS_SCHEMA.to_string(),
                AVAILABILITY_SCHEMA.to_string(),
            ]
        );
        for schema in unifi_schemas() {
            assert_eq!(schema.safety, UNIFI_SAFETY_CLASS);
        }
    }

    #[test]
    fn camera_status_is_retained_standard_and_typed() {
        let schema = camera_status_schema();
        assert_eq!(schema.name.as_str(), CAMERA_STATUS_SCHEMA);
        assert!(schema.retained);
        assert!(!schema.ephemeral);
        assert_eq!(schema.safety, SafetyClass::Standard);

        let payload = CameraStatus {
            online: true,
            motion_detected: Some(false),
            smart_detected: None,
            last_motion_at: None,
            last_ring_at: None,
            updated_at: DateTime::<Utc>::from_timestamp_millis(1_700_000_000_000)
                .expect("timestamp"),
        };
        assert_eq!(CameraStatus::schema_name().as_str(), CAMERA_STATUS_SCHEMA);
        let value = serde_json::to_value(&payload).expect("serializes");
        assert_eq!(value["online"], json!(true));
        assert!(value.get("smart_detected").is_none());
        let back: CameraStatus = serde_json::from_value(value).expect("deserializes");
        assert_eq!(back, payload);
    }

    #[test]
    fn privacy_mode_marks_only_the_analytics_schemas_ephemeral() {
        let schemas = unifi_schemas_with_history(CameraEventHistory::LiveOnly);
        for schema in &schemas {
            let ephemeral = schema.name == detection() || schema.name == doorbell_ring();
            assert_eq!(schema.ephemeral, ephemeral, "{}", schema.name.as_str());
        }
        assert_eq!(schemas, unifi_schemas(), "live only is the default");
        let plain = unifi_schemas_with_history(CameraEventHistory::Kept);
        assert!(plain.iter().all(|schema| !schema.ephemeral));
    }

    #[test]
    fn typed_payloads_round_trip() {
        let motion_payload = MotionEvent { detected: true };
        assert_eq!(
            serde_json::to_value(&motion_payload).expect("serializes")["detected"],
            json!(true)
        );
        let availability = Availability::down("console did not answer");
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

        let source = PresenceSourceContribution {
            source_id: "unifi:aa:bb:cc:dd:ee:ff".to_string(),
            kind: PresenceSourceKind::Wifi,
            reported_state: "home".to_string(),
            effective_weight: 0.9,
            age_secs: 0.0,
            detail: Some("wireless".to_string()),
        };
        let state = PresenceState {
            state: "home".to_string(),
            zone: None,
            room: None,
            confidence: 0.9,
            sources: vec![source],
            updated_at: DateTime::<Utc>::from_timestamp_millis(1_700_000_000_000)
                .expect("timestamp"),
        }
        .clamped();
        assert_eq!(state.confidence, 0.9);
    }
}
