//! Versioned schemas and typed payloads for the Presence Adapter.
//!
//! Three public schemas are emitted:
//! - `presence@1` (retained): fused state of one tracked person.
//! - `presence.signal@1` (non-retained, ephemeral): one raw observation from a source.
//! - `presence.house@1` (retained): house-level aggregate beside the SDK's `occupancy@1`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use totem_adapter_sdk::TypedSchema;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

/// Canonical name for `presence@1`.
pub fn presence() -> SchemaName {
    SchemaName::parse("presence@1").expect("static presence@1 schema name is valid")
}

/// Canonical name for `presence.signal@1`.
pub fn presence_signal() -> SchemaName {
    SchemaName::parse("presence.signal@1").expect("static presence.signal@1 schema name is valid")
}

/// Canonical name for `presence.house@1`.
pub fn house_presence() -> SchemaName {
    SchemaName::parse("presence.house@1").expect("static presence.house@1 schema name is valid")
}

/// Descriptor for `presence@1` (retained, `SafetyClass::Standard`).
pub fn presence_schema() -> Schema {
    Schema::new(
        presence(),
        json!({
            "type": "object",
            "required": ["state", "confidence", "sources", "updated_at"],
            "properties": {
                "state": {
                    "type": "string",
                    "description": "\"home\", \"away\", or \"zone:<name>\""
                },
                "zone": { "type": "string" },
                "room": { "type": "string" },
                "confidence": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "sources": {
                    "type": "array",
                    "maxItems": 32,
                    "items": {
                        "type": "object",
                        "required": ["source_id", "kind", "reported_state", "effective_weight", "age_secs"],
                        "properties": {
                            "source_id": { "type": "string" },
                            "kind": { "type": "string", "enum": ["gps", "wifi", "ble", "manual"] },
                            "reported_state": { "type": "string" },
                            "effective_weight": { "type": "number", "minimum": 0.0 },
                            "age_secs": { "type": "number", "minimum": 0.0 },
                            "detail": { "type": "string" }
                        }
                    }
                },
                "updated_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Fused multi-source presence and zone state for one tracked person")
}

/// Descriptor for `presence.signal@1` (non-retained, `SafetyClass::Standard`).
pub fn presence_signal_schema() -> Schema {
    Schema::new(
        presence_signal(),
        json!({
            "type": "object",
            "required": ["source_id", "signal"],
            "properties": {
                "source_id": { "type": "string", "maxLength": 64 },
                "observed_at": { "type": "string", "format": "date-time" },
                "signal": {
                    "oneOf": [
                        {
                            "type": "object",
                            "required": ["kind", "lat", "lon", "accuracy_m"],
                            "properties": {
                                "kind": { "const": "gps" },
                                "lat": { "type": "number", "minimum": -90.0, "maximum": 90.0 },
                                "lon": { "type": "number", "minimum": -180.0, "maximum": 180.0 },
                                "accuracy_m": { "type": "number", "minimum": 0.0 },
                                "zone_hint": { "type": "string" }
                            }
                        },
                        {
                            "type": "object",
                            "required": ["kind", "connected"],
                            "properties": {
                                "kind": { "const": "wifi" },
                                "connected": { "type": "boolean" },
                                "bssid": { "type": "string" },
                                "ssid": { "type": "string" }
                            }
                        },
                        {
                            "type": "object",
                            "required": ["kind", "detected", "room"],
                            "properties": {
                                "kind": { "const": "ble" },
                                "detected": { "type": "boolean" },
                                "room": { "type": "string" },
                                "rssi": { "type": "integer" }
                            }
                        },
                        {
                            "type": "object",
                            "required": ["kind", "state"],
                            "properties": {
                                "kind": { "const": "manual" },
                                "state": { "type": "string" }
                            }
                        }
                    ]
                }
            }
        }),
    )
    .with_retained(false)
    // Rule 4: raw GPS coordinates and BSSIDs are live-only, so they never reach storage.
    .with_ephemeral(true)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Raw presence observation from one GPS, Wi-Fi, BLE or manual source (ephemeral)",
    )
}

/// Descriptor for `presence.house@1` (retained, `SafetyClass::Standard`).
pub fn house_presence_schema() -> Schema {
    Schema::new(
        house_presence(),
        json!({
            "type": "object",
            "required": ["occupied", "home_count", "tracked_count", "occupants", "updated_at"],
            "properties": {
                "occupied": { "type": "boolean" },
                "home_count": { "type": "integer", "minimum": 0 },
                "tracked_count": { "type": "integer", "minimum": 0 },
                "occupants": {
                    "type": "array",
                    "maxItems": 64,
                    "items": { "type": "string" }
                },
                "updated_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("House-level occupancy aggregate over all tracked people")
}

/// The observation channel a presence signal arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresenceSourceKind {
    /// GPS / geofence geolocation.
    Gps,
    /// Wi-Fi router association.
    Wifi,
    /// BLE beacon / room proximity.
    Ble,
    /// Explicit human override.
    Manual,
}

/// One source's bounded contribution to a fused [`PresenceState`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PresenceSourceContribution {
    /// Stable identifier of the source within a person (never a Totem Thing).
    pub source_id: String,
    /// Observation channel.
    pub kind: PresenceSourceKind,
    /// State this reading voted for: `home`, `away`, or `zone:<name>`.
    pub reported_state: String,
    /// Post-decay weight after accounting for age and reading quality.
    pub effective_weight: f64,
    /// Age of the reading in seconds at fusion time.
    pub age_secs: f64,
    /// Optional bounded human-readable note (no secrets or coordinates).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Fused `presence@1` payload for one tracked person.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PresenceState {
    /// `"home"`, `"away"`, or `"zone:<name>"`.
    pub state: String,
    /// `Some("home")` when home, `Some("<name>")` when in a named zone, else `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// Indoor BLE room when at home, e.g. `Some("office")`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    /// Clamped confidence in `0.0..=1.0`.
    pub confidence: f64,
    /// Bounded list of contributing sources, sorted by `source_id`.
    pub sources: Vec<PresenceSourceContribution>,
    /// Evaluation timestamp.
    pub updated_at: DateTime<Utc>,
}

impl PresenceState {
    /// Clamps `confidence` into the valid `0.0..=1.0` range.
    pub fn clamped(mut self) -> Self {
        self.confidence = if self.confidence.is_finite() {
            self.confidence.clamp(0.0, 1.0)
        } else {
            0.0
        };
        self
    }
}

impl TypedSchema for PresenceState {
    fn schema_name() -> SchemaName {
        presence()
    }

    fn schema_descriptor() -> Schema {
        presence_schema()
    }
}

/// Raw observation accepted as a `presence.signal@1` Request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PresenceSignal {
    /// Stable source identifier such as `phone_gps`, `unifi_wifi`, `office_ble`.
    pub source_id: String,
    /// Observation time; the adapter uses its current time when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<DateTime<Utc>>,
    /// Channel-specific observation payload.
    pub signal: SignalPayload,
}

impl TypedSchema for PresenceSignal {
    fn schema_name() -> SchemaName {
        presence_signal()
    }

    fn schema_descriptor() -> Schema {
        presence_signal_schema()
    }
}

/// Tagged channel-specific observation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SignalPayload {
    /// GPS fix with accuracy and an optional user-supplied zone hint.
    Gps {
        lat: f64,
        lon: f64,
        accuracy_m: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        zone_hint: Option<String>,
    },
    /// Wi-Fi association state.
    Wifi {
        connected: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bssid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ssid: Option<String>,
    },
    /// BLE proximity in a named room.
    Ble {
        detected: bool,
        room: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rssi: Option<i16>,
    },
    /// Explicit manual override.
    Manual { state: String },
}

/// House-level `presence.house@1` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HousePresenceState {
    /// `true` when at least one tracked person is fused as home.
    pub occupied: bool,
    /// Number of tracked people currently home.
    pub home_count: usize,
    /// Number of configured tracked people.
    pub tracked_count: usize,
    /// Sorted slugs of people currently home.
    pub occupants: Vec<String>,
    /// Evaluation timestamp.
    pub updated_at: DateTime<Utc>,
}

impl TypedSchema for HousePresenceState {
    fn schema_name() -> SchemaName {
        house_presence()
    }

    fn schema_descriptor() -> Schema {
        house_presence_schema()
    }
}

/// Validation failure for an untrusted [`PresenceSignal`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SignalValidationError {
    #[error("source_id must be 1..=64 characters of [a-z0-9_.:-]")]
    InvalidSourceId,
    #[error("GPS latitude must be finite and within [-90, 90]")]
    InvalidLatitude,
    #[error("GPS longitude must be finite and within [-180, 180]")]
    InvalidLongitude,
    #[error("GPS accuracy must be finite, non-negative and <= 100000 metres")]
    InvalidAccuracy,
    #[error("zone hint must be a valid zone name")]
    InvalidZoneHint,
    #[error("Wi-Fi field exceeds its maximum length")]
    InvalidWifiField,
    #[error("BLE room must be 1..=32 characters of [a-z0-9_-]")]
    InvalidRoom,
    #[error("BLE RSSI must be within [-200, 10] dBm")]
    InvalidRssi,
    #[error("manual state must be 'home', 'away' or 'zone:<name>'")]
    InvalidManualState,
}

/// Returns `true` for a lowercase person slug (`[a-z0-9_-]{1,32}`).
pub fn is_valid_person_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 32
        && slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
}

/// Returns `true` for a lowercase zone or room name (`[a-z0-9_-]{1,32}`).
pub fn is_valid_zone_token(name: &str) -> bool {
    is_valid_person_slug(name)
}

/// Returns `true` for a valid fused state spelling (`home`, `away`, `zone:<name>`).
pub fn is_valid_presence_state(state: &str) -> bool {
    matches!(state, "home" | "away") || state.strip_prefix("zone:").is_some_and(is_valid_zone_token)
}

fn is_valid_source_id(source_id: &str) -> bool {
    !source_id.is_empty()
        && source_id.len() <= 64
        && source_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
}

fn bounded_text(value: &str, max_len: usize) -> bool {
    !value.is_empty() && value.len() <= max_len && !value.chars().any(|c| c.is_control())
}

impl PresenceSignal {
    /// Validates every field before a signal is allowed to enter the fusion engine.
    pub fn validate(&self) -> Result<(), SignalValidationError> {
        if !is_valid_source_id(&self.source_id) {
            return Err(SignalValidationError::InvalidSourceId);
        }
        match &self.signal {
            SignalPayload::Gps {
                lat,
                lon,
                accuracy_m,
                zone_hint,
            } => {
                if !lat.is_finite() || !(-90.0..=90.0).contains(lat) {
                    return Err(SignalValidationError::InvalidLatitude);
                }
                if !lon.is_finite() || !(-180.0..=180.0).contains(lon) {
                    return Err(SignalValidationError::InvalidLongitude);
                }
                if !accuracy_m.is_finite() || *accuracy_m < 0.0 || *accuracy_m > 100_000.0 {
                    return Err(SignalValidationError::InvalidAccuracy);
                }
                if zone_hint
                    .as_deref()
                    .is_some_and(|hint| !is_valid_zone_token(hint))
                {
                    return Err(SignalValidationError::InvalidZoneHint);
                }
            }
            SignalPayload::Wifi { bssid, ssid, .. } => {
                if bssid
                    .as_deref()
                    .is_some_and(|value| !bounded_text(value, 32))
                    || ssid
                        .as_deref()
                        .is_some_and(|value| !bounded_text(value, 64))
                {
                    return Err(SignalValidationError::InvalidWifiField);
                }
            }
            SignalPayload::Ble { room, rssi, .. } => {
                if !is_valid_zone_token(room) {
                    return Err(SignalValidationError::InvalidRoom);
                }
                if rssi.is_some_and(|value| !(-200..=10).contains(&value)) {
                    return Err(SignalValidationError::InvalidRssi);
                }
            }
            SignalPayload::Manual { state } => {
                if !is_valid_presence_state(state) {
                    return Err(SignalValidationError::InvalidManualState);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gps(lat: f64, lon: f64, accuracy_m: f64) -> PresenceSignal {
        PresenceSignal {
            source_id: "phone_gps".to_string(),
            observed_at: None,
            signal: SignalPayload::Gps {
                lat,
                lon,
                accuracy_m,
                zone_hint: None,
            },
        }
    }

    #[test]
    fn validates_gps_ranges_and_finite_values() {
        assert!(gps(52.0, 4.0, 10.0).validate().is_ok());
        assert_eq!(
            gps(f64::NAN, 4.0, 10.0).validate(),
            Err(SignalValidationError::InvalidLatitude)
        );
        assert_eq!(
            gps(52.0, f64::INFINITY, 10.0).validate(),
            Err(SignalValidationError::InvalidLongitude)
        );
        assert_eq!(
            gps(52.0, 4.0, -1.0).validate(),
            Err(SignalValidationError::InvalidAccuracy)
        );
        assert_eq!(
            gps(91.0, 4.0, 10.0).validate(),
            Err(SignalValidationError::InvalidLatitude)
        );
    }

    #[test]
    fn validates_manual_states_and_rooms() {
        let manual = |state: &str| PresenceSignal {
            source_id: "manual".to_string(),
            observed_at: None,
            signal: SignalPayload::Manual {
                state: state.to_string(),
            },
        };
        assert!(manual("home").validate().is_ok());
        assert!(manual("zone:work").validate().is_ok());
        assert_eq!(
            manual("Zone:Work").validate(),
            Err(SignalValidationError::InvalidManualState)
        );

        let ble = |room: &str| PresenceSignal {
            source_id: "office_ble".to_string(),
            observed_at: None,
            signal: SignalPayload::Ble {
                detected: true,
                room: room.to_string(),
                rssi: Some(-60),
            },
        };
        assert!(ble("office").validate().is_ok());
        assert_eq!(
            ble("Office 1").validate(),
            Err(SignalValidationError::InvalidRoom)
        );
    }
}
