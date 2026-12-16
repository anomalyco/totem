//! Identity and liveness on the shared diagnostics stream.

use chrono::{DateTime, Utc};
use serde::{de::Error, Deserialize, Deserializer, Serialize};

use crate::{Path, ThingId};

/// A diagnostic names a path and its exact occupant. A replacement may reuse
/// the path, so the server must authorize both before forwarding the fact.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct HealthSubject {
    #[serde(rename = "subject_path")]
    pub path: Path,
    #[serde(rename = "subject_thing_id", deserialize_with = "thing_id")]
    pub thing_id: ThingId,
}

// Diagnostics uses ThingId's display form, unlike the normal event envelope.
// Preserve the server's exact wire comparison, including canonical UUIDs.
fn thing_id<'de, D: Deserializer<'de>>(de: D) -> Result<ThingId, D::Error> {
    let text = String::deserialize(de)?;
    let (id, generation) = text.split_once('#').ok_or_else(|| D::Error::custom("missing generation"))?;
    let subject = ThingId {
        id: id.parse().map_err(D::Error::custom)?,
        generation: generation.parse().map_err(D::Error::custom)?,
    };
    if subject.generation == 0 || subject.to_string() != text {
        return Err(D::Error::custom("invalid health subject"));
    }
    Ok(subject)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Liveness {
    Online,
    Stale,
    Offline,
}

/// Only the fields a client may project onto the visible subject. Ignore
/// malformed optional telemetry without losing the liveness transition.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DeviceHealth {
    #[serde(flatten)]
    pub subject: HealthSubject,
    pub state: Liveness,
    #[serde(default, deserialize_with = "crate::optional_field")]
    pub last_seen: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "crate::optional_field")]
    pub evaluated_at: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "crate::optional_field")]
    pub missed_intervals: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn subject_requires_a_valid_path_and_canonical_identity() {
        let id = ThingId::mint().mint_replacement();
        let mut payload = json!({"subject_path":"/home/lamp","subject_thing_id":id.to_string()});
        assert_eq!(HealthSubject::deserialize(&payload).unwrap().thing_id, id);
        for suffix in ["", "#", "#0", "#02", "#+2", "#2#3", "#18446744073709551616"] {
            payload["subject_thing_id"] = json!(format!("{}{suffix}", id.id));
            assert!(HealthSubject::deserialize(&payload).is_err(), "{suffix}");
        }
        payload["subject_thing_id"] = json!(id.to_string());
        payload["subject_path"] = json!("/home/../lamp");
        assert!(HealthSubject::deserialize(&payload).is_err());
    }

    #[test]
    fn invalid_metadata_cannot_hide_a_transition_or_invent_a_state() {
        let mut payload = json!({
            "subject_path": "/home/lamp", "subject_thing_id": ThingId::mint().to_string(),
            "state":"stale", "last_seen":"invalid", "missed_intervals":-1,
            "evaluated_at":"2026-01-01T00:00:00Z"
        });
        let health = DeviceHealth::deserialize(&payload).unwrap();
        assert_eq!(health.state, Liveness::Stale);
        assert!(health.evaluated_at.is_some());
        assert!(health.last_seen.is_none() && health.missed_intervals.is_none());
        payload["state"] = json!("unknown");
        assert!(DeviceHealth::deserialize(&payload).is_err());
    }
}
