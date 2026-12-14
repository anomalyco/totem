//! A device as the hub lists it at `GET /v1/paths`, in the plain shape the routine reader and
//! builder read.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Immutable Thing identity (`UUIDv7` + monotonic `generation`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ThingId {
    pub id: String,
    pub generation: u64,
}

/// Snapshot of a mounted Thing returned by `GET /v1/paths`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThingRecord {
    pub thing_id: ThingId,
    pub primary_path: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub schemas_emitted: Vec<String>,
    #[serde(default)]
    pub schemas_accepted: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub mount_timestamps: BTreeMap<String, String>,
}

