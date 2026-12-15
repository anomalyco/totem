//! Scenes: save current or requested Thing states and restore them on demand.
//!
//! A [`SceneSpec`] is a named, bounded set of [`SceneEntry`] values: one
//! `(path, schema, payload)` setting per Thing and schema, together with its
//! monotonic [`Provenance`]. Activating a Scene derives one correlated `Request`
//! per entry so every participating adapter restores its own Thing.
//!
//! Everything here is pure data plus bounded in-memory bookkeeping:
//! - [`SceneStateCache`] keeps the latest observed Fact per `(path, schema)` with
//!   least-recently-observed eviction so state tracking can never grow without bound.
//! - [`SceneStore`] keeps at most [`MAX_SCENES`] Scenes, evicting the oldest insert.
//! - [`build_scene_activation_events`] resolves each entry's `ThingId`
//!   authoritatively from its path and *skips* (never substitutes) unresolved
//!   targets, while preserving causality and monotonically merging provenance so
//!   activating a Scene captured from untrusted input can never launder taint.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wrath_adapter_sdk::wrath_core::{
    CorrelationId, Event, EventKind, GrantTarget, Origin, Path, PrincipalId, Provenance,
    SafetyClass, Schema, SchemaName, SchemaPattern, ThingId,
};

use crate::spec::{MAX_FLOW_REQUEST_DEADLINE_MS, MIN_FLOW_REQUEST_DEADLINE_MS};

/// Management schema names owned by the Scene surface of the Flow Engine Adapter.
pub const SCENE_CAPTURE_REQUEST_SCHEMA: &str = "scene.capture.request@1";
pub const SCENE_CAPTURE_RESPONSE_SCHEMA: &str = "scene.capture.response@1";
pub const SCENE_ACTIVATE_REQUEST_SCHEMA: &str = "scene.activate.request@1";
pub const SCENE_ACTIVATE_RESPONSE_SCHEMA: &str = "scene.activate.response@1";
pub const SCENE_LIST_REQUEST_SCHEMA: &str = "scene.list.request@1";
pub const SCENE_LIST_RESPONSE_SCHEMA: &str = "scene.list.response@1";
pub const SCENE_REMOVE_REQUEST_SCHEMA: &str = "scene.remove.request@1";
pub const SCENE_REMOVE_RESPONSE_SCHEMA: &str = "scene.remove.response@1";
pub const SCENE_RENAME_REQUEST_SCHEMA: &str = "scene.rename.request@1";
pub const SCENE_RENAME_RESPONSE_SCHEMA: &str = "scene.rename.response@1";

/// Maximum number of Scenes retained by a [`SceneStore`].
pub const MAX_SCENES: usize = 64;

/// Maximum number of entries in a single Scene.
pub const MAX_SCENE_ENTRIES: usize = 64;

/// Maximum length of a Scene id in characters.
pub const MAX_SCENE_ID_LEN: usize = 64;

/// Maximum length of a Scene display name in characters.
pub const MAX_SCENE_NAME_LEN: usize = 96;

/// Maximum serialized size of one captured entry payload in bytes.
pub const MAX_SCENE_ENTRY_PAYLOAD_BYTES: usize = 8 * 1024;

/// Maximum number of `(path, schema)` keys tracked by a [`SceneStateCache`].
pub const MAX_SCENE_STATE_KEYS: usize = 4_096;

/// Default number of concurrent activation Requests dispatched per Scene.
pub const DEFAULT_SCENE_ACTIVATE_CONCURRENCY: usize = 4;

/// Hard cap on concurrent activation Requests dispatched per Scene.
pub const MAX_SCENE_ACTIVATE_CONCURRENCY: usize = 8;

pub fn scene_capture_request_schema_name() -> SchemaName {
    SchemaName::parse(SCENE_CAPTURE_REQUEST_SCHEMA).expect("static schema valid")
}

pub fn scene_capture_response_schema_name() -> SchemaName {
    SchemaName::parse(SCENE_CAPTURE_RESPONSE_SCHEMA).expect("static schema valid")
}

pub fn scene_activate_request_schema_name() -> SchemaName {
    SchemaName::parse(SCENE_ACTIVATE_REQUEST_SCHEMA).expect("static schema valid")
}

pub fn scene_activate_response_schema_name() -> SchemaName {
    SchemaName::parse(SCENE_ACTIVATE_RESPONSE_SCHEMA).expect("static schema valid")
}

pub fn scene_list_request_schema_name() -> SchemaName {
    SchemaName::parse(SCENE_LIST_REQUEST_SCHEMA).expect("static schema valid")
}

pub fn scene_remove_request_schema_name() -> SchemaName {
    SchemaName::parse(SCENE_REMOVE_REQUEST_SCHEMA).expect("static schema valid")
}

pub fn scene_remove_response_schema_name() -> SchemaName {
    SchemaName::parse(SCENE_REMOVE_RESPONSE_SCHEMA).expect("static schema valid")
}

pub fn scene_list_response_schema_name() -> SchemaName {
    SchemaName::parse(SCENE_LIST_RESPONSE_SCHEMA).expect("static schema valid")
}

pub fn scene_rename_request_schema_name() -> SchemaName {
    SchemaName::parse(SCENE_RENAME_REQUEST_SCHEMA).expect("static schema valid")
}

pub fn scene_rename_response_schema_name() -> SchemaName {
    SchemaName::parse(SCENE_RENAME_RESPONSE_SCHEMA).expect("static schema valid")
}

/// Activity for a scene with settings that failed or went unanswered.
pub const SCENE_RUN_SCHEMA: &str = "scene.run@1";

/// The `scene.run@1` schema name.
pub fn scene_run_schema_name() -> SchemaName {
    SchemaName::parse(SCENE_RUN_SCHEMA).expect("static schema valid")
}

/// The `scene.run@1` payload: the scene, and each refused setting with why.
pub fn scene_run_payload(id: &str, name: &str, refused: &[SceneRefused]) -> Value {
    json!({ "scene_id": id, "scene_name": name, "refused": refused })
}

pub fn scene_management_schemas() -> Vec<Schema> {
    vec![
        Schema::new(
            scene_run_schema_name(),
            json!({
                "type": "object",
                "required": ["scene_id", "scene_name", "refused"],
                "properties": {
                    "scene_id": { "type": "string" },
                    "scene_name": { "type": "string" },
                    "no_answer_paths": { "type": "array", "items": { "type": "string" } },
                    "unresolved_paths": { "type": "array", "items": { "type": "string" } },
                    "not_sent_paths": { "type": "array", "items": { "type": "string" } },
                    "refused": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["path", "reason"],
                            "properties": { "path": { "type": "string" }, "reason": { "type": "string" } }
                        }
                    }
                }
            }),
        )
        .with_retained(false)
        .with_description("Scene settings that were refused, unanswered, not sent or missing a device"),
        Schema::new(
            scene_capture_request_schema_name(),
            json!({ "type": "object", "required": ["id", "name"] }),
        )
        .with_safety(SafetyClass::Standard)
        .with_description("Request to save current or explicit settings as a named Scene"),
        Schema::new(
            scene_capture_response_schema_name(),
            json!({ "type": "object", "required": ["ok", "id", "entries", "scenes"] }),
        )
        .with_safety(SafetyClass::Standard)
        .with_description("Confirmation response reporting how many entries a Scene captured"),
        Schema::new(
            scene_activate_request_schema_name(),
            json!({ "type": "object", "required": ["id"] }),
        )
        .with_safety(SafetyClass::Standard)
        .with_description("Request to restore every Thing state recorded in a stored Scene"),
        Schema::new(
            scene_activate_response_schema_name(),
            json!({
                "type": "object",
                "required": ["ok", "id", "requested", "confirmed", "rejected", "unresolved"]
            }),
        )
        .with_safety(SafetyClass::Standard)
        .with_description("Confirmation response reporting the outcome of a Scene activation"),
        Schema::new(
            scene_list_request_schema_name(),
            json!({ "type": "object" }),
        )
        .with_safety(SafetyClass::Standard)
        .with_description("Request to list every Scene currently stored"),
        Schema::new(
            scene_list_response_schema_name(),
            json!({ "type": "object", "required": ["ok", "scenes"] }),
        )
        .with_safety(SafetyClass::Standard)
        .with_description("Response containing every Scene currently stored"),
        Schema::new(
            scene_remove_request_schema_name(),
            json!({ "type": "object", "required": ["id"] }),
        )
        .with_safety(SafetyClass::Standard)
        .with_description("Request to delete a captured Scene by id"),
        Schema::new(
            scene_remove_response_schema_name(),
            json!({ "type": "object", "required": ["ok", "id", "removed", "scenes"] }),
        )
        .with_description("Confirmation response for scene.remove.request@1"),
        Schema::new(
            scene_rename_request_schema_name(),
            json!({ "type": "object", "required": ["id", "name"] }),
        )
        .with_safety(SafetyClass::Standard)
        .with_description(
            "Request to change a stored Scene's display name without re-capturing it",
        ),
        Schema::new(
            scene_rename_response_schema_name(),
            json!({ "type": "object", "required": ["ok", "id", "renamed"] }),
        )
        .with_description("Confirmation response for scene.rename.request@1"),
    ]
}

/// One captured Thing state inside a Scene.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneEntry {
    pub target_path: Path,
    pub schema: SchemaName,
    pub payload: Value,
    /// Monotonic provenance of the observation this entry was captured from, so
    /// activating a Scene captured from untrusted input can never launder taint.
    #[serde(default)]
    pub provenance: Provenance,
}

impl SceneEntry {
    /// Only absolute settings, never a toggle, a reading, or another command
    /// hidden alongside a valid field. Request-only dimmers use percent.
    pub(crate) fn valid_setting(&self) -> bool {
        use wrath_adapter_sdk::schemas::{home_safety::COMMAND_RANGES, parse_color_payload};

        let Some(fields) = self.payload.as_object() else { return false };
        let family = self.schema.family();
        let setter = family.strip_suffix(".request").unwrap_or(family);
        if self.schema.major() != 1 {
            return false;
        }
        match setter {
            power if crate::toggle::POWER_FAMILIES.contains(&power) => {
                fields.len() == 1 && fields.get("on").is_some_and(Value::is_boolean)
            }
            "brightness" | "color_temp" => {
                let field = if setter == "brightness" { "level" } else { "kelvin" };
                let Some(value) = fields.get(field).and_then(Value::as_f64) else { return false };
                let units = if setter == "brightness" { family } else { setter };
                fields.len() == 1 && COMMAND_RANGES.iter().any(|rule| {
                    rule.family == units && rule.field == field && (rule.min..=rule.max).contains(&value)
                        && (!rule.integral || fields[field].is_u64())
                })
            }
            "color" => {
                let keys = |allowed: &[&str]| fields.keys().all(|key| allowed.contains(&key.as_str()));
                (keys(&["hue", "saturation"]) || keys(&["r", "g", "b"]) || keys(&["hex"]))
                    && !fields.values().any(Value::is_null)
                    && parse_color_payload(&self.payload).is_ok()
            }
            _ => false,
        }
    }
}

/// A named, bounded snapshot of Thing states that can be restored on demand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneSpec {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub entries: Vec<SceneEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_at: Option<DateTime<Utc>>,
    /// Principal that captured this Scene, so an activation can be attributed and one
    /// principal cannot silently overwrite another principal's Scene.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_by: Option<PrincipalId>,
    /// Provenance of the capturing request, merged monotonically into every activation
    /// so a Scene authored by a tainted or LLM-derived principal can never activate clean.
    #[serde(default)]
    pub capture_provenance: Provenance,
}

impl SceneSpec {
    /// Validates only the Scene identity fields, so a caller can reject a malformed
    /// request BEFORE reading any state.
    pub fn validate_identity(id: &str, name: &str) -> Result<(), String> {
        validate_scene_identity(id, name)
    }

    /// Validates the Scene id, display name, entry count and every entry payload bound.
    pub fn validate(&self) -> Result<(), String> {
        validate_scene_identity(&self.id, &self.name)?;
        if self.entries.len() > MAX_SCENE_ENTRIES {
            return Err(format!(
                "scene entries ({}) exceeds cap ({MAX_SCENE_ENTRIES})",
                self.entries.len()
            ));
        }
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.target_path.as_str().trim().is_empty() {
                return Err(format!("scene entry {idx} target_path must be non-empty"));
            }
            let encoded_len = match serde_json::to_vec(&entry.payload) {
                Ok(bytes) => bytes.len(),
                Err(err) => {
                    return Err(format!(
                        "scene entry {idx} payload is not serializable: {err}"
                    ));
                }
            };
            if encoded_len > MAX_SCENE_ENTRY_PAYLOAD_BYTES {
                return Err(format!(
                    "scene entry {idx} payload bytes ({encoded_len}) exceeds cap ({MAX_SCENE_ENTRY_PAYLOAD_BYTES})"
                ));
            }
        }
        Ok(())
    }
}

/// Shared identity validation for Scene ids and display names.
fn validate_scene_identity(id: &str, name: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err("scene id must be non-empty".to_string());
    }
    if id.chars().count() > MAX_SCENE_ID_LEN {
        return Err(format!(
            "scene id length ({}) exceeds cap ({MAX_SCENE_ID_LEN})",
            id.chars().count()
        ));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(
            "scene id must contain only ASCII letters, digits, '.', '_' or '-'".to_string(),
        );
    }
    if name.trim().is_empty() {
        return Err("scene name must be non-empty".to_string());
    }
    if name.chars().count() > MAX_SCENE_NAME_LEN {
        return Err(format!(
            "scene name length ({}) exceeds cap ({MAX_SCENE_NAME_LEN})",
            name.chars().count()
        ));
    }
    Ok(())
}

/// Payload of `scene.capture.request@1`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct SceneCaptureRequest {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<GrantTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schemas: Option<Vec<SchemaPattern>>,
    /// Exact device paths for a live capture across rooms or integrations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths: Option<BTreeSet<Path>>,
    /// Explicit targets instead of current reports. All settings must be usable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entries: Option<Vec<SceneEntry>>,
}

/// Payload of `scene.capture.response@1`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SceneCaptureResponse {
    pub ok: bool,
    pub id: String,
    pub entries: usize,
    pub scenes: usize,
    /// `true` when the capture hit the entry cap while more states were available.
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The Scene as stored, on success, so a storage adapter can keep it across restarts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scene: Option<SceneSpec>,
    /// How many devices the Scene sets (`entries` counts settings; a device can have several).
    #[serde(default)]
    pub devices: usize,
    /// Devices whose state was seen but left out, each with why.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<SceneLeftOut>,
    /// How many states were left out because this access may not set them back. Never their
    /// paths: those would tell the caller about devices it may not see.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub not_allowed: usize,
}

fn is_zero(count: &usize) -> bool {
    *count == 0
}

/// Payload of `scene.remove.request@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneRemoveRequest {
    pub id: String,
}

/// Payload of `scene.remove.response@1`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SceneRemoveResponse {
    pub ok: bool,
    pub id: String,
    pub removed: bool,
    pub scenes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Payload of `scene.rename.request@1`: a new display name, nothing else changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneRenameRequest {
    pub id: String,
    pub name: String,
}

/// Payload of `scene.rename.response@1`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SceneRenameResponse {
    pub ok: bool,
    pub id: String,
    /// `true` when a stored Scene now carries the new name.
    pub renamed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The renamed Scene as stored, so a storage adapter can keep the new name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scene: Option<SceneSpec>,
}

/// Payload of `scene.activate.request@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneActivateRequest {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u64>,
}

/// Payload of `scene.activate.response@1`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SceneActivateResponse {
    pub ok: bool,
    pub id: String,
    pub requested: usize,
    /// Settings a device confirmed.
    pub confirmed: usize,
    /// Devices that answered successfully, once per path. A different
    /// setting on the same path can still be refused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confirmed_paths: Vec<String>,
    /// Settings a device (or the hub) refused: they were not applied.
    pub rejected: usize,
    pub unresolved: usize,
    /// Settings sent whose answer did not come in time: the device may have applied them.
    #[serde(default)]
    pub no_answer: usize,
    /// Settings never sent, because the scene's time ran out (or the hub stopped) first.
    #[serde(default)]
    pub not_sent: usize,
    /// The devices, by path, that refused a setting. Each is listed once, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused_paths: Vec<String>,
    /// The devices, by path, sent a setting whose answer did not come in time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub no_answer_paths: Vec<String>,
    /// The devices, by path, never sent a setting because the time ran out first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_sent_paths: Vec<String>,
    /// The devices, by path, that are no longer in the hub.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved_paths: Vec<String>,
    /// Settings for a lock, garage door, cover, valve or the alarm that wait for a person to
    /// allow them: they happen if, and only if, someone allows them in time.
    #[serde(default)]
    pub waiting_approval: usize,
    /// The devices, by path, whose setting waits for a person to allow it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waiting_approval_paths: Vec<String>,
    /// Each refused setting, by device path, with why in words.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused: Vec<SceneRefused>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl SceneActivateResponse {
    /// A missing answer is not a refusal: the device may already have applied the setting.
    pub(crate) fn failure_activity(&self, name: &str) -> Option<Value> {
        if self.rejected + self.no_answer + self.not_sent + self.unresolved == 0 {
            return None;
        }
        let mut payload = scene_run_payload(&self.id, name, &self.refused);
        for (key, paths) in [
            ("no_answer_paths", &self.no_answer_paths),
            ("not_sent_paths", &self.not_sent_paths),
            ("unresolved_paths", &self.unresolved_paths),
        ] {
            if !paths.is_empty() {
                payload[key] = json!(paths);
            }
        }
        Some(payload)
    }
}

/// A setting a device refused when a scene was activated, and why, in words.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SceneRefused {
    pub path: String,
    pub reason: String,
}

/// Payload of `scene.list.request@1`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SceneListRequest {}

/// Payload of `scene.list.response@1`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct SceneListResponse {
    pub ok: bool,
    pub scenes: Vec<SceneSpec>,
    /// For each scene (by id) that sets a device no longer in the hub, those devices' paths.
    /// Activating it sets the rest and names these as gone.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub gone: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Latest observed state for one `(path, schema)` pair.
#[derive(Debug, Clone)]
struct ObservedState {
    path: Path,
    schema: SchemaName,
    thing_id: ThingId,
    payload: Value,
    provenance: Provenance,
    observed_seq: u64,
}

/// Bounded latest-observed-state cache used to capture Scenes.
///
/// Keys on `(path, schema)`, stores the observed `ThingId` (so capture can match
/// a [`GrantTarget`] that pins identity) plus payload and provenance, and evicts
/// the least-recently-observed key once `capacity` is reached.
#[derive(Debug, Clone)]
pub struct SceneStateCache {
    capacity: usize,
    sequence: u64,
    // Concurrent snapshot readers share unchanged payloads across revisions.
    entries: BTreeMap<(String, String), Arc<ObservedState>>,
    /// Schema names that must never be cached (ephemeral schemas are live-only).
    blocked_schemas: BTreeSet<String>,
}

impl Default for SceneStateCache {
    fn default() -> Self {
        Self::new(MAX_SCENE_STATE_KEYS)
    }
}

impl SceneStateCache {
    /// Creates a cache bounded by `capacity` (clamped to `[1, MAX_SCENE_STATE_KEYS]`).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.clamp(1, MAX_SCENE_STATE_KEYS),
            sequence: 0,
            entries: BTreeMap::new(),
            blocked_schemas: BTreeSet::new(),
        }
    }

    /// Replaces the set of schema names that are never cached.
    ///
    /// `ephemeral` schemas are live-only: caching one would let a
    /// later Scene capture republish it inside a non-ephemeral response.
    pub fn set_blocked_schemas(&mut self, schemas: impl IntoIterator<Item = String>) {
        self.blocked_schemas = schemas.into_iter().collect();
        // Purge anything already cached under a newly blocked schema.
        let blocked = self.blocked_schemas.clone();
        self.entries
            .retain(|(_, schema), _| !blocked.contains(schema.as_str()));
    }

    /// Returns `true` when `schema` is blocked from caching.
    pub fn is_blocked(&self, schema: &str) -> bool {
        self.blocked_schemas.contains(schema)
    }

    /// Forgets every state `mounted` says no longer belongs to a Thing in the hub (given the
    /// path and the Thing that reported it): a device removed, or its integration, is no
    /// reading any more.
    pub fn forget_unless(&mut self, mut mounted: impl FnMut(&Path, ThingId) -> bool) {
        self.entries.retain(|_, state| mounted(&state.path, state.thing_id));
    }

    /// A condition may only read a report if its Thing is still mounted at that path.
    pub(crate) fn mounted<'a>(
        &'a self,
        mounted: impl Fn(&Path, ThingId) -> bool + 'a,
    ) -> impl crate::conditions::StateLookup + 'a {
        struct Mounted<'a, F>(&'a SceneStateCache, F);
        impl<F: Fn(&Path, ThingId) -> bool> crate::conditions::StateLookup for Mounted<'_, F> {
            fn latest(&self, path: &Path, schema: &SchemaName) -> Option<Value> {
                self.0.entries.get(&(path.to_string(), schema.to_string()))
                    .filter(|s| self.1(&s.path, s.thing_id)).map(|s| s.payload.clone())
            }

            fn latest_of_schema(&self, schema: &SchemaName) -> Option<Value> {
                self.0.entries.values().find(|s| &s.schema == schema && self.1(&s.path, s.thing_id))
                    .map(|s| s.payload.clone())
            }
        }
        Mounted(self, mounted)
    }

    /// Records the latest Fact payload per `(path, schema)` together with its provenance.
    /// Non-Fact events are ignored. Payloads larger than
    /// [`MAX_SCENE_ENTRY_PAYLOAD_BYTES`] are skipped.
    pub fn observe(&mut self, event: &Event) {
        if !matches!(event.kind, EventKind::Fact) {
            return;
        }
        if self.blocked_schemas.contains(event.schema.as_str()) {
            return;
        }

        let payload_bytes = match serde_json::to_vec(&event.payload) {
            Ok(bytes) => bytes.len(),
            Err(err) => {
                tracing::debug!(
                    path = %event.path,
                    schema = %event.schema,
                    error = %err,
                    "skipped scene state observation with unserializable payload"
                );
                return;
            }
        };
        if payload_bytes > MAX_SCENE_ENTRY_PAYLOAD_BYTES {
            tracing::debug!(
                path = %event.path,
                schema = %event.schema,
                bytes = payload_bytes,
                "skipped scene state observation larger than the per-entry cap"
            );
            return;
        }

        self.sequence = self.sequence.saturating_add(1);
        let record = Arc::new(ObservedState {
            path: event.path.clone(),
            schema: event.schema.clone(),
            thing_id: event.thing_id,
            payload: event.payload.clone(),
            provenance: event.provenance,
            observed_seq: self.sequence,
        });

        let key = (
            event.path.as_str().to_string(),
            event.schema.as_str().to_string(),
        );
        if let Some(slot) = self.entries.get_mut(&key) {
            *slot = record;
            return;
        }

        if self.entries.len() >= self.capacity {
            if let Some(lru_key) = self
                .entries
                .iter()
                .min_by_key(|(_, state)| state.observed_seq)
                .map(|(key, _)| key.clone())
            {
                self.entries.remove(&lru_key);
            }
        }
        self.entries.insert(key, record);
    }

    /// Deterministic snapshot of entries matching `target` and any of `schemas`,
    /// capped at `limit` (and never above [`MAX_SCENE_ENTRIES`]).
    ///
    /// An empty `schemas` slice means "any schema". Results are ordered by path
    /// then schema.
    pub fn capture(
        &self,
        target: &GrantTarget,
        schemas: &[SchemaPattern],
        limit: usize,
    ) -> Vec<SceneEntry> {
        self.capture_with_truncation(target, schemas, None, limit).0
    }

    /// Like [`Self::capture`], also reporting whether more matching states were
    /// available beyond the cap.
    pub fn capture_with_truncation(
        &self,
        target: &GrantTarget,
        schemas: &[SchemaPattern],
        paths: Option<&BTreeSet<Path>>,
        limit: usize,
    ) -> (Vec<SceneEntry>, bool) {
        let cap = limit.min(MAX_SCENE_ENTRIES);
        let mut out: Vec<SceneEntry> = Vec::new();
        let mut truncated = false;
        for state in self.entries.values() {
            if !target.matches(state.thing_id, &state.path)
                || paths.is_some_and(|paths| !paths.contains(&state.path))
            {
                continue;
            }
            if !schemas.is_empty() && !schemas.iter().any(|p| p.matches(&state.schema)) {
                continue;
            }
            if out.len() >= cap {
                truncated = true;
                break;
            }
            out.push(SceneEntry {
                target_path: state.path.clone(),
                schema: state.schema.clone(),
                payload: state.payload.clone(),
                provenance: state.provenance,
            });
        }
        (out, truncated)
    }

    /// The latest payload reported at `path` under `schema`, if one was observed.
    pub fn latest(&self, path: &Path, schema: &SchemaName) -> Option<&Value> {
        self.entries
            .get(&(path.as_str().to_string(), schema.as_str().to_string()))
            .map(|state| &state.payload)
    }

    /// The latest payload reported under `schema` by the first path (in path order) that
    /// reported it, if any.
    pub fn latest_of_schema(&self, schema: &SchemaName) -> Option<&Value> {
        self.entries
            .iter()
            .find(|((_, s), _)| s == schema.as_str())
            .map(|(_, state)| &state.payload)
    }

    /// Number of tracked `(path, schema)` keys.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when nothing has been observed yet.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Drops every observed state.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Bounded in-memory Scene registry (insertion-ordered eviction when full).
#[derive(Debug, Clone)]
pub struct SceneStore {
    capacity: usize,
    scenes: Vec<SceneSpec>,
}

impl Default for SceneStore {
    fn default() -> Self {
        Self::new(MAX_SCENES)
    }
}

impl SceneStore {
    /// Creates a store bounded by `capacity` (clamped to `[1, MAX_SCENES]`).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.clamp(1, MAX_SCENES),
            scenes: Vec::new(),
        }
    }

    /// Validates then inserts. Returns `(replaced, scene_count)`.
    ///
    /// An invalid Scene is rejected without mutating the store. Replacing an
    /// existing id keeps its insertion position; a new id at capacity evicts the
    /// oldest inserted Scene.
    pub fn upsert(&mut self, scene: SceneSpec) -> Result<(bool, usize), String> {
        scene.validate()?;
        if let Some(slot) = self.scenes.iter_mut().find(|s| s.id == scene.id) {
            *slot = scene;
            return Ok((true, self.scenes.len()));
        }
        if self.scenes.len() >= self.capacity {
            self.scenes.remove(0);
        }
        self.scenes.push(scene);
        Ok((false, self.scenes.len()))
    }

    /// Returns the stored Scene with `id`, if any.
    pub fn get(&self, id: &str) -> Option<&SceneSpec> {
        self.scenes.iter().find(|s| s.id == id)
    }

    /// Changes only the display name of the Scene with `id`, keeping its entries, capture
    /// time, owner and provenance. Returns `Ok(false)` when no Scene has that id.
    pub fn rename(&mut self, id: &str, name: &str) -> Result<bool, String> {
        validate_scene_identity(id, name)?;
        match self.scenes.iter_mut().find(|s| s.id == id) {
            Some(scene) => {
                scene.name = name.trim().to_string();
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Removes the Scene with `id`, returning whether anything was removed.
    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.scenes.len();
        self.scenes.retain(|s| s.id != id);
        self.scenes.len() != before
    }

    /// Returns every stored Scene in insertion order.
    pub fn list(&self) -> Vec<SceneSpec> {
        self.scenes.clone()
    }

    /// Number of stored Scenes.
    pub fn len(&self) -> usize {
        self.scenes.len()
    }

    /// Returns `true` when no Scene is stored.
    pub fn is_empty(&self) -> bool {
        self.scenes.is_empty()
    }
}

/// A state a device reports only as a repeat of another it also reports: `(repeat, original)`.
/// A device kept under both is kept, counted and sent once, under the original.
const REPEATED_STATES: &[(&str, &str)] = &[("helper.boolean@1", "switch@1")];

/// Group states whose `any_on` / `all_on` say whether the group's devices agree.
const GROUP_STATES: &[&str] = &["group.switch@1", "group.light@1"];

/// Why a group was left out of a scene: putting it back would set its devices alike.
pub const LEFT_OUT_MIXED_GROUP: &str =
    "its devices are not all on or all off, so each of them is kept on its own instead";

/// A device a scene capture left out, and why, in words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneLeftOut {
    pub path: String,
    pub reason: String,
}

/// Fields of a state that are only ever readings: what a device says about itself, never
/// something it takes back. `(family, field)`.
const READINGS: &[(&str, &str)] = &[
    ("thermostat", "current_celsius"),
    ("thermostat", "current_temp"),
    ("thermostat", "current_mode"),
    ("thermostat", "hvac_action"),
    ("thermostat", "humidity_percent"),
    ("thermostat", "current_humidity"),
    ("blind", "state"),
    ("blind", "obstructed"),
    ("cover", "obstructed"),
    ("fan", "state"),
    ("outlet", "in_use"),
    ("security_system", "alarm_type"),
];

/// Fields that are where a device is now, read back as its target when the state carries
/// the target too: `(family, reading, target)`. Putting back the target is what sets it.
const READ_WITH_TARGET: &[(&str, &str, &str)] = &[
    ("blind", "position", "target_position"),
    ("blind", "tilt", "target_tilt"),
    ("blind", "vertical_tilt", "target_vertical_tilt"),
    ("security_system", "state", "target_state"),
];

/// What of a device's reported `payload` a scene can set back: its readings (a room's
/// temperature, whether a fan is blowing right now, a blind's current tilt when its target
/// tilt is there too) are left out, because a device refuses them. `None` when nothing is
/// left to set.
pub fn settable_part(schema: &SchemaName, payload: &Value) -> Option<Value> {
    let Value::Object(fields) = payload else {
        return Some(payload.clone());
    };
    let family = schema.family();
    let kept: serde_json::Map<String, Value> = fields
        .iter()
        .filter(|(key, _)| {
            !READINGS.iter().any(|(f, field)| *f == family && field == key)
                && !READ_WITH_TARGET.iter().any(|(f, reading, target)| {
                    *f == family && reading == key && fields.contains_key(*target)
                })
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    if kept.is_empty() {
        None
    } else {
        Some(Value::Object(kept))
    }
}

/// Why a device was left out of a scene when it has nothing that can be set back.
pub const LEFT_OUT_ONLY_READINGS: &str = "it only reports readings, nothing a scene can set back";

impl SceneSpec {
    /// Provenance for one admitted member, including capture and author.
    pub fn activation_provenance(&self, entry: &SceneEntry, parent: Provenance) -> Provenance {
        parent.merge_parent(&entry.provenance).merge_parent(&self.capture_provenance)
    }

    pub fn activation_entries(&self) -> impl Iterator<Item = &SceneEntry> {
        self.entries
            .iter()
            .take(MAX_SCENE_ENTRIES)
            .filter(|entry| !is_repeat(entry, &self.entries))
    }
}

pub fn activation_deadline(deadline_ms: u64) -> u64 {
    deadline_ms.clamp(MIN_FLOW_REQUEST_DEADLINE_MS, MAX_FLOW_REQUEST_DEADLINE_MS)
}

/// Whether `entry` repeats another state the same device is kept under in `entries`.
fn is_repeat(entry: &SceneEntry, entries: &[SceneEntry]) -> bool {
    REPEATED_STATES.iter().any(|(repeat, original)| {
        entry.schema.as_str() == *repeat
            && entries.iter().any(|other| {
                other.target_path == entry.target_path && other.schema.as_str() == *original
            })
    })
}

/// The entries a capture keeps, and the devices it left out with why.
///
/// - A device kept under a state that only repeats another (a switch that lives in the hub
///   also reports itself as a helper) is kept once.
/// - A group whose devices are not all on or all off is left out: putting the group back would
///   turn them all on or all off, while its devices are kept one by one.
pub fn settle_capture(
    cache: &SceneStateCache,
    entries: Vec<SceneEntry>,
) -> (Vec<SceneEntry>, Vec<SceneLeftOut>) {
    let mut left_out: Vec<SceneLeftOut> = Vec::new();
    let mixed_group = |path: &Path| {
        GROUP_STATES.iter().any(|group| {
            let Ok(schema) = SchemaName::parse(group) else {
                return false;
            };
            cache.latest(path, &schema).is_some_and(|state| {
                state.get("any_on").and_then(Value::as_bool) == Some(true)
                    && state.get("all_on").and_then(Value::as_bool) == Some(false)
            })
        })
    };
    let kept: Vec<SceneEntry> = entries
        .iter()
        .filter(|entry| !is_repeat(entry, &entries))
        .filter(|entry| {
            if !mixed_group(&entry.target_path) {
                return true;
            }
            let path = entry.target_path.as_str().to_owned();
            if !left_out.iter().any(|out| out.path == path) {
                left_out.push(SceneLeftOut {
                    path,
                    reason: LEFT_OUT_MIXED_GROUP.to_owned(),
                });
            }
            false
        })
        .cloned()
        .collect();
    (kept, left_out)
}

impl SceneSpec {
    /// How many devices this scene sets: its entries counted by device, so a device kept
    /// under several settings (a light's on and brightness) counts once.
    pub fn device_count(&self) -> usize {
        self.entries
            .iter()
            .map(|entry| entry.target_path.as_str())
            .collect::<BTreeSet<_>>()
            .len()
    }
}

/// Derived activation Requests for every resolvable Scene entry.
#[derive(Debug, Clone, PartialEq)]
pub struct SceneActivationPlan {
    pub events: Vec<Event>,
    pub unresolved: usize,
    /// The paths of the entries that were skipped because their device is gone.
    pub unresolved_paths: Vec<String>,
}

/// Builds one derived activation `Request` per resolvable Scene entry.
///
/// - Target `ThingId` is resolved authoritatively from each entry's path; an
///   unresolved path is skipped and counted in [`SceneActivationPlan::unresolved`]
///   (never substituted with another `ThingId`).
/// - Causality (`trace_id`, `caused_by`, remaining `hop_count`, `visited_buses`)
///   is inherited from `cause`.
/// - Provenance is merged monotonically: the cause's provenance (via
///   `derived_from`), the provenance of the observation each entry was captured
///   from, and every provenance in `extra_provenances`.
/// - `deadline_ms` is clamped into the flow request deadline bounds and the
///   number of emitted Requests is bounded by [`MAX_SCENE_ENTRIES`].
pub fn build_scene_activation_events(
    scene: &SceneSpec,
    cause: &Event,
    emitter: &PrincipalId,
    resolve_thing: &dyn Fn(&Path) -> Option<ThingId>,
    extra_provenances: &[Provenance],
    deadline_ms: u64,
) -> SceneActivationPlan {
    let bounded_deadline_ms = activation_deadline(deadline_ms);

    let total = scene.entries.len();
    let mut events: Vec<Event> = Vec::with_capacity(total.min(MAX_SCENE_ENTRIES));
    let mut unresolved = 0usize;
    let mut unresolved_paths: Vec<String> = Vec::new();

    for entry in scene.activation_entries() {
        let Some(thing_id) = resolve_thing(&entry.target_path) else {
            unresolved = unresolved.saturating_add(1);
            let gone = entry.target_path.as_str().to_owned();
            if !unresolved_paths.contains(&gone) {
                unresolved_paths.push(gone);
            }
            tracing::debug!(
                scene_id = %scene.id,
                path = %entry.target_path,
                "skipped scene entry because target path is not mounted"
            );
            continue;
        };

        let mut ev = Event::derived_from(
            cause,
            thing_id,
            entry.target_path.clone(),
            entry.schema.clone(),
            entry.payload.clone(),
            EventKind::Request {
                correlation_id: CorrelationId::mint(),
                deadline_ms: bounded_deadline_ms,
            },
            emitter.clone(),
            Origin::Adapter,
        );

        // Monotonic: an entry captured from untrusted input taints every activation,
        // and so does the provenance of whoever authored the Scene itself.
        ev.provenance = scene.activation_provenance(entry, ev.provenance);
        for extra in extra_provenances {
            ev.provenance = ev.provenance.merge_parent(extra);
        }

        events.push(ev);
    }

    if total > MAX_SCENE_ENTRIES {
        tracing::warn!(
            scene_id = %scene.id,
            entries = total,
            cap = MAX_SCENE_ENTRIES,
            "truncated scene activation to the per-scene entry cap"
        );
    }

    unresolved_paths.sort();
    SceneActivationPlan { events, unresolved, unresolved_paths }
}

#[cfg(test)]
mod settable_tests {
    use super::*;

    fn schema(raw: &str) -> SchemaName {
        SchemaName::parse(raw).expect("schema")
    }

    #[test]
    fn a_scene_keeps_only_what_can_be_set_back() {
        // What a HomeKit blind reports: its current tilt and position are readings, its
        // targets are what is set.
        let blind = json!({
            "position": 0.5, "state": "stopped", "obstructed": false,
            "target_position": 0.5, "tilt": 0.5, "target_tilt": 0.5,
            "vertical_tilt": 0.5, "target_vertical_tilt": 0.5
        });
        assert_eq!(
            settable_part(&schema("blind@1"), &blind),
            Some(json!({ "target_position": 0.5, "target_tilt": 0.5, "target_vertical_tilt": 0.5 }))
        );
        let fan = json!({
            "direction": "clockwise", "mode": "manual", "on": true, "speed": 40.0,
            "state": "inactive", "swing": false
        });
        assert_eq!(
            settable_part(&schema("fan@1"), &fan),
            Some(json!({ "direction": "clockwise", "mode": "manual", "on": true, "speed": 40.0, "swing": false }))
        );
        let thermostat = json!({
            "mode": "heat", "target_celsius": 21.0, "current_celsius": 20.4,
            "hvac_action": "heating", "humidity_percent": 44.0, "display_units": "celsius"
        });
        assert_eq!(
            settable_part(&schema("thermostat@1"), &thermostat),
            Some(json!({ "mode": "heat", "target_celsius": 21.0, "display_units": "celsius" }))
        );
        assert_eq!(
            settable_part(&schema("outlet@1"), &json!({ "on": true, "in_use": true })),
            Some(json!({ "on": true }))
        );
        // A blind that reports only where it is, with no target, is put back by position.
        assert_eq!(
            settable_part(&schema("blind@1"), &json!({ "position": 0.3, "state": "stopped" })),
            Some(json!({ "position": 0.3 }))
        );
        // Nothing but readings: nothing to put back.
        assert_eq!(
            settable_part(&schema("thermostat@1"), &json!({ "current_celsius": 20.0, "hvac_action": "idle" })),
            None
        );
        // Other states are kept whole.
        assert_eq!(
            settable_part(&schema("switch@1"), &json!({ "on": true })),
            Some(json!({ "on": true }))
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrath_adapter_sdk::wrath_core::{Causality, PathGlob};

    fn path(raw: &str) -> Path {
        Path::new(raw).unwrap()
    }

    fn schema(raw: &str) -> SchemaName {
        SchemaName::parse(raw).unwrap()
    }

    fn fact(p: &str, s: &str, payload: Value, origin: Origin) -> Event {
        Event::fact(
            ThingId::mint(),
            path(p),
            schema(s),
            payload,
            PrincipalId::root(),
            origin,
        )
    }

    fn entry(p: &str, s: &str, payload: Value) -> SceneEntry {
        SceneEntry {
            target_path: path(p),
            schema: schema(s),
            payload,
            provenance: Provenance::from_origin(Origin::Human),
        }
    }

    fn scene(id: &str, entries: Vec<SceneEntry>) -> SceneSpec {
        SceneSpec {
            id: id.to_string(),
            name: "Movie Night".to_string(),
            entries,
            captured_at: None,
            captured_by: None,
            capture_provenance: Provenance::from_origin(Origin::Human),
        }
    }

    fn any_target() -> GrantTarget {
        GrantTarget::PathGlob(PathGlob::any())
    }

    #[test]
    fn a_scene_keeps_each_device_once_and_says_what_it_left_out() {
        let mut cache = SceneStateCache::new(16);
        // A switch that lives in the hub reports itself twice, as a switch and as a helper.
        cache.observe(&fact("/helpers/guest", "switch@1", json!({ "on": true }), Origin::Human));
        cache.observe(&fact("/helpers/guest", "helper.boolean@1", json!({ "on": true }), Origin::Human));
        // A group whose devices differ: putting the group back would set them all alike.
        cache.observe(&fact("/helpers/mixed", "switch@1", json!({ "on": true }), Origin::Human));
        cache.observe(&fact(
            "/helpers/mixed",
            "group.switch@1",
            json!({ "any_on": true, "all_on": false, "on_count": 1, "member_count": 2, "unknown_count": 0 }),
            Origin::Human,
        ));
        // A group whose devices agree is kept like a switch.
        cache.observe(&fact("/helpers/all", "switch@1", json!({ "on": true }), Origin::Human));
        cache.observe(&fact(
            "/helpers/all",
            "group.switch@1",
            json!({ "any_on": true, "all_on": true, "on_count": 2, "member_count": 2, "unknown_count": 0 }),
            Origin::Human,
        ));
        let patterns = [
            SchemaPattern::Exact(schema("switch@1")),
            SchemaPattern::Exact(schema("helper.boolean@1")),
        ];
        let captured = cache.capture(&any_target(), &patterns, MAX_SCENE_ENTRIES);
        assert_eq!(captured.len(), 4);
        let (kept, left_out) = settle_capture(&cache, captured);
        let kept: Vec<(&str, &str)> =
            kept.iter().map(|e| (e.target_path.as_str(), e.schema.as_str())).collect();
        assert_eq!(kept, [("/helpers/all", "switch@1"), ("/helpers/guest", "switch@1")]);
        assert_eq!(left_out.len(), 1);
        assert_eq!(left_out[0].path, "/helpers/mixed");
        assert_eq!(left_out[0].reason, LEFT_OUT_MIXED_GROUP);

        let twice = scene(
            "evening",
            vec![
                entry("/helpers/guest", "switch@1", json!({ "on": true })),
                entry("/helpers/guest", "helper.boolean@1", json!({ "on": true })),
                entry("/rooms/den/lamp", "switch@1", json!({ "on": true })),
                entry("/rooms/den/lamp", "brightness@1", json!({ "level": 0.5 })),
            ],
        );
        assert_eq!(twice.device_count(), 2);
        let cause = fact("/adapters/flow", "scene.activate.request@1", json!({}), Origin::Human);
        let plan = build_scene_activation_events(
            &twice,
            &cause,
            &PrincipalId::root(),
            &|_| Some(ThingId::mint()),
            &[],
            1_000,
        );
        // Sent once per setting a device takes: the helper's repeat of its switch is not sent.
        let sent: Vec<&str> = plan.events.iter().map(|e| e.schema.as_str()).collect();
        assert_eq!(sent, ["switch@1", "switch@1", "brightness@1"]);
    }

    #[test]
    fn capture_returns_observed_facts_in_deterministic_order_with_provenance() {
        let mut cache = SceneStateCache::new(8);
        assert!(cache.is_empty());

        cache.observe(&fact(
            "/rooms/office/lamp",
            "state@1",
            json!({ "on": true }),
            Origin::Human,
        ));
        cache.observe(&fact(
            "/actuators/valve-1",
            "state@1",
            json!({ "open": false }),
            Origin::ExternalUntrusted,
        ));
        // A Request is not an observation and must never be captured.
        let req = Event::request(
            ThingId::mint(),
            path("/actuators/valve-1"),
            schema("valve.set.request@1"),
            json!({ "open": true }),
            1_000,
            PrincipalId::root(),
            Origin::Adapter,
        );
        cache.observe(&req);
        assert_eq!(cache.len(), 2);

        let captured = cache.capture(&any_target(), &[], MAX_SCENE_ENTRIES);
        assert_eq!(captured.len(), 2);
        assert_eq!(captured[0].target_path, path("/actuators/valve-1"));
        assert_eq!(captured[0].schema, schema("state@1"));
        assert_eq!(captured[1].target_path, path("/rooms/office/lamp"));

        // Provenance of each observation is preserved verbatim.
        assert!(captured[0].provenance.tainted_by_external);
        assert!(!captured[1].provenance.tainted_by_external);

        // Latest observation for a key wins.
        cache.observe(&fact(
            "/rooms/office/lamp",
            "state@1",
            json!({ "on": false }),
            Origin::Human,
        ));
        let recaptured = cache.capture(&any_target(), &[], MAX_SCENE_ENTRIES);
        assert_eq!(recaptured.len(), 2);
        assert_eq!(
            recaptured[1].payload,
            json!({ "on": false }),
            "capture must reflect the latest observed payload"
        );
    }

    #[test]
    fn capture_honours_target_schemas_and_limit() {
        let mut cache = SceneStateCache::new(16);
        cache.observe(&fact(
            "/rooms/office/lamp",
            "state@1",
            json!({ "on": true }),
            Origin::Adapter,
        ));
        cache.observe(&fact(
            "/rooms/office/lamp",
            "level@1",
            json!({ "level": 40 }),
            Origin::Adapter,
        ));
        cache.observe(&fact(
            "/sensors/zone-a",
            "reading@1",
            json!({ "value": 21.5 }),
            Origin::Adapter,
        ));

        let rooms = GrantTarget::PathGlob(PathGlob::new("/rooms/**").unwrap());
        let room_entries = cache.capture(&rooms, &[], MAX_SCENE_ENTRIES);
        assert_eq!(room_entries.len(), 2);
        assert!(room_entries
            .iter()
            .all(|e| e.target_path.as_str().starts_with("/rooms/")));

        let state_only = cache.capture(&rooms, &[SchemaPattern::Exact(schema("state@1"))], 8);
        assert_eq!(state_only.len(), 1);
        assert_eq!(state_only[0].schema, schema("state@1"));

        let family = cache.capture(
            &any_target(),
            &[SchemaPattern::Family("reading".to_string())],
            8,
        );
        assert_eq!(family.len(), 1);
        assert_eq!(family[0].target_path, path("/sensors/zone-a"));

        let limited = cache.capture(&any_target(), &[], 1);
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0].target_path, path("/rooms/office/lamp"));

        assert!(cache.capture(&any_target(), &[], 0).is_empty());
        assert!(cache
            .capture(&any_target(), &[SchemaPattern::Exact(schema("nope@1"))], 8)
            .is_empty());
    }

    #[test]
    fn activation_skips_unresolved_paths_and_inherits_causality() {
        let lamp_thing = ThingId::mint();
        let spec = scene(
            "movie-night",
            vec![
                entry("/rooms/office/lamp", "state@1", json!({ "on": true })),
                entry("/actuators/valve-1", "state@1", json!({ "open": true })),
            ],
        );
        assert!(spec.validate().is_ok());

        let cause = fact(
            "/adapters/flow",
            "scene.activate.request@1",
            json!({ "id": "movie-night" }),
            Origin::Human,
        )
        .with_causality(Causality::with_hops(7));

        let resolve = |p: &Path| -> Option<ThingId> {
            if p.as_str() == "/rooms/office/lamp" {
                Some(lamp_thing)
            } else {
                None
            }
        };

        let plan = build_scene_activation_events(
            &spec,
            &cause,
            &PrincipalId::root(),
            &resolve,
            &[],
            2_000,
        );
        assert_eq!(plan.unresolved, 1);
        assert_eq!(plan.events.len(), 1);

        let ev = &plan.events[0];
        assert_eq!(ev.thing_id, lamp_thing);
        assert_eq!(ev.path, path("/rooms/office/lamp"));
        assert_eq!(ev.payload, json!({ "on": true }));
        assert_eq!(ev.causality.trace_id, cause.causality.trace_id);
        assert_eq!(ev.causality.caused_by, Some(cause.id));
        assert_eq!(ev.causality.hop_count, cause.causality.hop_count);
        match &ev.kind {
            EventKind::Request { deadline_ms, .. } => assert_eq!(*deadline_ms, 2_000),
            other => panic!("expected a derived Request, got {other:?}"),
        }

        // Deadlines are clamped into the flow request bounds.
        let clamped =
            build_scene_activation_events(&spec, &cause, &PrincipalId::root(), &resolve, &[], 0);
        match &clamped.events[0].kind {
            EventKind::Request { deadline_ms, .. } => {
                assert_eq!(*deadline_ms, MIN_FLOW_REQUEST_DEADLINE_MS)
            }
            other => panic!("expected a derived Request, got {other:?}"),
        }
    }

    #[test]
    fn activation_never_launders_taint_from_a_captured_entry() {
        let mut cache = SceneStateCache::new(4);
        cache.observe(&fact(
            "/rooms/office/lamp",
            "state@1",
            json!({ "on": true }),
            Origin::ExternalUntrusted,
        ));
        let captured = cache.capture(&any_target(), &[], MAX_SCENE_ENTRIES);
        assert_eq!(captured.len(), 1);
        assert!(captured[0].provenance.tainted_by_external);

        let spec = scene("movie-night", captured);
        let cause = fact(
            "/adapters/flow",
            "scene.activate.request@1",
            json!({ "id": "movie-night" }),
            Origin::Human,
        );
        let resolve = |_: &Path| -> Option<ThingId> { Some(ThingId::mint()) };

        let plan = build_scene_activation_events(
            &spec,
            &cause,
            &PrincipalId::root(),
            &resolve,
            &[],
            1_500,
        );
        assert_eq!(plan.events.len(), 1);
        assert!(
            plan.events[0].provenance.tainted_by_external,
            "activating a scene captured from untrusted input must stay tainted"
        );
        assert!(!plan.events[0].provenance.llm_derived);

        // Extra provenances are merged monotonically too.
        let llm = Provenance::from_origin(Origin::LlmDerived);
        let tainted = build_scene_activation_events(
            &spec,
            &cause,
            &PrincipalId::root(),
            &resolve,
            &[llm],
            1_500,
        );
        assert!(tainted.events[0].provenance.llm_derived);
        assert!(tainted.events[0].provenance.tainted_by_external);
    }

    #[test]
    fn scene_spec_validate_enforces_bounds() {
        let good = scene(
            "movie-night",
            vec![entry(
                "/rooms/office/lamp",
                "state@1",
                json!({ "on": true }),
            )],
        );
        assert!(good.validate().is_ok());

        let mut bad = good.clone();
        bad.id = String::new();
        assert!(bad.validate().is_err());

        let mut bad = good.clone();
        bad.id = "has spaces".to_string();
        assert!(bad.validate().is_err());

        let mut bad = good.clone();
        bad.id = "a".repeat(MAX_SCENE_ID_LEN + 1);
        assert!(bad.validate().is_err());

        let mut bad = good.clone();
        bad.name = "   ".to_string();
        assert!(bad.validate().is_err());

        let mut bad = good.clone();
        bad.name = "n".repeat(MAX_SCENE_NAME_LEN + 1);
        assert!(bad.validate().is_err());

        let mut bad = good.clone();
        bad.entries = (0..(MAX_SCENE_ENTRIES + 1))
            .map(|i| entry(&format!("/actuators/valve-{i}"), "state@1", json!({})))
            .collect();
        assert!(bad.validate().is_err());

        let mut bad = good.clone();
        bad.entries = vec![entry(
            "/rooms/office/lamp",
            "state@1",
            json!({ "blob": "x".repeat(MAX_SCENE_ENTRY_PAYLOAD_BYTES) }),
        )];
        assert!(bad.validate().is_err());

        // Serde round trip keeps the entry provenance.
        let encoded = serde_json::to_value(&good).unwrap();
        let decoded: SceneSpec = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, good);
    }

    #[test]
    fn scene_store_evicts_oldest_and_reports_replaced() {
        let mut store = SceneStore::new(2);
        assert!(store.is_empty());

        let (replaced, count) = store.upsert(scene("first", vec![])).unwrap();
        assert!(!replaced);
        assert_eq!(count, 1);

        let (replaced, count) = store.upsert(scene("second", vec![])).unwrap();
        assert!(!replaced);
        assert_eq!(count, 2);

        // Replacing an existing id does not grow the store.
        let mut updated = scene(
            "first",
            vec![entry("/rooms/office/lamp", "state@1", json!({}))],
        );
        updated.name = "Goodnight".to_string();
        let (replaced, count) = store.upsert(updated).unwrap();
        assert!(replaced);
        assert_eq!(count, 2);
        assert_eq!(
            store.get("first").map(|s| s.name.as_str()),
            Some("Goodnight")
        );

        // A new id at capacity evicts the oldest insert ("first").
        let (replaced, count) = store.upsert(scene("third", vec![])).unwrap();
        assert!(!replaced);
        assert_eq!(count, 2);
        assert!(store.get("first").is_none());
        assert!(store.get("second").is_some());
        assert!(store.get("third").is_some());

        // Invalid scenes are rejected without mutating the store.
        let mut invalid = scene("fourth", vec![]);
        invalid.id = "not valid".to_string();
        assert!(store.upsert(invalid).is_err());
        assert_eq!(store.len(), 2);

        assert_eq!(store.list().len(), 2);
        assert!(store.remove("second"));
        assert!(!store.remove("second"));
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn scene_management_schemas_cover_every_scene_name() {
        let schemas = scene_management_schemas();
        assert_eq!(schemas.len(), 11);
        let names: Vec<String> = schemas
            .iter()
            .map(|s| s.name.as_str().to_string())
            .collect();
        for expected in [
            SCENE_RUN_SCHEMA,
            SCENE_CAPTURE_REQUEST_SCHEMA,
            SCENE_CAPTURE_RESPONSE_SCHEMA,
            SCENE_ACTIVATE_REQUEST_SCHEMA,
            SCENE_ACTIVATE_RESPONSE_SCHEMA,
            SCENE_LIST_REQUEST_SCHEMA,
            SCENE_LIST_RESPONSE_SCHEMA,
            SCENE_REMOVE_REQUEST_SCHEMA,
            SCENE_REMOVE_RESPONSE_SCHEMA,
            SCENE_RENAME_REQUEST_SCHEMA,
            SCENE_RENAME_RESPONSE_SCHEMA,
        ] {
            assert!(names.iter().any(|n| n == expected), "missing {expected}");
        }
        assert!(schemas.iter().all(|s| s.safety == SafetyClass::Standard));
        assert!(schemas.iter().all(|s| !s.description.trim().is_empty()));
    }

    #[test]
    fn state_cache_evicts_least_recently_observed_key() {
        let mut cache = SceneStateCache::new(2);
        cache.observe(&fact(
            "/sensors/zone-a",
            "reading@1",
            json!({ "v": 1 }),
            Origin::Adapter,
        ));
        cache.observe(&fact(
            "/sensors/zone-b",
            "reading@1",
            json!({ "v": 2 }),
            Origin::Adapter,
        ));
        // Refresh zone-a so zone-b becomes least-recently-observed.
        cache.observe(&fact(
            "/sensors/zone-a",
            "reading@1",
            json!({ "v": 3 }),
            Origin::Adapter,
        ));
        cache.observe(&fact(
            "/sensors/zone-c",
            "reading@1",
            json!({ "v": 4 }),
            Origin::Adapter,
        ));

        assert_eq!(cache.len(), 2);
        let captured = cache.capture(&any_target(), &[], MAX_SCENE_ENTRIES);
        let paths: Vec<String> = captured
            .iter()
            .map(|e| e.target_path.as_str().to_string())
            .collect();
        assert_eq!(paths, vec!["/sensors/zone-a", "/sensors/zone-c"]);

        cache.clear();
        assert!(cache.is_empty());

        // Oversized payloads are skipped rather than stored.
        let mut cache = SceneStateCache::new(4);
        cache.observe(&fact(
            "/sensors/zone-a",
            "reading@1",
            json!({ "blob": "x".repeat(MAX_SCENE_ENTRY_PAYLOAD_BYTES) }),
            Origin::Adapter,
        ));
        assert!(cache.is_empty());
    }

    #[test]
    fn rename_changes_only_the_name() {
        let mut store = SceneStore::new(4);
        let original = scene(
            "scene-movie",
            vec![entry("/rooms/den/lamp", "switch@1", json!({ "on": true }))],
        );
        store.upsert(original.clone()).unwrap();

        assert_eq!(store.rename("scene-movie", "  Film night "), Ok(true));
        let renamed = store.get("scene-movie").unwrap();
        assert_eq!(renamed.name, "Film night");
        assert_eq!(renamed.entries, original.entries);
        assert_eq!(renamed.captured_at, original.captured_at);
        assert_eq!(renamed.capture_provenance, original.capture_provenance);

        assert_eq!(store.rename("scene-missing", "Anything"), Ok(false));
        assert!(store.rename("scene-movie", "   ").is_err());
        assert_eq!(store.get("scene-movie").unwrap().name, "Film night");
    }

    #[test]
    fn latest_state_is_looked_up_by_path_and_by_schema() {
        let mut cache = SceneStateCache::new(8);
        cache.observe(&fact(
            "/astronomy/sun",
            "sun@1",
            json!({ "above_horizon": true }),
            Origin::Adapter,
        ));
        cache.observe(&fact(
            "/entry/front",
            "lock@1",
            json!({ "locked": false }),
            Origin::Adapter,
        ));
        cache.observe(&fact(
            "/entry/front",
            "lock@1",
            json!({ "locked": true }),
            Origin::Adapter,
        ));

        assert_eq!(
            cache.latest(&path("/entry/front"), &schema("lock@1")),
            Some(&json!({ "locked": true }))
        );
        assert_eq!(cache.latest(&path("/entry/back"), &schema("lock@1")), None);
        assert_eq!(
            cache.latest_of_schema(&schema("sun@1")),
            Some(&json!({ "above_horizon": true }))
        );
        assert_eq!(cache.latest_of_schema(&schema("weather@1")), None);
    }
}
