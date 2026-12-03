//! Public client-side DTO shapes matching Totem's `/v1/*` HTTP and SSE OpenAPI 3.1 contract.
//!
//! Per PRINCIPLES.md Principle 9 ("No UI in the core"), this client never depends on
//! `totem-core`; it communicates strictly over Totem's public `/v1/*` HTTP + SSE wire shapes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Path of the Flow Engine Adapter's management Thing.
pub const FLOW_MANAGEMENT_PATH: &str = "/adapters/flow";

/// Request schema listing the declarative flows installed on the hub.
pub const FLOW_LIST_REQUEST_SCHEMA: &str = "flow.list.request@1";
/// Response schema carrying the installed flow specifications as JSON documents.
pub const FLOW_LIST_RESPONSE_SCHEMA: &str = "flow.list.response@1";
/// Request schema adding or replacing one declarative flow.
pub const FLOW_UPSERT_REQUEST_SCHEMA: &str = "flow.upsert.request@1";
/// Response schema confirming a flow upsert.
pub const FLOW_UPSERT_RESPONSE_SCHEMA: &str = "flow.upsert.response@1";
/// Request schema removing one installed flow by id.
pub const FLOW_REMOVE_REQUEST_SCHEMA: &str = "flow.remove.request@1";
/// Response schema confirming a flow removal.
pub const FLOW_REMOVE_RESPONSE_SCHEMA: &str = "flow.remove.response@1";
/// Request schema replaying recent events through a flow without emitting anything.
pub const FLOW_SIMULATE_REQUEST_SCHEMA: &str = "flow.simulate.request@1";
/// Response schema carrying the dry-run actions, traces and suppressions.
pub const FLOW_SIMULATE_RESPONSE_SCHEMA: &str = "flow.simulate.response@1";
/// Request schema listing captured scenes.
pub const SCENE_LIST_REQUEST_SCHEMA: &str = "scene.list.request@1";
/// Response schema carrying the captured scenes.
pub const SCENE_LIST_RESPONSE_SCHEMA: &str = "scene.list.response@1";
/// Request schema capturing current thing states into a named scene.
pub const SCENE_CAPTURE_REQUEST_SCHEMA: &str = "scene.capture.request@1";
/// Response schema confirming a scene capture.
pub const SCENE_CAPTURE_RESPONSE_SCHEMA: &str = "scene.capture.response@1";
/// Request schema re-applying a captured scene.
pub const SCENE_ACTIVATE_REQUEST_SCHEMA: &str = "scene.activate.request@1";
/// Response schema reporting how many scene entries were confirmed, rejected or unresolved.
pub const SCENE_ACTIVATE_RESPONSE_SCHEMA: &str = "scene.activate.response@1";
/// Request schema removing one captured scene by id.
pub const SCENE_REMOVE_REQUEST_SCHEMA: &str = "scene.remove.request@1";
/// Response schema confirming a scene removal.
pub const SCENE_REMOVE_RESPONSE_SCHEMA: &str = "scene.remove.response@1";

/// Maximum number of recent events replayed into a dry-run simulation.
pub const MAX_DRY_RUN_EVENTS: usize = 32;

/// Returns `true` when `(path, schema)` is Flow/Scene management traffic on the adapter's own
/// management Thing, which must never surface as thing state or in the Timeline.
pub fn is_management_traffic(path: &str, schema: &str) -> bool {
    let on_management_thing = path == FLOW_MANAGEMENT_PATH || path.starts_with("/adapters/flow/");
    on_management_thing && (schema.starts_with("flow.") || schema.starts_with("scene."))
}

/// Plain-English label for a versioned schema name (`thermostat@1` -> `"Thermostat"`).
pub fn human_schema_label(schema: &str) -> String {
    let words: Vec<String> = schema
        .split(['@', '.', '_', '-'])
        .filter(|part| !part.is_empty())
        .map(title_case_word)
        .collect();
    if words.is_empty() {
        "Update".to_owned()
    } else {
        words.join(" ")
    }
}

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

/// Response returned by `GET /v1/paths`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathsResponse {
    pub paths: Vec<ThingRecord>,
}

/// Safety classification of a versioned Schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyClass {
    #[default]
    Standard,
    Critical,
}

/// Schema descriptor returned by `GET /v1/schemas`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaDescriptor {
    pub name: String,
    #[serde(default)]
    pub retained: bool,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default)]
    pub safety: SafetyClass,
    #[serde(default)]
    pub json_schema: Value,
    #[serde(default)]
    pub description: String,
}

/// Response returned by `GET /v1/schemas`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemasResponse {
    pub schemas: Vec<SchemaDescriptor>,
}

/// Response returned by `GET /v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub bus_id: String,
    pub adapters_running: usize,
}

/// Origin actor classification carried in [`Provenance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Human,
    #[default]
    Adapter,
    ExternalUntrusted,
    LlmDerived,
}

impl Origin {
    pub fn short_label(self) -> &'static str {
        match self {
            Self::Human => "Person",
            Self::Adapter => "Integration",
            Self::ExternalUntrusted => "Outside message",
            Self::LlmDerived => "Assistant",
        }
    }
}

/// Monotonically inherited provenance metadata on every Event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Provenance {
    pub origin: Origin,
    #[serde(default)]
    pub tainted_by_external: bool,
    #[serde(default)]
    pub llm_derived: bool,
}

impl Provenance {
    pub fn is_tainted_llm(self) -> bool {
        self.llm_derived && self.tainted_by_external
    }

    pub fn summary(self) -> &'static str {
        if self.is_tainted_llm() {
            "Assistant, from an outside message"
        } else if self.tainted_by_external {
            "From an outside message"
        } else if self.llm_derived {
            "Assistant"
        } else {
            self.origin.short_label()
        }
    }
}

/// Causality envelope linking an Event to its causal chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Causality {
    pub trace_id: String,
    #[serde(default)]
    pub caused_by: Option<String>,
    pub hop_count: u8,
    #[serde(default)]
    pub visited_buses: Vec<String>,
}

/// Event kind discriminator matching `totem-core`'s tagged JSON wire shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    Fact,
    Request {
        correlation_id: String,
        deadline_ms: u64,
    },
    Response {
        correlation_id: String,
    },
    Rejection {
        correlation_id: String,
        reason: Value,
    },
}

impl EventKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Fact => "Fact",
            Self::Request { .. } => "Request",
            Self::Response { .. } => "Response",
            Self::Rejection { .. } => "Rejection",
        }
    }

    pub fn correlation_id(&self) -> Option<&str> {
        match self {
            Self::Fact => None,
            Self::Request { correlation_id, .. }
            | Self::Response { correlation_id }
            | Self::Rejection { correlation_id, .. } => Some(correlation_id.as_str()),
        }
    }
}

/// Wire representation of a Totem Event delivered over `/v1/events` or `/v1/requests`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub thing_id: ThingId,
    pub path: String,
    pub schema: String,
    pub timestamp: String,
    pub payload: Value,
    pub kind: EventKind,
    pub causality: Causality,
    pub provenance: Provenance,
    pub emitter: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

/// SSE data frame emitted under `event: totem`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventFrame {
    pub id: String,
    pub event: Event,
}

/// SSE lifecycle control frame emitted under `event: control`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StreamControl {
    Connected {
        principal: String,
        grant_epoch: u64,
    },
    Heartbeat {
        timestamp: String,
    },
    Revoked {
        reason: String,
    },
    Lagged {
        dropped: u64,
    },
}

/// Request body for `POST /v1/requests`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitRequestBody {
    pub path: String,
    pub schema: String,
    pub payload: Value,
    pub deadline_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caused_by: Option<String>,
}

/// Response body for `POST /v1/requests`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestResponse {
    pub correlation_id: String,
    pub outcome: Event,
}

/// Payload carried by `grant.ask@1` events when a request suspends for human approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantAskPayload {
    pub approval_id: String,
    pub correlation_id: String,
    pub payload_hash: String,
    pub expires_at: String,
    pub principal: String,
    pub thing_id: ThingId,
    pub path: String,
    pub schema: String,
    pub request_event_id: String,
    pub reason: String,
}

/// Payload carried by `grant.approved@1` and `grant.denied@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantApprovalPayload {
    pub approval_id: String,
    pub correlation_id: String,
    pub payload_hash: String,
    pub expires_at: String,
    pub approved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Request body for `POST /v1/approvals/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDecisionRequest {
    pub correlation_id: String,
    pub payload_hash: String,
    pub expires_at: String,
    pub approved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Response body for `POST /v1/approvals/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDecisionResponse {
    pub approval_id: String,
    pub event_id: String,
    pub approved: bool,
}

/// Grant effect matching `GET /v1/grants`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantEffect {
    Allow,
    Ask,
    Deny,
}

impl GrantEffect {
    pub fn label(self) -> &'static str {
        match self {
            Self::Allow => "Allow",
            Self::Ask => "Ask",
            Self::Deny => "Deny",
        }
    }
}

/// Grant target selector returned by `GET /v1/grants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum GrantTarget {
    Thing(ThingId),
    ExactPath(String),
    PathGlob(String),
}

impl GrantTarget {
    pub fn display(&self) -> String {
        match self {
            Self::Thing(tid) => format!("thing:{}#{}", short_id(&tid.id), tid.generation),
            Self::ExactPath(p) | Self::PathGlob(p) => p.clone(),
        }
    }
}

/// Schema pattern returned by `GET /v1/grants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum SchemaPattern {
    Any,
    Family(String),
    Exact(String),
}

impl SchemaPattern {
    pub fn display(&self) -> &str {
        match self {
            Self::Any => "*",
            Self::Family(f) => f.as_str(),
            Self::Exact(e) => e.as_str(),
        }
    }
}

/// Grant record returned by `GET /v1/grants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub id: String,
    pub principal: String,
    pub action: String,
    pub target: GrantTarget,
    pub schema: SchemaPattern,
    pub effect: GrantEffect,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub issued_by: String,
}

/// Response returned by `GET /v1/grants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantsResponse {
    pub principal: String,
    pub grant_epoch: u64,
    pub grants: Vec<Grant>,
}

/// Uniform API error envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorResponse {
    pub code: String,
    pub message: String,
}

/// Validates that an `approval_id` contains only safe ASCII hex/hyphen characters before URL interpolation.
pub fn is_safe_path_segment(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Returns a distinct, char-boundary-safe short display form for UUIDv7 identifiers.
///
/// UUIDv7 shares its leading 8 hex characters within a ~65 s window, so we keep the
/// leading 4 and trailing 6 characters (`0196…0090c1`) to preserve identity at a glance.
pub fn short_id(id: &str) -> String {
    let chars: Vec<char> = id.chars().collect();
    if chars.len() <= 12 {
        return id.to_owned();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 6..].iter().collect();
    format!("{head}…{tail}")
}

/// Formats a SHA-256 hex digest safely across char boundaries (`7f9c2a1b…8e408d31`).
pub fn short_digest(hex: &str) -> String {
    let chars: Vec<char> = hex.chars().collect();
    if chars.len() <= 20 {
        return hex.to_owned();
    }
    let head: String = chars[..10].iter().collect();
    let tail: String = chars[chars.len() - 8..].iter().collect();
    format!("{head}…{tail}")
}

/// Extracts `HH:MM:SS` (UTC) from an RFC 3339 timestamp string safely across char boundaries.
pub fn short_timestamp(ts: &str) -> String {
    if let Some((_, time_part)) = ts.split_once('T') {
        let hms: String = time_part.chars().take(8).collect();
        if !hms.is_empty() {
            return hms;
        }
    }
    ts.chars().take(16).collect()
}

/// Cached local UTC offset in minutes (positive east of UTC, negative west of UTC).
/// Uses UTC (`0`) in unit tests so snapshot assertions remain deterministic across machines.
pub(crate) fn local_utc_offset_minutes() -> i32 {
    #[cfg(test)]
    {
        0
    }
    #[cfg(all(not(test), target_arch = "wasm32"))]
    {
        -(js_sys::Date::new_0().get_timezone_offset() as i32)
    }
    #[cfg(all(not(test), not(target_arch = "wasm32")))]
    {
        static OFFSET: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
        *OFFSET.get_or_init(|| {
            let out = std::process::Command::new("date").arg("+%z").output().ok();
            let raw = out
                .as_ref()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                .unwrap_or_default();
            parse_tz_offset_hhmm(&raw).unwrap_or(0)
        })
    }
}

#[cfg(all(not(test), not(target_arch = "wasm32")))]
fn parse_tz_offset_hhmm(raw: &str) -> Option<i32> {
    let bytes = raw.as_bytes();
    if bytes.len() < 5 {
        return None;
    }
    let sign = match bytes[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let hours: i32 = raw.get(1..3)?.parse().ok()?;
    let mins: i32 = raw.get(3..5)?.parse().ok()?;
    Some(sign * (hours * 60 + mins))
}

fn parse_local_hms(ts: &str) -> Option<(u32, u32, u32)> {
    let hms = short_timestamp(ts);
    let mut parts = hms.split(':');
    let hour24: i32 = parts.next()?.parse().ok()?;
    let min: i32 = parts.next()?.parse().ok()?;
    let sec: u32 = parts
        .next()
        .and_then(|s| s.get(..2).unwrap_or(s).parse().ok())
        .unwrap_or(0);
    let is_utc = ts.ends_with('Z') || ts.ends_with('z') || ts.ends_with("+00:00");
    let offset = if is_utc { local_utc_offset_minutes() } else { 0 };
    let total_mins = (hour24 * 60 + min + offset).rem_euclid(24 * 60);
    Some(((total_mins / 60) as u32, (total_mins % 60) as u32, sec))
}

/// Normalizes an RFC 3339 timestamp into a strictly comparable `(YYYY-MM-DDTHH:MM:SS, nanos)`
/// key so variable fractional precision (`...13Z` vs `...13.5Z` vs `...13.500000Z`) never
/// mis-sorts events lexicographically.
pub fn timestamp_sort_key(ts: &str) -> (&str, u32) {
    let trimmed = ts.trim_end_matches(['Z', 'z']);
    let without_tz = if let Some(idx) = trimmed.rfind(['+', '-']) {
        if idx > 10 { &trimmed[..idx] } else { trimmed }
    } else {
        trimmed
    };
    match without_tz.split_once('.') {
        Some((base, frac)) => {
            let mut nanos: u32 = 0;
            let mut mult: u32 = 100_000_000;
            for b in frac.bytes().take(9) {
                if !b.is_ascii_digit() {
                    break;
                }
                nanos += u32::from(b - b'0') * mult;
                mult /= 10;
            }
            (base, nanos)
        }
        None => (without_tz, 0),
    }
}

/// Formats an RFC 3339 timestamp into calm 12-hour local human time (e.g. `"8:36 AM"`).
pub fn human_time_12h(ts: &str) -> String {
    let Some((hour24, min, _)) = parse_local_hms(ts) else {
        return short_timestamp(ts);
    };
    let suffix = if hour24 >= 12 { "PM" } else { "AM" };
    let hour12 = match hour24 % 12 {
        0 => 12,
        h => h,
    };
    format!("{hour12}:{min:02} {suffix}")
}

/// 12-hour local time of a Unix millisecond instant (e.g. `"2:54 PM"`).
pub fn human_time_12h_from_ms(ms: u64) -> String {
    let secs = (ms / 1000) % 86_400;
    human_time_12h(&format!("1970-01-01T{:02}:{:02}:{:02}Z", secs / 3600, secs % 3600 / 60, secs % 60))
}

/// Formats an RFC 3339 timestamp into 12-hour local human time with seconds (e.g. `"8:36:14 AM"`).
pub fn human_time_12h_secs(ts: &str) -> String {
    let Some((hour24, min, sec)) = parse_local_hms(ts) else {
        return short_timestamp(ts);
    };
    let suffix = if hour24 >= 12 { "PM" } else { "AM" };
    let hour12 = match hour24 % 12 {
        0 => 12,
        h => h,
    };
    format!("{hour12}:{min:02}:{sec:02} {suffix}")
}

/// Capitalizes the first ASCII letter of a state word (`"heat"` -> `"Heat"`, `"closed"` -> `"Closed"`).
pub fn title_case_word(raw: &str) -> String {
    let mut chars = raw.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

/// Pretty-prints JSON and wraps unbroken string runs (like 64-char SHA-256 hashes)
/// at `max_cols` so rendered text never overflows a fixed-width inspector card.
pub fn format_wrapped_json(value: &Value, max_cols: usize) -> String {
    let raw = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
    let limit = max_cols.max(16);
    let mut out = String::with_capacity(raw.len() + 32);
    for (line_idx, line) in raw.lines().enumerate() {
        if line_idx > 0 {
            out.push('\n');
        }
        let chars: Vec<char> = line.chars().collect();
        if chars.len() <= limit {
            out.push_str(line);
            continue;
        }
        let indent_len = chars.iter().take_while(|c| **c == ' ').count();
        let cont_indent: String = " ".repeat((indent_len + 2).min(12));
        let mut pos = 0;
        let mut first_chunk = true;
        while pos < chars.len() {
            let chunk_limit = if first_chunk {
                limit
            } else {
                limit.saturating_sub(cont_indent.len()).max(12)
            };
            let end = (pos + chunk_limit).min(chars.len());
            if !first_chunk {
                out.push('\n');
                out.push_str(&cont_indent);
            }
            for &ch in &chars[pos..end] {
                out.push(ch);
            }
            pos = end;
            first_chunk = false;
        }
    }
    out
}

/// Human-readable one-line summary of a JSON payload for event rows and generic schemas.
pub fn summarize_payload(schema: &str, payload: &Value) -> String {
    match schema {
        "switch@1" => match payload.get("on").and_then(Value::as_bool) {
            Some(true) => "On".to_owned(),
            Some(false) => "Off".to_owned(),
            None => human_fallback_value(payload),
        },
        "brightness@1" => match payload.get("level").and_then(Value::as_f64) {
            Some(level) => format!("{:.0}%", (level.clamp(0.0, 1.0) * 100.0).round()),
            None => human_fallback_value(payload),
        },
        "temperature@1" => match payload.get("celsius").and_then(Value::as_f64) {
            Some(c) => format!("{c:.1} °C"),
            None => human_fallback_value(payload),
        },
        "humidity@1" => match payload.get("percent").and_then(Value::as_f64) {
            Some(p) => format!("{p:.0}% RH"),
            None => human_fallback_value(payload),
        },
        "thermostat@1" => {
            let mut parts = Vec::new();
            if let Some(mode) = payload.get("mode").and_then(Value::as_str) {
                parts.push(title_case_word(mode));
            }
            if let Some(target) = payload.get("target_celsius").and_then(Value::as_f64) {
                parts.push(format!("set {target:.1} °C"));
            }
            if let Some(current) = payload.get("current_celsius").and_then(Value::as_f64) {
                parts.push(format!("now {current:.1} °C"));
            }
            if parts.is_empty() {
                human_fallback_value(payload)
            } else {
                parts.join(", ")
            }
        }
        "lock@1" => match payload.get("locked").and_then(Value::as_bool) {
            Some(true) => "Locked".to_owned(),
            Some(false) => "Unlocked".to_owned(),
            None => human_fallback_value(payload),
        },
        "cover@1" => {
            let state = payload.get("state").and_then(Value::as_str);
            let pos = payload.get("position").and_then(Value::as_f64);
            match (state, pos) {
                (Some(s), Some(p)) => format!(
                    "{}, {:.0}%",
                    title_case_word(s),
                    (p.clamp(0.0, 1.0) * 100.0).round()
                ),
                (Some(s), None) => title_case_word(s),
                (None, Some(p)) => format!("{:.0}%", (p.clamp(0.0, 1.0) * 100.0).round()),
                (None, None) => human_fallback_value(payload),
            }
        }
        "motion@1" => match payload.get("detected").and_then(Value::as_bool) {
            Some(true) => "Motion".to_owned(),
            Some(false) => "Clear".to_owned(),
            None => human_fallback_value(payload),
        },
        "occupancy@1" => match payload.get("occupied").and_then(Value::as_bool) {
            Some(true) => "Occupied".to_owned(),
            Some(false) => "Vacant".to_owned(),
            None => human_fallback_value(payload),
        },
        "contact@1" => match payload.get("open").and_then(Value::as_bool) {
            Some(true) => "Open".to_owned(),
            Some(false) => "Closed".to_owned(),
            None => human_fallback_value(payload),
        },
        "grant.ask@1" => {
            let path = payload.get("path").and_then(Value::as_str).unwrap_or("?");
            let sch = payload.get("schema").and_then(Value::as_str).unwrap_or("?");
            format!("Ask {sch} on {path}")
        }
        "grant.approved@1" => "Approved".to_owned(),
        "grant.denied@1" => "Denied".to_owned(),
        "power@1" => match payload.get("watts").and_then(Value::as_f64) {
            Some(watts) => format!("{watts:.0} W"),
            None => human_fallback_value(payload),
        },
        "energy@1" => match payload.get("kwh").and_then(Value::as_f64) {
            Some(kwh) => format!("{kwh:.1} kWh"),
            None => human_fallback_value(payload),
        },
        "weather@1" => {
            let mut parts = Vec::new();
            if let Some(c) = payload.get("temperature_c").and_then(Value::as_f64) {
                parts.push(format!("{c:.1}°"));
            }
            if let Some(condition) = payload.get("condition").and_then(Value::as_str)
                && !condition.trim().is_empty()
            {
                parts.push(title_case_word(condition.trim()));
            }
            if let Some(h) = payload.get("humidity_pct").and_then(Value::as_f64) {
                parts.push(format!("{h:.0}%"));
            }
            if parts.is_empty() {
                human_fallback_value(payload)
            } else {
                parts.join(", ")
            }
        }
        "state@1" => human_fallback_value(payload),
        _ => human_fallback_value(payload),
    }
}

/// Extracts a short, human-readable value from any generic payload without ever dumping raw JSON.
pub fn human_fallback_value(payload: &Value) -> String {
    if let Some(s) = payload.as_str() {
        return truncate_human(title_case_word(s.trim()), 24);
    }
    if let Some(b) = payload.as_bool() {
        return if b { "On" } else { "Off" }.to_owned();
    }
    if let Some(n) = payload.as_f64() {
        return format!("{n:.1}");
    }
    if let Some(obj) = payload.as_object() {
        for key in ["state", "status", "value", "label", "mode"] {
            if let Some(v) = obj.get(key) {
                if let Some(s) = v.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() && !trimmed.starts_with('{') && !trimmed.starts_with('[') {
                        return truncate_human(title_case_word(trimmed), 24);
                    }
                } else if let Some(b) = v.as_bool() {
                    return if b { "On" } else { "Off" }.to_owned();
                } else if let Some(n) = v.as_f64() {
                    return format!("{n:.1}");
                }
            }
        }
        if let Some(on) = obj.get("on").and_then(Value::as_bool) {
            return if on { "On" } else { "Off" }.to_owned();
        }
        if let Some(c) = obj.get("celsius").and_then(Value::as_f64) {
            return format!("{c:.1}°");
        }
        if let Some(p) = obj.get("percent").and_then(Value::as_f64) {
            return format!("{p:.0}%");
        }
    }
    NO_DATA.to_owned()
}

/// What a missing reading says: never a lone dash, never a made-up Off or Closed.
pub const NO_DATA: &str = "No data";

fn truncate_human(s: String, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        s
    } else {
        let head: String = chars[..max_chars.saturating_sub(1)].iter().collect();
        format!("{head}…")
    }
}

pub fn compact_json(v: &Value) -> String {
    let raw = serde_json::to_string(v).unwrap_or_default();
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() > 64 {
        let prefix: String = chars[..61].iter().collect();
        format!("{prefix}…")
    } else {
        raw
    }
}
