//! SEP-3415 MCP push events and standard MCP resource subscriptions backed by a single
//! shared, lazily started hub SSE stream (`GET /v1/events?include_retained=false`).
//!
//! Wire contract matches OpenCode's `packages/core/src/mcp/client.ts`:
//! - Capability key: `capabilities.extensions["io.modelcontextprotocol/events"] = {}`
//! - Resource subscription capability: `capabilities.resources.subscribe = true`
//! - Event discovery: `events/list` (one page, static schemas, `delivery: ["push"]`)
//! - Push stream open: `events/stream` (long-lived request; cancelled by `notifications/cancelled`)
//! - Push notifications carry `_meta["io.modelcontextprotocol/subscriptionId"] = <request id>`:
//!   - `notifications/events/active`
//!   - `notifications/events/event`
//!   - `notifications/events/heartbeat`
//!   - `notifications/events/error`
//!   - `notifications/events/terminated`
//! - Resource notifications: `notifications/resources/updated` (`{ "uri": "..." }`)

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinHandle;
use totem_client::{ClientError, SseMessage, TotemClient};
use totem_protocol::answer::kind_of_schema;
use totem_protocol::{
    DeviceKind, Event, EventFrame, EventKind, EventStreamQuery, GrantApprovalPayload,
    GrantAskPayload, IntegrationStatus, Path, SchemaName, StreamControl,
};
use uuid::Uuid;

use crate::index::{Inventory, McpIndex, MAX_DEVICES};
use crate::jsonrpc::{
    JsonRpcNotification, ERR_EVENT_FORBIDDEN, ERR_EVENT_NOT_FOUND, ERR_INTERNAL, ERR_INVALID_PARAMS,
};

/// SEP-3415 capability extension key.
pub const EVENTS_EXTENSION_ID: &str = "io.modelcontextprotocol/events";
/// SEP-3415 `_meta` key identifying the originating `events/stream` request id.
pub const SUBSCRIPTION_ID_META_KEY: &str = "io.modelcontextprotocol/subscriptionId";

/// Default heartbeat interval advertised in `notifications/events/active` (30 seconds).
pub const DEFAULT_HEARTBEAT_MS: u64 = 30_000;
/// Minimum allowed heartbeat interval (prevents hot loops in misconfigured callers).
pub const MIN_HEARTBEAT_MS: u64 = 50;
/// Maximum concurrent `events/stream` subscriptions per MCP server process.
pub const MAX_EVENT_SUBSCRIPTIONS: usize = 64;
/// Maximum concurrent `resources/subscribe` subscriptions per MCP server process.
pub const MAX_RESOURCE_SUBSCRIPTIONS: usize = 64;

/// Maximum length of a string filter argument in `events/stream`.
const MAX_FILTER_CHARS: usize = 256;
/// Maximum length of a `cursor` argument in `events/stream`.
const MAX_CURSOR_CHARS: usize = 256;
/// Maximum tracked pending approval records for `approval.resolved` enrichment.
const MAX_APPROVAL_CACHE: usize = 256;
/// Initial reconnect backoff on transient hub SSE disconnects.
const INITIAL_BACKOFF_MS: u64 = 100;
/// Maximum reconnect backoff on transient hub SSE disconnects.
const MAX_BACKOFF_MS: u64 = 5_000;
/// Capacity requested on the live-only hub SSE stream.
const LIVE_SSE_CAPACITY: usize = 256;

/// All supported SEP-3415 event type names, in deterministic order.
pub const EVENT_TYPE_NAMES: &[&str] = &[
    "device.changed",
    "button.pressed",
    "motion.detected",
    "approval.requested",
    "approval.resolved",
    "routine.ran",
    "integration.status",
];

/// Returns the static `events/list` payload (`{ "events": [...] }`).
///
/// Schemas are 100% static so untrusted home names never enter event metadata, and every
/// `inputSchema` / `payloadSchema` uses strict JSON Schema (`additionalProperties: false`
/// on objects with known keys, `type: ["string", "null"]` for nullable strings) compatible
/// with OpenCode's strict schema matcher (`onExcessProperty: "error"`).
pub fn event_types_list() -> Value {
    let nullable_string = json!({ "type": ["string", "null"] });
    let any_object = json!({ "type": "object", "additionalProperties": true });
    let device_filter = json!({
        "type": "string",
        "description": "Filter by device name, Room/Name, or technical path."
    });
    let room_filter = json!({
        "type": "string",
        "description": "Filter by room name."
    });

    json!({
        "events": [
            {
                "name": "device.changed",
                "description": "A device in the home changed state.",
                "delivery": ["push"],
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "device": device_filter,
                        "room": room_filter,
                        "kind": {
                            "type": "string",
                            "description": "Filter by device kind (for example light, switch, lock, sensor)."
                        },
                        "schema": {
                            "type": "string",
                            "description": "Filter by schema name or family (for example switch@1 or switch)."
                        }
                    },
                    "additionalProperties": false
                },
                "payloadSchema": {
                    "type": "object",
                    "properties": {
                        "event_id": { "type": "string" },
                        "timestamp": { "type": "string" },
                        "path": { "type": "string" },
                        "device": { "type": "string" },
                        "room": nullable_string,
                        "kind": { "type": "string" },
                        "schema": { "type": "string" },
                        "state": any_object,
                        "summary": { "type": "string" }
                    },
                    "required": [
                        "event_id", "timestamp", "path", "device", "room",
                        "kind", "schema", "state", "summary"
                    ],
                    "additionalProperties": false
                }
            },
            {
                "name": "button.pressed",
                "description": "A momentary button or doorbell was pressed.",
                "delivery": ["push"],
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "device": device_filter,
                        "room": room_filter
                    },
                    "additionalProperties": false
                },
                "payloadSchema": {
                    "type": "object",
                    "properties": {
                        "event_id": { "type": "string" },
                        "timestamp": { "type": "string" },
                        "path": { "type": "string" },
                        "device": { "type": "string" },
                        "room": nullable_string,
                        "payload": any_object
                    },
                    "required": ["event_id", "timestamp", "path", "device", "room", "payload"],
                    "additionalProperties": false
                }
            },
            {
                "name": "motion.detected",
                "description": "A motion or occupancy sensor reported a change.",
                "delivery": ["push"],
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "device": device_filter,
                        "room": room_filter
                    },
                    "additionalProperties": false
                },
                "payloadSchema": {
                    "type": "object",
                    "properties": {
                        "event_id": { "type": "string" },
                        "timestamp": { "type": "string" },
                        "path": { "type": "string" },
                        "device": { "type": "string" },
                        "room": nullable_string,
                        "detected": { "type": "boolean" },
                        "schema": { "type": "string" }
                    },
                    "required": ["event_id", "timestamp", "path", "device", "room", "detected", "schema"],
                    "additionalProperties": false
                }
            },
            {
                "name": "approval.requested",
                "description": "A protected change asked for a person's approval.",
                "delivery": ["push"],
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "device": device_filter
                    },
                    "additionalProperties": false
                },
                "payloadSchema": {
                    "type": "object",
                    "properties": {
                        "event_id": { "type": "string" },
                        "timestamp": { "type": "string" },
                        "approval_id": { "type": "string" },
                        "path": { "type": "string" },
                        "device": { "type": "string" },
                        "schema": { "type": "string" },
                        "requested_by": { "type": "string" },
                        "reason": { "type": "string" },
                        "expires_at": { "type": "string" }
                    },
                    "required": [
                        "event_id", "timestamp", "approval_id", "path", "device",
                        "schema", "requested_by", "reason", "expires_at"
                    ],
                    "additionalProperties": false
                }
            },
            {
                "name": "approval.resolved",
                "description": "A pending approval was allowed, denied, or expired.",
                "delivery": ["push"],
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "device": device_filter
                    },
                    "additionalProperties": false
                },
                "payloadSchema": {
                    "type": "object",
                    "properties": {
                        "event_id": { "type": "string" },
                        "timestamp": { "type": "string" },
                        "approval_id": { "type": "string" },
                        "path": nullable_string,
                        "device": nullable_string,
                        "decision": {
                            "type": "string",
                            "enum": ["approved", "denied", "expired"]
                        }
                    },
                    "required": ["event_id", "timestamp", "approval_id", "path", "device", "decision"],
                    "additionalProperties": false
                }
            },
            {
                "name": "routine.ran",
                "description": "A routine finished, ran late, failed, or was skipped.",
                "delivery": ["push"],
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "routine": {
                            "type": "string",
                            "description": "Filter by routine id or display name."
                        }
                    },
                    "additionalProperties": false
                },
                "payloadSchema": {
                    "type": "object",
                    "properties": {
                        "event_id": { "type": "string" },
                        "timestamp": { "type": "string" },
                        "path": { "type": "string" },
                        "routine": { "type": "string" },
                        "outcome": { "type": "string" },
                        "summary": { "type": "string" }
                    },
                    "required": ["event_id", "timestamp", "path", "routine", "outcome", "summary"],
                    "additionalProperties": false
                }
            },
            {
                "name": "integration.status",
                "description": "An integration started, failed, or recovered.",
                "delivery": ["push"],
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "integration": {
                            "type": "string",
                            "description": "Filter by integration id or display name."
                        }
                    },
                    "additionalProperties": false
                },
                "payloadSchema": {
                    "type": "object",
                    "properties": {
                        "event_id": { "type": "string" },
                        "timestamp": { "type": "string" },
                        "integration": { "type": "string" },
                        "name": { "type": "string" },
                        "state": { "type": "string" },
                        "message": nullable_string
                    },
                    "required": ["event_id", "timestamp", "integration", "name", "state", "message"],
                    "additionalProperties": false
                }
            }
        ]
    })
}

/// Validated subscription filter for one of the 7 SEP-3415 event types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventFilter {
    DeviceChanged {
        device: Option<String>,
        room: Option<String>,
        kind: Option<String>,
        schema: Option<String>,
    },
    ButtonPressed {
        device: Option<String>,
        room: Option<String>,
    },
    MotionDetected {
        device: Option<String>,
        room: Option<String>,
    },
    ApprovalRequested {
        device: Option<String>,
    },
    ApprovalResolved {
        device: Option<String>,
    },
    RoutineRan {
        routine: Option<String>,
    },
    IntegrationStatus {
        integration: Option<String>,
    },
}

impl EventFilter {
    pub fn event_name(&self) -> &'static str {
        match self {
            Self::DeviceChanged { .. } => "device.changed",
            Self::ButtonPressed { .. } => "button.pressed",
            Self::MotionDetected { .. } => "motion.detected",
            Self::ApprovalRequested { .. } => "approval.requested",
            Self::ApprovalResolved { .. } => "approval.resolved",
            Self::RoutineRan { .. } => "routine.ran",
            Self::IntegrationStatus { .. } => "integration.status",
        }
    }
}

/// Validated parameters for an `events/stream` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventStreamRequest {
    pub filter: EventFilter,
    /// True when the caller supplied a non-null `cursor` that cannot be replayed on a live stream.
    pub requested_resume: bool,
}

/// Parses and validates `events/stream` request params.
///
/// Returns `ERR_EVENT_NOT_FOUND` (-32023) for unknown event names and `ERR_INVALID_PARAMS`
/// (-32602) for malformed parameters or invalid filter arguments.
pub fn parse_event_stream_params(
    params: &Option<Value>,
) -> Result<EventStreamRequest, (i32, String)> {
    let invalid = |msg: String| (ERR_INVALID_PARAMS, msg);
    let Some(Value::Object(obj)) = params else {
        return Err(invalid(
            "An events/stream request needs params naming an event type.".to_owned(),
        ));
    };

    for key in obj.keys() {
        if !matches!(key.as_str(), "name" | "arguments" | "cursor" | "maxAgeMs" | "_meta") {
            return Err(invalid(format!(
                "The parameter \"{}\" is not valid for events/stream.",
                echo_short(key)
            )));
        }
    }

    let Some(name) = obj.get("name").and_then(Value::as_str) else {
        return Err(invalid(
            "An events/stream request needs the event name as text.".to_owned(),
        ));
    };
    if name.trim().is_empty() || name.chars().any(char::is_control) {
        return Err(invalid(
            "The event name must be plain text without control characters.".to_owned(),
        ));
    }

    let requested_resume = match obj.get("cursor") {
        None | Some(Value::Null) => false,
        Some(Value::String(cursor)) => {
            if cursor.chars().count() > MAX_CURSOR_CHARS || cursor.chars().any(char::is_control) {
                return Err(invalid("The cursor must be short plain text.".to_owned()));
            }
            !cursor.is_empty()
        }
        Some(_) => return Err(invalid("The cursor must be text or null.".to_owned())),
    };

    if let Some(max_age) = obj.get("maxAgeMs") {
        if !max_age.is_null() && max_age.as_u64().is_none() {
            return Err(invalid(
                "maxAgeMs must be a whole number of milliseconds.".to_owned(),
            ));
        }
    }

    let args_map = match obj.get("arguments") {
        None | Some(Value::Null) => serde_json::Map::new(),
        Some(Value::Object(map)) => map.clone(),
        Some(_) => {
            return Err(invalid(
                "The arguments for events/stream must be an object.".to_owned(),
            ));
        }
    };

    let filter = parse_event_filter(name, &args_map)?;
    Ok(EventStreamRequest {
        filter,
        requested_resume,
    })
}

fn parse_event_filter(
    name: &str,
    args: &serde_json::Map<String, Value>,
) -> Result<EventFilter, (i32, String)> {
    let allowed: &[&str] = match name {
        "device.changed" => &["device", "room", "kind", "schema"],
        "button.pressed" | "motion.detected" => &["device", "room"],
        "approval.requested" | "approval.resolved" => &["device"],
        "routine.ran" => &["routine"],
        "integration.status" => &["integration"],
        other => {
            return Err((
                ERR_EVENT_NOT_FOUND,
                format!(
                    "There is no event type called \"{}\". Call events/list to see them.",
                    echo_short(other)
                ),
            ));
        }
    };

    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err((
                ERR_INVALID_PARAMS,
                format!(
                    "The filter \"{}\" is not valid for {}.",
                    echo_short(key),
                    name
                ),
            ));
        }
    }

    let opt_str = |key: &str| -> Result<Option<String>, (i32, String)> {
        match args.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return Err((
                        ERR_INVALID_PARAMS,
                        format!("The \"{key}\" filter must not be blank."),
                    ));
                }
                if trimmed.chars().count() > MAX_FILTER_CHARS
                    || trimmed.chars().any(char::is_control)
                {
                    return Err((
                        ERR_INVALID_PARAMS,
                        format!(
                            "The \"{key}\" filter must be plain text of at most {MAX_FILTER_CHARS} characters."
                        ),
                    ));
                }
                Ok(Some(trimmed.to_owned()))
            }
            Some(_) => Err((
                ERR_INVALID_PARAMS,
                format!("The \"{key}\" filter must be text."),
            )),
        }
    };

    match name {
        "device.changed" => Ok(EventFilter::DeviceChanged {
            device: opt_str("device")?,
            room: opt_str("room")?,
            kind: opt_str("kind")?,
            schema: opt_str("schema")?,
        }),
        "button.pressed" => Ok(EventFilter::ButtonPressed {
            device: opt_str("device")?,
            room: opt_str("room")?,
        }),
        "motion.detected" => Ok(EventFilter::MotionDetected {
            device: opt_str("device")?,
            room: opt_str("room")?,
        }),
        "approval.requested" => Ok(EventFilter::ApprovalRequested {
            device: opt_str("device")?,
        }),
        "approval.resolved" => Ok(EventFilter::ApprovalResolved {
            device: opt_str("device")?,
        }),
        "routine.ran" => Ok(EventFilter::RoutineRan {
            routine: opt_str("routine")?,
        }),
        "integration.status" => Ok(EventFilter::IntegrationStatus {
            integration: opt_str("integration")?,
        }),
        _ => unreachable!("event name checked above"),
    }
}

/// Validated `totem://` MCP resource URI.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResourceUri {
    Status,
    Directory,
    HomeApprovals,
    HomeRoutines,
    Scenes,
    Access,
    Room(String),
    Routine(String),
    DeviceId(Uuid),
    Devices,
    Rooms,
    Approvals,
    Routines,
    Integrations,
    Paths,
    Schemas,
    Grants,
    Device(Path),
}

impl ResourceUri {
    /// Parses a `totem://` resource URI, rejecting unknown or malformed URIs.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "totem://home/status" => Ok(Self::Status),
            "totem://home/devices" => Ok(Self::Directory),
            "totem://home/scenes" => Ok(Self::Scenes),
            "totem://home/approvals" => Ok(Self::HomeApprovals),
            "totem://home/routines" => Ok(Self::HomeRoutines),
            "totem://home/access" => Ok(Self::Access),
            "totem://devices" => Ok(Self::Devices),
            "totem://rooms" => Ok(Self::Rooms),
            "totem://approvals" => Ok(Self::Approvals),
            "totem://routines" => Ok(Self::Routines),
            "totem://integrations" => Ok(Self::Integrations),
            "totem://paths" => Ok(Self::Paths),
            "totem://schemas" => Ok(Self::Schemas),
            "totem://grants" => Ok(Self::Grants),
            other => {
                let segment = |prefix| other.strip_prefix(prefix).filter(|v|
                    !v.trim().is_empty() && v.len() <= 256 && !v.contains(['/', '?', '#'])
                    && !v.chars().any(char::is_control));
                if let Some(room) = segment("totem://room/") { return Ok(Self::Room(room.to_owned())); }
                if let Some(id) = segment("totem://routine/") { return Ok(Self::Routine(id.to_owned())); }
                if let Some(rest) = other.strip_prefix("totem://device/") {
                    if let Ok(id) = Uuid::parse_str(rest) { return Ok(Self::DeviceId(id)); }
                    if rest.is_empty() || rest.starts_with('/') {
                        return Err(format!(
                            "There is no resource at \"{}\". Call resources/list to see them.",
                            echo_short(other)
                        ));
                    }
                    let path_str = format!("/{rest}");
                    let path = Path::new(&path_str).map_err(|_| {
                        format!(
                            "There is no resource at \"{}\". Call resources/list to see them.",
                            echo_short(other)
                        )
                    })?;
                    return Ok(Self::Device(path));
                }
                Err(format!(
                    "There is no resource at \"{}\". Call resources/list to see them.",
                    echo_short(other)
                ))
            }
        }
    }

    /// Canonical URI string for wire notifications and resource responses.
    pub fn as_uri(&self) -> String {
        match self {
            Self::Status => "totem://home/status".into(),
            Self::Directory => "totem://home/devices".into(),
            Self::HomeRoutines => "totem://home/routines".into(),
            Self::Scenes => "totem://home/scenes".into(),
            Self::HomeApprovals => "totem://home/approvals".into(),
            Self::Access => "totem://home/access".into(),
            Self::Room(name) => format!("totem://room/{name}"),
            Self::Routine(id) => format!("totem://routine/{id}"),
            Self::DeviceId(id) => format!("totem://device/{id}"),
            Self::Devices => "totem://devices".to_owned(),
            Self::Rooms => "totem://rooms".to_owned(),
            Self::Approvals => "totem://approvals".to_owned(),
            Self::Routines => "totem://routines".to_owned(),
            Self::Integrations => "totem://integrations".to_owned(),
            Self::Paths => "totem://paths".to_owned(),
            Self::Schemas => "totem://schemas".to_owned(),
            Self::Grants => "totem://grants".to_owned(),
            Self::Device(path) => {
                let trimmed = path.as_str().trim_start_matches('/');
                format!("totem://device/{trimmed}")
            }
        }
    }
}

/// Parses `{ "uri": "totem://..." }` for `resources/subscribe` or `resources/unsubscribe`.
pub fn parse_resource_uri_params(
    method: &str,
    params: &Option<Value>,
) -> Result<ResourceUri, String> {
    let Some(Value::Object(obj)) = params else {
        return Err(format!(
            "A {method} request needs params with the resource's uri."
        ));
    };
    let Some(uri) = obj.get("uri").and_then(Value::as_str) else {
        return Err(format!(
            "A {method} request needs the resource's uri as text."
        ));
    };
    ResourceUri::parse(uri)
}

#[derive(Debug, Clone)]
struct StreamSub {
    id: Value,
    filter: EventFilter,
    active_sent: bool,
    truncated_on_next_active: bool,
}

#[derive(Default)]
struct HubState {
    streams: HashMap<String, StreamSub>,
    resources: HashSet<ResourceUri>,
    pump_gen: u64,
    pump_running: bool,
    pump_connected: bool,
    pump_stop: Option<watch::Sender<bool>>,
    pump_handle: Option<JoinHandle<()>>,
    shutdown: bool,
}

/// Manages active SEP-3415 event streams, MCP resource subscriptions, and the single
/// shared background hub SSE pump for one stdio session.
pub struct EventHub {
    identity: (totem_core::PrincipalId,totem_core::GrantEpoch),
    index: McpIndex,
    client: TotemClient,
    out_tx: mpsc::Sender<String>,
    heartbeat_ms: u64,
    state: Mutex<HubState>,
    wake_pump: Arc<Notify>,
}

impl EventHub {
    pub(crate) fn new(client: TotemClient, out_tx: mpsc::Sender<String>, heartbeat_ms: u64, index: McpIndex, identity:(totem_core::PrincipalId,totem_core::GrantEpoch)) -> Arc<Self> {
        let hub = Arc::new(Self {
            identity,
            index,
            client,
            out_tx,
            heartbeat_ms: heartbeat_ms.max(MIN_HEARTBEAT_MS),
            state: Mutex::new(HubState::default()),
            wake_pump: Arc::new(Notify::new()),
        });
        hub.start_pump_locked(&mut hub.state.lock().unwrap_or_else(|e| e.into_inner()));
        hub
    }

    pub(crate) fn stop(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.shutdown = true;
        if let Some(task) = state.pump_handle.take() { task.abort(); }
        self.index.invalidate(true);
    }

    /// Registers a validated `events/stream` subscription.
    pub fn register_stream(
        self: &Arc<Self>,
        id: Value,
        req: EventStreamRequest,
    ) -> Result<(), (i32, String)> {
        let key = id.to_string();
        let should_wake;
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.shutdown {
                return Err((
                    ERR_INTERNAL,
                    "The server is shutting down and cannot open new event streams.".to_owned(),
                ));
            }
            if guard.streams.contains_key(&key) {
                return Err((
                    ERR_INVALID_PARAMS,
                    "An event stream with that request id is already open.".to_owned(),
                ));
            }
            if guard.streams.len() >= MAX_EVENT_SUBSCRIPTIONS {
                return Err((
                    ERR_INTERNAL,
                    format!(
                        "Too many open event streams: at most {MAX_EVENT_SUBSCRIPTIONS} are allowed at once."
                    ),
                ));
            }
            guard.streams.insert(
                key,
                StreamSub {
                    id,
                    filter: req.filter,
                    active_sent: false,
                    truncated_on_next_active: req.requested_resume,
                },
            );
            should_wake = guard.pump_connected;
            if !guard.pump_running {
                self.start_pump_locked(&mut guard);
            }
        }
        if should_wake {
            self.wake_pump.notify_one();
        }
        Ok(())
    }

    /// Cancels an open `events/stream` by JSON-RPC request id.
    pub fn cancel_stream(&self, id: &Value) {
        let key = id.to_string();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.streams.remove(&key);
    }

    /// Subscribes to `notifications/resources/updated` for `uri`.
    pub fn subscribe_resource(self: &Arc<Self>, uri: ResourceUri) -> Result<(), (i32, String)> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.shutdown {
            return Err((
                ERR_INTERNAL,
                "The server is shutting down and cannot subscribe to resources.".to_owned(),
            ));
        }
        if !guard.resources.contains(&uri) && guard.resources.len() >= MAX_RESOURCE_SUBSCRIPTIONS {
            return Err((
                ERR_INTERNAL,
                format!(
                    "Too many resource subscriptions: at most {MAX_RESOURCE_SUBSCRIPTIONS} are allowed at once."
                ),
            ));
        }
        guard.resources.insert(uri);
        if !guard.pump_running {
            self.start_pump_locked(&mut guard);
        }
        Ok(())
    }

    /// Unsubscribes from `uri`.
    pub fn unsubscribe_resource(&self, uri: &ResourceUri) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.resources.remove(uri);
    }

    /// Stops all subscriptions and awaits the shared SSE pump exit cleanly on session EOF.
    pub async fn shutdown(&self) {
        let handle = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.shutdown = true;
            guard.streams.clear();
            guard.resources.clear();
            guard.pump_running = false;
            guard.pump_connected = false;
            if let Some(stop) = guard.pump_stop.take() {
                let _ = stop.send(true);
            }
            guard.pump_handle.take()
        };
        if let Some(mut handle) = handle {
            if tokio::time::timeout(Duration::from_secs(2), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
            }
        }
    }

    fn start_pump_locked(self: &Arc<Self>, guard: &mut HubState) {
        if let Some(old_handle) = guard.pump_handle.take() {
            old_handle.abort();
        }
        guard.pump_gen = guard.pump_gen.wrapping_add(1);
        let generation = guard.pump_gen;
        let (stop_tx, stop_rx) = watch::channel(false);
        guard.pump_running = true;
        guard.pump_connected = false;
        guard.pump_stop = Some(stop_tx);
        let hub = Arc::clone(self);
        let handle = tokio::spawn(async move {
            hub.run_sse_pump(generation, stop_rx).await;
        });
        guard.pump_handle = Some(handle);
    }

    async fn send_notification(&self, method: &str, params: Value) -> bool {
        let notif = JsonRpcNotification::new(method, params);
        let Ok(encoded) = serde_json::to_string(&notif) else {
            return true;
        };
        let safe = escape_invisible_json(encoded);
        self.out_tx.send(safe).await.is_ok()
    }

    /// Emits `notifications/events/active` for every open stream that has not yet received one.
    async fn flush_pending_active(&self) -> bool {
        let pending: Vec<(Value, bool)> = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut out = Vec::new();
            for sub in guard.streams.values_mut() {
                if !sub.active_sent {
                    sub.active_sent = true;
                    let truncated = sub.truncated_on_next_active;
                    sub.truncated_on_next_active = false;
                    out.push((sub.id.clone(), truncated));
                }
            }
            out
        };
        for (id, truncated) in pending {
            let ok = self
                .send_notification(
                    "notifications/events/active",
                    json!({
                        "cursor": Value::Null,
                        "truncated": truncated,
                        "heartbeatMs": self.heartbeat_ms,
                        "_meta": { SUBSCRIPTION_ID_META_KEY: id }
                    }),
                )
                .await;
            if !ok {
                return false;
            }
        }
        true
    }

    /// Re-emits `notifications/events/active` with `truncated: true` on hub lag.
    async fn send_lagged_active(&self) -> bool {
        let ids: Vec<Value> = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .streams
                .values()
                .filter(|s| s.active_sent)
                .map(|s| s.id.clone())
                .collect()
        };
        for id in ids {
            let ok = self
                .send_notification(
                    "notifications/events/active",
                    json!({
                        "cursor": Value::Null,
                        "truncated": true,
                        "heartbeatMs": self.heartbeat_ms,
                        "_meta": { SUBSCRIPTION_ID_META_KEY: id }
                    }),
                )
                .await;
            if !ok {
                return false;
            }
        }
        true
    }

    /// Emits `notifications/events/heartbeat` for every active stream.
    async fn send_heartbeats(&self) -> bool {
        let ids: Vec<Value> = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .streams
                .values()
                .filter(|s| s.active_sent)
                .map(|s| s.id.clone())
                .collect()
        };
        for id in ids {
            let ok = self
                .send_notification(
                    "notifications/events/heartbeat",
                    json!({
                        "cursor": Value::Null,
                        "_meta": { SUBSCRIPTION_ID_META_KEY: id }
                    }),
                )
                .await;
            if !ok {
                return false;
            }
        }
        true
    }

    /// Emits a recoverable `notifications/events/error` to all active streams and marks them
    /// so they receive a fresh `active` (`truncated: true`) when the hub reconnects.
    async fn notify_transient_disconnect(&self, message: &str) -> bool {
        self.index.invalidate(false);
        let ids: Vec<Value> = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.pump_connected = false;
            let mut out = Vec::new();
            for sub in guard.streams.values_mut() {
                if sub.active_sent {
                    out.push(sub.id.clone());
                    sub.active_sent = false;
                    sub.truncated_on_next_active = true;
                }
            }
            out
        };
        for id in ids {
            let ok = self
                .send_notification(
                    "notifications/events/error",
                    json!({
                        "error": {
                            "code": ERR_INTERNAL,
                            "message": message
                        },
                        "_meta": { SUBSCRIPTION_ID_META_KEY: id }
                    }),
                )
                .await;
            if !ok {
                return false;
            }
        }
        true
    }

    /// Emits fatal `notifications/events/terminated` to all open streams and clears them.
    async fn terminate_all_streams(&self, message: &str, reason: Option<&str>) {
        self.index.invalidate(true);
        let ids: Vec<Value> = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.pump_connected = false;
            let ids = guard.streams.values().map(|s| s.id.clone()).collect();
            guard.streams.clear();
            guard.resources.clear();
            ids
        };
        for id in ids {
            let mut error = json!({
                "code": ERR_EVENT_FORBIDDEN,
                "message": message
            });
            if let Some(reason) = reason {
                if !reason.is_empty() {
                    error["data"] = json!({ "reason": reason });
                }
            }
            let _ = self
                .send_notification(
                    "notifications/events/terminated",
                    json!({
                        "error": error,
                        "_meta": { SUBSCRIPTION_ID_META_KEY: id }
                    }),
                )
                .await;
        }
    }

    async fn run_sse_pump(self: Arc<Self>, generation: u64, mut stop_rx: watch::Receiver<bool>) {
        let mut backoff_ms = INITIAL_BACKOFF_MS;


        let mut seen_paths: HashSet<String> = HashSet::new();
        let mut reported_outage = false;
        let mut out_closed = false;

        let query = EventStreamQuery {
            path_glob: Some("/**".to_owned()),
            schema: Some("*".to_owned()),
            delivery: Some("latest".to_owned()),
            capacity: Some(LIVE_SSE_CAPACITY),
            include_retained: Some(false),
        };

        'reconnect: loop {
            if *stop_rx.borrow() || self.is_idle() {
                break;
            }

            let connect = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                res = self.client.watch_events(&query) => res,
            };

            let mut stream = match connect {
                Ok(stream) => stream,
                Err(err) => {
                    if let Some((msg, reason)) = fatal_auth_error(&err) {
                        self.terminate_all_streams(msg, reason).await;
                        break;
                    }
                    if !reported_outage {
                        reported_outage = true;
                        if !self
                            .notify_transient_disconnect(
                                "Lost connection to the Totem hub; reconnecting.",
                            )
                            .await
                        {
                            out_closed = true;
                            break;
                        }
                    }
                    let wait = Duration::from_millis(backoff_ms);
                    backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                    tokio::select! {
                        biased;
                        _ = stop_rx.changed() => break,
                        () = tokio::time::sleep(wait) => continue,
                    }
                }
            };

            // Publish only after the stream proves the handshake identity and epoch.
            let initial_frame = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                msg = tokio::time::timeout(Duration::from_millis(500), stream.next_message()) => msg,
            };

            match initial_frame {
                Ok(Some(Ok(SseMessage::Control(StreamControl::Connected { principal, grant_epoch }))))
                    if principal == self.identity.0 && grant_epoch == self.identity.1 => {}
                Ok(Some(Ok(SseMessage::Control(StreamControl::Revoked { reason })))) => {
                    self.terminate_all_streams(
                        "This assistant's access was revoked.",
                        Some(&reason),
                    )
                    .await;
                    break;
                }
                Ok(Some(Ok(_))) => {
                    self.terminate_all_streams("This stream does not match the assistant session.",None).await;
                    break;
                }
                Err(_) | Ok(Some(Err(_)) | None) => {
                    if !reported_outage {
                        reported_outage = true;
                        if !self
                            .notify_transient_disconnect(
                                "Lost connection to the Totem hub; reconnecting.",
                            )
                            .await
                        {
                            out_closed = true;
                            break;
                        }
                    }
                    let wait = Duration::from_millis(backoff_ms);
                    backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                    tokio::select! {
                        biased;
                        _ = stop_rx.changed() => break,
                        () = tokio::time::sleep(wait) => continue,
                    }
                }
            }
            self.index.dirty();
            let mut fetch = Box::pin(self.index.fetch(&self.client));
            let mut devices = Arc::new(Inventory::default());
            let mut lagged = false;
            let mut seeded = false;
            let mut early = VecDeque::<Box<EventFrame>>::new();
            let mut expiry = None;
            seen_paths.clear();
            let mut approvals = ApprovalCache::default();

            let mut heartbeat = tokio::time::interval(Duration::from_millis(self.heartbeat_ms));
            heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip the immediate first tick so heartbeats fire after `heartbeat_ms`.
            heartbeat.tick().await;

            loop {
                if *stop_rx.borrow() || self.is_idle() {
                    break 'reconnect;
                }

                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break 'reconnect,
                    (ticket, result) = &mut fetch => {
                        fetch = Box::pin(self.index.fetch(&self.client));
                        match result {
                            Ok(inventory) => {
                                let Some(next) = self.index.publish(&ticket,inventory,&devices) else { continue };
                                devices = next;
                                expiry = devices.next_expiry();
                                if !seeded {
                                    {
                                        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                                        if guard.pump_gen != generation { break 'reconnect; }
                                        guard.pump_connected = true;
                                    }
                                    seeded = true;
                                    backoff_ms = INITIAL_BACKOFF_MS;
                                    reported_outage = false;
                                    seen_paths.extend(devices.devices.iter().map(|d| d.path.to_string()));
                                    if !self.flush_pending_active().await {
                                        out_closed = true;
                                        break 'reconnect;
                                    }
                                    while let Some(frame) = early.pop_front() {
                                        if !self.dispatch_frame(&frame,&mut devices,&mut approvals,&mut seen_paths).await {
                                            out_closed = true;
                                            break 'reconnect;
                                        }
                                    }
                                }
                                if lagged {
                                    lagged = false;
                                    if !self.send_lagged_active().await {
                                        out_closed = true;
                                        break 'reconnect;
                                    }
                                }
                            }
                            Err(err) => {
                                if let Some((message,reason)) = fatal_auth_error(&err) {
                                    self.terminate_all_streams(message,reason).await;
                                    break 'reconnect;
                                }
                                if !self.notify_transient_disconnect("Cannot load the device directory. Reconnecting.").await {
                                    out_closed = true;
                                    break 'reconnect;
                                }
                                reported_outage = true;
                                let wait = Duration::from_millis(backoff_ms);
                                backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                                tokio::select! {
                                    _ = stop_rx.changed() => break 'reconnect,
                                    () = tokio::time::sleep(wait) => continue 'reconnect,
                                }
                            }
                        }
                    }
                    () = async {
                        match expiry {
                            Some(at) => tokio::time::sleep_until(at).await,
                            None => std::future::pending().await,
                        }
                    } => {
                        expiry = None;
                        self.index.dirty();
                        if !self.notify_policy(None,&devices).await { break 'reconnect; }
                    }
                    () = self.wake_pump.notified(), if seeded => {
                        if !self.flush_pending_active().await {
                            out_closed = true;
                            break 'reconnect;
                        }
                    }
                    _ = heartbeat.tick(), if seeded => {
                        if !self.flush_pending_active().await {
                            out_closed = true;
                            break 'reconnect;
                        }
                        if !self.send_heartbeats().await {
                            out_closed = true;
                            break 'reconnect;
                        }
                    }
                    maybe_msg = stream.next_message() => {
                        match maybe_msg {
                            Some(Ok(SseMessage::Event(frame))) => {
                                // Forward asks immediately, even during a slow
                                // refresh. Buffer only until initial naming is ready.
                                let event = &frame.event;
                                if event.schema == SchemaName::grant_ask() {
                                    if let Ok(ask) = serde_json::from_value::<GrantAskPayload>(event.payload.clone()) {
                                        let _ = self.index.asks.send(ask);
                                    }
                                }
                                if matches!(event.kind,EventKind::Fact) && affects_inventory(event) {
                                    self.index.dirty();
                                }
                                if !seeded {
                                    if early.len() == LIVE_SSE_CAPACITY {
                                        early.pop_front();
                                        lagged = true;
                                    }
                                    early.push_back(frame);
                                    continue;
                                }
                                if !self.flush_pending_active().await {
                                    out_closed = true;
                                    break 'reconnect;
                                }
                                if !self.dispatch_frame(&frame, &mut devices, &mut approvals, &mut seen_paths).await {
                                    out_closed = true;
                                    break 'reconnect;
                                }
                            }
                            Some(Ok(SseMessage::Control(StreamControl::Revoked { reason }))) => {
                                self.terminate_all_streams(
                                    "This assistant's access was revoked.",
                                    Some(&reason),
                                ).await;
                                break 'reconnect;
                            }
                            Some(Ok(SseMessage::Control(StreamControl::Lagged { .. }))) => {
                                devices = Arc::default();
                                approvals = ApprovalCache::default();
                                lagged = true;
                                self.index.dirty();
                            }
                            Some(Ok(SseMessage::Control(StreamControl::DevicePolicyChanged { id }))) => {
                                self.index.dirty();
                                if !self.notify_policy(id,&devices).await { break 'reconnect; }
                            }
                            Some(Ok(SseMessage::Control(_))) => {}
                            Some(Err(_)) | None => {
                                if !reported_outage {
                                    reported_outage = true;
                                    if !self.notify_transient_disconnect(
                                        "Lost connection to the Totem hub; reconnecting.",
                                    ).await {
                                        out_closed = true;
                                        break 'reconnect;
                                    }
                                }
                                let wait = Duration::from_millis(backoff_ms);
                                backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                                tokio::select! {
                                    biased;
                                    _ = stop_rx.changed() => break 'reconnect,
                                    () = tokio::time::sleep(wait) => continue 'reconnect,
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.pump_gen == generation {
            guard.pump_running = false;
            guard.pump_connected = false;
            guard.pump_stop = None;
            guard.pump_handle = None;
            if !guard.shutdown
                && !out_closed && !self.index.revoked()
                && (!guard.streams.is_empty() || !guard.resources.is_empty())
            {
                self.start_pump_locked(&mut guard);
            }
        }
    }

    fn is_idle(&self) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.shutdown || self.index.revoked()
    }

    async fn notify_policy(&self,id:Option<Uuid>,devices:&Inventory) -> bool {
        let uris: Vec<_> = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.resources.iter().filter(|uri| match uri {
                ResourceUri::DeviceId(target) => id.is_none_or(|id| id == *target),
                ResourceUri::Device(path) => id.is_none_or(|id| devices.get(path.as_str()).is_some_and(|d|d.id == id)),
                ResourceUri::Directory | ResourceUri::Devices | ResourceUri::Status |
                    ResourceUri::Access | ResourceUri::Room(_) => true,
                _ => false,
            }).map(ResourceUri::as_uri).collect()
        };
        for uri in uris {
            if !self.send_notification("notifications/resources/updated",json!({"uri":uri})).await {return false;}
        }
        true
    }

    async fn dispatch_frame(
        &self,
        frame: &EventFrame,
        devices: &mut Arc<Inventory>,
        approvals: &mut ApprovalCache,
        seen_paths: &mut HashSet<String>,
    ) -> bool {
        let event = &frame.event;
        if !matches!(event.kind, EventKind::Fact) {
            if matches!(event.kind, EventKind::Response { .. }) && event.path.as_str() == "/adapters/flow"
                && !matches!(event.schema.family(),"flow.list.response"|"scene.list.response")
            {
                let uris = {
                    let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    matching_resource_uris(&guard.resources, event, false)
                };
                for uri in uris {
                    if !self.send_notification("notifications/resources/updated",json!({"uri":uri})).await {return false;}
                }
            }
            return true;
        }

        let path_str = event.path.as_str();
        if seen_paths.len() >= MAX_DEVICES { seen_paths.clear(); }
        let is_new_path = seen_paths.insert(path_str.to_owned());
        let schema_family = event.schema.family();

        if schema_family == "device.health" {
            self.index.record_health(devices, &event.payload);
        }

        // A replacement can reuse the path. Never route the new device's
        // reports or commands using the previous occupant's identity.
        let identity_changed = !is_non_device_path(path_str)
            && devices.get(path_str).is_none_or(|d| d.id != event.thing_id.id);
        if self.index.revoked() {
            self.terminate_all_streams("This assistant's access was revoked.",None).await;
            return false;
        }
        let matched_events = if schema_family == "device.health" {
            Vec::new()
        } else if identity_changed {
            // Never label a replacement using the previous occupant's name.
            classify_event(frame, &Inventory::default(), approvals)
        } else { classify_event(frame, devices, approvals) };
        let (stream_deliveries, resource_uris) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut deliveries = Vec::new();
            for candidate in &matched_events {
                for sub in guard.streams.values() {
                    if sub.active_sent && candidate.matches(&sub.filter) {
                        deliveries.push((
                            sub.id.clone(),
                            candidate.name,
                            candidate.event_id.clone(),
                            candidate.timestamp.clone(),
                            candidate.data.clone(),
                        ));
                    }
                }
            }
            let uris = matching_resource_uris(&guard.resources, event, is_new_path || identity_changed);
            (deliveries, uris)
        };

        for (sub_id, name, event_id, timestamp, data) in stream_deliveries {
            let ok = self
                .send_notification(
                    "notifications/events/event",
                    json!({
                        "eventId": event_id,
                        "name": name,
                        "timestamp": timestamp,
                        "data": data,
                        "cursor": Value::Null,
                        "_meta": { SUBSCRIPTION_ID_META_KEY: sub_id }
                    }),
                )
                .await;
            if !ok {
                return false;
            }
        }

        for uri in resource_uris {
            let ok = self
                .send_notification(
                    "notifications/resources/updated",
                    json!({ "uri": uri }),
                )
                .await;
            if !ok {
                return false;
            }
        }

        true
    }
}

fn fatal_auth_error(err: &ClientError) -> Option<(&'static str, Option<&str>)> {
    match err {
        ClientError::StreamRevoked { reason } => Some((
            "This assistant's access was revoked.",
            Some(reason.as_str()),
        )),
        ClientError::Api {
            status: 401 | 403,
            message,
            ..
        } => Some((
            "The hub refused this assistant's access token.",
            Some(message.as_str()),
        )),
        ClientError::MissingToken => Some((
            "This assistant has no usable access token.",
            None,
        )),
        _ => None,
    }
}

/// Cached device metadata for enriching live events without an HTTP call per event.
#[derive(Debug, Clone)]
struct DeviceMeta {
    name: String,
    room: Option<String>,
    kind: String,
}

impl Inventory {
    fn resolve(&self, path: &str, schema: &SchemaName) -> DeviceMeta {
        if let Some(meta) = self.get(path) {
            return DeviceMeta { name: meta.name.clone(), room: meta.room.clone(), kind: device_kind_str(meta.kind) };
        }
        DeviceMeta {
            name: name_from_path(path),
            room: None,
            kind: device_kind_str(kind_of_schema(schema.as_str())),
        }
    }
}

/// Bounded FIFO map of `approval_id -> (path, device_name)` learned from `grant.ask@1`
/// so `approval.resolved` can include the device and path.
#[derive(Default)]
struct ApprovalCache {
    order: VecDeque<Uuid>,
    by_id: HashMap<Uuid, (String, String)>,
}

impl ApprovalCache {
    fn record(&mut self, id: Uuid, path: String, device: String) {
        if self.by_id.insert(id, (path, device)).is_none() {
            self.order.push_back(id);
            while self.order.len() > MAX_APPROVAL_CACHE {
                if let Some(oldest) = self.order.pop_front() {
                    self.by_id.remove(&oldest);
                }
            }
        }
    }

    fn take(&mut self, id: Uuid) -> Option<(String, String)> {
        self.by_id.remove(&id)
    }
}

struct ClassifiedEvent {
    name: &'static str,
    event_id: String,
    timestamp: String,
    data: Value,
    match_ctx: MatchContext,
}

enum MatchContext {
    Device {
        path: String,
        device: String,
        room: Option<String>,
        kind: String,
        schema: String,
        schema_family: String,
    },
    Approval {
        path: Option<String>,
        device: Option<String>,
        room: Option<String>,
    },
    Routine {
        routine_id: String,
        routine_name: String,
    },
    Integration {
        id: String,
        name: String,
    },
}

impl ClassifiedEvent {
    fn matches(&self, filter: &EventFilter) -> bool {
        if self.name != filter.event_name() {
            return false;
        }
        match (filter, &self.match_ctx) {
            (
                EventFilter::DeviceChanged {
                    device,
                    room,
                    kind,
                    schema,
                },
                MatchContext::Device {
                    path,
                    device: dev_name,
                    room: dev_room,
                    kind: dev_kind,
                    schema: ev_schema,
                    schema_family,
                },
            ) => {
                matches_opt_device(device.as_deref(), path, dev_name, dev_room.as_deref())
                    && matches_opt_room(room.as_deref(), dev_room.as_deref())
                    && kind
                        .as_deref()
                        .is_none_or(|k| dev_kind.eq_ignore_ascii_case(k))
                    && schema
                        .as_deref()
                        .is_none_or(|s| ev_schema == s || schema_family == s)
            }
            (
                EventFilter::ButtonPressed { device, room }
                | EventFilter::MotionDetected { device, room },
                MatchContext::Device {
                    path,
                    device: dev_name,
                    room: dev_room,
                    ..
                },
            ) => {
                matches_opt_device(device.as_deref(), path, dev_name, dev_room.as_deref())
                    && matches_opt_room(room.as_deref(), dev_room.as_deref())
            }
            (
                EventFilter::ApprovalRequested { device }
                | EventFilter::ApprovalResolved { device },
                MatchContext::Approval {
                    path,
                    device: dev_name,
                    room: dev_room,
                },
            ) => match device.as_deref() {
                None => true,
                Some(filter_dev) => match (path.as_deref(), dev_name.as_deref()) {
                    (Some(p), Some(d)) => {
                        matches_device_filter(filter_dev, p, d, dev_room.as_deref())
                    }
                    (Some(p), None) => filter_dev.eq_ignore_ascii_case(p),
                    (None, Some(d)) => filter_dev.eq_ignore_ascii_case(d),
                    (None, None) => false,
                },
            },
            (
                EventFilter::RoutineRan { routine },
                MatchContext::Routine {
                    routine_id,
                    routine_name,
                },
            ) => routine.as_deref().is_none_or(|r| {
                routine_name.eq_ignore_ascii_case(r) || routine_id.eq_ignore_ascii_case(r)
            }),
            (
                EventFilter::IntegrationStatus { integration },
                MatchContext::Integration { id, name },
            ) => integration
                .as_deref()
                .is_none_or(|f| id.eq_ignore_ascii_case(f) || name.eq_ignore_ascii_case(f)),
            _ => false,
        }
    }
}

fn matches_opt_device(
    filter: Option<&str>,
    path: &str,
    device: &str,
    room: Option<&str>,
) -> bool {
    filter.is_none_or(|f| matches_device_filter(f, path, device, room))
}

fn matches_device_filter(filter: &str, path: &str, device: &str, room: Option<&str>) -> bool {
    if filter.eq_ignore_ascii_case(path) || filter.eq_ignore_ascii_case(device) {
        return true;
    }
    if let Some(room) = room {
        let combined = format!("{room}/{device}");
        if filter.eq_ignore_ascii_case(&combined) {
            return true;
        }
    }
    false
}

fn matches_opt_room(filter: Option<&str>, room: Option<&str>) -> bool {
    match filter {
        None => true,
        Some(f) => room.is_some_and(|r| r.eq_ignore_ascii_case(f)),
    }
}

fn classify_event(
    frame: &EventFrame,
    devices: &Inventory,
    approvals: &mut ApprovalCache,
) -> Vec<ClassifiedEvent> {
    let event = &frame.event;
    let event_id = frame.id.0.to_string();
    let timestamp = format_timestamp(event);
    let schema = &event.schema;
    let family = schema.family();
    let mut out = Vec::new();

    // 1. approval.requested (`grant.ask@1`)
    if *schema == SchemaName::grant_ask() {
        if let Ok(ask) = serde_json::from_value::<GrantAskPayload>(event.payload.clone()) {
            let target_path = ask.path.as_str().to_owned();
            let meta = devices.resolve(&target_path, &ask.schema);
            let expires_at = serde_json::to_value(ask.expires_at)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| timestamp.clone());
            approvals.record(ask.approval_id, target_path.clone(), meta.name.clone());
            out.push(ClassifiedEvent {
                name: "approval.requested",
                event_id,
                timestamp: timestamp.clone(),
                data: json!({
                    "event_id": frame.id.0.to_string(),
                    "timestamp": timestamp,
                    "approval_id": ask.approval_id.to_string(),
                    "path": target_path,
                    "device": meta.name,
                    "schema": ask.schema.as_str(),
                    "requested_by": ask.principal.as_str(),
                    "reason": ask.reason,
                    "expires_at": expires_at,
                }),
                match_ctx: MatchContext::Approval {
                    path: Some(target_path),
                    device: Some(meta.name),
                    room: meta.room,
                },
            });
        }
        return out;
    }

    // 2. approval.resolved (`grant.approved@1` / `grant.denied@1`)
    if *schema == SchemaName::grant_approved() || *schema == SchemaName::grant_denied() {
        if let Ok(resolved) = serde_json::from_value::<GrantApprovalPayload>(event.payload.clone())
        {
            let decision = if *schema == SchemaName::grant_approved() || resolved.approved {
                "approved"
            } else if resolved
                .reason
                .as_deref()
                .is_some_and(|r| r.to_ascii_lowercase().contains("expir"))
            {
                "expired"
            } else {
                "denied"
            };
            let cached = approvals.take(resolved.approval_id);
            let path_opt = cached
                .as_ref()
                .map(|(p, _)| p.clone())
                .or_else(|| {
                    event
                        .payload
                        .get("path")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                });
            let device_opt = cached.map(|(_, d)| d).or_else(|| {
                path_opt
                    .as_deref()
                    .map(|p| devices.get(p).map_or_else(|| name_from_path(p), |m| m.name.clone()))
            });
            let room_opt = path_opt
                .as_deref()
                .and_then(|p| devices.get(p).and_then(|m| m.room.clone()));
            out.push(ClassifiedEvent {
                name: "approval.resolved",
                event_id,
                timestamp: timestamp.clone(),
                data: json!({
                    "event_id": frame.id.0.to_string(),
                    "timestamp": timestamp,
                    "approval_id": resolved.approval_id.to_string(),
                    "path": path_opt,
                    "device": device_opt,
                    "decision": decision,
                }),
                match_ctx: MatchContext::Approval {
                    path: path_opt,
                    device: device_opt,
                    room: room_opt,
                },
            });
        }
        return out;
    }

    // 3. routine.ran (`routine.run@1`)
    if family == "routine.run" {
        let routine_id = event
            .payload
            .get("routine_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let routine_name = event
            .payload
            .get("routine_name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                if !routine_id.is_empty() {
                    routine_id.clone()
                } else {
                    name_from_path(event.path.as_str())
                }
            });
        let outcome = event
            .payload
            .get("outcome")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let summary = event
            .payload
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        out.push(ClassifiedEvent {
            name: "routine.ran",
            event_id,
            timestamp: timestamp.clone(),
            data: json!({
                "event_id": frame.id.0.to_string(),
                "timestamp": timestamp,
                "path": event.path.as_str(),
                "routine": routine_name,
                "outcome": outcome,
                "summary": summary,
            }),
            match_ctx: MatchContext::Routine {
                routine_id,
                routine_name,
            },
        });
        return out;
    }

    // 4. integration.status (`integration.status@1`)
    if family == "integration.status" {
        let (integration_id, display_name, state_str, message) =
            if let Ok(status) = serde_json::from_value::<IntegrationStatus>(event.payload.clone()) {
                let state = serde_json::to_value(status.state)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_else(|| "unknown".to_owned());
                (status.id, status.name, state, status.message)
            } else {
                let id = event
                    .payload
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| {
                        event
                            .path
                            .as_str()
                            .rsplit('/')
                            .next()
                            .unwrap_or("unknown")
                            .to_owned()
                    });
                let name = event
                    .payload
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| id.clone());
                let state = event
                    .payload
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_owned();
                let msg = event
                    .payload
                    .get("message")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                (id, name, state, msg)
            };
        out.push(ClassifiedEvent {
            name: "integration.status",
            event_id,
            timestamp: timestamp.clone(),
            data: json!({
                "event_id": frame.id.0.to_string(),
                "timestamp": timestamp,
                "integration": integration_id,
                "name": display_name,
                "state": state_str,
                "message": message,
            }),
            match_ctx: MatchContext::Integration {
                id: integration_id,
                name: display_name,
            },
        });
        return out;
    }

    // Skip non-device system/internal paths and schemas.
    if is_non_device_path(event.path.as_str()) || is_internal_schema(family) {
        return out;
    }

    let path_str = event.path.as_str();
    let meta = devices.resolve(path_str, schema);

    // 5. button.pressed (`button@1`, `camera.doorbell@1`, `doorbell@1`)
    if matches!(family, "button" | "camera.doorbell" | "doorbell") {
        let payload_obj = as_json_object(&event.payload);
        out.push(ClassifiedEvent {
            name: "button.pressed",
            event_id,
            timestamp: timestamp.clone(),
            data: json!({
                "event_id": frame.id.0.to_string(),
                "timestamp": timestamp,
                "path": path_str,
                "device": meta.name,
                "room": meta.room,
                "payload": payload_obj,
            }),
            match_ctx: MatchContext::Device {
                path: path_str.to_owned(),
                device: meta.name,
                room: meta.room,
                kind: meta.kind,
                schema: schema.as_str().to_owned(),
                schema_family: family.to_owned(),
            },
        });
        return out;
    }

    // 6. motion.detected (`motion@1`, `occupancy@1`, `camera.status@1` with `motion_detected`)
    if let Some(detected) = extract_motion_detected(family, &event.payload) {
        out.push(ClassifiedEvent {
            name: "motion.detected",
            event_id: event_id.clone(),
            timestamp: timestamp.clone(),
            data: json!({
                "event_id": frame.id.0.to_string(),
                "timestamp": timestamp,
                "path": path_str,
                "device": meta.name,
                "room": meta.room,
                "detected": detected,
                "schema": schema.as_str(),
            }),
            match_ctx: MatchContext::Device {
                path: path_str.to_owned(),
                device: meta.name.clone(),
                room: meta.room.clone(),
                kind: meta.kind.clone(),
                schema: schema.as_str().to_owned(),
                schema_family: family.to_owned(),
            },
        });
    }

    // 7. device.changed (any device state fact, including motion/occupancy sensors)
    let state_obj = as_json_object(&event.payload);
    let summary = summarize_device_fact(family, &event.payload);
    out.push(ClassifiedEvent {
        name: "device.changed",
        event_id,
        timestamp: timestamp.clone(),
        data: json!({
            "event_id": frame.id.0.to_string(),
            "timestamp": timestamp,
            "path": path_str,
            "device": meta.name,
            "room": meta.room,
            "kind": meta.kind,
            "schema": schema.as_str(),
            "state": state_obj,
            "summary": summary,
        }),
        match_ctx: MatchContext::Device {
            path: path_str.to_owned(),
            device: meta.name,
            room: meta.room,
            kind: meta.kind,
            schema: schema.as_str().to_owned(),
            schema_family: family.to_owned(),
        },
    });

    out
}

fn matching_resource_uris(
    resources: &HashSet<ResourceUri>,
    event: &Event,
    is_new_path: bool,
) -> Vec<String> {
    if resources.is_empty() {
        return Vec::new();
    }
    let path_str = event.path.as_str();
    let family = event.schema.family();
    let is_device_event = !is_non_device_path(path_str) && !is_internal_schema(family);
    let mut matched = Vec::new();
    for res in resources {
        let hit = match res {
            ResourceUri::Status => is_device_event || family.starts_with("grant.") || family.starts_with("room")
                || matches!(family,"adapter.health"|"integration.status"|"device.health"|"name"),
            ResourceUri::Room(_) | ResourceUri::Directory | ResourceUri::Devices => is_device_event
                || family.starts_with("room") || family.starts_with("home.layout")
                || matches!(family,"name"|"device.health"|"adapter.health"),
            ResourceUri::DeviceId(id) => event.thing_id.id == *id || family.starts_with("room")
                || family.starts_with("home.layout") || family == "device.health",
            ResourceUri::Device(target) => {
                target.as_str() == path_str && (is_device_event || family == "name")
            }
            ResourceUri::Rooms => {
                matches!(family, "room" | "rooms" | "name")
                    || family.starts_with("room.")
                    || family.starts_with("home.layout")
            }
            ResourceUri::HomeApprovals | ResourceUri::Approvals => {
                event.schema == SchemaName::grant_ask()
                    || event.schema == SchemaName::grant_approved()
                    || event.schema == SchemaName::grant_denied()
            }
            ResourceUri::HomeRoutines | ResourceUri::Routine(_) | ResourceUri::Routines => {
                family == "routine.run" || path_str == "/adapters/flow"
            }
            ResourceUri::Integrations => {
                family == "integration.status" || family == "adapter.health"
            }
            ResourceUri::Paths => is_new_path || family.starts_with("thing."),
            ResourceUri::Schemas => family.starts_with("schema."),
            ResourceUri::Access | ResourceUri::Grants => family.starts_with("grant."),
            ResourceUri::Scenes => family.starts_with("scene.") || path_str == "/adapters/flow",
        };
        if hit {
            matched.push(res.as_uri());
        }
    }
    matched.sort();
    matched
}

fn extract_motion_detected(family: &str, payload: &Value) -> Option<bool> {
    match family {
        "motion" => payload
            .get("detected")
            .or_else(|| payload.get("motion"))
            .and_then(Value::as_bool),
        "occupancy" => payload
            .get("occupied")
            .or_else(|| payload.get("detected"))
            .and_then(Value::as_bool),
        "camera.status" => payload.get("motion_detected").and_then(Value::as_bool),
        _ => None,
    }
}

fn affects_inventory(event: &Event) -> bool {
    let family = event.schema.family();
    matches!(family, "name" | "room" | "rooms" | "adapter.health")
        || family.starts_with("thing.") || family.starts_with("schema.")
        || family.starts_with("room.") || family.starts_with("home.layout")
        || (!is_non_device_path(event.path.as_str()) && !is_internal_schema(family) && family != "device.health")
}

fn is_non_device_path(path: &str) -> bool {
    path == "/system"
        || path.starts_with("/system/")
        || path == "/adapters"
        || path.starts_with("/adapters/")
        || path == "/astronomy"
        || path.starts_with("/astronomy/")
}

fn is_internal_schema(family: &str) -> bool {
    matches!(
        family,
        "name"
            | "room"
            | "rooms"
            | "clock.tick"
            | "sun"
            | "sun.transition"
            | "adapter.health"
            | "integration.status"
            | "routine.run"
            | "request.rejected"
    ) || family.starts_with("grant.")
        || family.starts_with("room.")
        || family.starts_with("home.layout")
        || family.starts_with("thing.")
        || family.starts_with("schema.")
}

fn as_json_object(payload: &Value) -> Value {
    if payload.is_object() {
        payload.clone()
    } else {
        json!({ "value": payload })
    }
}

fn summarize_device_fact(family: &str, payload: &Value) -> String {
    match family {
        "switch" | "outlet" | "helper.boolean" | "group.switch" => {
            if let Some(on) = payload.get("on").and_then(Value::as_bool) {
                return if on { "On".to_owned() } else { "Off".to_owned() };
            }
        }
        "brightness" => {
            if let Some(level) = payload
                .get("level")
                .or_else(|| payload.get("brightness"))
                .and_then(Value::as_f64)
            {
                return format!("{}%", level.round() as i64);
            }
        }
        "lock" => {
            if let Some(locked) = payload.get("locked").and_then(Value::as_bool) {
                return if locked {
                    "Locked".to_owned()
                } else {
                    "Unlocked".to_owned()
                };
            }
        }
        "motion" => {
            if let Some(detected) = payload
                .get("detected")
                .or_else(|| payload.get("motion"))
                .and_then(Value::as_bool)
            {
                return if detected {
                    "Motion".to_owned()
                } else {
                    "No motion".to_owned()
                };
            }
        }
        "occupancy" => {
            if let Some(occupied) = payload.get("occupied").and_then(Value::as_bool) {
                return if occupied {
                    "Occupied".to_owned()
                } else {
                    "Clear".to_owned()
                };
            }
        }
        "contact" => {
            if let Some(open) = payload.get("open").and_then(Value::as_bool) {
                return if open {
                    "Open".to_owned()
                } else {
                    "Closed".to_owned()
                };
            }
        }
        "temperature" => {
            if let Some(c) = payload.get("celsius").and_then(Value::as_f64) {
                return format!("{c:.1} C");
            }
        }
        "humidity" => {
            if let Some(h) = payload
                .get("percent")
                .or_else(|| payload.get("humidity"))
                .and_then(Value::as_f64)
            {
                return format!("{}%", h.round() as i64);
            }
        }
        _ => {}
    }
    serde_json::to_string(payload).unwrap_or_else(|_| "Updated".to_owned())
}

fn format_timestamp(event: &Event) -> String {
    serde_json::to_value(event.timestamp)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| event.timestamp.to_rfc3339())
}

fn device_kind_str(kind: DeviceKind) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "other".to_owned())
}

fn name_from_path(path: &str) -> String {
    let words = path
        .rsplit('/')
        .next()
        .unwrap_or(path)
        .replace(['-', '_', '.'], " ");
    let words = words.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = words.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_else(|| path.to_owned())
}

fn echo_short(text: &str) -> String {
    let mut shown: String = text.chars().filter(|c| !c.is_control()).take(80).collect();
    if text.chars().count() > 80 {
        shown.push_str("...");
    }
    shown
}

/// Escapes invisible/bidi-reordering Unicode characters inside an already-serialized JSON line.
fn escape_invisible_json(text: String) -> String {
    if !text.chars().any(hides_or_reorders) {
        return text;
    }
    let mut escaped = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if hides_or_reorders(c) {
            escaped.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            escaped.push(c);
        }
    }
    escaped
}

fn hides_or_reorders(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
            | '\u{061c}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_list_exposes_all_seven_push_event_types() {
        let list = event_types_list();
        let events = list["events"].as_array().expect("events array");
        assert_eq!(events.len(), 7);
        let names: Vec<&str> = events
            .iter()
            .map(|e| e["name"].as_str().expect("name"))
            .collect();
        assert_eq!(names, EVENT_TYPE_NAMES);
        for ev in events {
            assert_eq!(ev["delivery"], json!(["push"]));
            assert!(ev["inputSchema"].is_object());
            assert!(ev["payloadSchema"].is_object());
        }
    }

    #[test]
    fn parse_event_stream_rejects_unknown_event_and_bad_args() {
        assert_eq!(parse_event_stream_params(&None).unwrap_err().0, ERR_INVALID_PARAMS);
        assert_eq!(
            parse_event_stream_params(&Some(json!({ "name": "nope.event" })))
                .unwrap_err()
                .0,
            ERR_EVENT_NOT_FOUND
        );
        assert_eq!(
            parse_event_stream_params(&Some(json!({
                "name": "device.changed",
                "arguments": { "bogus": "x" }
            })))
            .unwrap_err()
            .0,
            ERR_INVALID_PARAMS
        );
        assert_eq!(
            parse_event_stream_params(&Some(json!({
                "name": "device.changed",
                "arguments": { "room": 123 }
            })))
            .unwrap_err()
            .0,
            ERR_INVALID_PARAMS
        );
        assert!(parse_event_stream_params(&Some(json!({
            "name": "device.changed",
            "arguments": { "room": "Kitchen" },
            "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" }
        })))
        .is_ok());
    }

    #[test]
    fn parse_resource_uri_validates_known_and_device_paths() {
        assert_eq!(
            ResourceUri::parse("totem://devices").unwrap(),
            ResourceUri::Devices
        );
        assert_eq!(
            ResourceUri::parse("totem://device/home/kitchen/lamp")
                .unwrap()
                .as_uri(),
            "totem://device/home/kitchen/lamp"
        );
        assert!(ResourceUri::parse("totem://nothing").is_err());
        assert!(ResourceUri::parse("totem://device/").is_err());
        assert!(ResourceUri::parse("totem://device//bad").is_err());
        assert!(ResourceUri::parse("http://example.com").is_err());
    }
}
