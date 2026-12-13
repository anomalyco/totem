use super::*;

/// All supported SEP-3415 event type names, in deterministic order.
pub const EVENT_TYPE_NAMES: &[&str] = &[
    "device.changed",
    "button.pressed",
    "motion.detected",
    "approval.requested",
    "approval.resolved",
    "routine.ran",
    "integration.status",
    "health.alert",
    "override.changed",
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

    let notice = |name: &str, description: &str, extra: Value| {
        let mut fields = json!({
            "event_id": {"type":"string"}, "timestamp": {"type":"string"},
            "path": {"type":"string"}, "device": {"type":"string"}, "room": nullable_string
        });
        fields.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let required: Vec<_> = fields.as_object().unwrap().keys().collect();
        json!({
            "name": name, "description": description, "delivery": ["push"],
            "inputSchema": {
                "type":"object", "properties":{"device":device_filter,"room":room_filter},
                "additionalProperties":false
            },
            "payloadSchema": {
                "type":"object", "properties":fields, "required":required,
                "additionalProperties":false
            }
        })
    };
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
                        "mode": { "type": "string", "enum": ["active", "shadow"] },
                        "outcome": { "type": "string" },
                        "summary": { "type": "string" }
                    },
                    "required": ["event_id", "timestamp", "path", "routine", "mode", "outcome", "summary"],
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
            },
            notice("health.alert", "A device went offline, dropped below 15% battery or reported frequent route changes.", json!({
                "issue":{"type":"string","enum":["offline","low_battery","route_flaps"]}
            })),
            notice("override.changed", "The hub confirmed a physical control override or its expiry.", json!({
                "state":{"type":"string","enum":["acquired","expired"]},
                "expires_at_ms":{"type":"integer","minimum":0}
            }))
        ]
    })
}

/// Validated subscription filter for a SEP-3415 event type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventFilter {
    DeviceChanged {
        device: Option<String>,
        room: Option<String>,
        kind: Option<String>,
        schema: Option<String>,
    },
    HealthAlert {
        device: Option<String>,
        room: Option<String>,
    },
    OverrideChanged {
        device: Option<String>,
        room: Option<String>,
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
            Self::HealthAlert { .. } => "health.alert",
            Self::OverrideChanged { .. } => "override.changed",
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
    pub cursor: Option<String>,
    pub max_age_ms: Option<u64>,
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

    let cursor = match obj.get("cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(cursor)) => {
            if cursor.chars().count() > MAX_CURSOR_CHARS || cursor.chars().any(char::is_control) {
                return Err(invalid("The cursor must be short plain text.".to_owned()));
            }
            (!cursor.is_empty()).then(|| cursor.clone())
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
        cursor,
        max_age_ms: obj.get("maxAgeMs").and_then(Value::as_u64),
    })
}

fn parse_event_filter(
    name: &str,
    args: &serde_json::Map<String, Value>,
) -> Result<EventFilter, (i32, String)> {
    let allowed: &[&str] = match name {
        "device.changed" => &["device", "room", "kind", "schema"],
        "button.pressed" | "motion.detected" | "health.alert" | "override.changed" => &["device", "room"],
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
        "health.alert" => Ok(EventFilter::HealthAlert {
            device: opt_str("device")?,
            room: opt_str("room")?,
        }),
        "override.changed" => Ok(EventFilter::OverrideChanged {
            device: opt_str("device")?,
            room: opt_str("room")?,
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
    FlowSpec,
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
            "totem://spec/flow-v1" => Ok(Self::FlowSpec),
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
            Self::FlowSpec => "totem://spec/flow-v1".into(),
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
