use super::*;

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
pub(super) struct ApprovalCache {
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

pub(super) struct ClassifiedEvent {
    pub(super) name: &'static str,
    pub(super) event_id: String,
    pub(super) timestamp: String,
    pub(super) data: Value,
    match_ctx: MatchContext,
}

enum MatchContext {
    Subject {
        path: String,
        device: String,
        room: Option<String>,
    },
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
    pub(super) fn notice(
        d: &wrath_protocol::Device,
        name: &'static str,
        id: Uuid,
        at: chrono::DateTime<chrono::Utc>,
        mut data: Value,
    ) -> Self {
        let event_id = id.to_string();
        let timestamp = at.to_rfc3339();
        data["event_id"] = json!(event_id);
        data["timestamp"] = json!(timestamp);
        data["path"] = json!(d.path);
        data["device"] = json!(d.name);
        data["room"] = json!(d.room);
        Self {
            name, event_id, timestamp, data,
            match_ctx: MatchContext::Subject {
                path: d.path.to_string(),
                device: d.name.clone(),
                room: d.room.clone(),
            },
        }
    }

    pub(super) fn matches(&self, filter: &EventFilter) -> bool {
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
                EventFilter::HealthAlert { device, room }
                | EventFilter::OverrideChanged { device, room },
                MatchContext::Subject { path, device: dev_name, room: dev_room },
            ) | (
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

pub(super) fn classify_event(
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
                "mode": if event.payload["mode"] == "shadow" { "shadow" } else { "active" },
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

    // A scene recall updates the scene resource, not the device stream.
    if !is_device_report(event) {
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

/// Match the same room names, slugs and abbreviations as a resource read.
pub(super) fn in_room(device: &wrath_protocol::Device, query: &str) -> bool {
    use wrath_client::home::find::{find_room, Found};
    let Some(name) = device.room.as_ref() else { return false };
    let room = wrath_protocol::Room {
        name: name.clone(),
        id: device.room_id.clone().unwrap_or_default(),
        device_count: 1,
    };
    matches!(find_room(&[room], query), Found::One(_))
}

pub(super) fn matching_resource_uris(
    resources: &HashSet<ResourceUri>,
    event: &Event,
    health: Option<&DeviceHealth>,
    is_new_path: bool,
    devices: &Inventory,
) -> Vec<String> {
    if resources.is_empty() {
        return Vec::new();
    }
    let path_str = event.path.as_str();
    let family = event.schema.family();
    let is_device_event = is_device_report(event);
    let layout = family.starts_with("room") || family.starts_with("home.layout");
    let subject = health.and_then(|report| {
        devices.get(report.subject.path.as_str()).filter(|d| d.id == report.subject.thing_id.id)
    });
    let mut matched = Vec::new();
    for res in resources {
        let hit = match res {
            ResourceUri::FlowSpec => false,
            ResourceUri::Status => is_device_event || family.starts_with("home.layout")
                || family.starts_with("grant.") || family.starts_with("room")
                || matches!(family,"adapter.health"|"integration.status"|"device.health"|"name"),
            ResourceUri::Room(room) => layout || matches!(family, "name" | "adapter.health")
                || subject.is_some_and(|d| in_room(d, room))
                || is_device_event && devices.get(path_str)
                    .is_none_or(|d| d.id != event.thing_id.id || in_room(d, room)),
            ResourceUri::Directory | ResourceUri::Devices => is_device_event
                || family.starts_with("room") || family.starts_with("home.layout")
                || matches!(family,"name"|"device.health"|"adapter.health"),
            ResourceUri::DeviceId(id) => event.thing_id.id == *id
                || subject.is_some_and(|d| d.id == *id)
                || layout && devices.by_id(*id).is_some(),
            ResourceUri::Device(target) => {
                layout && devices.get(target.as_str()).is_some()
                    || subject.is_some_and(|d| target.as_str() == d.path.as_str())
                    || target.as_str() == path_str && (is_device_event || family == "name")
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
            ResourceUri::Scenes => family == "scene" || family.starts_with("scene.")
                || path_str == "/adapters/flow" || layout || family == "name",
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

pub(super) fn changes_directory(event: &Event) -> bool {
    let family = event.schema.family();
    matches!(family, "name" | "room" | "rooms" | "adapter.health")
        || family.starts_with("thing.") || family.starts_with("schema.")
        || family.starts_with("room.") || family.starts_with("home.layout")
        || event.provenance().origin == wrath_core::Origin::PhysicalControl
}

pub(super) fn is_device_report(event: &Event) -> bool {
    let family = event.schema.family();
    !is_non_device_path(event.path.as_str()) && !is_internal_schema(family)
        && family != "device.health"
        && wrath_routines::names::listed_device(event.path.as_str(), std::iter::once(event.schema.as_str()))
}

pub(super) fn is_non_device_path(path: &str) -> bool {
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

#[test]
fn brightness_summary_uses_percent() {
    assert_eq!(summarize_device_fact("brightness", &json!({"level": 0.55})), "55%");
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
                return format!("{}%", (level * 100.0).round() as i64);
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
