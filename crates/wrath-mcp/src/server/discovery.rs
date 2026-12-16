//! Pure, bounded projections of the hub's visible devices and command plans.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wrath_client::home::{control, find};
use wrath_core::safety::{ActionGate, HazardClass, HumanOverrideLease};
use wrath_protocol::{Device, DeviceKind, PendingApproval, Room};
use uuid::Uuid;

use super::{control_action, echo, json_text, sample_for, CONTROL_ACTIONS};
use crate::index::Inventory;

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum McpErrorCode {
    UnknownDevice,
    AmbiguousDevice,
    UnknownRoom,
    UnknownScene,
    UnsupportedActionForDevice,
    ValueOutOfClampedRange,
    InvalidArguments,
    InvalidCursor,
    RateLimited,
    HubUnavailable,
    Refused,
}

#[derive(Debug, Serialize)]
pub struct McpError {
    pub code: McpErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub did_you_mean: Vec<CandidateSuggestion>,
    pub next_action: NextAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct NextAction {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<&'static str>,
    pub hint: &'static str,
}

#[derive(Debug, Serialize)]
pub struct CandidateSuggestion {
    pub id: String,
    pub label: String,
}

impl McpError {
    pub fn new(code: McpErrorCode, message: String) -> Self {
        use McpErrorCode::*;
        let (tool, hint) = match code {
            UnknownDevice | AmbiguousDevice | UnknownRoom | InvalidCursor => (
                Some("list_devices"),
                "Choose a visible device by id. Start without a cursor.",
            ),
            UnknownScene => (Some("list_scenes"), "Choose a single scene by id."),
            UnsupportedActionForDevice | ValueOutOfClampedRange => (
                Some("get_device"),
                "Check this device's actions and limits.",
            ),
            InvalidArguments => (None, "Check the tool's input fields."),
            RateLimited => (None, "Wait for the hub's rate limit to reset."),
            HubUnavailable => (None, "Check the hub connection and assistant access."),
            Refused => (
                None,
                "Do not repeat this change. Check its state with the household.",
            ),
        };
        Self {
            code,
            message,
            next_action: NextAction { tool, hint },
            did_you_mean: vec![],
            retry_after_ms: None,
        }
    }
}

pub(super) fn resolve<'a>(
    inventory: &'a Inventory,
    query: &str,
    action: Option<&control::Action>,
) -> Result<&'a Device, McpError> {
    use find::Found;
    if query.len() > 512 {
        return Err(McpError::new(
            McpErrorCode::InvalidArguments,
            "Use a shorter device name or an id.".into(),
        ));
    }
    let mut found = find::find_device(&inventory.devices, query);
    if let Some(action) = action {
        found = found.for_action(action, |d| inventory.schemas(d)).map_err(|cannot| {
            McpError::new(McpErrorCode::UnsupportedActionForDevice, cannot.0)
        })?;
    }
    let (code, message, close) = match found {
        Found::Many(list) => (
            McpErrorCode::AmbiguousDevice,
            "More than one device matches. Choose an id.",
            list,
        ),
        Found::None(close) => (
            McpErrorCode::UnknownDevice,
            "No device matches. Check list_devices.",
            close,
        ),
        Found::One(d) => return Ok(d),
    };
    let mut error = McpError::new(code, message.into());
    error.did_you_mean = close
        .into_iter()
        .take(5)
        .map(|d| CandidateSuggestion {
            id: d.id.to_string(),
            label: echo(&find::label(d)),
        })
        .collect();
    Err(error)
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceFilter {
    pub room: Option<String>,
    pub kind: Option<DeviceKind>,
    pub hazard: Option<HazardClass>,
    pub available: Option<bool>,
    pub has_issue: Option<bool>,
    pub overridden: Option<bool>,
    pub query: Option<String>,
    #[serde(default)]
    pub include_actions: bool,
    pub limit: Option<u16>,
    pub cursor: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total_matched: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Keep the named collection field used by legacy clients.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ListPage {
    pub limit: Option<u16>,
    pub cursor: Option<String>,
}

impl ListPage {
    pub fn render(&self, name: &str, mut rows: Vec<Value>) -> Value {
        rows.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        let start = match self.cursor.as_ref() {
            Some(cursor) => match rows.iter().position(|r| r["id"] == *cursor) {
                Some(index) => index + 1,
                None => {
                    return super::tool_error(&McpError::new(
                        McpErrorCode::InvalidCursor,
                        "Start this list again without a cursor.".into(),
                    ))
                }
            },
            None => 0,
        };
        let total = rows.len();
        let mut page = vec![];
        let mut budget = 6200;
        for row in rows
            .into_iter()
            .skip(start)
            .take(usize::from(self.limit.unwrap_or(40).clamp(1, 100)))
        {
            let size = json!(json_text(&row)).to_string().len() + 1;
            if size > budget {
                if page.is_empty() {
                    return super::tool_error(&McpError::new(
                        McpErrorCode::InvalidArguments,
                        "This entry is too large. Ask for summaries without members.".into(),
                    ));
                }
                break;
            }
            budget -= size;
            page.push(row);
        }
        let mut body = json!({name:page,"total_matched":total});
        if start + page.len() < total {
            body["next_cursor"] = page[page.len() - 1]["id"].clone();
        }
        super::tool_ok(&body)
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Issue {
    Offline,
    LowBattery,
    WeakSignal,
    StaleReading,
}

pub(super) fn available(d: &Device) -> bool {
    d.available && !d.state.get("liveness").is_some_and(|v| v == "offline")
}

/// The directory shows the highest priority issue. The digest includes every
/// signal, so an offline device does not hide a battery that needs attention.
fn issues(d: &Device) -> impl Iterator<Item = Issue> {
    let s = &d.state;
    let low = s
        .get("battery_percent")
        .and_then(Value::as_f64)
        .is_some_and(|n| n < 20.)
        || s.get("battery_low") == Some(&Value::Bool(true));
    let weak = s.get("lqi").and_then(Value::as_u64).is_some_and(|n| n < 50)
        || s.get("rssi_dbm")
            .and_then(Value::as_i64)
            .is_some_and(|n| n < -80);
    let stale = s.get("liveness").is_some_and(|v| v == "stale");
    [
        (!available(d)).then_some(Issue::Offline),
        low.then_some(Issue::LowBattery),
        weak.then_some(Issue::WeakSignal),
        stale.then_some(Issue::StaleReading),
    ]
    .into_iter()
    .flatten()
}

#[derive(Serialize)]
pub struct DeviceSummary {
    id: Uuid,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    room: Option<String>,
    kind: DeviceKind,
    state: String,
    available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    hazard: Option<HazardClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issue: Option<Issue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    override_until_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    can: Option<Vec<&'static str>>,
}

fn compact(s: &str) -> String {
    if s.chars().count() > 128 {
        echo(s)
    } else {
        s.to_owned()
    }
}

impl Inventory {
    fn hazard(&self, d: &Device) -> Option<HazardClass> {
        self.policy(d).map(|p| p.hazard)
    }

    fn active(&self, d: &Device) -> Option<HumanOverrideLease> {
        self.policy(d).and_then(|p| p.active_override)
    }

    fn summary(&self, d: &Device, actions: bool) -> DeviceSummary {
        DeviceSummary {
            id: d.id,
            name: compact(&d.name),
            room: d.room.as_deref().map(compact),
            kind: d.kind,
            state: compact(&d.summary),
            available: available(d),
            issue: issues(d).next(),
            hazard: self.hazard(d).filter(|h| *h != HazardClass::Normal),
            override_until_ms: self.active(d).map(|l| l.expires_at_ms),
            can: actions.then(|| self.actions(d)),
        }
    }

    pub(super) fn page(&self, f: &DeviceFilter) -> Result<Page<DeviceSummary>, McpError> {
        let query = f.query.as_deref().map(find::normalize);
        let room = f.room.as_deref().map(find::normalize);
        let matches: Vec<_> = self
            .devices
            .iter()
            .filter(|d| {
                room.as_ref().is_none_or(|r| {
                    find::normalize(d.room.as_deref().unwrap_or("no room")) == *r
                        || d.room_id
                            .as_deref()
                            .is_some_and(|id| find::normalize(id) == *r)
                }) && f.kind.is_none_or(|v| d.kind == v)
                    && f.hazard.is_none_or(|v| self.hazard(d) == Some(v))
                    && f.available.is_none_or(|v| available(d) == v)
                    && f.has_issue.is_none_or(|v| issues(d).next().is_some() == v)
                    && f.overridden.is_none_or(|v| self.active(d).is_some() == v)
                    && query.as_ref().is_none_or(|q| {
                        find::normalize(&find::label(d)).contains(q)
                            || find::normalize(json!(d.kind).as_str().unwrap_or_default())
                                .contains(q)
                    })
            })
            .collect();
        let start = match f.cursor.as_deref() {
            None => 0,
            Some(cursor) => matches
                .iter()
                .position(|d| d.id.to_string() == cursor)
                .map(|i| i + 1)
                .ok_or_else(|| {
                    McpError::new(
                        McpErrorCode::InvalidCursor,
                        "This page is no longer available.".into(),
                    )
                })?,
        };
        let mut items = vec![];
        // Include string escaping in the outer MCP text envelope; reserve space
        // for the cursor, protocol metadata, and a normal JSON-RPC request id.
        let mut remaining = 5500usize;
        for d in matches
            .iter()
            .skip(start)
            .take(usize::from(f.limit.unwrap_or(40).clamp(1, 100)))
        {
            let summary = self.summary(d, f.include_actions);
            let cost = json!(json_text(&summary)).to_string().len() + 1;
            if cost > remaining {
                if items.is_empty() {
                    return Err(McpError::new(
                        McpErrorCode::InvalidArguments,
                        "Use a narrower device query.".into(),
                    ));
                }
                break;
            }
            remaining -= cost;
            items.push(summary);
        }
        let next_cursor = items
            .last()
            .filter(|_| start + items.len() < matches.len())
            .map(|d| d.id.to_string());
        Ok(Page {
            items,
            total_matched: matches.len(),
            next_cursor,
        })
    }

    /// Select the schema with the live planner before looking at its gate.
    /// Filtering schemas first could advertise an alternative that dispatch
    /// would never choose. A toggle uses the hub's power action.
    fn capabilities<'a>(
        &'a self,
        d: &Device,
    ) -> Vec<(
        &'static str,
        control::Action,
        &'a wrath_protocol::CommandPolicy,
    )> {
        let schemas = self.schemas(d);
        CONTROL_ACTIONS
            .into_iter()
            .filter_map(|word| {
                let (v, option, color) = sample_for(word, d);
                let action = control_action(word, v, option, color, None).ok()?;
                let planned = control::plan(d, &schemas, action.clone()).ok()?;
                let schema = if planned.is_toggle() {
                    control::plan(d, &schemas, control::Action::On).ok()?.schema
                } else {
                    planned.schema
                };
                let command = self
                    .commands(d)
                    .iter()
                    .find(|c| c.schema.as_str() == schema)?;
                if matches!(command.plan.gate, ActionGate::Refuse { .. }) {
                    return None;
                }
                Some((word, action, command))
            })
            .collect()
    }

    pub(super) fn input_limit(
        &self,
        d: &Device,
        word: &str,
    ) -> Option<wrath_protocol::safety::ValueClamp> {
        let (_, action, command) = self.capabilities(d).into_iter().find(|c| c.0 == word)?;
        action_limit(&action, command)
    }

    pub(super) fn actions(&self, d: &Device) -> Vec<&'static str> {
        self.capabilities(d)
            .into_iter()
            .filter_map(|(word, _, c)| {
                matches!(
                    c.plan.gate,
                    ActionGate::Allow
                        | ActionGate::Ask {
                            explicit: false,
                            ..
                        }
                )
                .then_some(word)
            })
            .collect()
    }

    pub(super) fn detail(&self, d: &Device) -> Value {
        let mut result = json!(self.summary(d, true));
        result["name"] = json!(d.name);
        result["state"] = json!(d.summary);
        if let Some(hazard) = self.hazard(d) {
            result["hazard"] = json!(hazard);
        }
        result["room"] = json!(d.room);
        result["path"] = json!(d.path);
        result["integration"] = json!(d.integration);
        result["attributes"] = json!(d.state);
        let mut health = json!({});
        for key in [
            "liveness",
            "last_seen",
            "evaluated_at",
            "missed_intervals",
            "battery_percent",
            "battery_low",
            "rssi_dbm",
            "lqi",
            "route_flaps_24h",
        ] {
            if let Some(v) = d.state.get(key) {
                health[key] = v.clone();
            }
        }
        if let Some(ms) = d.not_answering_since_ms {
            health["not_answering_since_ms"] = json!(ms);
        }
        result["health"] = health;
        if let Some(lease) = self.active(d) {
            result["active_override"] = json!(lease);
        }
        result["capabilities"] = Value::Array(
            self.capabilities(d)
                .into_iter()
                .map(|(word, action, command)| {
                    let mut cap = json!(command.plan.gate);
                    cap["action"] = json!(word);
                    if let Some(limit) = action_limit(&action, command) {
                        cap["clamps"] = json!([limit]);
                    }
                    cap
                })
                .collect(),
        );
        result
    }

    pub(super) fn room(&self, room: &Room) -> Value {
        let devices: Vec<_> = self
            .devices
            .iter()
            .filter(|d| {
                d.room_id.as_deref() == Some(&room.id) || d.room.as_deref() == Some(&room.name)
            })
            .collect();
        let mut result = json!(room);
        result["lights_on"] =
            json!(devices
                .iter()
                .filter(|d| d.kind == DeviceKind::Light
                    && d.state.get("on") == Some(&Value::Bool(true)))
                .count());
        result["offline_count"] = json!(devices.iter().filter(|d| !available(d)).count());
        result["overridden"] = json!(devices.iter().any(|d| self.active(d).is_some()));
        if let Some(temp) = devices
            .iter()
            .find_map(|d| d.state.get("temperature_celsius"))
        {
            result["temp_c"] = temp.clone();
        }
        result
    }

    pub(super) fn digest(&self, rooms: &[Room], body: &mut Value) {
        let mut groups =
            json!({"offline_devices":[], "low_battery":[], "weak_links":[], "stale_readings":[]});
        let mut overrides = Vec::new();
        let mut total = 0;
        for d in &self.devices {
            if let Some(l) = self.active(d) {
                overrides.push(l);
            }
            let mut tags = issues(d).peekable();
            total += usize::from(tags.peek().is_some());
            for tag in tags {
                let key = match tag {
                    Issue::Offline => "offline_devices",
                    Issue::LowBattery => "low_battery",
                    Issue::WeakSignal => "weak_links",
                    Issue::StaleReading => "stale_readings",
                };
                if let Some(list) = groups[key].as_array_mut() {
                    if list.len() == 5 {
                        body["truncated"] = json!(true);
                        continue;
                    }
                    let mut entry =
                        json!({"id":d.id,"name":echo(&d.name),"room":d.room.as_deref().map(echo)});
                    entry["integration"] = json!(echo(&d.integration));
                    for key in [
                        "battery_percent",
                        "battery_low",
                        "rssi_dbm",
                        "lqi",
                        "route_flaps_24h",
                        "last_seen",
                        "missed_intervals",
                    ] {
                        if let Some(val) = d.state.get(key) {
                            entry[key] = val.clone();
                        }
                    }
                    if let Some(ms) = d.not_answering_since_ms {
                        entry["not_answering_since_ms"] = json!(ms);
                    }
                    list.push(entry);
                }
            }
        }
        if rooms.len() > 20
            || overrides.len() > 8
            || body["integration_count"].as_u64().is_some_and(|n| n > 16)
            || body["approvals_waiting"].as_u64().is_some_and(|n| n > 5)
        {
            body["truncated"] = json!(true);
        }
        body["issues"] = groups;
        body["issue_count"] = json!(total);
        body["rooms"] = Value::Array(rooms.iter().take(20).map(|r| self.room(r)).collect());
        body["room_count"] = json!(rooms.len());
        body["active_overrides"] = json!(overrides.iter().take(8).collect::<Vec<_>>());
        body["override_count"] = json!(overrides.len());
        body["overall"] = json!(if body["status"] != "ok" {
            "attention_required"
        } else if total > 0 {
            "degraded"
        } else {
            "healthy"
        });
        bound_digest(body);
    }
}

/// Intersect the catalog and device policy in wire units. The control client then
/// selects the action's one field and converts it to the input units shown to MCP.
fn action_limit(
    action: &control::Action,
    command: &wrath_protocol::CommandPolicy,
) -> Option<wrath_protocol::safety::ValueClamp> {
    use wrath_protocol::{safety::ValueClamp, traits};
    let schema = &command.schema;
    let policy = &command.plan.clamps;
    let Some(spec) = traits::lookup(schema.family())
        .filter(|spec| u32::from(spec.version) == schema.major())
    else {
        return action.input_clamp(schema.as_str(), policy);
    };
    let mut limits = policy.clone();
    for field in spec.fields.iter().filter(|f| f.writable) {
        let Some(bounds) = field.bounds() else { continue };
        if let Some(limit) = limits.iter_mut().find(|limit| limit.field == field.canonical) {
            limit.min = limit.min.max(bounds.min);
            limit.max = limit.max.min(bounds.max);
        } else {
            limits.push(ValueClamp {
                field: field.canonical.into(),
                min: bounds.min,
                max: bounds.max,
                integral: field.step() == Some(1.),
            });
        }
    }
    action.input_clamp(schema.as_str(), &limits)
}

/// Spend the escaped wire budget across sections, leaving room for the
/// protocol envelope. Keep the totals even when a long entry cannot fit.
fn bound_digest(body: &mut Value) {
    let size = |value: &Value| json!(json_text(value)).to_string().len();
    if size(body) <= 6700 {
        return;
    }
    body["truncated"] = json!(true);
    let mut groups = Vec::new();
    for key in [
        "pending_approvals",
        "active_overrides",
        "integrations",
        "rooms",
    ] {
        if let Some(rows) = body[key].as_array_mut() {
            groups.push((key, std::mem::take(rows)));
        }
    }
    for key in [
        "offline_devices",
        "low_battery",
        "weak_links",
        "stale_readings",
    ] {
        if let Some(rows) = body["issues"][key].as_array_mut() {
            groups.push((key, std::mem::take(rows)));
        }
    }
    let mut remaining = 6700usize.saturating_sub(size(body));
    let mut count = groups.iter().filter(|(_, rows)| !rows.is_empty()).count();
    for (key, rows) in groups {
        if rows.is_empty() {
            continue;
        }
        let mut allowance = remaining / count;
        count -= 1;
        let dest = if body.get(key).is_some() {
            &mut body[key]
        } else {
            &mut body["issues"][key]
        };
        if let Some(list) = dest.as_array_mut() {
            for row in rows {
                let cost = size(&row) + 1;
                if cost > allowance {
                    break;
                }
                list.push(row);
                allowance -= cost;
                remaining -= cost;
            }
        }
    }
}

pub(super) fn approval(a: &PendingApproval) -> Value {
    json!({"approval_id":a.id, "device":a.device_name, "change":a.change.as_ref().unwrap_or(&a.action),
        "requested_by":a.requested_by,"reason":a.reason,"expires_ms":a.expires_ms})
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrath_core::ThingId;

    #[test]
    fn capabilities_describe_only_the_selected_actions_input_units() {
        let id = ThingId::mint();
        let commands = [
            ("brightness@1", vec![("level", 0.2, 0.8)]),
            ("fan@1", vec![("speed", 0., 100.)]),
            ("media_player@1", vec![("volume", 0., 1.)]),
            (
                "blind@1",
                vec![("position", 0., 1.), ("target_position", 0., 0.9)],
            ),
            (
                "thermostat@1",
                vec![
                    ("target_celsius", 6.5, 34.5),
                    ("cool_setpoint_celsius", 10., 30.),
                ],
            ),
            ("identify.request@1", vec![("duration_s", 1., 60.)]),
            (
                "color_temp@1",
                vec![("kelvin", 1000., 10000.), ("mireds", 100., 1000.)],
            ),
            (
                "helper.number.request@1",
                vec![("value", f64::MIN, f64::MAX)],
            ),
        ]
        .map(|(schema, ranges)| {
            json!({"schema":schema,"plan":{
                "revision":{"thing_id":id,"state_rev":1},"hazard":"normal","gate":{"gate":"allow"},
                "now_ms":1,"clamps":ranges.into_iter().map(|(field,min,max)|
                    json!({"field":field,"min":min,"max":max,"integral":false})).collect::<Vec<_>>()
            }})
        });
        let inventory = Inventory::new(serde_json::from_value(json!({
            "devices":[{"id":id.id,"path":"/home/lamp","name":"Lamp","integration":"sim",
                "kind":"switch","available":true,"summary":"On","state":{"on":true},"capabilities":[]}],
            "policies":[{"id":id.id,"hazard":"normal","commands":commands}]
        })).unwrap()).unwrap();
        let detail = inventory.detail(&inventory.devices[0]);
        let cap = |action: &str| {
            detail["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["action"] == action)
                .unwrap_or_else(|| panic!("{action}: {detail}"))
        };
        for (action, field, min, max) in [
            ("set_brightness", "value", 20., 80.),
            ("set_volume", "value", 0., 100.),
            ("set_position", "value", 0., 90.),
            ("set_temperature", "value", 6.5, 34.5),
            ("set_speed", "value", 0., 100.),
            ("set_color_temperature", "value", 1000., 10000.),
            ("identify", "seconds", 1., 60.),
        ] {
            let limits = cap(action)["clamps"].as_array().unwrap();
            assert_eq!(limits.len(), 1, "{action}");
            assert_eq!(limits[0]["field"], field, "{action}");
            assert_eq!(limits[0]["min"], min);
            assert_eq!(limits[0]["max"], max);
        }
        for action in [
            "turn_on",
            "turn_off",
            "toggle",
            "set_mode",
            "set_value",
            "open",
            "close",
        ] {
            assert!(cap(action).get("clamps").is_none(), "{action}");
        }
    }

    #[test]
    fn status_bounds_the_escaped_envelope_and_keeps_counts() {
        let long = "\"\\\u{202e}".repeat(80);
        let rows = |n| vec![json!({"name":long, "state":"failed"}); n];
        let mut body = json!({"hub":{"name":"Demo","version":"1"},"status":"ok",
            "integrations":rows(16),"pending_approvals":rows(5),"integration_count":16,"approvals_waiting":5});
        let rooms: Vec<_> = (0..20)
            .map(|i| Room {
                id: i.to_string(),
                name: long.clone(),
                device_count: 0,
            })
            .collect();
        let mut devices = Vec::new();
        let mut policies = Vec::new();
        for n in 0..20 {
            let id = ThingId::mint();
            let state = match n / 5 {
                0 => json!({"liveness":"offline"}),
                1 => json!({"battery_percent":10}),
                2 => json!({"lqi":10}),
                _ => json!({"liveness":"stale"}),
            };
            devices.push(json!({"id":id.id,"path":format!("/home/room/lamp{n}"),
                "name":long,"integration":"sim","kind":"switch","available":true,
                "state":state,"summary":"On","capabilities":[]}));
            if n < 8 {
                policies.push(json!({"id":id.id,"hazard":"normal","commands":[],
                    "active_override":{"thing_id":id,"started_at_ms":1,"expires_at_ms":300001,"anchor_rev":1}}));
            }
        }
        let inventory = Inventory::new(
            serde_json::from_value(json!({"devices":devices,"policies":policies})).unwrap(),
        )
        .unwrap();
        inventory.digest(&rooms, &mut body);
        assert_eq!(body["issue_count"], 20);
        assert_eq!(body["override_count"], 8);
        let response = crate::JsonRpcResponse::ok(json!(1), super::super::tool_ok(&body));
        let bytes = serde_json::to_vec(&response).unwrap().len();
        eprintln!("status: 20 rooms, 16 integrations, 20 issues, 8 overrides and 5 approvals: {bytes} bytes");
        assert!(bytes <= 7200, "{bytes}");
        assert_eq!(body["room_count"], 20);
        assert_eq!(body["truncated"], true);
    }
}
