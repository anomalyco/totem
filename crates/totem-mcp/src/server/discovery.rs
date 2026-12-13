//! Pure, bounded projections of the hub's visible devices and command plans.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use totem_client::home::{control, find};
use totem_core::safety::{ActionGate, HazardClass, HumanOverrideLease};
use totem_protocol::{Device, DeviceKind, PendingApproval, Room};
use uuid::Uuid;

use super::{control_action, echo, json_text, same_named, sample_for, CONTROL_ACTIONS};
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

pub(super) fn resolve<'a>(devices: &'a [Device], query: &str) -> Result<&'a Device, McpError> {
    use find::Found;
    if query.len() > 512 {
        return Err(McpError::new(
            McpErrorCode::InvalidArguments,
            "Use a shorter device name or an id.".into(),
        ));
    }
    let found = match find::find_device(devices, query) {
        Found::One(device) => {
            let same = same_named(devices, device, query);
            if same.len() <= 1 {
                return Ok(device);
            }
            Found::Many(same)
        }
        other => other,
    };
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

fn issue(d: &Device) -> Option<Issue> {
    let s = &d.state;
    if !d.available || s.get("liveness").is_some_and(|v| v == "offline") {
        Some(Issue::Offline)
    } else if s
        .get("battery_percent")
        .and_then(Value::as_f64)
        .is_some_and(|n| n < 20.)
        || s.get("battery_low") == Some(&Value::Bool(true))
    {
        Some(Issue::LowBattery)
    } else if s.get("lqi").and_then(Value::as_u64).is_some_and(|n| n < 50)
        || s.get("rssi_dbm")
            .and_then(Value::as_i64)
            .is_some_and(|n| n < -80)
    {
        Some(Issue::WeakSignal)
    } else if s.get("liveness").is_some_and(|v| v == "stale") {
        Some(Issue::StaleReading)
    } else {
        None
    }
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
            available: d.available,
            issue: issue(d),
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
                    && f.available.is_none_or(|v| d.available == v)
                    && f.has_issue.is_none_or(|v| issue(d).is_some() == v)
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
    ) -> Vec<(&'static str, &'a totem_protocol::CommandPolicy)> {
        let schemas = self.schemas(d);
        CONTROL_ACTIONS
            .into_iter()
            .filter_map(|word| {
                let (v, option, color) = sample_for(word, d);
                let action = control_action(word, v, option, color, None).ok()?;
                let planned = control::plan(d, &schemas, action).ok()?;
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
                Some((word, command))
            })
            .collect()
    }

    pub(super) fn actions(&self, d: &Device) -> Vec<&'static str> {
        self.capabilities(d)
            .into_iter()
            .filter_map(|(word, c)| {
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
                .map(|(word, command)| {
                    let mut cap = json!(command.plan.gate);
                    cap["action"] = json!(word);
                    if !command.plan.clamps.is_empty() {
                        cap["clamps"] = json!(command.plan.clamps);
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
        result["offline_count"] = json!(devices
            .iter()
            .filter(|d| matches!(issue(d), Some(Issue::Offline)))
            .count());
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
        let mut issues =
            json!({"offline_devices":[], "low_battery":[], "weak_links":[], "stale_readings":[]});
        let mut overrides = Vec::new();
        let mut total = 0;
        for d in &self.devices {
            if let Some(l) = self.active(d) {
                overrides.push(l);
            }
            if let Some(tag) = issue(d) {
                let key = match tag {
                    Issue::Offline => "offline_devices",
                    Issue::LowBattery => "low_battery",
                    Issue::WeakSignal => "weak_links",
                    Issue::StaleReading => "stale_readings",
                };
                total += 1;
                if let Some(list) = issues[key].as_array_mut().filter(|v| v.len() < 5) {
                    let mut entry =
                        json!({"id":d.id,"name":echo(&d.name),"room":d.room.as_deref().map(echo)});
                    for key in ["battery_percent", "rssi_dbm", "lqi"] {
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
        body["issues"] = issues;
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
    }
}

pub(super) fn approval(a: &PendingApproval) -> Value {
    json!({"approval_id":a.id, "device":a.device_name, "change":a.change.as_ref().unwrap_or(&a.action),
        "requested_by":a.requested_by,"reason":a.reason,"expires_ms":a.expires_ms})
}
