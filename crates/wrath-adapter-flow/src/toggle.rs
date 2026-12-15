//! Toggling a device for a person: decided in the hub, one toggle at a time per device.
//!
//! A client that reads a device's state and then sends "on" or "off" loses flips: two toggles
//! arriving together both read "off" and both send "on". So a client never decides. It sends
//! `device.toggle.request@1` naming the device, and the routines engine, which already acts on
//! devices for people (scenes), does it:
//!
//! - **One at a time per device.** Toggles of the same device (by identity, so an alias is the
//!   same device) wait their turn behind one lock; toggles of different devices never wait for
//!   each other.
//! - **The device's own toggle when it has one.** A device that accepts
//!   `switch.toggle.request@1` (a switch held in the hub does) is asked to flip itself and
//!   answers with the state it left.
//! - **Otherwise from what the hub holds.** The current state is the device's retained report,
//!   read fresh from the bus under the lock, unless the last toggle this engine applied is newer
//!   than that report: a device may answer before its new state reaches the bus, and the next
//!   toggle in line must not flip from the older report. A report made after that answer (a
//!   person at the wall switch) wins again.
//! - **The answer is the state the toggle left**, so the answers to toggles sent together
//!   are the states the device passed through, one each.
//!
//! **The toggle is the caller's.** The change is sent for the one who asked (decision 0008):
//! their access, their mark and their approvals decide it, never the engine's. Whoever may turn
//! a device on and off may toggle it, and nobody gains anything by toggling: a guest's toggle of
//! a valve is refused as their "on" would be, an assistant's stays marked as an assistant's, and
//! a family member's toggle of a valve waits for the owner's approval as their "on" would.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Mutex as AsyncMutex;
use wrath_adapter_sdk::wrath_core::{
    AdapterContext, CoreError, CorrelationId, DeliveryClass, Event, EventKind, GrantTarget, Origin,
    Path, PathGlob, RejectionReason, RouteFilter, SafetyClass, Schema, SchemaName, SchemaPattern,
    ThingId,
};

/// Schema of a request to toggle a device.
pub const DEVICE_TOGGLE_REQUEST: &str = "device.toggle.request@1";
/// Schema of the answer to [`DEVICE_TOGGLE_REQUEST`].
pub const DEVICE_TOGGLE_RESPONSE: &str = "device.toggle.response@1";
/// Schema a device accepts when it can flip itself.
pub const SWITCH_TOGGLE_REQUEST: &str = "switch.toggle.request@1";

/// Most devices whose last toggle is remembered; older idle entries are forgotten first.
const MAX_REMEMBERED_DEVICES: usize = 4096;
/// Most toggles handled at once across every device; more are told the hub is busy.
pub const MAX_TOGGLES_IN_FLIGHT: usize = 512;
/// Time kept back from the caller's deadline so the answer reaches them before it.
const ANSWER_MARGIN_MS: u64 = 250;
/// Shortest time a device is given to answer.
const MIN_DEVICE_DEADLINE_MS: u64 = 100;
/// Longest time a device is given to answer.
const MAX_DEVICE_DEADLINE_MS: u64 = 30_000;
/// [`MAX_DEVICE_DEADLINE_MS`] in seconds: the longest a toggle in flight holds its place.
pub const MAX_DEVICE_DEADLINE_SECS: u64 = MAX_DEVICE_DEADLINE_MS / 1000;
/// Families whose `on` field turns a device on and off, in the order they are preferred.
pub(crate) const POWER_FAMILIES: [&str; 5] = ["switch", "outlet", "fan", "light", "power"];

/// `device.toggle.request@1`.
pub fn device_toggle_request_schema_name() -> SchemaName {
    SchemaName::parse(DEVICE_TOGGLE_REQUEST).expect("static schema valid")
}

/// `device.toggle.response@1`.
pub fn device_toggle_response_schema_name() -> SchemaName {
    SchemaName::parse(DEVICE_TOGGLE_RESPONSE).expect("static schema valid")
}

/// The definitions the engine registers for toggling.
pub fn device_toggle_schemas() -> Vec<Schema> {
    vec![
        Schema::new(
            device_toggle_request_schema_name(),
            json!({
                "type": "object",
                "required": ["path"],
                "properties": { "path": { "type": "string" } }
            }),
        )
        .with_safety(SafetyClass::Standard)
        .with_description("Toggle a device: the hub decides on or off, one toggle at a time per device"),
        Schema::new(
            device_toggle_response_schema_name(),
            json!({ "type": "object", "required": ["ok", "path"] }),
        )
        .with_description("The state a toggle left the device in, or why it did not happen"),
    ]
}

/// Payload of `device.toggle.request@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceToggleRequest {
    #[serde(default,skip_serializing_if="std::ops::Not::not")]
    pub dry_run: bool,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub expected_id: Option<uuid::Uuid>,
    /// The device to toggle.
    pub path: Path,
}

/// Payload of `device.toggle.response@1`.
///
/// A refusal reads like any device's refusal (`"ok": false` with a short `code`), so clients
/// that already understand a device's answer understand this one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceToggleResponse {
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub preview: Option<Value>,
    pub ok: bool,
    pub path: String,
    /// The state the toggle left the device in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// For a toggle refused for now (too many changes, or too many toggles waiting): how many
    /// seconds until one can be tried again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
}

impl DeviceToggleResponse {
    fn done(path: &Path, on: bool) -> Self {
        Self { ok: true, path: path.as_str().to_owned(), on: Some(on), ..Self::default() }
    }

    fn refused(path: &Path, code: &str, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            path: path.as_str().to_owned(),
            on: None,
            code: Some(code.to_owned()),
            message: Some(message.into()),
            retry_after_secs: None,
            preview: None,
        }
    }

    /// A refusal for now, that says when to try again.
    pub fn refused_for(path: &Path, code: &str, message: impl Into<String>, retry_after_secs: u64) -> Self {
        Self {
            retry_after_secs: Some(retry_after_secs.max(1)),
            ..Self::refused(path, code, message)
        }
    }
}

/// How a device is told to change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Method {
    /// It flips itself.
    Native(SchemaName),
    /// The hub sends `{ key: !current }` on `schema`.
    Set { schema: SchemaName, key: &'static str },
}

/// How `accepted` lets a device be toggled, if at all.
pub(crate) fn method(accepted: &[SchemaName]) -> Option<Method> {
    let has = |name: &str| accepted.iter().find(|s| s.as_str() == name).cloned();
    if let Some(schema) = has(SWITCH_TOGGLE_REQUEST) {
        return Some(Method::Native(schema));
    }
    for family in POWER_FAMILIES {
        if let Some(schema) = has(&format!("{family}@1")).or_else(|| has(&format!("{family}.request@1"))) {
            return Some(Method::Set { schema, key: "on" });
        }
    }
    has("valve@1")
        .or_else(|| has("valve.request@1"))
        .map(|schema| Method::Set { schema, key: "active" })
}

/// The newest report among `facts` that says whether the device is on, and when it was made.
pub(crate) fn reported(facts: &[Event], key: &str) -> Option<(bool, DateTime<Utc>)> {
    facts
        .iter()
        .filter(|event| matches!(event.kind, EventKind::Fact))
        .filter_map(|event| {
            let on = event.payload.get(key).and_then(Value::as_bool)?;
            Some((on, event.timestamp))
        })
        .max_by_key(|(_, at)| *at)
}

/// A toggle this engine applied: the state it left and when the device answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Applied {
    pub on: bool,
    pub at: DateTime<Utc>,
}

/// Whether the device is on now: its report, unless the last applied toggle is newer.
pub(crate) fn current(report: Option<(bool, DateTime<Utc>)>, applied: Option<Applied>) -> Option<bool> {
    match (report, applied) {
        (Some((on, at)), Some(applied)) => Some(if at > applied.at { on } else { applied.on }),
        (Some((on, _)), None) => Some(on),
        (None, Some(applied)) => Some(applied.on),
        (None, None) => None,
    }
}

/// One lock per device, holding the last toggle applied to it.
#[derive(Debug, Default)]
pub(crate) struct ToggleLocks {
    devices: parking_lot::Mutex<HashMap<ThingId, Arc<AsyncMutex<Option<Applied>>>>>,
}

impl ToggleLocks {
    /// The lock for `thing`, made on first use. When too many devices are remembered, the
    /// ones nobody is toggling are forgotten.
    fn slot(&self, thing: ThingId) -> Arc<AsyncMutex<Option<Applied>>> {
        let mut devices = self.devices.lock();
        if !devices.contains_key(&thing) && devices.len() >= MAX_REMEMBERED_DEVICES {
            devices.retain(|_, slot| Arc::strong_count(slot) > 1);
        }
        Arc::clone(devices.entry(thing).or_default())
    }
}

/// The device behind `path` and what it accepts, as the engine's own access sees it.
fn find_device(ctx: &AdapterContext, path: &Path) -> Option<(ThingId, Path, Vec<SchemaName>)> {
    let token = ctx
        .mint_stream_token(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 60)
        .ok()?;
    let session = ctx.open_session(&token).ok()?;
    let thing = session.resolve_path(path)?;
    let record = session
        .list_paths()
        .ok()?
        .into_iter()
        .find(|record| record.thing_id == thing)?;
    Some((thing, record.primary_path, record.schemas_accepted))
}

/// Every state the bus holds for `thing` right now.
fn held_facts(ctx: &AdapterContext, thing: ThingId) -> Vec<Event> {
    // The replay of retained state is queued before `subscribe_observer` returns, so draining
    // it without waiting reads exactly what the bus holds at this instant.
    let sub = ctx.subscribe_observer(
        RouteFilter::new(GrantTarget::Thing(thing), SchemaPattern::Any).with_retained(true),
        DeliveryClass::Latest { capacity: 64 },
    );
    let mut facts = Vec::new();
    while let Some(delivery) = sub.try_recv() {
        if let Some(ack) = delivery.ack {
            ack.ack();
        }
        facts.push(delivery.event);
    }
    facts
}

/// The time the caller left for this toggle, less what the answer needs to reach them.
pub(crate) fn budget_ms(req: &Event) -> u64 {
    let deadline = match req.kind {
        EventKind::Request { deadline_ms, .. } => deadline_ms,
        _ => MAX_DEVICE_DEADLINE_MS,
    };
    deadline.saturating_sub(ANSWER_MARGIN_MS).max(MIN_DEVICE_DEADLINE_MS)
}

/// Toggles the device `parsed` names for the request `req` and says what happened.
pub(crate) async fn toggle(
    ctx: &AdapterContext,
    locks: &ToggleLocks,
    req: &Event,
    parsed: &DeviceToggleRequest,
) -> DeviceToggleResponse {
    let path = &parsed.path;
    let started = tokio::time::Instant::now();
    let budget = Duration::from_millis(budget_ms(req));
    let Some((thing, device_path, accepted)) = find_device(ctx, path) else {
        return DeviceToggleResponse::refused(path, "unknown_device", "No device is at that path.");
    };
    if parsed.expected_id.is_some_and(|id| id != thing.id) {
        return DeviceToggleResponse::refused(path,"device_replaced","This device has been replaced.");
    }
    let Some(method) = method(&accepted) else {
        return DeviceToggleResponse::refused(
            path,
            "cannot_toggle",
            "That device cannot be turned on and off.",
        );
    };
    let slot = locks.slot(thing);
    let Ok(mut applied) = tokio::time::timeout(budget, slot.lock()).await else {
        // The toggles ahead of this one each finish within their own wait.
        let wait = budget.as_millis().max(1);
        let secs = u64::try_from(wait).unwrap_or(MAX_DEVICE_DEADLINE_MS).div_ceil(1000);
        return DeviceToggleResponse::refused_for(
            path,
            "busy",
            format!("Too many toggles of that device are waiting. Try again in {secs} seconds."),
            secs,
        );
    };
    let left = budget.saturating_sub(started.elapsed());
    let deadline_ms = u64::try_from(left.as_millis())
        .unwrap_or(MAX_DEVICE_DEADLINE_MS)
        .clamp(MIN_DEVICE_DEADLINE_MS, MAX_DEVICE_DEADLINE_MS);

    let (schema, payload, key, next) = match &method {
        Method::Native(schema) => (schema.clone(), json!({}), "on", None),
        Method::Set { schema, key } => {
            let report = reported(&held_facts(ctx, thing), key);
            let Some(on) = current(report, *applied) else {
                return DeviceToggleResponse::refused(
                    path,
                    "state_unknown",
                    "That device is not reporting whether it is on, so it cannot be toggled. \
                     Turn it on or off instead.",
                );
            };
            (schema.clone(), json!({ *key: !on }), *key, Some(!on))
        }
    };
    let request = Event::derived_from(
        req,
        thing,
        device_path,
        schema,
        payload,
        EventKind::Request { correlation_id: CorrelationId::mint(), deadline_ms },
        ctx.principal().clone(),
        Origin::Adapter,
    );
    if parsed.dry_run {
        return match ctx.preview_for_caller(request.clone()) {
            Ok(plan) => DeviceToggleResponse {
                ok:true, path:path.to_string(),
                preview:Some(json!({"plan":plan,"schema":request.schema,"payload":request.payload})),
                ..DeviceToggleResponse::default()
            },
            Err(_) => DeviceToggleResponse::refused(path,"not_allowed","This change could not be previewed."),
        };
    }
    // The toggle is the caller's: their access, their mark and their approvals decide it.
    let submitted = match ctx.submit_for_caller(request).await {
        Ok(answer) => answer,
        Err(CoreError::LoopDetected(_)) => {
            return DeviceToggleResponse::refused(path, "loop_stopped", "The hub stopped a change that would repeat itself.");
        }
        Err(err) => {
            tracing::warn!(path = %path, error = %err, "a toggle could not be sent");
            return DeviceToggleResponse::refused(path, "not_sent", "The toggle could not be sent.");
        }
    };
    let answer = submitted.outcome;
    match &answer.kind {
        EventKind::Response { .. } => {}
        EventKind::Rejection { reason, .. } => {
            // A device that did not answer may have changed: forget what was applied, so the
            // next toggle goes by what the device reports.
            if matches!(reason, RejectionReason::Timeout) {
                *applied = None;
            }
            let (code, message) = rejection(reason);
            if let RejectionReason::RateLimited { retry_after_ms } = reason {
                let secs = retry_after_ms.div_ceil(1000).max(1);
                return DeviceToggleResponse::refused_for(
                    path,
                    code,
                    format!("{message} Try again in {secs} seconds."),
                    secs,
                );
            }
            let mut response = DeviceToggleResponse::refused(path, code, message);
            if let Some(command) = submitted.refused {
                use wrath_adapter_sdk::wrath_core::safety::PolicyRefusal;
                if matches!(command.plan.admission(false), Err(PolicyRefusal::BlockedByOverride
                    | PolicyRefusal::ProtectedLoadRequiresApproval))
                {
                    response.preview = Some(json!({
                        "plan": command.plan, "schema": command.schema, "payload": command.payload
                    }));
                }
            }
            return response;
        }
        EventKind::Fact | EventKind::Request { .. } => {
            return DeviceToggleResponse::refused(path, "failed", "The device gave no answer.");
        }
    }
    if answer.payload.get("ok").and_then(Value::as_bool) == Some(false) {
        let code = answer.payload.get("code").and_then(Value::as_str).unwrap_or("failed");
        let message = answer
            .payload
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("The device could not do it.");
        return DeviceToggleResponse::refused(path, code, message);
    }
    let on = next.or_else(|| answer.payload.get(key).and_then(Value::as_bool));
    let Some(on) = on else {
        *applied = None;
        return DeviceToggleResponse::refused(path, "state_unknown", "The device did not say whether it is on.");
    };
    *applied = Some(Applied { on, at: answer.timestamp });
    DeviceToggleResponse::done(path, on)
}

/// A short code and sentence for a change the bus did not deliver or the device did not answer.
fn rejection(reason: &RejectionReason) -> (&'static str, &'static str) {
    match reason {
        RejectionReason::Denied { .. } => ("not_allowed", "That change was not allowed, or no one approved it."),
        RejectionReason::Timeout => ("timeout", "The device did not answer in time."),
        RejectionReason::NoRoute => ("not_connected", "Nothing is handling that device right now."),
        RejectionReason::RateLimited { .. } => ("too_many_changes", "Too many changes were asked for at once."),
        RejectionReason::LoopDetected { .. } => ("loop_stopped", "The hub stopped a change that would repeat itself."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn s(raw: &str) -> SchemaName {
        SchemaName::parse(raw).unwrap()
    }

    fn at(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000 + secs, 0).unwrap()
    }

    #[test]
    fn a_device_that_flips_itself_is_asked_to() {
        let accepted = [s("switch@1"), s(SWITCH_TOGGLE_REQUEST)];
        assert_eq!(method(&accepted), Some(Method::Native(s(SWITCH_TOGGLE_REQUEST))));
        assert_eq!(
            method(&[s("outlet.request@1")]),
            Some(Method::Set { schema: s("outlet.request@1"), key: "on" })
        );
        assert_eq!(method(&[s("valve@1")]), Some(Method::Set { schema: s("valve@1"), key: "active" }));
        assert_eq!(method(&[s("lock@1")]), None);
    }

    #[test]
    fn the_last_applied_toggle_wins_until_the_device_reports_after_it() {
        let applied = Some(Applied { on: true, at: at(10) });
        // The device answered at 10 but its report from before (5) is all the bus holds.
        assert_eq!(current(Some((false, at(5))), applied), Some(true));
        // Someone switched it off at the wall after the toggle.
        assert_eq!(current(Some((false, at(11))), applied), Some(false));
        assert_eq!(current(Some((false, at(5))), None), Some(false));
        assert_eq!(current(None, applied), Some(true));
        assert_eq!(current(None, None), None);
    }
}
