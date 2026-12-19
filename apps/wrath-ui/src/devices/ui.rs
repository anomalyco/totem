//! Device control state: what is in flight, what failed, which confirm or keypad is open.
//!
//! Requests go out exactly the way the existing controls send theirs: one
//! [`Effect::SendRequest`] per press, with an [`OptimisticRollback`] so a transport failure
//! names the device. The demo home applies the expected facts locally instead.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::devices::command::{
    self, DeviceAction, asks_for_code, build_request, expected_facts, failure_sentence,
};
use crate::devices::format::{self, TempUnit};
use crate::devices::model::{Detail, ThermoMode};
use crate::protocol::{Event, EventKind, SubmitRequestBody};
use crate::state::{
    DEFAULT_REQUEST_DEADLINE_MS, Effect, LOCK_CONFIRM_TICKS, OptimisticRollback, State,
};

/// Longest code the keypad accepts, matching the alarm schema's `maxLength`.
pub const MAX_CODE_DIGITS: usize = 12;
/// Valve run lengths offered by the minutes stepper.
pub const VALVE_MINUTES: [u32; 7] = [1, 2, 5, 10, 15, 20, 30];
/// Run length a valve row starts on.
pub const DEFAULT_VALVE_MINUTES: u32 = 10;
/// State updates an in-flight marker survives without an answer before it quietly clears. A
/// door, cover or lock change, or one held for approval, never ages out: it waits for the hub.
pub const PENDING_TICKS: u32 = 600;
/// State updates a confirmed identify indicator stays visible before quietly clearing.
pub const IDENTIFIED_TICKS: u32 = 120;

/// A command waiting for the device's answer.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingCommand {
    pub action: DeviceAction,
    pub correlation_id: Option<String>,
    pub ticks_left: u32,
    /// The hub holds it until someone allows it: it waits as long as the approval does.
    pub awaiting_approval: bool,
}

/// The armed second step of a critical action.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceConfirm {
    pub path: String,
    pub action: DeviceAction,
    pub ticks_left: u32,
}

/// The open alarm keypad. The digits never leave this struct except inside the one request.
#[derive(Clone, PartialEq)]
pub struct Keypad {
    pub path: String,
    pub action: DeviceAction,
    pub digits: String,
}

impl std::fmt::Debug for Keypad {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keypad")
            .field("path", &self.path)
            .field("action", &self.action)
            .field("digits", &"<redacted>")
            .finish()
    }
}

/// Which setpoint a thermostat stepper moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setpoint {
    Target,
    Heat,
    Cool,
}

/// Device control state that lives beside the rest of [`State`].
#[derive(Debug, Clone, Default)]
pub struct DeviceUi {
    /// Display unit for every temperature on Home (Settings > General, saved between launches).
    pub unit: TempUnit,
    /// Rows showing their extra controls.
    pub expanded: BTreeSet<String>,
    /// Expanded rows whose Room/Rename settings drawer is revealed.
    pub settings_expanded: BTreeSet<String>,
    /// Device tile whose inline slider is currently expanded for dragging.
    pub active_slider: Option<String>,
    pub pending: BTreeMap<String, PendingCommand>,
    /// Devices whose recent identify request was confirmed, with ticks remaining.
    pub identified: BTreeMap<String, u32>,
    /// One human sentence per device whose last command failed.
    pub failures: BTreeMap<String, String>,
    pub confirm: Option<DeviceConfirm>,
    pub keypad: Option<Keypad>,
    /// Panels that asked for a code once; the keypad opens first next time.
    pub code_required: BTreeSet<String>,
    pub valve_minutes: BTreeMap<String, u32>,
}

impl DeviceUi {
    pub fn pending_label(&self, path: &str) -> Option<String> {
        self.pending.get(path).map(|p| {
            if p.awaiting_approval { "Waiting for approval".to_owned() } else { p.action.pending_label() }
        })
    }

    /// `true` while an identify request for `path` is in flight.
    pub fn is_identifying(&self, path: &str) -> bool {
        self.pending
            .get(path)
            .is_some_and(|p| p.action == DeviceAction::Identify)
    }

    /// `true` shortly after an identify request for `path` was confirmed.
    pub fn is_identified(&self, path: &str) -> bool {
        self.identified.contains_key(path)
    }

    pub fn valve_minutes(&self, path: &str) -> u32 {
        self.valve_minutes
            .get(path)
            .copied()
            .unwrap_or(DEFAULT_VALVE_MINUTES)
    }

    /// Marks a command sent by one of the older controls (lock, door) as in flight.
    pub fn mark_pending(&mut self, path: &str, action: DeviceAction) {
        self.failures.remove(path);
        self.pending.insert(
            path.to_owned(),
            PendingCommand {
                action,
                correlation_id: None,
                ticks_left: PENDING_TICKS,
                awaiting_approval: false,
            },
        );
    }

    /// Forgets everything tied to the hub the client was connected to.
    pub fn clear_hub_state(&mut self) {
        self.expanded.clear();
        self.pending.clear();
        self.identified.clear();
        self.failures.clear();
        self.confirm = None;
        self.keypad = None;
        self.code_required.clear();
    }
}

/// Messages from device controls.
#[derive(Debug, Clone)]
pub enum DeviceMsg {
    ToggleExpanded(String),
    ToggleSettings(String),
    SetActiveSlider(Option<String>),
    /// A press. Critical actions open the confirm; alarm actions that need a code open the keypad.
    Run { path: String, action: DeviceAction },
    /// The second step of a critical action.
    Confirm { path: String, action: DeviceAction },
    CancelConfirm,
    KeypadDigit(char),
    KeypadBackspace,
    KeypadCancel,
    KeypadSubmit,
    StepValveMinutes { path: String, delta: i32 },
    StepThermostat { path: String, which: Setpoint, steps: i32 },
    DismissFailure(String),
}

/// Applies one [`DeviceMsg`].
pub fn update(state: &mut State, msg: DeviceMsg) -> Vec<Effect> {
    match msg {
        DeviceMsg::ToggleExpanded(path) => {
            if state.devices.expanded.remove(&path) {
                state.snapshots.remove(&path);
                state.statistics.remove(&path);
                // Closing a device closes what was open inside it, so opening it again never
                // starts mid-choice.
                if state.rooms.picker.as_ref().is_some_and(|p| p.path == path) {
                    state.rooms.picker = None;
                }
                if state.rooms.rename.as_ref().is_some_and(|r| r.path == path) {
                    state.rooms.rename = None;
                }
                state.devices.settings_expanded.remove(&path);
            } else {
                state.devices.expanded.insert(path.clone());
                return super::history::load(state, path, "1h");
            }
            Vec::new()
        }
        DeviceMsg::Run { path, action } => {
            if let Some(effects) = refuse_offline(state, &path) {
                return effects;
            }
            state.devices.failures.remove(&path);
            if action.is_alarm() && state.devices.code_required.contains(&path) {
                open_keypad(state, path, action);
                return Vec::new();
            }
            if action.is_critical() {
                state.devices.keypad = None;
                state.devices.confirm = Some(DeviceConfirm {
                    path,
                    action,
                    ticks_left: LOCK_CONFIRM_TICKS,
                });
                return Vec::new();
            }
            send(state, &path, action, None)
        }
        DeviceMsg::Confirm { path, action } => {
            let Some(confirm) = state.devices.confirm.take() else {
                return Vec::new();
            };
            // The strip names its own device and action, so a strip left on screen can never
            // fire something else.
            if confirm.path != path || confirm.action != action || confirm.ticks_left == 0 {
                state
                    .devices
                    .failures
                    .insert(path, "That confirmation expired. Nothing was sent.".to_owned());
                return Vec::new();
            }
            send(state, &path, action, None)
        }
        DeviceMsg::CancelConfirm => {
            state.devices.confirm = None;
            Vec::new()
        }
        DeviceMsg::KeypadDigit(d) => {
            if let Some(k) = state.devices.keypad.as_mut()
                && d.is_ascii_digit()
                && k.digits.len() < MAX_CODE_DIGITS
            {
                k.digits.push(d);
            }
            Vec::new()
        }
        DeviceMsg::KeypadBackspace => {
            if let Some(k) = state.devices.keypad.as_mut() {
                k.digits.pop();
            }
            Vec::new()
        }
        DeviceMsg::KeypadCancel => {
            state.devices.keypad = None;
            Vec::new()
        }
        DeviceMsg::KeypadSubmit => {
            let Some(keypad) = state.devices.keypad.take() else {
                return Vec::new();
            };
            if keypad.digits.len() < 4 {
                state.devices.failures.insert(
                    keypad.path.clone(),
                    "Enter at least 4 digits.".to_owned(),
                );
                state.devices.keypad = Some(keypad);
                return Vec::new();
            }
            let Keypad {
                path,
                action,
                digits,
            } = keypad;
            send(state, &path, action, Some(&digits))
        }
        DeviceMsg::StepValveMinutes { path, delta } => {
            let current = state.devices.valve_minutes(&path);
            let idx = VALVE_MINUTES
                .iter()
                .position(|m| *m >= current)
                .unwrap_or(VALVE_MINUTES.len() - 1) as i32;
            let next = (idx + delta).clamp(0, VALVE_MINUTES.len() as i32 - 1) as usize;
            state.devices.valve_minutes.insert(path, VALVE_MINUTES[next]);
            Vec::new()
        }
        DeviceMsg::StepThermostat { path, which, steps } => {
            let delta = state.devices.unit.step_celsius() * f64::from(steps);
            let Some(action) = thermostat_step(state, &path, which, delta) else {
                return Vec::new();
            };
            update(state, DeviceMsg::Run { path, action })
        }
        DeviceMsg::ToggleSettings(path) => {
            if !state.devices.settings_expanded.remove(&path) {
                state.devices.settings_expanded.insert(path);
            }
            Vec::new()
        }
        DeviceMsg::SetActiveSlider(path) => {
            state.devices.active_slider = path;
            Vec::new()
        }
        DeviceMsg::DismissFailure(path) => {
            state.devices.failures.remove(&path);
            Vec::new()
        }
    }
}

/// The action one stepper press asks for, from the setpoint the thermostat reports now.
///
/// A thermostat that has never reported a setpoint is not stepped from a guess.
pub(crate) fn thermostat_step(state: &State, path: &str, which: Setpoint, delta: f64) -> Option<DeviceAction> {
    let thing = state.things.iter().find(|t| t.primary_path == path)?;
    let view = crate::devices::view_for(state, thing);
    let Detail::Thermostat(t) = view.detail else {
        return None;
    };
    if t.mode == Some(ThermoMode::Off) || !delta.is_finite() {
        return None;
    }
    let unit = state.devices.unit;
    let clamp = |c: f64| crate::state::THERMOSTAT_STEPPER.clamp(format::setpoint_celsius(c, unit));
    match (which, t.range) {
        (Setpoint::Target, None) => Some(DeviceAction::SetThermostatTarget(clamp(t.target_c? + delta))),
        (Setpoint::Heat, Some((h, c))) => {
            let heat = clamp(h + delta);
            // Heat-to stays below cool-to by at least one step.
            (heat <= c - unit.step_celsius() + 1e-6)
                .then_some(DeviceAction::SetThermostatRange { heat, cool: c })
        }
        (Setpoint::Cool, Some((h, c))) => {
            let cool = clamp(c + delta);
            (cool >= h + unit.step_celsius() - 1e-6)
                .then_some(DeviceAction::SetThermostatRange { heat: h, cool })
        }
        _ => None,
    }
}

fn refuse_offline(state: &mut State, path: &str) -> Option<Vec<Effect>> {
    if state.showing_stale_state() {
        state.devices.failures.insert(
            path.to_owned(),
            failure_sentence("hub_offline", "", &DeviceAction::TurnOn),
        );
        return Some(Vec::new());
    }
    None
}

fn open_keypad(state: &mut State, path: String, action: DeviceAction) {
    state.devices.confirm = None;
    state.devices.keypad = Some(Keypad {
        path,
        action,
        digits: String::new(),
    });
}

/// Sends one command, or applies its expected result in the demo home.
fn send(state: &mut State, path: &str, action: DeviceAction, pin: Option<&str>) -> Vec<Effect> {
    if let Some(effects) = refuse_offline(state, path) {
        return effects;
    }
    let Some(thing) = state.things.iter().find(|t| t.primary_path == path) else {
        return Vec::new();
    };
    let name = state.device_name(path);
    let target = crate::devices::target_for(state, thing);
    let Some(request) = build_request(&target, &action, pin) else {
        state.devices.failures.insert(
            path.to_owned(),
            failure_sentence("unsupported", &name, &action),
        );
        return Vec::new();
    };
    let expected: Vec<(String, Value)> = expected_facts(&target, &action);
    let protected = action.needs_approval_for_family();
    state.devices.failures.remove(path);
    if action == DeviceAction::Identify {
        state.devices.identified.remove(path);
    }

    if !state.connection.is_connected() {
        // Demo home: the panel asks a code to disarm, like most real ones.
        if let Some(code) = command::demo_rejection(&action, pin) {
            reject(state, path, &action, code);
            return Vec::new();
        }
        for (schema, payload) in expected {
            state
                .values
                .insert((path.to_owned(), schema.clone()), payload.clone());
        }
        if action == DeviceAction::Identify {
            state
                .devices
                .identified
                .insert(path.to_owned(), IDENTIFIED_TICKS);
        }
        let mut logged = request.payload.clone();
        if let Some(obj) = logged.as_object_mut() {
            obj.remove("pin");
        }
        crate::state::push_local_preview_event(state, path, &request.schema, logged);
        return Vec::new();
    }

    let first = expected.first().cloned();
    let previous = first
        .as_ref()
        .and_then(|(schema, _)| state.values.get(&(path.to_owned(), schema.clone())).cloned());
    let rollback_schema = first
        .as_ref()
        .map(|(s, _)| s.clone())
        .unwrap_or_else(|| request.schema.clone());
    let mut optimistic = None;
    if action.is_optimistic() {
        for (schema, payload) in &expected {
            state
                .values
                .insert((path.to_owned(), schema.clone()), payload.clone());
        }
        optimistic = first.map(|(_, v)| v);
    }
    // The rollback names the device, so a transport failure lands on its row; with no
    // optimistic value it never overwrites anything the hub reported.
    let rollback = OptimisticRollback {
        path: path.to_owned(),
        schema: rollback_schema,
        previous: if optimistic.is_some() {
            previous
        } else {
            state
                .values
                .get(&(path.to_owned(), request.schema.clone()))
                .cloned()
        },
        optimistic,
    };
    if rollback.optimistic.is_some() {
        state
            .inflight_rollbacks
            .entry(path.to_owned())
            .or_default()
            .push(rollback.clone());
    }
    state.devices.mark_pending(path, action);
    vec![Effect::SendRequest {
        body: SubmitRequestBody {
            path: path.to_owned(),
            schema: request.schema,
            payload: request.payload,
            deadline_ms: state.request_deadline(protected, DEFAULT_REQUEST_DEADLINE_MS),
            caused_by: None,
        },
        rollback: Some(rollback),
    }]
}

/// Records a refused command on its row, opening the keypad when the panel asked for a code.
fn reject(state: &mut State, path: &str, action: &DeviceAction, code: &str) {
    let name = state.device_name(path);
    // A panel asking for its code is a prompt, not a failure: the keypad says it.
    if !(action.is_alarm() && code == "missing_pin") {
        state
            .devices
            .failures
            .insert(path.to_owned(), failure_sentence(code, &name, action));
    }
    if action.is_alarm() && asks_for_code(code) {
        state.devices.code_required.insert(path.to_owned());
        open_keypad(state, path.to_owned(), action.clone());
    }
}

/// Watches hub events for answers to commands in flight. Returns `true` when the event was the
/// answer to a device command, so the caller can keep the failure on the row instead of the
/// global banner.
pub fn observe_event(state: &mut State, event: &Event) -> bool {
    let Some(pending) = state.devices.pending.get(&event.path).cloned() else {
        return false;
    };
    if pending.correlation_id.as_deref().is_none_or(|id| event.kind.correlation_id() != Some(id)) {
        return false;
    }
    match &event.kind {
        EventKind::Rejection { reason, .. } => {
            state.devices.pending.remove(&event.path);
            reject(
                state,
                &event.path,
                &pending.action,
                &command::rejection_code(reason),
            );
            true
        }
        EventKind::Response { .. } if event.schema == "adapter.error@1" || event.payload.get("ok") == Some(&Value::Bool(false)) => {
            state.devices.pending.remove(&event.path);
            let ok = event.payload.get("ok").and_then(Value::as_bool) == Some(true);
            if ok {
                return false;
            }
            let code = event
                .payload
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("error")
                .to_owned();
            reject(state, &event.path, &pending.action, &code);
            true
        }
        EventKind::Response { .. } if event.schema == "identify.request@1" => {
            state.devices.pending.remove(&event.path);
            if pending.action == DeviceAction::Identify {
                state
                    .devices
                    .identified
                    .insert(event.path.clone(), IDENTIFIED_TICKS);
            }
            false
        }
        EventKind::Response { .. } => {
            state.devices.pending.remove(&event.path);
            false
        }
        EventKind::Request { .. } | EventKind::Fact => false,
    }
}

/// Handles a transport failure for a device command. Returns `true` when it was one.
pub fn observe_request_failed(state: &mut State, rollback: Option<&OptimisticRollback>) -> bool {
    let Some(rb) = rollback else {
        return false;
    };
    let Some(pending) = state.devices.pending.remove(&rb.path) else {
        return false;
    };
    let name = state.device_name(&rb.path);
    state.devices.failures.insert(
        rb.path.clone(),
        failure_sentence("transport", &name, &pending.action),
    );
    true
}

/// Handles the hub refusing a device command (`403`): the row says the hub's sentence.
/// Returns `true` when a command was waiting on that row.
pub fn observe_refusal(state: &mut State, path: &str, message: &str) -> bool {
    // The live stream may have told the refusal first, in fewer words: the hub's sentence
    // replaces it on the row.
    if state.devices.pending.remove(path).is_none() && !state.devices.failures.contains_key(path) {
        return false;
    }
    state.devices.failures.insert(path.to_owned(), message.to_owned());
    true
}

/// Ages in-flight markers and the confirm strip by one state update.
pub fn tick(state: &mut State) {
    state.devices.pending.retain(|_, p| {
        // One held for approval waits for the hub's answer, however long the approval lasts.
        if p.awaiting_approval {
            return true;
        }
        // A door, cover or lock waits for the hub's answer too: the hub always answers it
        // within the request's deadline (the long safety budget), which can be far more than
        // `PENDING_TICKS` state updates. Aging it out early would leave a timeout to fall
        // through to the banner instead of its row.
        if p.action.slow_change().is_some() {
            return true;
        }
        p.ticks_left = p.ticks_left.saturating_sub(1);
        p.ticks_left > 0
    });
    state.devices.identified.retain(|_, ticks| {
        *ticks = ticks.saturating_sub(1);
        *ticks > 0
    });
    let expired = state.devices.confirm.as_mut().is_some_and(|c| {
        c.ticks_left = c.ticks_left.saturating_sub(1);
        c.ticks_left == 0
    });
    if expired {
        state.devices.confirm = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::command::ArmMode;
    use crate::protocol::{Causality, Provenance, ThingId};
    use crate::state::{SessionState, Msg, update as app_update};
    use serde_json::json;

    const ALARM: &str = "/home/hallway/alarm";

    fn demo() -> State {
        State::default()
    }

    fn connected() -> State {
        State {
            connection: SessionState::Connected {
                hub_info: None,
                bus_id: "home".to_owned(),
                principal: "/principals/owner".to_owned(),
                grant_epoch: 1,
            },
            ..State::default()
        }
    }

    fn dev(s: &mut State, msg: DeviceMsg) -> Vec<Effect> {
        app_update(s, Msg::Device(msg))
    }

    fn response(path: &str, schema: &str, payload: Value) -> Event {
        Event {
            id: format!("resp-{path}-{schema}"),
            thing_id: ThingId {
                id: "0196a100-0000-7000-8000-00000000ffff".to_owned(),
                generation: 1,
            },
            path: path.to_owned(),
            schema: schema.to_owned(),
            timestamp: "2026-12-01T18:50:00Z".to_owned(),
            payload,
            kind: EventKind::Response {
                correlation_id: "c-1".to_owned(),
            },
            causality: Causality {
                trace_id: "t-1".to_owned(),
                caused_by: None,
                hop_count: 1,
                visited_buses: Vec::new(),
            },
            provenance: Provenance::default(),
            emitter: "/adapters/alarm".to_owned(),
            idempotency_key: None,
        }
    }

    #[test]
    fn disarming_the_demo_alarm_confirms_then_asks_for_a_code() {
        let mut s = demo();
        let path = ALARM.to_owned();
        dev(&mut s, DeviceMsg::Run { path: path.clone(), action: DeviceAction::AlarmArm(ArmMode::Away) });
        assert_eq!(
            s.latest_value(ALARM, "security_system@1").unwrap()["mode"],
            json!("armed_away")
        );

        // Disarm is critical: the first press only arms the confirm.
        dev(&mut s, DeviceMsg::Run { path: path.clone(), action: DeviceAction::AlarmDisarm });
        assert!(s.devices.confirm.is_some());
        assert_eq!(
            s.latest_value(ALARM, "security_system@1").unwrap()["mode"],
            json!("armed_away")
        );
        dev(&mut s, DeviceMsg::Confirm { path: path.clone(), action: DeviceAction::AlarmDisarm });
        // The panel wants a code: the keypad opens with a plain sentence.
        assert!(s.devices.keypad.is_some());
        assert!(!s.devices.failures.contains_key(ALARM), "the keypad prompts; nothing failed");
        // A short code is refused on the row and the keypad stays open.
        dev(&mut s, DeviceMsg::KeypadDigit('1'));
        dev(&mut s, DeviceMsg::KeypadSubmit);
        assert_eq!(s.devices.failures.get(ALARM).unwrap(), "Enter at least 4 digits.");
        dev(&mut s, DeviceMsg::KeypadBackspace);

        for d in "2580".chars() {
            dev(&mut s, DeviceMsg::KeypadDigit(d));
        }
        dev(&mut s, DeviceMsg::KeypadSubmit);
        assert!(s.devices.keypad.is_none());
        assert_eq!(
            s.latest_value(ALARM, "security_system@1").unwrap()["mode"],
            json!("disarmed")
        );
        // The code never reaches the activity log.
        assert!(s.events.iter().all(|e| e.payload.get("pin").is_none()));
        // Next time the keypad opens straight away.
        dev(&mut s, DeviceMsg::Run { path, action: DeviceAction::AlarmDisarm });
        assert!(s.devices.keypad.is_some());
        assert!(format!("{:?}", s.devices.keypad).contains("<redacted>"));
    }

    #[test]
    fn a_live_command_is_pending_until_answered_and_a_refusal_lands_on_its_row() {
        let mut s = connected();
        let effects = dev(
            &mut s,
            DeviceMsg::Run { path: ALARM.to_owned(), action: DeviceAction::AlarmArm(ArmMode::Night) },
        );
        let [Effect::SendRequest { body, rollback }] = effects.as_slice() else {
            panic!("one request: {effects:?}")
        };
        assert_eq!(body.schema, "alarm.control@1");
        assert_eq!(body.payload, json!({ "action": "arm", "mode": "armed_night" }));
        assert_eq!(rollback.as_ref().unwrap().path, ALARM);
        assert_eq!(s.devices.pending_label(ALARM).as_deref(), Some("Arming night…"));
        // Nothing optimistic for an alarm.
        assert_eq!(
            s.latest_value(ALARM, "security_system@1").unwrap()["mode"],
            json!("disarmed")
        );

        let mut telemetry = response(ALARM, "battery@1", json!({"level": 50}));
        telemetry.kind = EventKind::Fact;
        app_update(&mut s, Msg::EventReceived(Box::new(telemetry)));
        let other = response(ALARM, "alarm.control@1", json!({"ok": true}));
        app_update(&mut s, Msg::EventReceived(Box::new(other)));
        assert!(s.devices.pending.contains_key(ALARM));
        let err = response(
            ALARM,
            "adapter.error@1",
            json!({ "ok": false, "code": "open_sensor_refused", "message": "open sensors: back-door" }),
        );
        app_update(&mut s, Msg::RequestAnswered { correlation_id: "c-1".into(), outcome: Box::new(err) });
        assert!(s.devices.pending.is_empty());
        assert_eq!(
            s.devices.failures.get(ALARM).unwrap(),
            "Something is still open. Close it, then arm again."
        );
        assert_eq!(s.last_error, None, "the row says it; the banner stays quiet");
    }

    #[test]
    fn the_first_answer_does_not_settle_a_queued_change() {
        let mut s = connected();
        let path = "/home/living/thermostat".to_owned();
        let step = || DeviceMsg::StepThermostat { path: path.clone(), which: Setpoint::Target, steps: 1 };
        assert_eq!(dev(&mut s, step()).len(), 1);
        assert!(dev(&mut s, step()).is_empty());
        let first = response(&path, "thermostat@1", json!({"ok":true}));
        app_update(&mut s, Msg::RequestAnswered { correlation_id: "c-1".into(), outcome: Box::new(first) });
        assert!(s.devices.pending.contains_key(&path));
        assert_eq!(app_update(&mut s, Msg::RequestSettled {path: path.clone()}).len(), 1);
        let mut second = response(&path, "thermostat@1", json!({"ok":true}));
        second.id = "second".into();
        second.kind = EventKind::Response {correlation_id: "c-2".into()};
        app_update(&mut s, Msg::EventReceived(Box::new(second.clone())));
        assert!(s.devices.pending.contains_key(&path));
        app_update(&mut s, Msg::RequestAnswered {correlation_id: "c-2".into(), outcome: Box::new(second)});
        assert!(!s.devices.pending.contains_key(&path));
    }

    #[test]
    fn a_transport_failure_names_the_device_row() {
        let mut s = connected();
        let effects = dev(
            &mut s,
            DeviceMsg::Run { path: "/home/den/robot-vacuum".to_owned(), action: DeviceAction::VacuumStart },
        );
        let Some(Effect::SendRequest { rollback, .. }) = effects.first() else { panic!() };
        app_update(
            &mut s,
            Msg::RequestFailed {
                message: "HTTP 502".to_owned(),
                rollback: rollback.clone(),
                approval_id: None,
            },
        );
        assert_eq!(
            s.devices.failures.get("/home/den/robot-vacuum").unwrap(),
            "Couldn't reach the hub. Check the connection and try again."
        );
        assert_eq!(s.last_error, None);
    }

    #[test]
    fn home_target_press_after_switching_to_auto_leaves_the_range_alone() {
        let mut s = connected();
        s.devices.unit = TempUnit::Celsius;
        let path = "/home/living/thermostat".to_owned();
        let key = (path.clone(), "thermostat@1".to_owned());
        let report = json!({"mode": "auto", "target_celsius": 21.0, "heat_celsius": 18.0, "cool_celsius": 24.0});
        s.values.insert(key.clone(), report.clone());
        let step = |which| DeviceMsg::StepThermostat { path: path.clone(), which, steps: 1 };
        assert!(dev(&mut s, step(Setpoint::Target)).is_empty());
        assert_eq!(s.values[&key], report);
        let effects = dev(&mut s, step(Setpoint::Heat));
        let [Effect::SendRequest { body, .. }] = effects.as_slice() else { panic!() };
        assert_eq!(body.payload, json!({"heat_celsius": 18.5, "cool_celsius": 24.0}));
    }

    #[test]
    fn thermostat_steps_from_the_reported_setpoint_and_rolls_back_on_refusal() {
        let mut s = connected();
        s.devices.unit = TempUnit::Celsius;
        let path = "/home/living/thermostat".to_owned();
        for (delta, target) in [(-100., 10.), (100., 30.)] {
            assert_eq!(
                thermostat_step(&s, &path, Setpoint::Target, delta),
                Some(DeviceAction::SetThermostatTarget(target))
            );
        }
        let effects = dev(&mut s, DeviceMsg::StepThermostat { path: path.clone(), which: Setpoint::Target, steps: 1 });
        let [Effect::SendRequest { body, .. }] = effects.as_slice() else { panic!() };
        assert_eq!(body.payload, json!({ "target_celsius": 22.0 }));
        assert_eq!(s.latest_value(&path, "thermostat@1").unwrap()["target_celsius"], json!(22.0));

        let mut rejection = response(&path, "request.rejected@1", json!({}));
        rejection.kind = EventKind::Rejection {
            correlation_id: "c-1".to_owned(),
            reason: json!({ "code": "grant_denied" }),
        };
        app_update(&mut s, Msg::RequestAnswered { correlation_id: "c-1".into(), outcome: Box::new(rejection) });
        assert_eq!(s.latest_value(&path, "thermostat@1").unwrap()["target_celsius"], json!(21.5));
        assert_eq!(
            s.devices.failures.get(&path).unwrap(),
            "You don't have permission to control Thermostat."
        );
    }

    #[test]
    fn offline_commands_are_refused_on_the_row() {
        let mut s = State {
            connection: SessionState::Offline { problem: crate::hub_error::describe(&crate::hub_error::HubError::Unreachable, ""), schedule: crate::state::ReconnectSchedule::None },
            ..State::default()
        };
        let effects = dev(
            &mut s,
            DeviceMsg::Run { path: "/home/den/television".to_owned(), action: DeviceAction::MediaPause },
        );
        assert!(effects.is_empty());
        assert_eq!(
            s.devices.failures.get("/home/den/television").unwrap(),
            "The hub is offline. Reconnect, then try again."
        );
    }

    #[test]
    fn printer_cancel_needs_the_second_step() {
        let mut s = demo();
        let path = "/home/workshop/printer".to_owned();
        dev(&mut s, DeviceMsg::Run { path: path.clone(), action: DeviceAction::PrinterCancel });
        assert_eq!(s.latest_value(&path, "printer3d@1").unwrap()["state"], json!("printing"));
        dev(&mut s, DeviceMsg::Confirm { path: path.clone(), action: DeviceAction::PrinterPause });
        assert_eq!(s.latest_value(&path, "printer3d@1").unwrap()["state"], json!("printing"));
        dev(&mut s, DeviceMsg::Run { path: path.clone(), action: DeviceAction::PrinterCancel });
        dev(&mut s, DeviceMsg::Confirm { path: path.clone(), action: DeviceAction::PrinterCancel });
        assert_eq!(s.latest_value(&path, "printer3d@1").unwrap()["state"], json!("idle"));
    }

    #[test]
    fn valve_run_and_stop_require_two_step_confirmation_before_sending() {
        let mut s = connected();
        let path = "/home/garden/front-lawn".to_owned();
        let effects = dev(
            &mut s,
            DeviceMsg::Run {
                path: path.clone(),
                action: DeviceAction::ValveRun { minutes: 10 },
            },
        );
        assert!(effects.is_empty(), "first press must only arm confirmation");
        assert!(s.devices.confirm.is_some());
        assert!(!s.devices.pending.contains_key(&path));

        let effects = dev(
            &mut s,
            DeviceMsg::Confirm {
                path: path.clone(),
                action: DeviceAction::ValveRun { minutes: 10 },
            },
        );
        assert_eq!(effects.len(), 1, "confirming sends the valve request");
        assert!(s.devices.pending.contains_key(&path));

        // Stopping an open valve also confirms first.
        let open_valve = "/home/garden/back-beds".to_owned();
        let effects = dev(
            &mut s,
            DeviceMsg::Run {
                path: open_valve.clone(),
                action: DeviceAction::ValveStop,
            },
        );
        assert!(effects.is_empty(), "stop must also ask first");
        assert!(s.devices.confirm.is_some());
        let effects = dev(
            &mut s,
            DeviceMsg::Confirm {
                path: open_valve,
                action: DeviceAction::ValveStop,
            },
        );
        assert_eq!(effects.len(), 1);
    }

    #[test]
    fn valve_minutes_step_through_the_offered_lengths() {
        let mut s = demo();
        let path = "/home/garden/front-lawn".to_owned();
        dev(&mut s, DeviceMsg::StepValveMinutes { path: path.clone(), delta: 1 });
        assert_eq!(s.devices.valve_minutes(&path), 15);
        dev(&mut s, DeviceMsg::StepValveMinutes { path: path.clone(), delta: -5 });
        assert_eq!(s.devices.valve_minutes(&path), 1);
        dev(&mut s, DeviceMsg::Run { path: path.clone(), action: DeviceAction::ValveRun { minutes: 1 } });
        assert!(s.devices.confirm.is_some(), "valve run opens the two-step confirm");
        dev(&mut s, DeviceMsg::Confirm { path: path.clone(), action: DeviceAction::ValveRun { minutes: 1 } });
        assert_eq!(s.latest_value(&path, "valve@1").unwrap()["set_duration_secs"], json!(60));
    }

    #[test]
    fn identify_dispatches_request_tracks_in_flight_and_confirms_on_response() {
        let mut s = connected();
        let path = "/home/den/floor-lamp".to_owned();
        if let Some(thing) = s.things.iter_mut().find(|t| t.primary_path == path) {
            thing.schemas_accepted.push("identify.request@1".to_owned());
        }

        let effects = dev(&mut s, DeviceMsg::Run { path: path.clone(), action: DeviceAction::Identify });
        let [Effect::SendRequest { body, rollback }] = effects.as_slice() else {
            panic!("expected one SendRequest effect, got {effects:?}");
        };
        assert_eq!(body.path, path);
        assert_eq!(body.schema, "identify.request@1");
        assert_eq!(body.payload, json!({ "duration_s": 10 }));
        assert_eq!(rollback.as_ref().unwrap().path, path);
        assert!(s.devices.is_identifying(&path));
        assert!(!s.devices.is_identified(&path));
        assert_eq!(s.devices.pending_label(&path).as_deref(), Some("Identifying…"));

        // Response confirms identify and shows brief confirmed feedback.
        let ok = response(&path, "identify.request@1", json!({ "duration_s": 10 }));
        app_update(&mut s, Msg::RequestAnswered { correlation_id: "c-1".into(), outcome: Box::new(ok) });
        assert!(!s.devices.is_identifying(&path));
        assert!(s.devices.is_identified(&path));
        assert!(s.devices.failures.is_empty());

        // Confirmed indicator ages out cleanly.
        for _ in 0..IDENTIFIED_TICKS {
            tick(&mut s);
        }
        assert!(!s.devices.is_identified(&path));
    }

    #[test]
    fn identify_button_renders_only_for_devices_accepting_identify_request() {
        let mut s = connected();
        let lamp = "/home/den/floor-lamp".to_owned();
        let plug = "/shelly/porch-plug".to_owned();
        if let Some(thing) = s.things.iter_mut().find(|t| t.primary_path == lamp) {
            thing.schemas_accepted.push("identify.request@1".to_owned());
        }
        s.section = crate::state::Section::Home;
        s.home_layout = crate::state::HomeLayout::List;
        s.devices.expanded.insert(lamp.clone());
        s.devices.expanded.insert(plug.clone());

        let mut rt = rune::Runtime::new(s, crate::view::view, (1280.0, 900.0), rune::Env::new(true, 2.0));
        rt.frame(0.0);
        assert!(
            rt.find(&format!("device-identify-{lamp}")).is_some(),
            "device accepting identify.request@1 should render Identify button"
        );
        assert!(
            rt.find(&format!("device-identify-{plug}")).is_none(),
            "device without identify.request@1 must not render Identify button"
        );
        assert!(rt.find(&format!("device-identified-{lamp}")).is_none());

        // Confirmed state renders the status indicator beside the button.
        let mut s_confirmed = connected();
        if let Some(thing) = s_confirmed.things.iter_mut().find(|t| t.primary_path == lamp) {
            thing.schemas_accepted.push("identify.request@1".to_owned());
        }
        s_confirmed.section = crate::state::Section::Home;
        s_confirmed.home_layout = crate::state::HomeLayout::List;
        s_confirmed.devices.expanded.insert(lamp.clone());
        s_confirmed.devices.identified.insert(lamp.clone(), IDENTIFIED_TICKS);
        let mut rt_confirmed = rune::Runtime::new(
            s_confirmed,
            crate::view::view,
            (1280.0, 900.0),
            rune::Env::new(true, 2.0),
        );
        rt_confirmed.frame(0.0);
        assert!(
            rt_confirmed.find(&format!("device-identified-{lamp}")).is_some(),
            "confirmed identify must render status feedback"
        );
    }
}
