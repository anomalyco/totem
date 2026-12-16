//! Pure mapping from a control press to the request the device's integration accepts.
//!
//! Each payload follows the command shape the integration parses (`parse_command_payload`,
//! `parse_valve_payload`, `parse_printer_action`, the alarm `control_command`, and so on), and
//! picks the dialect from the schemas the device accepts rather than guessing. The same module
//! answers what a device should look like once a command lands, which the demo home applies
//! directly and a live hub uses as the optimistic value until it confirms.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::devices::model::{RangeKeys, ThermoMode};

/// Default duration in seconds sent with `identify.request@1`.
pub const DEFAULT_IDENTIFY_DURATION_S: u16 = 10;

/// The three arm modes a homeowner picks between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmMode {
    Home,
    Away,
    Night,
}

impl ArmMode {
    pub const ALL: [ArmMode; 3] = [Self::Home, Self::Away, Self::Night];

    pub fn label(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::Away => "Away",
            Self::Night => "Night",
        }
    }

    /// The alarm integration's mode word.
    pub fn wire(self) -> &'static str {
        match self {
            Self::Home => "armed_home",
            Self::Away => "armed_away",
            Self::Night => "armed_night",
        }
    }

    /// The HomeKit accessory's target word.
    pub fn homekit(self) -> &'static str {
        match self {
            Self::Home => "stay_armed",
            Self::Away => "away_armed",
            Self::Night => "night_armed",
        }
    }
}

/// One thing a person asked a device to do.
#[derive(Debug, Clone, PartialEq)]
pub enum DeviceAction {
    ActivateScene,
    TurnOn,
    TurnOff,
    SetColorTemp(u32),
    /// Hue in degrees, saturation in `[0, 1]`.
    SetColor {
        hue: f64,
        saturation: f64,
    },
    /// Speed in percent; zero turns the fan off.
    SetFanSpeed(f64),
    SetEco(bool),
    RunFan,
    SetThermostatMode(ThermoMode),
    SetThermostatTarget(f64),
    SetThermostatRange {
        heat: f64,
        cool: f64,
    },
    MediaSetMuted(bool),
    MediaPlay,
    MediaPause,
    MediaNext,
    MediaPrevious,
    /// Volume in `[0, 1]`.
    MediaSetVolume(f64),
    MediaSelectSource {
        id: String,
        label: String,
    },
    VacuumStart,
    VacuumPause,
    VacuumDock,
    ValveRun {
        minutes: u32,
    },
    ValveStop,
    IrrigationStopAll,
    AlarmArm(ArmMode),
    AlarmDisarm,
    PrinterPause,
    PrinterResume,
    PrinterCancel,
    /// A lock change, sent by the lock's own confirm strip (`state.rs`), tracked here.
    Lock,
    Unlock,
    /// A door or shade move to this percentage, sent by the cover confirm strip (`state.rs`).
    MoveCover(u32),
    /// A number that lives in the hub, one of its own steps up or down.
    NumberStep { up: bool },
    /// A choice that lives in the hub: this option.
    ChooseOption(String),
    /// A choice that lives in the hub: its next or previous option.
    ChooseStep { next: bool },
    /// A counter that lives in the hub.
    CountUp,
    CountDown,
    CountReset,
    /// A timer that lives in the hub.
    TimerStart,
    TimerPause,
    TimerResume,
    TimerCancel,
    /// Ask the device to identify itself (blink, flash or beep).
    Identify,
}

impl DeviceAction {
    /// The slow change this action makes: a door, cover or blind moves; a lock, valve or
    /// alarm changes. A change like that which was not confirmed after it was sent may still
    /// be happening.
    pub fn slow_change(&self) -> Option<crate::hub_error::SlowChange> {
        use crate::hub_error::SlowChange;
        match self {
            Self::MoveCover(_) => Some(SlowChange::Moves),
            Self::Lock
            | Self::Unlock
            | Self::ValveRun { .. }
            | Self::ValveStop
            | Self::IrrigationStopAll
            | Self::AlarmArm(_)
            | Self::AlarmDisarm => Some(SlowChange::Changes),
            _ => None,
        }
    }

    /// Critical actions open the two-step confirm before anything is sent.
    pub fn is_critical(&self) -> bool {
        matches!(
            self,
            Self::AlarmDisarm
                | Self::PrinterCancel
                | Self::ValveRun { .. }
                | Self::ValveStop
        )
    }

    /// A change the hub holds for approval when a family member asks for it: a lock, a door or
    /// cover, a valve, the alarm.
    pub fn needs_approval_for_family(&self) -> bool {
        matches!(
            self,
            Self::AlarmArm(_)
                | Self::AlarmDisarm
                | Self::Lock
                | Self::Unlock
                | Self::MoveCover(_)
                | Self::ValveRun { .. }
                | Self::ValveStop
                | Self::IrrigationStopAll
        )
    }

    /// Actions an alarm panel may ask a code for.
    pub fn is_alarm(&self) -> bool {
        matches!(self, Self::AlarmArm(_) | Self::AlarmDisarm)
    }

    /// The state line shown while the command is in flight.
    pub fn pending_label(&self) -> String {
        match self {
            Self::ActivateScene => "Activating…".to_owned(),
            Self::TurnOn => "Turning on…".to_owned(),
            Self::TurnOff => "Turning off…".to_owned(),
            Self::SetColorTemp(_) | Self::SetColor { .. } => "Changing colour…".to_owned(),
            Self::SetFanSpeed(_) => "Setting speed…".to_owned(),
            Self::SetThermostatMode(m) => format!("Switching to {}…", m.label().to_lowercase()),
            Self::SetThermostatTarget(_) | Self::SetThermostatRange { .. } => {
                "Setting temperature…".to_owned()
            }
            Self::SetEco(_) => "Changing Eco mode…".to_owned(),
            Self::RunFan => "Starting the fan…".to_owned(),
            Self::MediaSetMuted(true) => "Muting…".to_owned(),
            Self::MediaSetMuted(false) => "Unmuting…".to_owned(),
            Self::MediaPlay => "Starting playback…".to_owned(),
            Self::MediaPause => "Pausing…".to_owned(),
            Self::MediaNext => "Skipping…".to_owned(),
            Self::MediaPrevious => "Going back…".to_owned(),
            Self::MediaSetVolume(_) => "Setting volume…".to_owned(),
            Self::MediaSelectSource { label, .. } => format!("Switching to {label}…"),
            Self::VacuumStart => "Starting…".to_owned(),
            Self::VacuumPause => "Pausing…".to_owned(),
            Self::VacuumDock => "Sending to dock…".to_owned(),
            Self::ValveRun { minutes } => format!("Starting a {minutes} min run…"),
            Self::ValveStop | Self::IrrigationStopAll => "Stopping…".to_owned(),
            Self::AlarmArm(m) => format!("Arming {}…", m.label().to_lowercase()),
            Self::AlarmDisarm => "Disarming…".to_owned(),
            Self::PrinterPause => "Pausing print…".to_owned(),
            Self::PrinterResume => "Resuming print…".to_owned(),
            Self::PrinterCancel => "Cancelling print…".to_owned(),
            Self::Lock => "Locking…".to_owned(),
            Self::Unlock => "Unlocking…".to_owned(),
            Self::MoveCover(0) => "Closing…".to_owned(),
            Self::MoveCover(p) if *p >= 100 => "Opening…".to_owned(),
            Self::MoveCover(p) => format!("Moving to {p}%…"),
            Self::NumberStep { .. } => "Setting…".to_owned(),
            Self::ChooseOption(option) => format!("Choosing {option}…"),
            Self::ChooseStep { .. } => "Choosing…".to_owned(),
            Self::CountUp | Self::CountDown => "Counting…".to_owned(),
            Self::CountReset => "Resetting…".to_owned(),
            Self::TimerStart => "Starting…".to_owned(),
            Self::TimerPause => "Pausing…".to_owned(),
            Self::TimerResume => "Resuming…".to_owned(),
            Self::TimerCancel => "Cancelling…".to_owned(),
            Self::Identify => "Identifying…".to_owned(),
        }
    }

    /// The question and confirm label of the second step for a critical action.
    pub fn confirm_copy(&self, name: &str) -> Option<(String, &'static str)> {
        match self {
            Self::AlarmDisarm => Some((format!("Disarm {name}?"), "Confirm disarm")),
            Self::PrinterCancel => Some((
                format!("Cancel the print on {name}? It can't be resumed."),
                "Cancel print",
            )),
            Self::ValveRun { minutes } => Some((
                format!("Run {name} for {minutes} min?"),
                "Confirm run",
            )),
            Self::ValveStop => Some((format!("Stop {name}?"), "Confirm stop")),
            _ => None,
        }
    }

    /// `true` when the UI may show the expected result before the hub confirms it.
    ///
    /// Only reversible settings qualify. Anything with physical consequences (an alarm, a
    /// valve, a vacuum, a printer) shows "…" until the device itself reports.
    pub fn is_optimistic(&self) -> bool {
        matches!(
            self,
            Self::TurnOn
                | Self::TurnOff
                | Self::SetColorTemp(_)
                | Self::SetColor { .. }
                | Self::SetFanSpeed(_)
                | Self::SetThermostatMode(_)
                | Self::SetThermostatTarget(_)
                | Self::SetThermostatRange { .. }
                | Self::SetEco(_)
                | Self::MediaSetMuted(_)
                | Self::MediaPlay
                | Self::MediaPause
                | Self::MediaSetVolume(_)
                | Self::MediaSelectSource { .. }
        )
    }
}

/// What the command builder knows about the device it is talking to.
#[derive(Debug, Clone, Default)]
pub struct Target<'a> {
    pub accepted: &'a [String],
    pub own: BTreeMap<&'a str, &'a Value>,
}

impl Target<'_> {
    fn accepts(&self, schema: &str) -> bool {
        self.accepted.iter().any(|s| s == schema)
    }

    /// `family@1` when accepted, else `family.request@1` when accepted.
    pub(crate) fn pick(&self, family: &str) -> Option<String> {
        let direct = format!("{family}@1");
        let request = format!("{family}.request@1");
        if self.accepts(&direct) {
            Some(direct)
        } else if self.accepts(&request) {
            Some(request)
        } else {
            None
        }
    }

    fn get(&self, schema: &str) -> Option<&Value> {
        self.own.get(schema).copied()
    }

    fn range_keys(&self) -> RangeKeys {
        self.get("thermostat@1").and_then(RangeKeys::reported).unwrap_or_default()
    }
}

/// A position is always a fraction on the wire. Actions take precedence over
/// the current position in a report that also names a target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CoverMove {
    Open,
    Close,
    Stop,
    Position(u8),
}

impl CoverMove {
    pub(crate) fn parse(payload: &Value) -> Option<Self> {
        match payload.get("action").or_else(|| payload.get("target_state")).and_then(Value::as_str) {
            Some("open") => Some(Self::Open),
            Some("close" | "closed") => Some(Self::Close),
            Some("stop") => Some(Self::Stop),
            _ => {
                let position = payload.get("target_position").or_else(|| payload.get("position"))?.as_f64()?;
                match position {
                    0.0 => Some(Self::Close),
                    1.0 => Some(Self::Open),
                    p if (0.0..1.0).contains(&p) => Some(Self::Position((100.0 * p).round() as u8)),
                    _ => None,
                }
            }
        }
    }

    pub(crate) fn words(self, name: &str) -> String {
        match self {
            Self::Open => format!("Open{name}"),
            Self::Close => format!("Close{name}"),
            Self::Stop => format!("Stop{name}"),
            Self::Position(pct) => format!("Move{name} to {pct}%"),
        }
    }
}

/// One request to send: `POST /v1/requests` with this schema and payload.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceRequest {
    pub schema: String,
    pub payload: Value,
}

fn req(schema: impl Into<String>, payload: Value) -> Option<DeviceRequest> {
    Some(DeviceRequest {
        schema: schema.into(),
        payload,
    })
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

/// Builds the request for `action`, or `None` when the device cannot take it.
///
/// `pin` is only ever attached to an alarm command.
pub fn build_request(t: &Target<'_>, action: &DeviceAction, pin: Option<&str>) -> Option<DeviceRequest> {
    match action {
        DeviceAction::ActivateScene => req(t.pick("scene")?, json!({"active":true})),
        DeviceAction::TurnOn | DeviceAction::TurnOff => {
            let on = matches!(action, DeviceAction::TurnOn);
            let schema = ["switch", "outlet", "fan"]
                .iter()
                .find_map(|f| t.pick(f))?;
            req(schema, json!({ "on": on }))
        }
        DeviceAction::SetColorTemp(k) => req(t.pick("color_temp")?, json!({ "kelvin": k })),
        DeviceAction::SetColor { hue, saturation } => {
            let schema = t.pick("color")?;
            // `color@1` is one scale for every integration: hue in degrees, saturation
            // 0.0 to 1.0. Each integration converts to its device's own scale.
            let hue = round1(hue.rem_euclid(360.0));
            let sat = (saturation.clamp(0.0, 1.0) * 100.0).round() / 100.0;
            req(schema, json!({ "hue": hue, "saturation": sat }))
        }
        DeviceAction::SetFanSpeed(speed) => {
            let speed = speed.clamp(0.0, 100.0).round();
            let schema = t.pick("fan")?;
            if speed <= 0.0 {
                req(schema, json!({ "on": false }))
            } else {
                req(schema, json!({ "on": true, "speed": speed }))
            }
        }
        DeviceAction::SetEco(eco) => req(t.pick("thermostat")?, json!({ "eco": eco })),
        DeviceAction::RunFan => req(t.pick("thermostat")?, json!({ "fan_timer_seconds": 900 })),
        DeviceAction::MediaSetMuted(muted) => {
            let action = if *muted { "mute" } else { "unmute" };
            req(t.pick("media_player")?, json!({ "action": action }))
        }
        DeviceAction::SetThermostatMode(mode) => {
            req(t.pick("thermostat")?, json!({ "mode": mode.wire() }))
        }
        DeviceAction::SetThermostatTarget(c) => {
            req(t.pick("thermostat")?, json!({ "target_celsius": round1(*c) }))
        }
        DeviceAction::SetThermostatRange { heat, cool } => {
            let (hk, ck) = t.range_keys().keys();
            let mut map = Map::new();
            map.insert(hk.to_owned(), json!(round1(*heat)));
            map.insert(ck.to_owned(), json!(round1(*cool)));
            req(t.pick("thermostat")?, Value::Object(map))
        }
        DeviceAction::MediaPlay
        | DeviceAction::MediaPause
        | DeviceAction::MediaNext
        | DeviceAction::MediaPrevious => {
            let word = match action {
                DeviceAction::MediaPlay => "play",
                DeviceAction::MediaPause => "pause",
                DeviceAction::MediaNext => "next",
                _ => "previous",
            };
            req(t.pick("media_player")?, json!({ "action": word }))
        }
        DeviceAction::MediaSetVolume(v) => {
            let v = v.clamp(0.0, 1.0);
            // `media_player@1` is one shape for every player: an action, volume 0.0 to 1.0.
            if let Some(schema) = t.pick("media_player") {
                return req(
                    schema,
                    json!({ "action": "set_volume", "volume": (v * 100.0).round() / 100.0 }),
                );
            }
            // A television reads its HomeKit brightness as the output volume.
            req(t.pick("tv")?, json!({ "level": (v * 100.0).round() / 100.0 }))
        }
        DeviceAction::MediaSelectSource { id, label } => {
            if t.accepts("tv.request@1") {
                return req("tv.request@1", json!({ "action": "select_input", "input": id }));
            }
            req(
                t.pick("media_player")?,
                json!({ "action": "select_source", "source": label }),
            )
        }
        DeviceAction::VacuumStart | DeviceAction::VacuumPause | DeviceAction::VacuumDock => {
            let word = match action {
                DeviceAction::VacuumStart => "start",
                DeviceAction::VacuumPause => "pause",
                _ => "dock",
            };
            req(t.pick("vacuum")?, json!({ "action": word }))
        }
        DeviceAction::ValveRun { minutes } => req(
            t.pick("valve")?,
            json!({ "active": true, "set_duration_secs": u64::from((*minutes).max(1)) * 60 }),
        ),
        DeviceAction::ValveStop => req(t.pick("valve")?, json!({ "active": false })),
        DeviceAction::IrrigationStopAll => {
            req(t.pick("irrigation.control")?, json!({ "action": "stop_all" }))
        }
        DeviceAction::AlarmArm(_) | DeviceAction::AlarmDisarm => alarm_request(t, action, pin),
        DeviceAction::PrinterPause | DeviceAction::PrinterResume | DeviceAction::PrinterCancel => {
            let word = match action {
                DeviceAction::PrinterPause => "pause",
                DeviceAction::PrinterResume => "resume",
                _ => "stop",
            };
            req(t.pick("printer3d")?, json!({ "action": word }))
        }
        // Locks and doors keep their own compare-and-set senders behind the confirm strip.
        DeviceAction::Lock | DeviceAction::Unlock | DeviceAction::MoveCover(_) => None,
        DeviceAction::NumberStep { up } => {
            if t.accepts("helper.number.request@1") {
                return req(
                    "helper.number.request@1",
                    json!({ "action": if *up { "increment" } else { "decrement" } }),
                );
            }
            let schema = number_request_schema(t)?;
            let current = number_state(t)?;
            let next = stepped_number(current, *up)?;
            req(schema, json!({ "value": next }))
        }
        DeviceAction::ChooseOption(option) => {
            if t.accepts("helper.select.request@1") {
                return req(
                    "helper.select.request@1",
                    json!({ "action": "select", "option": option }),
                );
            }
            let schema = select_request_schema(t)?;
            req(schema, json!({ "option": option }))
        }
        DeviceAction::ChooseStep { next } => {
            if t.accepts("helper.select.request@1") {
                return req(
                    "helper.select.request@1",
                    json!({ "action": if *next { "next" } else { "previous" } }),
                );
            }
            let schema = select_request_schema(t)?;
            let current = select_state(t)?;
            let option = stepped_option(current, *next)?;
            req(schema, json!({ "option": option }))
        }
        DeviceAction::CountUp | DeviceAction::CountDown | DeviceAction::CountReset => {
            let word = match action {
                DeviceAction::CountUp => "increment",
                DeviceAction::CountDown => "decrement",
                _ => "reset",
            };
            helper_request(t, "helper.counter.request@1", json!({ "action": word }))
        }
        DeviceAction::TimerStart
        | DeviceAction::TimerPause
        | DeviceAction::TimerResume
        | DeviceAction::TimerCancel => {
            let word = match action {
                DeviceAction::TimerStart => "start",
                DeviceAction::TimerPause => "pause",
                DeviceAction::TimerResume => "resume",
                _ => "cancel",
            };
            helper_request(t, "helper.timer.request@1", json!({ "action": word }))
        }
        DeviceAction::Identify => {
            if t.accepts("identify.request@1") {
                req(
                    "identify.request@1",
                    json!({ "duration_s": DEFAULT_IDENTIFY_DURATION_S }),
                )
            } else {
                None
            }
        }
    }
}

/// A request to a value that lives in the hub, when the device takes `schema`.
fn helper_request(t: &Target<'_>, schema: &str, payload: Value) -> Option<DeviceRequest> {
    if t.accepts(schema) {
        req(schema, payload)
    } else {
        None
    }
}

/// The direct request schema for a standard or MQTT number entity.
fn number_request_schema(t: &Target<'_>) -> Option<String> {
    t.pick("number")
        .or_else(|| t.accepts("mqtt.number@1").then(|| "mqtt.number@1".to_owned()))
}

/// The direct request schema for a standard or MQTT select entity.
fn select_request_schema(t: &Target<'_>) -> Option<String> {
    t.pick("select")
        .or_else(|| t.accepts("mqtt.select@1").then(|| "mqtt.select@1".to_owned()))
}

fn number_state<'a>(t: &'a Target<'a>) -> Option<&'a Value> {
    t.get("helper.number@1")
        .or_else(|| t.get("number@1"))
        .or_else(|| t.get("mqtt.number@1"))
}

fn number_state_schema(t: &Target<'_>) -> Option<&'static str> {
    ["helper.number@1", "number@1", "mqtt.number@1"]
        .into_iter()
        .find(|s| t.get(s).is_some())
}

fn select_state<'a>(t: &'a Target<'a>) -> Option<&'a Value> {
    t.get("helper.select@1")
        .or_else(|| t.get("select@1"))
        .or_else(|| t.get("mqtt.select@1"))
}

fn select_state_schema(t: &Target<'_>) -> Option<&'static str> {
    ["helper.select@1", "select@1", "mqtt.select@1"]
        .into_iter()
        .find(|s| t.get(s).is_some() || t.accepts(s))
        .or_else(|| t.accepts("helper.select.request@1").then_some("helper.select@1"))
        .or_else(|| t.accepts("select.request@1").then_some("select@1"))
}

fn stepped_number(current: &Value, up: bool) -> Option<f64> {
    let num = |key: &str| current.get(key).and_then(Value::as_f64).filter(|n| n.is_finite());
    let value = num("value")?;
    let step = num("step").filter(|s| *s > 0.0).unwrap_or(1.0);
    let raw = if up { value + step } else { value - step };
    let clamped = raw.clamp(num("min").unwrap_or(f64::MIN), num("max").unwrap_or(f64::MAX));
    let clean = (clamped * 1_000_000.0).round() / 1_000_000.0;
    Some(if clean == 0.0 { 0.0 } else { clean })
}

fn stepped_option(current: &Value, next: bool) -> Option<String> {
    let options: Vec<&str> = current
        .get("options")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if options.is_empty() {
        return None;
    }
    let at = current
        .get("option")
        .and_then(Value::as_str)
        .and_then(|o| options.iter().position(|x| *x == o));
    let len = options.len();
    let to = match at {
        Some(at) if next => (at + 1) % len,
        Some(at) => (at + len - 1) % len,
        None if next => 0,
        None => len - 1,
    };
    Some(options[to].to_owned())
}

fn alarm_request(t: &Target<'_>, action: &DeviceAction, pin: Option<&str>) -> Option<DeviceRequest> {
    let pin = pin.map(str::trim).filter(|p| !p.is_empty());
    let with_pin = |mut payload: Value| {
        if let (Some(pin), Some(obj)) = (pin, payload.as_object_mut()) {
            obj.insert("pin".to_owned(), json!(pin));
        }
        payload
    };
    if t.accepts("alarm.control@1") {
        let payload = match action {
            DeviceAction::AlarmArm(mode) => json!({ "action": "arm", "mode": mode.wire() }),
            _ => json!({ "action": "disarm" }),
        };
        return req("alarm.control@1", with_pin(payload));
    }
    if t.accepts("security_system.request@1") {
        let target = match action {
            DeviceAction::AlarmArm(mode) => mode.wire(),
            _ => "disarmed",
        };
        return req("security_system.request@1", with_pin(json!({ "target_state": target })));
    }
    if t.accepts("security_system@1") {
        let target = match action {
            DeviceAction::AlarmArm(mode) => mode.homekit(),
            _ => "disarmed",
        };
        return req("security_system@1", json!({ "target_state": target }));
    }
    None
}

fn merged(base: Option<&Value>, patch: Value) -> Value {
    let mut out = base.cloned().filter(Value::is_object).unwrap_or_else(|| json!({}));
    if let (Some(o), Some(p)) = (out.as_object_mut(), patch.as_object()) {
        for (k, v) in p {
            o.insert(k.clone(), v.clone());
        }
    }
    out
}

/// The facts the device is expected to report once `action` lands.
///
/// A live hub shows these only for [`DeviceAction::is_optimistic`] actions, rolled back if the
/// device refuses; the demo home applies them all.
pub fn expected_facts(t: &Target<'_>, action: &DeviceAction) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    match action {
        DeviceAction::ActivateScene => out.push(("scene@1".to_owned(), json!({"active":true}))),
        DeviceAction::TurnOn | DeviceAction::TurnOff => {
            let on = matches!(action, DeviceAction::TurnOn);
            if let Some(req) = build_request(t, action, None) {
                let schema = req.schema.replace(".request", "");
                out.push((schema.clone(), merged(t.get(&schema), json!({ "on": on }))));
            }
        }
        DeviceAction::SetColorTemp(k) => {
            out.push(("color_temp@1".to_owned(), json!({ "kelvin": k })));
            if let Some(color) = t.get("color@1") {
                out.push(("color@1".to_owned(), merged(Some(color), json!({ "saturation": 0.0 }))));
            }
        }
        DeviceAction::SetColor { .. } => {
            if let Some(req) = build_request(t, action, None) {
                out.push(("color@1".to_owned(), merged(t.get("color@1"), req.payload)));
            }
        }
        DeviceAction::SetFanSpeed(s) => {
            let patch = if *s <= 0.0 {
                json!({ "on": false })
            } else {
                json!({ "on": true, "speed": s.clamp(0.0, 100.0).round() })
            };
            out.push(("fan@1".to_owned(), merged(t.get("fan@1"), patch)));
        }
        DeviceAction::SetThermostatMode(mode) => {
            let current = t.get("thermostat@1");
            let mut patch = json!({ "mode": mode.wire() });
            let target = current
                .and_then(|c| wrath_traits::thermostat_fields::TARGET.read_f64(c));
            let (hk, ck) = t.range_keys().keys();
            if *mode == ThermoMode::Auto
                && current.and_then(|c| c.get(hk)).is_none()
                && let Some(target) = target
            {
                patch[hk] = json!(round1(target - 1.5));
                patch[ck] = json!(round1(target + 1.5));
            }
            if matches!(mode, ThermoMode::Heat | ThermoMode::Cool) && target.is_none() {
                let side = if *mode == ThermoMode::Heat { hk } else { ck };
                if let Some(v) = current.and_then(|c| c.get(side)).and_then(Value::as_f64) {
                    patch["target_celsius"] = json!(v);
                }
            }
            if *mode == ThermoMode::Off {
                patch["hvac_action"] = json!("off");
            }
            out.push(("thermostat@1".to_owned(), merged(current, patch)));
        }
        DeviceAction::RunFan => {
            out.push(("thermostat@1".to_owned(), merged(t.get("thermostat@1"), json!({"fan_timer_mode":"on"}))));
        }
        DeviceAction::MediaSetMuted(muted) => {
            out.push(("media_player@1".to_owned(), merged(t.get("media_player@1"), json!({"muted":muted}))));
        }
        DeviceAction::SetEco(_) | DeviceAction::SetThermostatTarget(_) | DeviceAction::SetThermostatRange { .. } => {
            if let Some(req) = build_request(t, action, None) {
                out.push(("thermostat@1".to_owned(), merged(t.get("thermostat@1"), req.payload)));
            }
        }
        DeviceAction::MediaPlay | DeviceAction::MediaPause => {
            let state = if *action == DeviceAction::MediaPlay { "playing" } else { "paused" };
            out.push((
                "media_player@1".to_owned(),
                merged(t.get("media_player@1"), json!({ "state": state })),
            ));
        }
        DeviceAction::MediaSetVolume(v) => {
            if t.get("media_player@1").is_some() || t.pick("media_player").is_some() {
                let vol = (v * 100.0).round() / 100.0;
                out.push((
                    "media_player@1".to_owned(),
                    merged(t.get("media_player@1"), json!({ "volume": vol })),
                ));
            } else if t.get("tv@1").is_some() {
                out.push(("tv@1".to_owned(), merged(t.get("tv@1"), json!({ "level": v }))));
            }
        }
        DeviceAction::MediaSelectSource { id, label } => {
            if let Some(tv) = t.get("tv@1") {
                let identifier = tv
                    .get("inputs")
                    .and_then(Value::as_array)
                    .and_then(|inputs| {
                        inputs.iter().find(|i| {
                            i.get("input_id").and_then(Value::as_str) == Some(id.as_str())
                        })
                    })
                    .and_then(|i| i.get("identifier"))
                    .cloned();
                let mut patch = json!({ "input_name": label });
                if let Some(identifier) = identifier {
                    patch["active_identifier"] = identifier;
                }
                out.push(("tv@1".to_owned(), merged(Some(tv), patch)));
            } else {
                out.push((
                    "media_player@1".to_owned(),
                    merged(t.get("media_player@1"), json!({ "source": label })),
                ));
            }
        }
        DeviceAction::MediaNext | DeviceAction::MediaPrevious => {}
        DeviceAction::VacuumStart | DeviceAction::VacuumPause | DeviceAction::VacuumDock => {
            let state = match action {
                DeviceAction::VacuumStart => "cleaning",
                DeviceAction::VacuumPause => "paused",
                _ => "returning",
            };
            out.push(("vacuum@1".to_owned(), merged(t.get("vacuum@1"), json!({ "state": state }))));
        }
        DeviceAction::ValveRun { minutes } => {
            let secs = u64::from(*minutes) * 60;
            out.push((
                "valve@1".to_owned(),
                merged(
                    t.get("valve@1"),
                    json!({ "active": true, "in_use": true, "on": true,
                            "set_duration_secs": secs, "remaining_duration_secs": secs }),
                ),
            ));
        }
        DeviceAction::ValveStop => out.push((
            "valve@1".to_owned(),
            merged(
                t.get("valve@1"),
                json!({ "active": false, "in_use": false, "on": false, "remaining_duration_secs": 0 }),
            ),
        )),
        DeviceAction::IrrigationStopAll => out.push((
            "irrigation.status@1".to_owned(),
            merged(t.get("irrigation.status@1"), json!({ "zones_running": 0, "zones_queued": 0 })),
        )),
        DeviceAction::AlarmArm(_) | DeviceAction::AlarmDisarm => {
            let homekit = !t.accepts("alarm.control@1") && !t.accepts("security_system.request@1");
            let word = match (action, homekit) {
                (DeviceAction::AlarmArm(m), false) => m.wire(),
                (DeviceAction::AlarmArm(m), true) => m.homekit(),
                _ => "disarmed",
            };
            let mut patch = json!({ "state": word, "target_state": word });
            if !homekit {
                patch["mode"] = json!(word);
            }
            let mut value = merged(t.get("security_system@1"), patch);
            if let Some(o) = value.as_object_mut() {
                o.remove("alarm_type");
            }
            out.push(("security_system@1".to_owned(), value));
        }
        DeviceAction::PrinterPause | DeviceAction::PrinterResume | DeviceAction::PrinterCancel => {
            let state = match action {
                DeviceAction::PrinterPause => "paused",
                DeviceAction::PrinterResume => "printing",
                _ => "idle",
            };
            let mut value = merged(t.get("printer3d@1"), json!({ "state": state }));
            if *action == DeviceAction::PrinterCancel
                && let Some(o) = value.as_object_mut()
            {
                for k in ["progress_percent", "remaining_minutes", "layer", "total_layers"] {
                    o.remove(k);
                }
            }
            out.push(("printer3d@1".to_owned(), value));
        }
        DeviceAction::Lock | DeviceAction::Unlock | DeviceAction::MoveCover(_) => {}
        DeviceAction::NumberStep { up } => {
            if let Some(schema) = number_state_schema(t)
                && let Some(current) = t.get(schema)
                && let Some(next) = stepped_number(current, *up)
            {
                out.push((schema.to_owned(), merged(Some(current), json!({ "value": next }))));
            }
        }
        DeviceAction::ChooseOption(option) => {
            let schema = select_state_schema(t).unwrap_or("helper.select@1");
            let current = t.get(schema);
            out.push((schema.to_owned(), merged(current, json!({ "option": option }))));
        }
        DeviceAction::ChooseStep { next } => {
            if let Some(schema) = select_state_schema(t)
                && let Some(current) = t.get(schema)
                && let Some(option) = stepped_option(current, *next)
            {
                out.push((schema.to_owned(), merged(Some(current), json!({ "option": option }))));
            }
        }
        DeviceAction::CountUp | DeviceAction::CountDown => {
            let current = t.get("helper.counter@1");
            let int = |key: &str| current.and_then(|v| v.get(key)).and_then(Value::as_i64);
            if let Some(value) = int("value") {
                let step = int("step").unwrap_or(1);
                let next = if *action == DeviceAction::CountUp { value + step } else { value - step };
                let next = next.clamp(int("min").unwrap_or(i64::MIN), int("max").unwrap_or(i64::MAX));
                out.push(("helper.counter@1".to_owned(), merged(current, json!({ "value": next }))));
            }
        }
        DeviceAction::CountReset => {}
        DeviceAction::TimerStart | DeviceAction::TimerPause | DeviceAction::TimerResume | DeviceAction::TimerCancel => {
            let current = t.get("helper.timer@1");
            let phase = match action {
                DeviceAction::TimerStart | DeviceAction::TimerResume => "active",
                DeviceAction::TimerPause => "paused",
                _ => "idle",
            };
            out.push(("helper.timer@1".to_owned(), merged(current, json!({ "state": phase }))));
        }
        DeviceAction::Identify => {}
    }
    out
}

/// The code the demo home's alarm answers with, mirroring a panel that asks a code to disarm.
pub fn demo_rejection(action: &DeviceAction, pin: Option<&str>) -> Option<&'static str> {
    if *action != DeviceAction::AlarmDisarm {
        return None;
    }
    match pin.map(str::trim) {
        None | Some("") => Some("missing_pin"),
        Some(p) if p.len() < 4 || !p.chars().all(|c| c.is_ascii_digit()) => Some("invalid_pin"),
        Some(_) => None,
    }
}

/// `true` when the panel's answer means it wants a code typed in.
pub fn asks_for_code(code: &str) -> bool {
    matches!(code, "missing_pin" | "invalid_pin")
}

/// One plain sentence for a failed command, in the homeowner's words.
pub fn failure_sentence(code: &str, name: &str, action: &DeviceAction) -> String {
    let verb = match action {
        DeviceAction::AlarmDisarm => "disarm",
        DeviceAction::AlarmArm(_) => "arm",
        _ => "continue",
    };
    // A door or lock that was sent the change and did not confirm it may still be going.
    if let Some(sentence) = crate::hub_error::not_confirmed_sentence(name, code, action.slow_change())
        .or_else(|| crate::hub_error::door_code_sentence(name, code))
    {
        return sentence;
    }
    match code {
        "missing_pin" => format!("Enter your code to {verb}."),
        "invalid_pin" | "invalid_pin_value" => "That code didn't work. Try again.".to_owned(),
        "pin_locked_out" => "Too many wrong codes. Wait a few minutes, then try again.".to_owned(),
        "open_sensor_refused" => "Something is still open. Close it, then arm again.".to_owned(),
        "invalid_transition" => format!("{name} can't do that right now."),
        "forbidden" | "grant_denied" | "denied" | "unauthorized" => {
            format!("You don't have permission to control {name}.")
        }
        "jammed" => format!("{name} is jammed. Check it by hand."),
        "timeout" | "deadline_exceeded" => {
            format!("{name} didn't answer in time. Check that it's on and connected.")
        }
        "offline" | "unreachable" | "device_unreachable" | "unavailable" => {
            format!("{name} isn't reachable right now.")
        }
        "unsupported" | "unsupported_value" | "unsupported_command" | "unsupported_schema" => {
            format!("{name} doesn't support that.")
        }
        "hub_offline" => "The hub is offline. Reconnect, then try again.".to_owned(),
        "transport" => "Couldn't reach the hub. Check the connection and try again.".to_owned(),
        _ => format!("{name} couldn't do that. Try again."),
    }
}

/// Reads a code out of a bus rejection reason, which is either a bare string or an object.
pub fn rejection_code(reason: &Value) -> String {
    let raw = reason
        .as_str()
        .or_else(|| reason.get("code").and_then(Value::as_str))
        .or_else(|| reason.get("reason").and_then(Value::as_str))
        .unwrap_or("rejected");
    let lower = raw.to_ascii_lowercase();
    if lower.contains("denied") || lower.contains("forbidden") || lower.contains("grant") {
        "denied".to_owned()
    } else if lower.contains("timeout") || lower.contains("deadline") {
        "timeout".to_owned()
    } else {
        lower
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target<'a>(accepted: &'a [String], own: &[(&'a str, &'a Value)]) -> Target<'a> {
        Target {
            accepted,
            own: own.iter().copied().collect(),
        }
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn numbers_choices_counters_and_timers_in_the_hub_take_their_own_requests() {
        let number = strings(&["helper.number.request@1"]);
        let t = target(&number, &[]);
        assert_eq!(
            build_request(&t, &DeviceAction::NumberStep { up: true }, None),
            Some(DeviceRequest { schema: "helper.number.request@1".into(), payload: json!({"action": "increment"}) })
        );
        assert_eq!(build_request(&t, &DeviceAction::NumberStep { up: false }, None).unwrap().payload, json!({"action": "decrement"}));
        let choice = strings(&["helper.select.request@1"]);
        let t = target(&choice, &[]);
        assert_eq!(
            build_request(&t, &DeviceAction::ChooseOption("away".into()), None).unwrap().payload,
            json!({"action": "select", "option": "away"})
        );
        assert_eq!(build_request(&t, &DeviceAction::ChooseStep { next: true }, None).unwrap().payload, json!({"action": "next"}));
        let counter = strings(&["helper.counter.request@1"]);
        let t = target(&counter, &[]);
        for (action, word) in [(DeviceAction::CountUp, "increment"), (DeviceAction::CountDown, "decrement"), (DeviceAction::CountReset, "reset")] {
            assert_eq!(build_request(&t, &action, None).unwrap().payload, json!({"action": word}));
        }
        let timer = strings(&["helper.timer.request@1"]);
        let t = target(&timer, &[]);
        for (action, word) in [
            (DeviceAction::TimerStart, "start"),
            (DeviceAction::TimerPause, "pause"),
            (DeviceAction::TimerResume, "resume"),
            (DeviceAction::TimerCancel, "cancel"),
        ] {
            assert_eq!(build_request(&t, &action, None).unwrap().schema, "helper.timer.request@1");
            assert_eq!(build_request(&t, &action, None).unwrap().payload, json!({"action": word}));
        }
        // A device that does not take them is never sent them.
        let lamp = strings(&["switch@1"]);
        assert_eq!(build_request(&target(&lamp, &[]), &DeviceAction::CountUp, None), None);
    }

    #[test]
    fn alarm_commands_follow_the_panel_dialect_and_only_carry_a_code_when_given() {
        let control = strings(&["security_system.request@1", "alarm.control@1"]);
        let t = target(&control, &[]);
        assert_eq!(
            build_request(&t, &DeviceAction::AlarmArm(ArmMode::Away), None),
            Some(DeviceRequest {
                schema: "alarm.control@1".to_owned(),
                payload: json!({ "action": "arm", "mode": "armed_away" })
            })
        );
        assert_eq!(
            build_request(&t, &DeviceAction::AlarmDisarm, Some("4321")).unwrap().payload,
            json!({ "action": "disarm", "pin": "4321" })
        );

        let request_only = strings(&["security_system.request@1"]);
        let t = target(&request_only, &[]);
        assert_eq!(
            build_request(&t, &DeviceAction::AlarmArm(ArmMode::Night), Some("1234")).unwrap(),
            DeviceRequest {
                schema: "security_system.request@1".to_owned(),
                payload: json!({ "target_state": "armed_night", "pin": "1234" })
            }
        );

        // HomeKit accessories take the HAP target words and never a code.
        let hk = strings(&["security_system@1"]);
        let t = target(&hk, &[]);
        assert_eq!(
            build_request(&t, &DeviceAction::AlarmArm(ArmMode::Home), Some("1234")).unwrap().payload,
            json!({ "target_state": "stay_armed" })
        );
        assert!(build_request(&target(&[], &[]), &DeviceAction::AlarmDisarm, None).is_none());
    }

    #[test]
    fn thermostat_commands_use_the_setpoint_keys_the_device_reported() {
        let acc = strings(&["thermostat@1"]);
        let nest = json!({ "mode": "heat_cool", "heat_celsius": 19.0, "cool_celsius": 24.0 });
        let t = target(&acc, &[("thermostat@1", &nest)]);
        assert_eq!(
            build_request(&t, &DeviceAction::SetThermostatRange { heat: 19.5, cool: 24.0 }, None)
                .unwrap()
                .payload,
            json!({ "heat_celsius": 19.5, "cool_celsius": 24.0 })
        );
        let hk = json!({ "mode": "auto", "heating_threshold_celsius": 20.0, "cooling_threshold_celsius": 25.0 });
        let t = target(&acc, &[("thermostat@1", &hk)]);
        assert_eq!(
            build_request(&t, &DeviceAction::SetThermostatRange { heat: 20.0, cool: 25.5 }, None)
                .unwrap()
                .payload,
            json!({ "heating_threshold_celsius": 20.0, "cooling_threshold_celsius": 25.5 })
        );
        assert_eq!(
            build_request(&t, &DeviceAction::SetThermostatMode(ThermoMode::Cool), None)
                .unwrap()
                .payload,
            json!({ "mode": "cool" })
        );
        assert_eq!(
            build_request(&t, &DeviceAction::SetThermostatTarget(21.04), None).unwrap().payload,
            json!({ "target_celsius": 21.0 })
        );
    }

    #[test]
    fn switching_a_thermostat_to_auto_shows_a_range_around_the_old_target() {
        let acc = strings(&["thermostat@1"]);
        let cur = json!({ "mode": "heat", "target_celsius": 21.0, "current_celsius": 20.0 });
        let t = target(&acc, &[("thermostat@1", &cur)]);
        let facts = expected_facts(&t, &DeviceAction::SetThermostatMode(ThermoMode::Auto));
        assert_eq!(facts[0].1["mode"], json!("auto"));
        assert_eq!(facts[0].1["heat_celsius"], json!(19.5));
        assert_eq!(facts[0].1["cool_celsius"], json!(22.5));
        assert_eq!(facts[0].1["current_celsius"], json!(20.0));
    }

    #[test]
    fn colour_is_sent_on_the_one_shared_scale() {
        // Whatever the device reported before, and whatever integration it comes from, a
        // colour goes out as hue in degrees and saturation 0.0 to 1.0.
        let acc = strings(&["color@1"]);
        let seen = json!({ "hue": 10.0, "saturation": 0.9 });
        let wled = json!({ "hue": 37.65, "saturation": 1.0, "r": 255, "g": 160, "b": 0 });
        for own in [None, Some(&seen), Some(&wled)] {
            let own: Vec<(&str, &Value)> = own.map(|v| ("color@1", v)).into_iter().collect();
            let t = target(&acc, &own);
            assert_eq!(
                build_request(&t, &DeviceAction::SetColor { hue: 230.0, saturation: 0.8 }, None)
                    .unwrap()
                    .payload,
                json!({ "hue": 230.0, "saturation": 0.8 })
            );
        }
        let ct = strings(&["color_temp@1"]);
        assert_eq!(
            build_request(&target(&ct, &[]), &DeviceAction::SetColorTemp(2700), None).unwrap().payload,
            json!({ "kelvin": 2700 })
        );
    }

    #[test]
    fn optional_media_and_thermostat_controls_send_exact_payloads() {
        let acc = strings(&["media_player@1", "thermostat@1"]);
        let t = target(&acc, &[]);
        for (action, payload) in [
            (DeviceAction::MediaSetMuted(true), json!({"action":"mute"})),
            (DeviceAction::MediaSetMuted(false), json!({"action":"unmute"})),
            (DeviceAction::SetEco(true), json!({"eco":true})),
            (DeviceAction::RunFan, json!({"fan_timer_seconds":900})),
        ] {
            assert_eq!(build_request(&t, &action, None).unwrap().payload, payload);
        }
    }

    #[test]
    fn media_commands_use_action_words_and_tv_inputs() {
        let acc = strings(&["media_player@1"]);
        let t = target(&acc, &[]);
        assert_eq!(
            build_request(&t, &DeviceAction::MediaPause, None).unwrap().payload,
            json!({ "action": "pause" })
        );
        assert_eq!(
            build_request(&t, &DeviceAction::MediaSetVolume(0.426), None).unwrap().payload,
            json!({ "action": "set_volume", "volume": 0.43 })
        );
        // Every player takes the same words, whatever it reported before.
        let loud = json!({ "state": "playing", "volume": 35.0 });
        let t = target(&acc, &[("media_player@1", &loud)]);
        assert_eq!(
            build_request(&t, &DeviceAction::MediaSetVolume(0.5), None).unwrap().payload,
            json!({ "action": "set_volume", "volume": 0.5 })
        );
        let tv = strings(&["media_player@1", "tv.request@1"]);
        let t = target(&tv, &[]);
        assert_eq!(
            build_request(
                &t,
                &DeviceAction::MediaSelectSource { id: "hdmi1".to_owned(), label: "HDMI 1".to_owned() },
                None
            )
            .unwrap(),
            DeviceRequest {
                schema: "tv.request@1".to_owned(),
                payload: json!({ "action": "select_input", "input": "hdmi1" })
            }
        );
    }

    #[test]
    fn vacuum_valve_irrigation_printer_and_fan_payloads() {
        let vac = strings(&["vacuum@1"]);
        assert_eq!(
            build_request(&target(&vac, &[]), &DeviceAction::VacuumDock, None).unwrap().payload,
            json!({ "action": "dock" })
        );
        let valve = strings(&["valve@1", "valve.request@1"]);
        assert_eq!(
            build_request(&target(&valve, &[]), &DeviceAction::ValveRun { minutes: 10 }, None)
                .unwrap(),
            DeviceRequest {
                schema: "valve@1".to_owned(),
                payload: json!({ "active": true, "set_duration_secs": 600 })
            }
        );
        assert_eq!(
            build_request(&target(&valve, &[]), &DeviceAction::ValveStop, None).unwrap().payload,
            json!({ "active": false })
        );
        let ctl = strings(&["irrigation.control@1"]);
        assert_eq!(
            build_request(&target(&ctl, &[]), &DeviceAction::IrrigationStopAll, None)
                .unwrap()
                .payload,
            json!({ "action": "stop_all" })
        );
        let printer = strings(&["printer3d@1"]);
        assert_eq!(
            build_request(&target(&printer, &[]), &DeviceAction::PrinterCancel, None)
                .unwrap()
                .payload,
            json!({ "action": "stop" })
        );
        let fan = strings(&["fan@1"]);
        assert_eq!(
            build_request(&target(&fan, &[]), &DeviceAction::SetFanSpeed(66.4), None)
                .unwrap()
                .payload,
            json!({ "on": true, "speed": 66.0 })
        );
        assert_eq!(
            build_request(&target(&fan, &[]), &DeviceAction::SetFanSpeed(0.0), None)
                .unwrap()
                .payload,
            json!({ "on": false })
        );
    }

    #[test]
    fn a_door_or_lock_change_that_timed_out_may_still_be_going() {
        for code in ["confirmation_timeout", "device_timeout", "timeout", "door_reversed"] {
            assert_eq!(
                failure_sentence(code, "Main Door", &DeviceAction::MoveCover(100)),
                "Main Door may still be moving. Check it before trying again.",
                "{code}"
            );
        }
        for action in [DeviceAction::Lock, DeviceAction::Unlock] {
            assert_eq!(
                failure_sentence("timeout", "Front Lock", &action),
                "Front Lock may still be changing. Check it before trying again."
            );
        }
        // A light that did not answer is not a door: it keeps its own words.
        assert_eq!(
            failure_sentence("timeout", "Lamp", &DeviceAction::TurnOn),
            "Lamp didn't answer in time. Check that it's on and connected."
        );
        for (code, sentence) in [
            ("obstruction", "Main Door stopped because something is in the way. Check it before trying again."),
            ("device_fault", "Main Door reported a fault. Check it before trying again."),
            ("open_timeout", "Main Door didn't finish opening. Check it before trying again."),
            (
                "device_not_configured",
                "Main Door isn't fully set up in its maker's app. Finish setting it up there, then check it \
                 before trying again.",
            ),
        ] {
            assert_eq!(failure_sentence(code, "Main Door", &DeviceAction::MoveCover(0)), sentence);
        }
    }

    #[test]
    fn critical_actions_and_failure_sentences() {
        assert!(DeviceAction::AlarmDisarm.is_critical());
        assert!(DeviceAction::PrinterCancel.is_critical());
        assert!(!DeviceAction::AlarmArm(ArmMode::Away).is_critical());
        assert!(!DeviceAction::ValveRun { minutes: 5 }.is_optimistic());
        assert_eq!(
            failure_sentence("missing_pin", "Alarm", &DeviceAction::AlarmDisarm),
            "Enter your code to disarm."
        );
        assert_eq!(
            failure_sentence("closed_timeout", "Main Door", &DeviceAction::MoveCover(0)),
            "Main Door didn't finish closing. Check it before trying again."
        );
        assert_eq!(rejection_code(&json!({ "code": "grant_denied" })), "denied");
        assert_eq!(rejection_code(&json!("deadline exceeded")), "timeout");
        assert_eq!(demo_rejection(&DeviceAction::AlarmDisarm, None), Some("missing_pin"));
        assert_eq!(demo_rejection(&DeviceAction::AlarmDisarm, Some("12")), Some("invalid_pin"));
        assert_eq!(demo_rejection(&DeviceAction::AlarmDisarm, Some("2580")), None);
    }

    #[test]
    fn s1_1_all_protected_actions_report_may_still_be_moving_or_changing() {
        let codes = [
            "not_confirmed",
            "device_timeout",
            "confirmation_timeout",
            "timeout",
            "door_reversed",
            "device_unreachable",
        ];
        let cases: &[(&str, DeviceAction, &str)] = &[
            (
                "Garage Door",
                DeviceAction::MoveCover(100),
                "Garage Door may still be moving. Check it before trying again.",
            ),
            (
                "Hall Blind",
                DeviceAction::MoveCover(50),
                "Hall Blind may still be moving. Check it before trying again.",
            ),
            (
                "Front Door",
                DeviceAction::Unlock,
                "Front Door may still be changing. Check it before trying again.",
            ),
            (
                "Front Door",
                DeviceAction::Lock,
                "Front Door may still be changing. Check it before trying again.",
            ),
            (
                "Garden Valve",
                DeviceAction::ValveRun { minutes: 10 },
                "Garden Valve may still be changing. Check it before trying again.",
            ),
            (
                "Garden Valve",
                DeviceAction::ValveStop,
                "Garden Valve may still be changing. Check it before trying again.",
            ),
            (
                "Alarm",
                DeviceAction::AlarmArm(ArmMode::Away),
                "Alarm may still be changing. Check it before trying again.",
            ),
            (
                "Alarm",
                DeviceAction::AlarmDisarm,
                "Alarm may still be changing. Check it before trying again.",
            ),
        ];
        for (name, action, expected) in cases {
            for code in codes {
                let got = failure_sentence(code, name, action);
                assert_eq!(got, *expected, "{name} / {action:?} / {code}");
                assert!(!got.to_ascii_lowercase().contains("didn't change"), "{got}");
                assert!(!got.to_ascii_lowercase().contains("nothing changed"), "{got}");
            }
        }
        assert_eq!(
            failure_sentence("device_unreachable", "Lamp", &DeviceAction::TurnOn),
            "Lamp isn't reachable right now."
        );
    }

    #[test]
    fn standard_number_and_select_traits_build_direct_requests_and_expected_facts() {
        // ESPHome / plugin standalone number@1
        let num_acc = strings(&["number@1"]);
        let num_state = json!({ "value": 42.0, "min": 0.0, "max": 100.0, "step": 5.0, "unit": "%" });
        let t = target(&num_acc, &[("number@1", &num_state)]);
        assert_eq!(
            build_request(&t, &DeviceAction::NumberStep { up: true }, None),
            Some(DeviceRequest {
                schema: "number@1".to_owned(),
                payload: json!({ "value": 47.0 }),
            })
        );
        assert_eq!(
            build_request(&t, &DeviceAction::NumberStep { up: false }, None),
            Some(DeviceRequest {
                schema: "number@1".to_owned(),
                payload: json!({ "value": 37.0 }),
            })
        );
        let facts = expected_facts(&t, &DeviceAction::NumberStep { up: true });
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].0, "number@1");
        assert_eq!(facts[0].1["value"], json!(47.0));

        // Clamped to max and avoids floating-point dust
        let small_state = json!({ "value": 0.1, "min": 0.0, "max": 0.5, "step": 0.2 });
        let t_small = target(&num_acc, &[("number@1", &small_state)]);
        assert_eq!(
            build_request(&t_small, &DeviceAction::NumberStep { up: true }, None)
                .unwrap()
                .payload,
            json!({ "value": 0.3 })
        );

        // MQTT mqtt.number@1
        let mqtt_num_acc = strings(&["mqtt.number@1"]);
        let mqtt_num_state = json!({ "value": 10.0, "min": 1.0, "max": 20.0, "step": 2.0 });
        let t_mqtt = target(&mqtt_num_acc, &[("mqtt.number@1", &mqtt_num_state)]);
        assert_eq!(
            build_request(&t_mqtt, &DeviceAction::NumberStep { up: true }, None),
            Some(DeviceRequest {
                schema: "mqtt.number@1".to_owned(),
                payload: json!({ "value": 12.0 }),
            })
        );

        // ESPHome / plugin standalone select@1
        let sel_acc = strings(&["select@1"]);
        let sel_state = json!({ "option": "eco", "options": ["eco", "comfort", "boost"] });
        let t_sel = target(&sel_acc, &[("select@1", &sel_state)]);
        assert_eq!(
            build_request(&t_sel, &DeviceAction::ChooseOption("comfort".to_owned()), None),
            Some(DeviceRequest {
                schema: "select@1".to_owned(),
                payload: json!({ "option": "comfort" }),
            })
        );
        assert_eq!(
            build_request(&t_sel, &DeviceAction::ChooseStep { next: true }, None),
            Some(DeviceRequest {
                schema: "select@1".to_owned(),
                payload: json!({ "option": "comfort" }),
            })
        );
        assert_eq!(
            build_request(&t_sel, &DeviceAction::ChooseStep { next: false }, None),
            Some(DeviceRequest {
                schema: "select@1".to_owned(),
                payload: json!({ "option": "boost" }),
            })
        );
        let sel_facts = expected_facts(&t_sel, &DeviceAction::ChooseOption("boost".to_owned()));
        assert_eq!(sel_facts[0].0, "select@1");
        assert_eq!(sel_facts[0].1["option"], json!("boost"));

        // MQTT mqtt.select@1
        let mqtt_sel_acc = strings(&["mqtt.select@1"]);
        let t_mqtt_sel = target(&mqtt_sel_acc, &[("mqtt.select@1", &sel_state)]);
        assert_eq!(
            build_request(&t_mqtt_sel, &DeviceAction::ChooseOption("boost".to_owned()), None),
            Some(DeviceRequest {
                schema: "mqtt.select@1".to_owned(),
                payload: json!({ "option": "boost" }),
            })
        );
    }

    #[test]
    fn valve_actions_require_two_step_confirmation() {
        assert!(DeviceAction::ValveRun { minutes: 10 }.is_critical());
        assert!(DeviceAction::ValveStop.is_critical());
        let (q_run, label_run) = DeviceAction::ValveRun { minutes: 10 }
            .confirm_copy("Garden Valve")
            .expect("valve run confirm copy");
        assert_eq!(q_run, "Run Garden Valve for 10 min?");
        assert_eq!(label_run, "Confirm run");
        let (q_stop, label_stop) = DeviceAction::ValveStop
            .confirm_copy("Garden Valve")
            .expect("valve stop confirm copy");
        assert_eq!(q_stop, "Stop Garden Valve?");
        assert_eq!(label_stop, "Confirm stop");
    }

    #[test]
    fn alarm_expectation_clears_the_cause() {
        let acc = strings(&["alarm.control@1"]);
        let cur = json!({ "state": "triggered", "mode": "triggered", "alarm_type": "intrusion", "sequence": 4 });
        let t = target(&acc, &[("security_system@1", &cur)]);
        let facts = expected_facts(&t, &DeviceAction::AlarmDisarm);
        assert_eq!(
            facts[0].1,
            json!({ "state": "disarmed", "target_state": "disarmed", "mode": "disarmed", "sequence": 4 })
        );
    }

    #[test]
    fn identify_request_is_planned_only_for_devices_that_accept_it() {
        let with_id = strings(&["switch@1", "identify.request@1"]);
        assert_eq!(
            build_request(&target(&with_id, &[]), &DeviceAction::Identify, None),
            Some(DeviceRequest {
                schema: "identify.request@1".to_owned(),
                payload: json!({ "duration_s": 10 }),
            })
        );
        assert!(!DeviceAction::Identify.is_critical());
        assert!(!DeviceAction::Identify.is_optimistic());
        assert_eq!(DeviceAction::Identify.pending_label(), "Identifying…");

        let without_id = strings(&["switch@1"]);
        assert_eq!(
            build_request(&target(&without_id, &[]), &DeviceAction::Identify, None),
            None
        );
    }
}
