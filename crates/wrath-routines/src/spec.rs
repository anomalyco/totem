//! A routine as the app's editor and the `wrath routines add` command hold it: one trigger, the
//! conditions that must hold, and the actions in order.

use serde_json::Value;

use crate::names::{format_time_12h, lowercase_first, thing_label_for_path};

/// Default request deadline for `POST /v1/requests`.
pub const DEFAULT_REQUEST_DEADLINE_MS: u64 = 5_000;

/// Maximum number of emit actions described in a routine's plain-English action summary.
pub const MAX_DESCRIBED_ACTIONS: usize = 3;

/// Hard cap on `THEN` actions in one routine, matching the engine's `emit_actions` bound.
pub const MAX_ROUTINE_ACTIONS: usize = 64;

/// Hard cap on `ONLY IF` conditions in one routine, matching the engine's predicate bound.
pub const MAX_ROUTINE_CONDITIONS: usize = 64;

pub const MAX_HOLD_MINUTES: u16 = 1440;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionMode {
    #[default]
    All,
    Any,
}

impl ConditionMode {
    pub fn is_all(&self) -> bool {
        *self == Self::All
    }
}

/// Trigger type supported by the visual Routine builder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TriggerKind {
    Sunset,
    Sunrise,
    TimeOfDay,
    /// A chosen device changes (a door opens, a leak, a temperature crossing).
    Device,
    Motion,
    /// A person (or the last person) comes or goes.
    Presence,
    VacantFor,
}

impl TriggerKind {
    pub const ALL: [TriggerKind; 7] = [
        Self::Sunset,
        Self::Sunrise,
        Self::TimeOfDay,
        Self::Device,
        Self::Motion,
        Self::Presence,
        Self::VacantFor,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Sunset => "Sunset",
            Self::Sunrise => "Sunrise",
            Self::TimeOfDay => "Time of day",
            Self::Device => "A device changes",
            Self::Motion => "Motion",
            Self::Presence => "Someone comes or goes",
            Self::VacantFor => "When vacant",
        }
    }

    /// `true` for the two sun triggers.
    pub fn is_sun(self) -> bool {
        matches!(self, Self::Sunset | Self::Sunrise)
    }
}

/// Action type supported by the visual Routine builder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ActionKind {
    Light,
    Lock,
    Cover,
    Notify,
    /// Any other control Home offers for a device, as the exact request Home would send.
    Device,
    /// Wait before the next action.
    Wait,
    /// Activate a saved scene, by reference: `target` is its name, `target_path` its id.
    Scene,
}

impl ActionKind {
    pub const ALL: [ActionKind; 7] = [
        Self::Light,
        Self::Lock,
        Self::Cover,
        Self::Notify,
        Self::Device,
        Self::Wait,
        Self::Scene,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Light => "Light",
            Self::Lock => "Lock",
            Self::Cover => "Cover",
            Self::Notify => "Notify",
            Self::Device => "Device",
            Self::Wait => "Wait",
            Self::Scene => "Scene",
        }
    }

    /// `true` for the kinds that act on one device.
    pub fn is_device(self) -> bool {
        matches!(self, Self::Light | Self::Lock | Self::Cover | Self::Device)
    }
}

/// One `THEN` action in a routine's action cascade.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RoutineAction {
    pub kind: ActionKind,
    /// Display label of the target Thing (`"Living Ceiling"`), or `"Household"` for notifications.
    ///
    /// Labels are not unique: two adapters can mount the same room and device name. The path is
    /// authoritative and the label is only ever shown.
    pub target: String,
    /// Authoritative Thing path when known. Resolution prefers this over the label, so a
    /// round trip can never silently re-target an action at a different Thing.
    pub target_path: Option<String>,
    pub turn_on: bool,
    pub brightness_pct: u8,
    pub notify_message: String,
    /// The exact request for [`ActionKind::Device`].
    pub request: Option<crate::model::ActionRequest>,
    /// How long [`ActionKind::Wait`] waits, in seconds.
    pub wait_seconds: u32,
}

impl RoutineAction {
    /// Builds an action with sensible per-kind defaults.
    pub fn new(kind: ActionKind, target: impl Into<String>) -> Self {
        Self {
            kind,
            target: target.into(),
            target_path: None,
            turn_on: matches!(kind, ActionKind::Light | ActionKind::Lock),
            brightness_pct: 80,
            notify_message: String::new(),
            request: None,
            wait_seconds: if kind == ActionKind::Wait { 300 } else { 0 },
        }
    }

    /// A wait of `seconds` before the next action.
    pub fn wait(seconds: u32) -> Self {
        Self {
            wait_seconds: seconds.clamp(1, crate::model::MAX_WAIT_SECONDS),
            ..Self::new(ActionKind::Wait, "")
        }
    }

    /// Activates the saved scene `id` (called `name`) when the routine runs, as the scene is then.
    pub fn scene(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            target_path: Some(id.into()),
            turn_on: false,
            ..Self::new(ActionKind::Scene, name)
        }
    }

    /// An exact device request, as Home would send it.
    pub fn device_request(
        label: impl Into<String>,
        path: impl Into<String>,
        request: crate::model::ActionRequest,
    ) -> Self {
        Self {
            request: Some(request),
            ..Self::at_path(ActionKind::Device, label, path)
        }
    }

    /// [`Self::summary`] with temperatures in `unit`.
    pub fn summary_in(&self, unit: crate::format::TempUnit) -> String {
        match self.kind {
            ActionKind::Device => match &self.request {
                Some(request) => crate::model::request_summary(&self.target, request, unit),
                None if self.target.trim().is_empty() => "Choose a device".to_owned(),
                None => format!("Choose what {} should do", self.target),
            },
            ActionKind::Wait => format!("Wait {}", crate::model::wait_label(self.wait_seconds)),
            _ => self.summary(),
        }
    }

    /// Builds an action already bound to an authoritative Thing path.
    pub fn at_path(kind: ActionKind, label: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            target_path: Some(path.into()),
            ..Self::new(kind, label)
        }
    }

    /// Short action clause for routine rows, cascades and summaries.
    pub fn summary(&self) -> String {
        match self.kind {
            ActionKind::Light => {
                if self.turn_on {
                    if self.brightness_pct >= 100 {
                        format!("Turn on {}", self.target)
                    } else {
                        format!("Turn on {} to {}%", self.target, self.brightness_pct)
                    }
                } else {
                    format!("Turn off {}", self.target)
                }
            }
            // These describe what the routine *sends*. Whether the hub pauses for approval is a
            // grant decision this client cannot verify, so it is never asserted here.
            ActionKind::Lock => {
                if self.turn_on {
                    format!("Lock {}", self.target)
                } else {
                    format!("Unlock {}", self.target)
                }
            }
            ActionKind::Cover => {
                if self.turn_on {
                    format!("Open {}", self.target)
                } else {
                    format!("Close {}", self.target)
                }
            }
            ActionKind::Notify => {
                let msg = self.notify_message.trim();
                if msg.is_empty() {
                    "Send notification".to_owned()
                } else {
                    format!("Notify \"{msg}\"")
                }
            }
            ActionKind::Device | ActionKind::Wait => {
                self.summary_in(crate::format::TempUnit::default())
            }
            ActionKind::Scene => {
                if self.target.trim().is_empty() {
                    "Choose a scene".to_owned()
                } else {
                    format!("Set the scene {}", self.target)
                }
            }
        }
    }
}

/// One combinable `ONLY IF` condition on a routine.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RoutineCondition {
    /// Local wall-clock window, `from` inclusive to `to` exclusive; `to` may wrap past midnight.
    TimeWindow {
        from_hour: u8,
        from_minute: u8,
        to_hour: u8,
        to_minute: u8,
    },
    /// Sun is below the horizon.
    AfterSunset,
    /// Sun is above the horizon.
    Daytime,
    /// Another Thing is in a known state.
    DeviceState {
        target: String,
        schema: String,
        field: String,
        value: Value,
    },
}

impl RoutineCondition {
    /// `true` when the hub can check this condition for a routine with `trigger`.
    ///
    /// The hub checks every condition when the routine is about to act: the time it acts, the
    /// sun's latest report, or another device's latest state.
    pub fn is_supported_for(&self, _trigger: TriggerKind) -> bool {
        self.unsupported_reason().is_none()
    }

    /// Why the hub cannot check this condition, in the homeowner's words; `None` when it can.
    pub fn unsupported_reason(&self) -> Option<String> {
        match self {
            Self::TimeWindow { .. } | Self::AfterSunset | Self::Daytime => None,
            Self::DeviceState { target, schema, .. } => {
                if !target.starts_with('/') || schema.trim().is_empty() {
                    Some("Choose the device this condition checks.".to_owned())
                } else {
                    crate::wire::condition_value(self).is_none().then(|| {
                        format!(
                            "Wrath can't check \"{}\". Choose another state.",
                            lowercase_first(&self.label())
                        )
                    })
                }
            }
        }
    }

    /// Plain-English label rendered in the sentence card and the proposal preview.
    pub fn label(&self) -> String {
        self.label_in(Default::default())
    }

    pub fn label_in(&self, unit: crate::format::TempUnit) -> String {
        match self {
            Self::TimeWindow {
                from_hour,
                from_minute,
                to_hour,
                to_minute,
            } => format!(
                "The time is between {} and {}",
                format_time_12h(*from_hour, *from_minute),
                format_time_12h(*to_hour, *to_minute)
            ),
            Self::AfterSunset => "It's dark".to_owned(),
            Self::Daytime => "It's daytime".to_owned(),
            Self::DeviceState {
                target,
                field,
                value,
                ..
            } => {
                let target = if target.starts_with('/') {
                    thing_label_for_path(target)
                } else {
                    target.clone()
                };
                match (field.as_str(), value) {
                ("on", Value::Bool(true)) => format!("{target} is on"),
                ("on", Value::Bool(false)) => format!("{target} is off"),
                ("locked", Value::Bool(true)) => format!("{target} is locked"),
                ("locked", Value::Bool(false)) => format!("{target} is unlocked"),
                ("open", Value::Bool(true)) => format!("{target} is open"),
                ("open", Value::Bool(false)) => format!("{target} is closed"),
                ("occupied", Value::Bool(true)) => "Someone is home".to_owned(),
                ("occupied", Value::Bool(false)) => "Nobody is home".to_owned(),
                ("home", Value::Bool(true)) => format!("{target} is home"),
                ("home", Value::Bool(false)) => format!("{target} is away"),
                ("celsius", Value::Object(obj)) => {
                    let threshold = obj.get("threshold").and_then(Value::as_f64).unwrap_or(0.0);
                    let threshold = crate::format::temp(threshold, unit);
                    match obj.get("op").and_then(Value::as_str) {
                        Some("lt") => format!("{target} is below {threshold}"),
                        _ => format!("{target} is above {threshold}"),
                    }
                }
                ("level", Value::Object(obj)) => {
                    let threshold = obj.get("threshold").and_then(Value::as_f64).unwrap_or(0.0);
                    match obj.get("op").and_then(Value::as_str) {
                        Some("lt") => format!("{target} is below {threshold:.0}%"),
                        _ => format!("{target} is above {threshold:.0}%"),
                    }
                }
                ("value", Value::Object(obj)) => {
                    let threshold = obj.get("threshold").and_then(Value::as_f64).unwrap_or(0.0);
                    match obj.get("op").and_then(Value::as_str) {
                        Some("lt") => format!("{target} is below {threshold}"),
                        _ => format!("{target} is above {threshold}"),
                    }
                }
                ("option", Value::String(option)) => format!("{target} is {option}"),
                _ => format!("{target} is in a chosen state"),
                }
            }
        }
    }

    /// The label as it reads inside a sentence: `it's dark`, but `Entry Front Lock is locked`
    /// keeps the device's name as it is.
    pub fn clause(&self, unit: crate::format::TempUnit) -> String {
        match self {
            Self::DeviceState { field, .. } if field != "occupied" => self.label_in(unit),
            _ => lowercase_first(&self.label()),
        }
    }

    /// Short machine-stable key used to compare two conditions for equality in diffs.
    pub fn key(&self) -> String {
        match self {
            Self::TimeWindow {
                from_hour,
                from_minute,
                to_hour,
                to_minute,
            } => format!("window:{from_hour:02}:{from_minute:02}-{to_hour:02}:{to_minute:02}"),
            Self::AfterSunset => "after-sunset".to_owned(),
            Self::Daytime => "daytime".to_owned(),
            Self::DeviceState {
                target,
                schema,
                field,
                value,
            } => format!("device:{target}|{schema}|{field}|{value}"),
        }
    }
}

/// Structured trigger + condition + action recipe edited in the visual Routine builder.
///
/// The trigger and the first action are kept as flat fields for backwards compatibility with
/// existing fixtures and tests; [`RoutineSpec::actions`] returns the whole cascade (the flat
/// action first, then [`RoutineSpec::then_more`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RoutineSpec {
    pub trigger_kind: TriggerKind,
    pub sunset_offset_min: i16,
    pub time_hour: u8,
    pub time_minute: u8,
    pub room: String,
    pub vacant_minutes: u16,
    /// Zero fires on the edge. A positive duration requires a continuous device state.
    #[serde(default)]
    pub hold_minutes: u16,
    pub action_kind: ActionKind,
    pub target: String,
    /// Authoritative Thing path for the primary action, when known.
    pub target_path: Option<String>,
    pub turn_on: bool,
    pub brightness_pct: u8,
    pub notify_message: String,
    /// Every `THEN` action after the first, in cascade order.
    pub then_more: Vec<RoutineAction>,
    /// Checks made when the routine acts.
    #[serde(default, skip_serializing_if = "ConditionMode::is_all")]
    pub condition_mode: ConditionMode,
    pub conditions: Vec<RoutineCondition>,
    /// The device or person a [`TriggerKind::Device`] / [`TriggerKind::Presence`] trigger
    /// listens to.
    pub subject: Option<crate::model::TriggerSubject>,
    /// The exact request of the primary action when it is an [`ActionKind::Device`].
    pub request: Option<crate::model::ActionRequest>,
    /// The primary action's wait when it is an [`ActionKind::Wait`].
    pub wait_seconds: u32,
    /// Days a time or sun trigger runs on, as a bit set (Monday is bit 0); every day by default.
    pub days: u8,
}

impl Default for RoutineSpec {
    fn default() -> Self {
        Self {
            trigger_kind: TriggerKind::VacantFor,
            sunset_offset_min: 0,
            time_hour: 22,
            time_minute: 0,
            room: "Garage".to_owned(),
            vacant_minutes: 5,
            hold_minutes: 0,
            condition_mode: ConditionMode::All,
            action_kind: ActionKind::Light,
            target: String::new(),
            target_path: None,
            turn_on: false,
            brightness_pct: 80,
            notify_message: String::new(),
            then_more: Vec::new(),
            conditions: Vec::new(),
            subject: None,
            request: None,
            wait_seconds: 0,
            days: crate::model::EVERY_DAY,
        }
    }
}

impl RoutineSpec {
    pub fn device_hold_minutes(&self) -> u16 {
        if self.trigger_kind == TriggerKind::Device {
            self.hold_minutes.min(MAX_HOLD_MINUTES)
        } else {
            0
        }
    }

    /// The first `THEN` action, projected from the flat fields.
    pub fn primary_action(&self) -> RoutineAction {
        RoutineAction {
            kind: self.action_kind,
            target: self.target.clone(),
            target_path: self.target_path.clone(),
            turn_on: self.turn_on,
            brightness_pct: self.brightness_pct,
            notify_message: self.notify_message.clone(),
            request: self.request.clone(),
            wait_seconds: self.wait_seconds,
        }
    }

    /// Replaces the primary action's flat fields with `action`.
    pub fn set_primary(&mut self, action: RoutineAction) {
        self.action_kind = action.kind;
        self.target = action.target;
        self.target_path = action.target_path;
        self.turn_on = action.turn_on;
        self.brightness_pct = action.brightness_pct;
        self.notify_message = action.notify_message;
        self.request = action.request;
        self.wait_seconds = action.wait_seconds;
    }

    /// Replaces the whole `THEN` cascade; an empty list leaves the cascade untouched.
    pub fn set_actions(&mut self, mut actions: Vec<RoutineAction>) {
        if actions.is_empty() {
            return;
        }
        let primary = actions.remove(0);
        self.set_primary(primary);
        self.then_more = actions;
    }

    /// The whole `THEN` cascade: the primary action followed by every extra action.
    pub fn actions(&self) -> Vec<RoutineAction> {
        let mut all = Vec::with_capacity(1 + self.then_more.len());
        all.push(self.primary_action());
        all.extend(self.then_more.iter().cloned());
        all
    }

    /// Number of `THEN` actions in the cascade.
    pub fn action_count(&self) -> usize {
        1 + self.then_more.len()
    }

    /// Short trigger clause for routine rows and summaries.
    pub fn trigger_summary(&self) -> String {
        self.trigger_summary_in(crate::format::TempUnit::default())
    }

    /// [`Self::trigger_summary`] with temperatures in `unit`.
    pub fn trigger_summary_in(&self, unit: crate::format::TempUnit) -> String {
        match self.trigger_kind {
            TriggerKind::Sunset | TriggerKind::Sunrise => {
                let event = if self.trigger_kind == TriggerKind::Sunset {
                    "sunset"
                } else {
                    "sunrise"
                };
                let when = match self.sunset_offset_min {
                    0 => format!("At {event}"),
                    n if n < 0 => format!("{} min before {event}", -n),
                    n => format!("{n} min after {event}"),
                };
                match self.days & crate::model::EVERY_DAY {
                    crate::model::EVERY_DAY | 0 => when,
                    days => format!("{when} {}", crate::model::days_phrase(days)),
                }
            }
            TriggerKind::TimeOfDay => self.time_phrase(),
            TriggerKind::Device | TriggerKind::Presence => match &self.subject {
                Some(subject) if self.device_hold_minutes() > 0 => {
                    subject.change.held_sentence(&subject.label, unit, self.device_hold_minutes())
                }
                Some(subject) => subject.change.sentence(&subject.label, unit),
                None if self.trigger_kind == TriggerKind::Device => "When a device changes".to_owned(),
                None => "When someone comes or goes".to_owned(),
            },
            TriggerKind::Motion => format!("Motion in {}", self.room),
            TriggerKind::VacantFor => format!("{} vacant for {} min", self.room, self.vacant_minutes),
        }
    }

    /// `Every day at 7:00 AM`, `Weekdays at 7:00 AM`, `On Mon and Thu at 7:00 AM`.
    fn time_phrase(&self) -> String {
        let at = format_time_12h(self.time_hour, self.time_minute);
        match self.days & crate::model::EVERY_DAY {
            crate::model::EVERY_DAY | 0 => format!("Every day at {at}"),
            crate::model::WEEKDAYS => format!("Weekdays at {at}"),
            crate::model::WEEKENDS => format!("Weekends at {at}"),
            days => {
                let phrase = crate::model::days_phrase(days);
                let mut chars = phrase.chars();
                let first = chars.next().map(|c| c.to_uppercase().collect::<String>()).unwrap_or_default();
                format!("{first}{} at {at}", chars.as_str())
            }
        }
    }

    /// Short action clause for routine rows and summaries (the whole cascade, comma-joined).
    pub fn action_summary(&self) -> String {
        self.action_summary_in(crate::format::TempUnit::default(), None)
    }

    /// Group only consecutive identical commands to distinct devices in one room. The
    /// editable steps and the full preview always retain their individual targets.
    pub fn action_summary_in(&self, unit: crate::format::TempUnit, home: Option<&dyn crate::Home>) -> String {
        let actions = self.actions();
        let mut remaining = actions.as_slice();
        let mut parts = Vec::new();
        while let Some(first) = remaining.first() {
            if parts.len() == MAX_DESCRIBED_ACTIONS {
                let count = remaining.len();
                parts.push(format!("{count} more {}", if count == 1 { "action" } else { "actions" }));
                break;
            }
            let (summary, count) = group_actions(remaining, home, unit)
                .unwrap_or_else(|| (first.summary_in(unit), 1));
            parts.push(if parts.is_empty() { summary } else { lowercase_first(&summary) });
            remaining = &remaining[count..];
        }
        parts.join(", then ")
    }

    /// Every `ONLY IF` condition label, in order.
    pub fn condition_summaries(&self) -> Vec<String> {
        self.conditions.iter().map(RoutineCondition::label).collect()
    }

    /// Complete natural-language preview sentence rendered inside the step builder.
    pub fn preview_sentence(&self) -> String {
        self.preview_sentence_in(crate::format::TempUnit::default())
    }

    /// [`Self::preview_sentence`] with temperatures in `unit`.
    pub fn preview_sentence_in(&self, unit: crate::format::TempUnit) -> String {
        let when = match self.trigger_kind {
            TriggerKind::Sunset | TriggerKind::Sunrise => {
                let event = if self.trigger_kind == TriggerKind::Sunset {
                    "sunset"
                } else {
                    "sunrise"
                };
                let when = match self.sunset_offset_min {
                    0 => format!("At {event}"),
                    n if n < 0 => format!("{} minutes before {event}", -n),
                    n => format!("{n} minutes after {event}"),
                };
                match self.days & crate::model::EVERY_DAY {
                    crate::model::EVERY_DAY | 0 => when,
                    days => format!("{when} {}", crate::model::days_phrase(days)),
                }
            }
            TriggerKind::TimeOfDay => self.time_phrase(),
            TriggerKind::Device | TriggerKind::Presence => match &self.subject {
                Some(_) => format!("When {}", lowercase_first_word(&self.trigger_summary_in(unit))),
                None => self.trigger_summary_in(unit),
            },
            TriggerKind::Motion => format!("When motion is detected in {}", self.room),
            TriggerKind::VacantFor => {
                format!("When {} is vacant for {} min", self.room, self.vacant_minutes)
            }
        };
        let mut sentence = when;
        for (index, condition) in self.conditions.iter().enumerate() {
            sentence.push_str(if index > 0 && self.condition_mode == ConditionMode::Any {
                " or "
            } else {
                ", only if "
            });
            sentence.push_str(&condition.clause(unit));
        }
        // "At sunset, turn on the porch light, then wait 5 min": "then" joins actions only.
        sentence.push_str(", ");
        let then = self
            .actions()
            .iter()
            .map(|action| lowercase_first(&action.summary_in(unit)))
            .collect::<Vec<_>>()
            .join(", then ");
        sentence.push_str(&then);
        sentence.push('.');
        sentence
    }

    /// The name a routine gets when the person leaves the name blank (see
    /// [`crate::routine_name::routine_name`]).
    pub fn suggested_name(&self, unit: crate::format::TempUnit) -> String {
        crate::routine_name::routine_name(self, unit)
    }
}

/// Lower-cases the first word of a trigger sentence when it is a common word, never a name:
/// `Motion at Hall Sensor` becomes `motion at Hall Sensor`, `Front Door opens` stays.
pub fn lowercase_first_word(sentence: &str) -> String {
    const COMMON: [&str; 3] = ["Motion", "Someone", "Everyone"];
    match sentence.split_once(' ') {
        Some((first, _)) if COMMON.contains(&first) => lowercase_first(sentence),
        _ => sentence.to_owned(),
    }
}


/// Look up the actual room, including explicit moves out of a suggested room. Never guess
/// from a shared word in the names of the targets.
fn group_actions(
    actions: &[RoutineAction],
    home: Option<&dyn crate::Home>,
    unit: crate::format::TempUnit,
) -> Option<(String, usize)> {
    let first = actions.first()?;
    if actions.len() < 2 || !first.kind.is_device() {
        return None;
    }
    let room_of = |path: &str| {
        if let Some(home) = home
            && let Some(thing) = home.things().iter().find(|thing| thing.primary_path == path)
        {
            return crate::rooms::room_of(thing, home.layout());
        }
        crate::rooms::suggested_room(None, path)
    };
    let path = first.target_path.as_deref()?;
    let room = room_of(path)?;
    let mut seen = std::collections::BTreeSet::from([path]);
    for action in &actions[1..] {
        let Some(path) = action.target_path.as_deref() else { break };
        if action.kind != first.kind || action.request != first.request
            || action.turn_on != first.turn_on
            || (first.turn_on && action.brightness_pct != first.brightness_pct)
            || room_of(path).as_ref() != Some(&room) || !seen.insert(path)
        {
            break;
        }
    }
    let count = seen.len();
    if count < 2 {
        return None;
    }
    let noun = match first.kind {
        ActionKind::Light => "lights",
        ActionKind::Lock => "locks",
        ActionKind::Cover => "covers",
        ActionKind::Device => match crate::names::device_family(&first.request.as_ref()?.schema) {
            "switch" | "brightness" | "color" | "color_temp" => "lights",
            "outlet" => "outlets",
            "fan" => "fans",
            "thermostat" => "thermostats",
            _ => "devices",
        },
        _ => return None,
    };
    let mut grouped = first.clone();
    grouped.target = format!("{count} {noun} in {room}");
    Some((grouped.summary_in(unit), count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_room_actions_collapse_without_crossing_waits_rooms_or_repeated_targets() {
        let off = |room: &str, n| {
            let mut a = RoutineAction::at_path(ActionKind::Light, format!("Lamp {n}"), format!("/home/{room}/lamp-{n}"));
            a.turn_on = false;
            a
        };
        let mut spec = RoutineSpec::default();
        let mut steps: Vec<_> = (1..=6).map(|n| off("outside", n)).collect();
        spec.set_actions(steps.clone());
        assert_eq!(spec.action_summary(), "Turn off 6 lights in Outside");
        assert_eq!(spec.action_count(), 6);
        steps.extend([RoutineAction::wait(60), off("hall", 1), off("hall", 1)]);
        spec.set_actions(steps);
        assert_eq!(spec.action_summary(), "Turn off 6 lights in Outside, then wait 1 min, then turn off Lamp 1, then 1 more action");
        spec.set_actions(vec![off("hall", 1), off("outside", 2)]);
        assert_eq!(spec.action_summary(), "Turn off Lamp 1, then turn off Lamp 2");
    }
}
