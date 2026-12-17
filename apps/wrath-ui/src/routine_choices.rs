//! What the routine editor offers for the home it is connected to: the devices and people a
//! trigger can listen to, the devices an action can control, and the controls each one takes.
//!
//! An action offers the same controls Home offers for that device, built by the same command
//! mapping (`devices::command`), so a routine sends exactly what a tap on Home would.

use crate::devices::command::{ArmMode, DeviceAction, build_request};
use crate::devices::format::{TempUnit, temp};
use crate::devices::model::{DeviceKind, ThermoMode, classify};
use crate::protocol::ThingRecord;
use crate::routine_model::{ActionRequest, DeviceChange, changes_for};
use crate::state::{
    ActionKind, RoutineAction, RoutineCondition, State, human_thing_name, is_home_thing,
    is_namespace_noise,
};

/// A device or person a trigger can listen to, with the changes it reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerSource {
    pub path: String,
    pub label: String,
    pub changes: Vec<DeviceChange>,
}

/// Devices (or, with `people`, people and the household) a trigger can listen to, by name.
pub fn trigger_sources(state: &State, people: bool) -> Vec<TriggerSource> {
    let mut out: Vec<TriggerSource> = state
        .things
        .iter()
        .filter_map(|thing| {
            let changes: Vec<DeviceChange> = changes_for(&thing.schemas_emitted)
                .into_iter()
                .filter(|change| change.is_presence() == people)
                .collect();
            let first = *changes.first()?;
            if !people && (!is_home_thing(thing) || is_namespace_noise(&thing.primary_path)) {
                return None;
            }
            Some(TriggerSource {
                path: thing.primary_path.clone(),
                label: if first.is_presence() {
                    crate::routine_wire::subject_label(&thing.primary_path, first)
                } else {
                    state.device_label(&thing.primary_path)
                },
                changes,
            })
        })
        .collect();
    out.sort_by(|a, b| a.label.cmp(&b.label).then_with(|| a.path.cmp(&b.path)));
    out.dedup_by(|a, b| a.path == b.path);
    out
}

/// A device whose state a condition can check, with the states it can be checked for.
#[derive(Debug, Clone, PartialEq)]
pub struct ConditionSource {
    pub path: String,
    pub label: String,
    pub states: Vec<RoutineCondition>,
}

/// Devices (and the household) whose state a routine can check, by name, with the states each
/// one reports.
pub fn condition_sources(state: &State) -> Vec<ConditionSource> {
    let mut out: Vec<ConditionSource> = state
        .things
        .iter()
        .filter_map(|thing| {
            let path = thing.primary_path.clone();
            let has = |schema: &str| thing.schemas_emitted.iter().any(|s| s == schema);
            let cond = |schema: &str, field: &str, value: serde_json::Value| RoutineCondition::DeviceState {
                target: path.clone(),
                schema: schema.to_owned(),
                field: field.to_owned(),
                value,
            };
            let mut states = Vec::new();
            if has("presence.house@1") {
                states.push(cond("presence.house@1", "occupied", serde_json::json!(true)));
                states.push(cond("presence.house@1", "occupied", serde_json::json!(false)));
            }
            if has("presence@1") {
                states.push(cond("presence@1", "home", serde_json::json!(true)));
                states.push(cond("presence@1", "home", serde_json::json!(false)));
            }
            let people = !states.is_empty();
            if !people && !has("weather@1") && (!is_home_thing(thing) || is_namespace_noise(&thing.primary_path)) {
                return None;
            }
            if has("lock@1") {
                states.push(cond("lock@1", "locked", serde_json::json!(true)));
                states.push(cond("lock@1", "locked", serde_json::json!(false)));
            }
            for schema in ["contact@1", "cover@1", "blind@1"] {
                if has(schema) {
                    if schema == "contact@1" {
                        states.push(cond(schema, "open", serde_json::json!(true)));
                        states.push(cond(schema, "open", serde_json::json!(false)));
                    } else {
                        states.push(cond(schema, "state", serde_json::json!("open")));
                        states.push(cond(schema, "state", serde_json::json!("closed")));
                    }
                    break;
                }
            }
            for schema in ["switch@1", "outlet@1", "fan@1"] {
                if has(schema) {
                    states.push(cond(schema, "on", serde_json::json!(true)));
                    states.push(cond(schema, "on", serde_json::json!(false)));
                    break;
                }
            }
            for schema in ["temperature@1", "weather@1"].into_iter().filter(|schema| has(schema)) {
                states.push(cond(schema, "celsius", serde_json::json!({ "op": "gt", "threshold": 25.0 })));
                states.push(cond(schema, "celsius", serde_json::json!({ "op": "lt", "threshold": 18.0 })));
            }
            if states.is_empty() {
                return None;
            }
            let label = if has("presence.house@1") {
                "Everyone".to_owned()
            } else if has("presence@1") {
                human_thing_name(path.rsplit('/').next().unwrap_or(&path))
            } else {
                state.device_label(&path)
            };
            Some(ConditionSource { path, label, states })
        })
        .collect();
    out.sort_by(|a, b| a.label.cmp(&b.label).then_with(|| a.path.cmp(&b.path)));
    out.dedup_by(|a, b| a.path == b.path);
    out
}

/// Short chip label for a checkable state: `Locked`, `Open`, `Above`, `Someone home`.
pub fn state_chip_label(condition: &RoutineCondition) -> &'static str {
    let RoutineCondition::DeviceState { field, value, .. } = condition else {
        return "";
    };
    match (field.as_str(), value) {
        ("locked", serde_json::Value::Bool(true)) => "Locked",
        ("locked", _) => "Unlocked",
        ("open", serde_json::Value::Bool(true)) => "Open",
        ("open", _) => "Closed",
        ("state", v) if v == "open" => "Open",
        ("state", v) if v == "closed" => "Closed",
        ("on", serde_json::Value::Bool(true)) => "On",
        ("on", _) => "Off",
        ("occupied", serde_json::Value::Bool(true)) => "Someone home",
        ("occupied", _) => "Nobody home",
        ("home", serde_json::Value::Bool(true)) => "Home",
        ("home", _) => "Away",
        ("celsius", v) if v.get("op").and_then(serde_json::Value::as_str) == Some("lt") => "Below",
        ("celsius", _) => "Above",
        _ => "State",
    }
}

/// A device a routine action can control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionTarget {
    pub path: String,
    pub label: String,
    pub kind: DeviceKind,
}

fn kind_of(state: &State, thing: &ThingRecord) -> DeviceKind {
    let facts = crate::devices::facts_for(state, thing);
    classify(&facts, &state.device_name(&thing.primary_path))
}

/// Every device in the home a routine can tell to do something, by name.
pub fn action_targets(state: &State) -> Vec<ActionTarget> {
    let mut out: Vec<ActionTarget> = state
        .things
        .iter()
        .filter(|thing| state.is_home_row(thing) && !is_namespace_noise(&thing.primary_path))
        .filter_map(|thing| {
            let target = ActionTarget {
                path: thing.primary_path.clone(),
                label: state.device_label(&thing.primary_path),
                kind: kind_of(state, thing),
            };
            (!action_choices(state, &target, TempUnit::Celsius).is_empty()).then_some(target)
        })
        .collect();
    out.sort_by(|a, b| a.label.cmp(&b.label).then_with(|| a.path.cmp(&b.path)));
    out
}

/// The word under a device in the picker: what kind of device it is.
pub fn kind_word(kind: DeviceKind) -> &'static str {
    match kind {
        DeviceKind::Alarm => "Alarm",
        DeviceKind::Printer => "Printer",
        DeviceKind::Vacuum => "Vacuum",
        DeviceKind::Valve => "Water valve",
        DeviceKind::Irrigation => "Sprinklers",
        DeviceKind::MediaPlayer => "Speaker or TV",
        DeviceKind::Camera => "Camera",
        DeviceKind::Thermostat => "Thermostat",
        DeviceKind::Lock => "Lock",
        DeviceKind::GarageDoor => "Door",
        DeviceKind::Cover => "Cover",
        DeviceKind::Blind => "Blinds",
        DeviceKind::Fan => "Fan",
        DeviceKind::Light => "Light",
        DeviceKind::Outlet => "Outlet",
        DeviceKind::Switch => "Switch",
        DeviceKind::Sensor | DeviceKind::Button | DeviceKind::Energy => "Sensor",
        DeviceKind::Other => "Device",
    }
}

/// One control an action can take, with the action it produces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionChoice {
    pub label: String,
    pub action: RoutineAction,
}

/// The controls Home offers for `target`, as routine actions.
///
/// Disarming an alarm is left out: it needs the household's code, which a routine never holds.
pub fn action_choices(state: &State, target: &ActionTarget, unit: TempUnit) -> Vec<ActionChoice> {
    let Some(thing) = state.things.iter().find(|t| t.primary_path == target.path) else {
        return Vec::new();
    };
    let label = target.label.as_str();
    let path = target.path.as_str();
    let simple = |kind: ActionKind, turn_on: bool, brightness: u8, text: &str| {
        let mut action = RoutineAction::at_path(kind, label, path);
        action.turn_on = turn_on;
        action.brightness_pct = brightness;
        ActionChoice {
            label: text.to_owned(),
            action,
        }
    };
    let devtarget = crate::devices::target_for(state, thing);
    let request = |action: DeviceAction, text: String| {
        build_request(&devtarget, &action, None).map(|req| ActionChoice {
            label: text,
            action: RoutineAction::device_request(
                label,
                path,
                ActionRequest {
                    schema: req.schema,
                    payload: req.payload,
                },
            ),
        })
    };
    let accepts = |schema: &str| thing.schemas_accepted.iter().any(|s| s == schema);

    match target.kind {
        DeviceKind::Light | DeviceKind::Switch | DeviceKind::Outlet => {
            let on_off = accepts("switch@1") || accepts("outlet@1") || accepts("fan@1");
            let dims = accepts("brightness@1");
            if !on_off && !dims {
                return Vec::new();
            }
            let mut out = vec![
                simple(ActionKind::Light, true, 100, "Turn on"),
                simple(ActionKind::Light, false, 100, "Turn off"),
            ];
            if dims {
                for pct in [25_u8, 50, 80] {
                    out.push(simple(ActionKind::Light, true, pct, &format!("{pct}%")));
                }
            }
            // Colour temperature and colour, exactly as Home's colour controls send them.
            for (name, kelvin) in crate::routine_model::NAMED_WHITES {
                if let Some(choice) = request(DeviceAction::SetColorTemp(kelvin), capitalize(name)) {
                    out.push(choice);
                }
            }
            for (name, hue) in crate::routine_model::NAMED_COLOURS {
                let colour = DeviceAction::SetColor {
                    hue: f64::from(hue),
                    saturation: 1.0,
                };
                if let Some(choice) = request(colour, capitalize(name)) {
                    out.push(choice);
                }
            }
            out
        }
        DeviceKind::Lock => vec![
            simple(ActionKind::Lock, true, 100, "Lock"),
            simple(ActionKind::Lock, false, 100, "Unlock"),
        ],
        DeviceKind::GarageDoor | DeviceKind::Cover | DeviceKind::Blind => {
            if !(accepts("cover@1") || accepts("blind@1")) {
                return Vec::new();
            }
            vec![
                simple(ActionKind::Cover, true, 100, "Open"),
                simple(ActionKind::Cover, false, 100, "Close"),
            ]
        }
        DeviceKind::Fan => [
            (DeviceAction::TurnOn, "Turn on"),
            (DeviceAction::TurnOff, "Turn off"),
            (DeviceAction::SetFanSpeed(33.0), "Low"),
            (DeviceAction::SetFanSpeed(66.0), "Medium"),
            (DeviceAction::SetFanSpeed(100.0), "High"),
        ]
        .into_iter()
        .filter_map(|(action, text)| request(action, text.to_owned()))
        .collect(),
        DeviceKind::Thermostat => {
            let mut out: Vec<ActionChoice> = [ThermoMode::Heat, ThermoMode::Cool, ThermoMode::Auto, ThermoMode::Off]
                .into_iter()
                .filter_map(|mode| request(DeviceAction::SetThermostatMode(mode), mode.label().to_owned()))
                .collect();
            for celsius in [18.0, 20.0, 21.0, 22.0, 24.0] {
                if let Some(choice) = request(DeviceAction::SetThermostatTarget(celsius), temp(celsius, unit)) {
                    out.push(choice);
                }
            }
            out
        }
        DeviceKind::MediaPlayer => [
            (DeviceAction::MediaPlay, "Play".to_owned()),
            (DeviceAction::MediaPause, "Pause".to_owned()),
            (DeviceAction::MediaSetVolume(0.2), "Volume 20%".to_owned()),
            (DeviceAction::MediaSetVolume(0.4), "Volume 40%".to_owned()),
            (DeviceAction::MediaSetVolume(0.6), "Volume 60%".to_owned()),
        ]
        .into_iter()
        .filter_map(|(action, text)| request(action, text))
        .collect(),
        DeviceKind::Vacuum => [
            (DeviceAction::VacuumStart, "Start"),
            (DeviceAction::VacuumPause, "Pause"),
            (DeviceAction::VacuumDock, "Send to dock"),
        ]
        .into_iter()
        .filter_map(|(action, text)| request(action, text.to_owned()))
        .collect(),
        DeviceKind::Valve => [
            (DeviceAction::ValveRun { minutes: 10 }, "Water 10 min"),
            (DeviceAction::ValveRun { minutes: 20 }, "Water 20 min"),
            (DeviceAction::ValveStop, "Stop"),
        ]
        .into_iter()
        .filter_map(|(action, text)| request(action, text.to_owned()))
        .collect(),
        DeviceKind::Irrigation => request(DeviceAction::IrrigationStopAll, "Stop every zone".to_owned())
            .into_iter()
            .collect(),
        DeviceKind::Alarm => ArmMode::ALL
            .into_iter()
            .filter_map(|mode| {
                request(DeviceAction::AlarmArm(mode), format!("Arm {}", mode.label().to_lowercase()))
            })
            .collect(),
        DeviceKind::Printer => [
            (DeviceAction::PrinterPause, "Pause print"),
            (DeviceAction::PrinterResume, "Resume print"),
        ]
        .into_iter()
        .filter_map(|(action, text)| request(action, text.to_owned()))
        .collect(),
        DeviceKind::Camera | DeviceKind::Sensor | DeviceKind::Button | DeviceKind::Energy
        | DeviceKind::Other => Vec::new(),
    }
}

fn capitalize(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// The request that sets `target` to the named colour or white, as Home would send it.
pub fn colour_request(state: &State, path: &str, colour: &str) -> Option<ActionRequest> {
    let thing = state.things.iter().find(|t| t.primary_path == path)?;
    let devtarget = crate::devices::target_for(state, thing);
    let lower = colour.to_ascii_lowercase();
    let action = if let Some((_, kelvin)) = crate::routine_model::NAMED_WHITES.iter().find(|(n, _)| *n == lower) {
        DeviceAction::SetColorTemp(*kelvin)
    } else {
        let (_, hue) = crate::routine_model::NAMED_COLOURS.iter().find(|(n, _)| *n == lower)?;
        DeviceAction::SetColor {
            hue: f64::from(*hue),
            saturation: 1.0,
        }
    };
    build_request(&devtarget, &action, None).map(|req| ActionRequest {
        schema: req.schema,
        payload: req.payload,
    })
}

/// `true` when `current` already does what `choice` would set.
pub fn is_selected(current: &RoutineAction, choice: &RoutineAction) -> bool {
    if current.kind != choice.kind || current.target_path != choice.target_path {
        return false;
    }
    match current.kind {
        ActionKind::Light => {
            current.turn_on == choice.turn_on
                && (!current.turn_on || current.brightness_pct == choice.brightness_pct)
        }
        ActionKind::Lock | ActionKind::Cover => current.turn_on == choice.turn_on,
        ActionKind::Device => current.request == choice.request,
        ActionKind::Scene => current.target_path == choice.target_path,
        ActionKind::Notify | ActionKind::Wait => false,
    }
}

/// The first control for `target`: what a freshly picked device does until someone chooses.
pub fn first_action(state: &State, target: &ActionTarget) -> RoutineAction {
    action_choices(state, target, TempUnit::Celsius)
        .into_iter()
        .next()
        .map(|choice| choice.action)
        .unwrap_or_else(|| RoutineAction::at_path(ActionKind::Device, &target.label, &target.path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo() -> State {
        State::default()
    }

    #[test]
    fn every_offered_target_has_controls_and_cameras_and_sensors_are_left_out() {
        let s = demo();
        let targets = action_targets(&s);
        assert!(!targets.is_empty());
        for target in &targets {
            assert!(
                !action_choices(&s, target, TempUnit::Celsius).is_empty(),
                "{} offered without controls",
                target.label
            );
            assert!(!matches!(target.kind, DeviceKind::Camera | DeviceKind::Sensor));
        }
        assert!(targets.iter().any(|t| t.kind == DeviceKind::Thermostat));
        assert!(targets.iter().any(|t| t.kind == DeviceKind::Vacuum));
        assert!(targets.iter().any(|t| t.kind == DeviceKind::MediaPlayer));
    }

    #[test]
    fn a_thermostat_offers_modes_and_setpoints_as_home_would_send_them() {
        let s = demo();
        let target = action_targets(&s)
            .into_iter()
            .find(|t| t.kind == DeviceKind::Thermostat)
            .expect("demo thermostat");
        let choices = action_choices(&s, &target, TempUnit::Celsius);
        let heat = choices.iter().find(|c| c.label == "Heat").expect("heat");
        let request = heat.action.request.as_ref().expect("request");
        assert_eq!(request.payload, serde_json::json!({ "mode": "heat" }));
        assert!(choices.iter().any(|c| c.label == "21.0°C"));
    }

    #[test]
    fn an_alarm_can_be_armed_but_never_disarmed_by_a_routine() {
        let s = demo();
        let target = action_targets(&s)
            .into_iter()
            .find(|t| t.kind == DeviceKind::Alarm)
            .expect("demo alarm");
        let labels: Vec<String> = action_choices(&s, &target, TempUnit::Celsius)
            .into_iter()
            .map(|c| c.label)
            .collect();
        assert!(labels.iter().any(|l| l == "Arm away"));
        assert!(!labels.iter().any(|l| l.contains("Disarm")));
    }

    #[test]
    fn trigger_sources_list_doors_leaks_and_temperatures() {
        let s = demo();
        let sources = trigger_sources(&s, false);
        let door = sources
            .iter()
            .find(|src| src.path == "/home/entry/front-door")
            .expect("front door");
        assert_eq!(door.changes, vec![DeviceChange::Opens, DeviceChange::Closes]);
        assert!(sources.iter().any(|src| src.changes.contains(&DeviceChange::Leak)));
        assert!(sources.iter().any(|src| src.changes.contains(&DeviceChange::Smoke)));
        assert!(
            sources
                .iter()
                .any(|src| src.changes.iter().any(|c| matches!(c, DeviceChange::TempAbove(_))))
        );
    }

    #[test]
    fn a_colour_light_offers_whites_and_colours_as_home_sends_them() {
        let s = demo();
        let colour_lights: Vec<ActionTarget> = action_targets(&s)
            .into_iter()
            .filter(|t| {
                action_choices(&s, t, TempUnit::Celsius)
                    .iter()
                    .any(|c| c.label == "Blue")
            })
            .collect();
        assert!(!colour_lights.is_empty(), "the demo home has a colour light");
        let target = &colour_lights[0];
        let choices = action_choices(&s, target, TempUnit::Celsius);
        let blue = choices.iter().find(|c| c.label == "Blue").expect("blue");
        let request = blue.action.request.as_ref().expect("a request");
        assert!(request.schema.starts_with("color"));
        assert_eq!(colour_request(&s, &target.path, "blue").as_ref(), Some(request));
    }
}
