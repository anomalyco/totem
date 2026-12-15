//! Turns a routine as the editor holds it into the routine the hub runs, and back.
//!
//! [`compile`] writes a complete routine for the hub's routine engine, or says in plain words
//! what stops it. [`read`] reads one back only when every part of it is something the editor
//! can show and save again unchanged; anything else is left to the app's merge in `state.rs`, which
//! keeps what the editor cannot show.

use serde_json::{Value, json};

use crate::model::{
    ActionRequest, CHANGE_HOLD_MS, DEFAULT_SUN_PATH, DeviceChange, MAX_SUN_OFFSET_MIN,
    MAX_WAIT_SECONDS, MIN_SUN_OFFSET_MIN, SUN_STATE_SCHEMA, SUN_TRANSITION_SCHEMA, TriggerSubject,
    change_hold, compose_transform, days_from_predicate, days_predicate,
    decompose_transform, script_delay, split_all, sun_before_from_predicate, sun_before_guard,
    sun_before_predicate,
};
use crate::Home;
use crate::build::{resolve_action, routine_action_from_emit};
use crate::names::{human_thing_name, room_clause, thing_label_for_path};
use crate::spec::{
    ActionKind, DEFAULT_REQUEST_DEADLINE_MS, RoutineAction, RoutineCondition, RoutineSpec,
    ConditionMode, MAX_HOLD_MINUTES, TriggerKind,
};

/// Where a routine listens and what it checks before running.
struct Trigger {
    target_kind: &'static str,
    target_value: String,
    schema: String,
    include_retained: bool,
    /// Predicates checked on every event (time and sun triggers).
    filter: Vec<Value>,
    /// The state that must hold, and for how long, for hold triggers (device, people, vacancy).
    hold: Option<(Value, u64)>,
    /// Minutes after sunrise or sunset, as a script delay.
    delay_ms: u64,
    /// The guard that keeps a before-the-sun trigger from running twice.
    guard: Option<Value>,
}

/// One compiled action.
enum Step {
    Request(Value),
    Delay(u64),
    /// A scene, activated by reference; only a script can do that.
    Scene(Value),
}

/// The complete routine the hub runs for `spec`, or the sentence that says what stops it.
pub fn compile(home: &dyn Home, spec: &RoutineSpec, id: &str, enabled: bool) -> Result<Value, String> {
    if let Some(missing) = missing_from_home(home, spec) {
        return Err(missing);
    }
    let mut conditions = Vec::with_capacity(spec.conditions.len());
    for condition in &spec.conditions {
        if let Some(reason) = condition.unsupported_reason() {
            return Err(reason);
        }
        conditions.push(condition_value(condition).ok_or_else(|| {
            "Wrath can't check one of this routine's conditions. Remove it to save.".to_owned()
        })?);
    }

    let trigger = trigger(home, spec)?;
    let steps = steps(home, spec)?;

    // Everything up to the last wait or scene runs in the script; the rest after it.
    let last_scripted = steps
        .iter()
        .rposition(|step| matches!(step, Step::Delay(_) | Step::Scene(_)));
    let split = last_scripted.map_or(0, |index| index + 1);
    let mut script: Vec<Value> = Vec::new();
    if trigger.delay_ms > 0 {
        script.push(script_delay(trigger.delay_ms));
    }
    let mut emit: Vec<Value> = Vec::new();
    for (index, step) in steps.into_iter().enumerate() {
        let value = match step {
            Step::Request(value) | Step::Scene(value) => value,
            Step::Delay(ms) => script_delay(ms),
        };
        if index < split {
            script.push(value);
        } else {
            emit.push(value);
        }
    }

    // Conditions are the hub's own: it checks them when the routine is about to act.
    let (filter, hold) = match trigger.hold {
        Some((predicate, duration_ms)) => (Vec::new(), Some(change_hold(predicate, duration_ms))),
        None => (trigger.filter, trigger.guard),
    };

    let mut raw = json!({
        "id": id,
        "enabled": enabled,
        "trigger_route": {
            "filter": {
                "target": { "kind": trigger.target_kind, "value": trigger.target_value },
                "schema": { "kind": "exact", "value": trigger.schema },
                "include_retained": trigger.include_retained
            },
            "delivery": { "class": "latest", "capacity": 64 },
            "execution_mode": { "mode": "single" }
        },
        "filter_predicates": filter,
        "transform": compose_transform(hold, script),
        "conditions": conditions,
        "emit_actions": emit
    });
    if !spec.condition_mode.is_all() {
        raw["condition_mode"] = json!(spec.condition_mode);
    }
    Ok(raw)
}

/// What the hub lacks to run `spec`, and what to add, as one sentence: a sunrise or sunset
/// routine (or a "dark" or "daytime" condition) on a hub with no Sunrise and sunset
/// integration never runs, and a condition on a device that is gone or can't report that
/// state never holds.
fn missing_from_home(home: &dyn Home, spec: &RoutineSpec) -> Option<String> {
    if !home.lists_every_device() {
        return None;
    }
    let has_sun = first_thing_emitting(home, SUN_STATE_SCHEMA, None).is_some();
    if spec.trigger_kind.is_sun() && !has_sun {
        let event = if spec.trigger_kind == TriggerKind::Sunset { "sunset" } else { "sunrise" };
        return Some(format!(
            "Add the Sunrise and sunset integration first: without it the hub doesn't know when {event} is."
        ));
    }
    let checks_sun = spec
        .conditions
        .iter()
        .any(|condition| matches!(condition, RoutineCondition::AfterSunset | RoutineCondition::Daytime));
    if checks_sun && !has_sun {
        return Some(
            "Add the Sunrise and sunset integration first: without it the hub doesn't know when it's dark."
                .to_owned(),
        );
    }
    for condition in &spec.conditions {
        let RoutineCondition::DeviceState { target, schema, field, .. } = condition else {
            continue;
        };
        if !target.starts_with('/') {
            continue;
        }
        let label = condition_label(home, target);
        match home.things().iter().find(|thing| &thing.primary_path == target) {
            None => {
                return Some(format!(
                    "{label} isn't on your hub any more. Add it again or choose another device for this condition."
                ));
            }
            Some(thing) if !thing.schemas_emitted.iter().any(|s| s == schema) => {
                return Some(format!(
                    "{label} can't tell the hub {}. Choose a device that can.",
                    reported_state(field)
                ));
            }
            Some(_) => {}
        }
    }
    None
}

/// A condition's device as the home names it.
fn condition_label(home: &dyn Home, path: &str) -> String {
    match home.things().iter().find(|thing| thing.primary_path == path) {
        Some(thing) => crate::rooms::name_of(thing, home.layout()),
        None => thing_label_for_path(path),
    }
}

/// What a condition on `field` needs a device to report, in words.
fn reported_state(field: &str) -> &'static str {
    match field {
        "on" => "whether it's on or off",
        "locked" => "whether it's locked",
        "open" => "whether it's open or closed",
        "celsius" => "its temperature",
        "level" => "its brightness",
        "value" => "its number",
        "option" => "which choice is set",
        "occupied" => "whether anyone is home",
        "home" => "whether they are home",
        _ => "that state",
    }
}

/// What stops `spec` from being saved, as one sentence; `None` when it can be.
pub fn save_blocker(home: &dyn Home, spec: &RoutineSpec) -> Option<String> {
    compile(home, spec, "draft", true).err()
}

fn window_predicate(from_hour: u8, from_minute: u8, to_hour: u8, to_minute: u8) -> Value {
    json!({
        "op": "time_of_day",
        "hour": from_hour.min(23),
        "minute": from_minute.min(59),
        "end_hour": to_hour.min(23),
        "end_minute": to_minute.min(59),
        "timezone": { "kind": "local" }
    })
}

/// The predicate a device-state condition checks on the device's latest report.
fn state_predicate(schema: &str, field: &str, value: &Value) -> Option<Value> {
    let equals = |pointer: &str, value: Value| json!({ "op": "field_equals", "pointer": pointer, "value": value });
    let compare = |pointer: &str, op: &str, threshold: f64| {
        let op = if op == "lt" { "less_than" } else { "greater_than" };
        json!({ "op": op, "pointer": pointer, "threshold": threshold })
    };
    match (field, value) {
        ("on" | "locked" | "occupied", Value::Bool(b)) => Some(equals(field, json!(b))),
        ("open", Value::Bool(open)) => Some(match schema {
            "contact@1" => {
                if *open {
                    DeviceChange::Opens.predicate()
                } else {
                    DeviceChange::Closes.predicate()
                }
            }
            _ => {
                if *open {
                    json!({ "op": "greater_than", "pointer": "position", "threshold": 0.0 })
                } else {
                    json!({ "op": "less_or_equal", "pointer": "position", "threshold": 0.0 })
                }
            }
        }),
        ("home", Value::Bool(home)) => Some(if *home {
            DeviceChange::Arrives.predicate()
        } else {
            DeviceChange::Leaves.predicate()
        }),
        ("celsius", Value::Object(obj)) => {
            let threshold = obj.get("threshold")?.as_f64()?;
            let pointer = if schema == "weather@1" { "temperature_c" } else { "celsius" };
            Some(compare(pointer, obj.get("op")?.as_str()?, threshold))
        }
        ("level", Value::Object(obj)) => {
            let threshold = obj.get("threshold")?.as_f64()? / 100.0;
            Some(compare("level", obj.get("op")?.as_str()?, threshold))
        }
        // A number or a count that lives in the hub, and a choice.
        ("value", Value::Object(obj)) => {
            let threshold = obj.get("threshold")?.as_f64()?;
            Some(compare("value", obj.get("op")?.as_str()?, threshold))
        }
        ("option", Value::String(option)) => Some(equals("option", json!(option))),
        _ => None,
    }
}

/// The condition as the hub checks it, or `None` when it can't be checked.
pub fn condition_value(condition: &RoutineCondition) -> Option<Value> {
    match condition {
        RoutineCondition::TimeWindow {
            from_hour,
            from_minute,
            to_hour,
            to_minute,
        } => Some(json!({
            "kind": "time",
            "predicate": window_predicate(*from_hour, *from_minute, *to_hour, *to_minute)
        })),
        RoutineCondition::AfterSunset => Some(json!({ "kind": "sun", "daytime": false })),
        RoutineCondition::Daytime => Some(json!({ "kind": "sun", "daytime": true })),
        RoutineCondition::DeviceState {
            target,
            schema,
            field,
            value,
        } => {
            if !target.starts_with('/') || schema.trim().is_empty() {
                return None;
            }
            Some(json!({
                "kind": "state",
                "path": target,
                "schema": schema,
                "predicate": state_predicate(schema, field, value)?
            }))
        }
    }
}

/// Reads one condition back; `None` for anything the editor can't show.
fn condition_from_value(value: &Value) -> Option<RoutineCondition> {
    match value.get("kind").and_then(Value::as_str)? {
        "time" => time_window(value.get("predicate")?),
        "sun" => Some(if value.get("daytime")?.as_bool()? {
            RoutineCondition::Daytime
        } else {
            RoutineCondition::AfterSunset
        }),
        "state" => {
            let path = value.get("path")?.as_str()?;
            let schema = value.get("schema")?.as_str()?;
            let predicate = value.get("predicate")?;
            let candidates: Vec<(&str, Value)> = vec![
                ("on", json!(true)),
                ("on", json!(false)),
                ("locked", json!(true)),
                ("locked", json!(false)),
                ("occupied", json!(true)),
                ("occupied", json!(false)),
                ("open", json!(true)),
                ("open", json!(false)),
                ("home", json!(true)),
                ("home", json!(false)),
            ];
            let found = candidates
                .into_iter()
                .find(|(field, value)| state_predicate(schema, field, value).as_ref() == Some(predicate))
                .or_else(|| {
                    let op = match predicate.get("op")?.as_str()? {
                        "greater_than" => "gt",
                        "less_than" => "lt",
                        _ => return None,
                    };
                    let pointer = predicate.get("pointer")?.as_str()?;
                    let threshold = predicate.get("threshold")?.as_f64()?;
                    let (field, shown) = match pointer {
                        "celsius" | "temperature_c" => ("celsius", threshold),
                        "level" => ("level", (threshold * 100.0).round()),
                        "value" => ("value", threshold),
                        _ => return None,
                    };
                    let value = json!({ "op": op, "threshold": shown });
                    (state_predicate(schema, field, &value).as_ref() == Some(predicate))
                        .then_some((field, value))
                })
                .or_else(|| {
                    // A choice: `option` equal to one of the choices.
                    let option = predicate.get("value").filter(|v| v.is_string())?.clone();
                    (state_predicate(schema, "option", &option).as_ref() == Some(predicate))
                        .then_some(("option", option))
                })?;
            Some(RoutineCondition::DeviceState {
                target: path.to_owned(),
                schema: schema.to_owned(),
                field: found.0.to_owned(),
                value: found.1,
            })
        }
        _ => None,
    }
}

/// The first device reporting `schema` in the room named `room`. A device in no room is named
/// by its own name instead ([`read_in_home`] reads it back that way), so a routine whose room
/// was removed keeps watching the same sensor when it is saved again.
fn first_thing_emitting<'a>(home: &'a dyn Home, schema: &str, room: Option<&str>) -> Option<&'a str> {
    home
        .things()
        .iter()
        .find(|thing| {
            thing.schemas_emitted.iter().any(|s| s == schema)
                && room.is_none_or(|room| {
                    match crate::rooms::room_of(thing, home.layout()) {
                        Some(name) => crate::same_name::same(&name, room),
                        None => crate::same_name::same(&crate::rooms::name_of(thing, home.layout()), room),
                    }
                })
        })
        .map(|thing| thing.primary_path.as_str())
}

fn trigger(home: &dyn Home, spec: &RoutineSpec) -> Result<Trigger, String> {
    match spec.trigger_kind {
        TriggerKind::Sunset | TriggerKind::Sunrise => {
            let event = if spec.trigger_kind == TriggerKind::Sunset {
                "sunset"
            } else {
                "sunrise"
            };
            if spec.sunset_offset_min > MAX_SUN_OFFSET_MIN {
                return Err(format!("Wrath can wait up to an hour after {event}."));
            }
            if spec.sunset_offset_min < MIN_SUN_OFFSET_MIN {
                return Err(format!("Wrath can start up to two hours before {event}."));
            }
            let path = first_thing_emitting(home, SUN_STATE_SCHEMA, None).unwrap_or(DEFAULT_SUN_PATH);
            let days = days_predicate(spec.days);
            if spec.sunset_offset_min < 0 {
                // Before the sun crosses the horizon: the sun's own report says when it will.
                let mut filter = vec![sun_before_predicate(
                    spec.trigger_kind == TriggerKind::Sunrise,
                    spec.sunset_offset_min.unsigned_abs(),
                )];
                filter.extend(days);
                return Ok(Trigger {
                    target_kind: "exact_path",
                    target_value: path.to_owned(),
                    schema: SUN_STATE_SCHEMA.to_owned(),
                    include_retained: false,
                    filter,
                    hold: None,
                    delay_ms: 0,
                    guard: Some(sun_before_guard()),
                });
            }
            let mut filter = vec![json!({ "op": "field_equals", "pointer": "transition", "value": event })];
            filter.extend(days);
            Ok(Trigger {
                target_kind: "exact_path",
                target_value: path.to_owned(),
                schema: SUN_TRANSITION_SCHEMA.to_owned(),
                include_retained: false,
                filter,
                hold: None,
                delay_ms: u64::from(spec.sunset_offset_min.unsigned_abs()) * 60_000,
                guard: None,
            })
        }
        TriggerKind::TimeOfDay => {
            let (target_kind, target_value) = match first_thing_emitting(home, "clock.tick@1", None) {
                Some(path) => ("exact_path", path.to_owned()),
                None => ("path_glob", "/adapters/clock/**".to_owned()),
            };
            let mut filter = vec![json!({
                "op": "time_of_day",
                "hour": spec.time_hour.min(23),
                "minute": spec.time_minute.min(59),
                "timezone": { "kind": "local" }
            })];
            filter.extend(days_predicate(spec.days));
            Ok(Trigger {
                target_kind,
                target_value,
                schema: "clock.tick@1".to_owned(),
                include_retained: false,
                filter,
                hold: None,
                delay_ms: 0,
                guard: None,
            })
        }
        TriggerKind::Motion => {
            let path = first_thing_emitting(home, "motion@1", Some(&spec.room))
                .ok_or_else(|| no_sensor("motion sensor", &spec.room))?;
            Ok(Trigger {
                target_kind: "exact_path",
                target_value: path.to_owned(),
                schema: "motion@1".to_owned(),
                include_retained: false,
                filter: vec![json!({ "op": "field_equals", "pointer": "detected", "value": true })],
                hold: None,
                delay_ms: 0,
                guard: None,
            })
        }
        TriggerKind::VacantFor => {
            let path = first_thing_emitting(home, "occupancy@1", Some(&spec.room))
                .ok_or_else(|| no_sensor("presence sensor", &spec.room))?;
            Ok(Trigger {
                target_kind: "exact_path",
                target_value: path.to_owned(),
                schema: "occupancy@1".to_owned(),
                include_retained: true,
                filter: Vec::new(),
                hold: Some((
                    json!({ "op": "field_equals", "pointer": "occupied", "value": false }),
                    u64::from(spec.vacant_minutes.max(1)) * 60_000,
                )),
                delay_ms: 0,
                guard: None,
            })
        }
        TriggerKind::Device | TriggerKind::Presence => {
            let Some(subject) = &spec.subject else {
                return Err(if spec.trigger_kind == TriggerKind::Device {
                    "Choose the device this routine listens to.".to_owned()
                } else {
                    "Choose the person this routine listens to.".to_owned()
                });
            };
            if !home.things().iter().any(|thing| thing.primary_path == subject.path) {
                return Err(format!("{} isn't on your hub any more. Choose another.", subject.label));
            }
            Ok(Trigger {
                target_kind: "exact_path",
                target_value: subject.path.clone(),
                schema: subject.change.schema().to_owned(),
                include_retained: false,
                filter: Vec::new(),
                hold: Some((subject.change.predicate(), match spec.device_hold_minutes() {
                    0 => CHANGE_HOLD_MS,
                    minutes => u64::from(minutes) * 60_000,
                })),
                delay_ms: 0,
                guard: None,
            })
        }
    }
}

fn no_sensor(kind: &str, room: &str) -> String {
    if room.trim().is_empty() {
        "Choose a room for this routine.".to_owned()
    } else {
        format!("There's no {kind} in {room}. Choose another room.")
    }
}

fn steps(home: &dyn Home, spec: &RoutineSpec) -> Result<Vec<Step>, String> {
    let actions = spec.actions();
    let mut steps = Vec::with_capacity(actions.len());
    for (index, action) in actions.iter().enumerate() {
        if action.kind == ActionKind::Wait {
            if action.wait_seconds == 0 || action.wait_seconds > MAX_WAIT_SECONDS {
                return Err(format!(
                    "Action {} waits too long. Wrath can wait up to an hour at a time.",
                    index + 1
                ));
            }
            steps.push(Step::Delay(u64::from(action.wait_seconds) * 1_000));
        } else if action.kind == ActionKind::Scene {
            let Some(id) = action.target_path.as_deref().filter(|id| !id.trim().is_empty()) else {
                return Err(format!("Choose a scene for action {}.", index + 1));
            };
            if home.knows_scenes() && !home.has_scene(id) {
                return Err(format!(
                    "Choose a scene for action {}. {} isn't a scene on your hub any more.",
                    index + 1,
                    action.target
                ));
            }
            steps.push(Step::Scene(json!({
                "kind": "activate_scene",
                "scene_id": id,
                "deadline_ms": DEFAULT_REQUEST_DEADLINE_MS
            })));
        } else {
            steps.push(Step::Request(action_request(home, index, action)?));
        }
    }
    if !steps.iter().any(|step| matches!(step, Step::Request(_) | Step::Scene(_))) {
        return Err("Add something for this routine to do.".to_owned());
    }
    if matches!(steps.last(), Some(Step::Delay(_))) {
        return Err(
            "A routine can't end with a wait. Add an action after it, or remove the wait.".to_owned(),
        );
    }
    Ok(steps)
}

/// The request for one action, or the sentence that names the action and what it is missing.
fn action_request(home: &dyn Home, index: usize, action: &RoutineAction) -> Result<Value, String> {
    let number = index + 1;
    let missing_device = || {
        let target = action.target.trim();
        if target.is_empty() {
            format!("Choose a device for action {number}.")
        } else {
            format!("Choose a device for action {number}. {target} isn't a device on your hub.")
        }
    };
    match action.kind {
        ActionKind::Notify => {
            if action.notify_message.trim().is_empty() {
                return Err(format!("Write the message for action {number}."));
            }
            resolve_action(home, action).ok_or_else(|| {
                format!("Nothing on your hub can send notifications, so action {number} can't run.")
            })
        }
        ActionKind::Device => {
            let Some(request) = &action.request else {
                return Err(match action.target_path {
                    Some(_) => format!(
                        "Choose what {} should do in action {number}.",
                        action.target
                    ),
                    None => missing_device(),
                });
            };
            let path = action
                .target_path
                .as_deref()
                .filter(|path| home.things().iter().any(|thing| thing.primary_path == *path))
                .ok_or_else(missing_device)?;
            Ok(json!({
                "kind": "emit_request",
                "target_path": path,
                "schema": request.schema,
                "deadline_ms": DEFAULT_REQUEST_DEADLINE_MS,
                "payload_override": request.payload
            }))
        }
        ActionKind::Wait => Err(format!("Action {number} is a wait, not a request.")),
        ActionKind::Scene => Err(format!("Action {number} sets a scene, not one device.")),
        ActionKind::Light | ActionKind::Lock | ActionKind::Cover => {
            resolve_action(home, action).ok_or_else(missing_device)
        }
    }
}

/// [`read`], naming the room of a motion or vacancy trigger the way the rest of `home` does:
/// the room its sensor is in ([`crate::rooms`]), or the sensor's name when it is in no room.
pub fn read_in_home(raw: &Value, home: &dyn Home) -> Option<RoutineSpec> {
    let mut spec = read(raw)?;
    if matches!(spec.trigger_kind, TriggerKind::Motion | TriggerKind::VacantFor) {
        let target = raw
            .get("trigger_route")
            .and_then(|route| route.get("filter"))
            .and_then(|filter| filter.get("target"))
            .and_then(|target| target.get("value"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        if let Some(thing) = home.things().iter().find(|thing| thing.primary_path == target) {
            spec.room = crate::rooms::room_of(thing, home.layout())
                .unwrap_or_else(|| crate::rooms::name_of(thing, home.layout()));
        }
    }
    // Devices are named by the room they are in and the name the person gave them, never by
    // the room their path shows.
    let label = |path: &str| {
        home.things()
            .iter()
            .find(|thing| thing.primary_path == path)
            .map(|thing| crate::build::thing_label_in(thing, home.layout()))
    };
    if let Some(subject) = spec.subject.as_mut()
        && !subject.change.is_presence()
        && let Some(named) = label(&subject.path)
    {
        subject.label = named;
    }
    let mut actions = spec.actions();
    let mut renamed = false;
    for action in &mut actions {
        if matches!(
            action.kind,
            ActionKind::Light | ActionKind::Lock | ActionKind::Cover | ActionKind::Device
        ) && let Some(named) = action.target_path.as_deref().and_then(label)
            && action.target != named
        {
            action.target = named;
            renamed = true;
        }
    }
    if renamed {
        spec.set_actions(actions);
    }
    Some(spec)
}

/// Reads a routine back into the editor, only when every part of it is something the editor
/// shows and [`compile`] writes again. `None` for anything else.
pub fn read(raw: &Value) -> Option<RoutineSpec> {
    let filter = raw.get("trigger_route")?.get("filter")?;
    let schema = filter.get("schema")?;
    if schema.get("kind").and_then(Value::as_str) != Some("exact") {
        return None;
    }
    let schema = schema.get("value").and_then(Value::as_str)?;
    let target = filter.get("target")?;
    let target_kind = target.get("kind").and_then(Value::as_str)?;
    let target_value = target.get("value").and_then(Value::as_str)?;
    let predicates: Vec<Value> = raw
        .get("filter_predicates")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let (hold, mut script) = decompose_transform(raw.get("transform"))?;

    let mut spec = RoutineSpec::default();
    let mut condition_values: Vec<Value>;

    match (schema, &hold) {
        // Before sunrise or sunset: the sun's own report, guarded against running twice.
        (SUN_STATE_SCHEMA, Some(guard)) if guard == &sun_before_guard() => {
            let (first, rest) = predicates.split_first()?;
            let (sunrise, minutes) = sun_before_from_predicate(first)?;
            spec.trigger_kind = if sunrise {
                TriggerKind::Sunrise
            } else {
                TriggerKind::Sunset
            };
            spec.sunset_offset_min = -i16::try_from(minutes).ok()?;
            if spec.sunset_offset_min < MIN_SUN_OFFSET_MIN || minutes == 0 {
                return None;
            }
            condition_values = rest.to_vec();
        }
        (SUN_TRANSITION_SCHEMA, None) => {
            let (first, rest) = predicates.split_first()?;
            spec.trigger_kind = match field_equals(first, "transition")?.as_str()? {
                "sunset" => TriggerKind::Sunset,
                "sunrise" => TriggerKind::Sunrise,
                _ => return None,
            };
            condition_values = rest.to_vec();
            // A leading delay is the wait after the sun crosses the horizon.
            if let Some(ms) = script.first().and_then(delay_ms) {
                let minutes = ms / 60_000;
                if !ms.is_multiple_of(60_000) || minutes == 0 || minutes > MAX_SUN_OFFSET_MIN.unsigned_abs() as u64 {
                    return None;
                }
                spec.sunset_offset_min = i16::try_from(minutes).ok()?;
                script.remove(0);
            }
        }
        // Routines saved before sunrise and sunset had their own event read the sun's position.
        ("sun@1", None) if script.is_empty() => {
            let (first, rest) = predicates.split_first()?;
            spec.trigger_kind = match field_equals(first, "above_horizon")?.as_bool()? {
                false => TriggerKind::Sunset,
                true => TriggerKind::Sunrise,
            };
            condition_values = rest.to_vec();
        }
        ("clock.tick@1", None) => {
            let (first, rest) = predicates.split_first()?;
            if first.get("op").and_then(Value::as_str) != Some("time_of_day")
                || first.get("end_hour").is_some()
                || first.get("timestamp_pointer").is_some()
            {
                return None;
            }
            spec.trigger_kind = TriggerKind::TimeOfDay;
            spec.time_hour = u8::try_from(first.get("hour")?.as_u64()?).ok()?.min(23);
            spec.time_minute = u8::try_from(first.get("minute")?.as_u64()?).ok()?.min(59);
            condition_values = rest.to_vec();
        }
        ("motion@1", None) => {
            let (first, rest) = predicates.split_first()?;
            if field_equals(first, "detected")? != &json!(true) {
                return None;
            }
            spec.trigger_kind = TriggerKind::Motion;
            spec.room = room_clause(target_value)?;
            condition_values = rest.to_vec();
        }
        ("occupancy@1", Some(hold)) => {
            let duration_ms = hold.get("duration_ms").and_then(Value::as_u64)?;
            if duration_ms < 60_000 || !duration_ms.is_multiple_of(60_000) {
                return None;
            }
            let mut parts = split_all(hold.get("predicate")?);
            if parts.is_empty() || field_equals(&parts[0], "occupied")? != &json!(false) {
                return None;
            }
            parts.remove(0);
            // Older routines also tested vacancy up front; that test is the trigger's own.
            let mut rest = predicates.clone();
            if rest
                .first()
                .and_then(|p| field_equals(p, "occupied"))
                .is_some_and(|v| v == &json!(false))
            {
                rest.remove(0);
            }
            spec.trigger_kind = TriggerKind::VacantFor;
            spec.room = room_clause(target_value)?;
            spec.vacant_minutes = u16::try_from(duration_ms / 60_000).ok()?;
            parts.extend(rest);
            condition_values = parts;
        }
        (_, Some(hold)) => {
            if target_kind != "exact_path"
                || hold.get("kind").and_then(Value::as_str) != Some("hold")
                || hold.get("retrigger").and_then(Value::as_bool) == Some(true)
                || !predicates.is_empty()
            {
                return None;
            }
            let mut parts = split_all(hold.get("predicate")?);
            if parts.is_empty() {
                return None;
            }
            let change = DeviceChange::from_wire(schema, &parts.remove(0))?;
            spec.trigger_kind = if change.is_presence() {
                TriggerKind::Presence
            } else {
                TriggerKind::Device
            };
            spec.hold_minutes = match hold.get("duration_ms")?.as_u64()? {
                CHANGE_HOLD_MS => 0,
                ms if !change.is_presence()
                    && (60_000..=u64::from(MAX_HOLD_MINUTES) * 60_000).contains(&ms)
                    && ms.is_multiple_of(60_000) => (ms / 60_000) as u16,
                _ => return None,
            };
            spec.subject = Some(TriggerSubject {
                path: target_value.to_owned(),
                label: subject_label(target_value, change),
                change,
            });
            condition_values = parts;
        }
        _ => return None,
    }

    // Days come straight after a time or sun trigger's own check.
    if matches!(
        spec.trigger_kind,
        TriggerKind::TimeOfDay | TriggerKind::Sunset | TriggerKind::Sunrise
    ) && let Some(days) = condition_values.first().and_then(days_from_predicate)
    {
        spec.days = days;
        condition_values.remove(0);
    }
    if let Some(mode) = raw.get("condition_mode") {
        spec.condition_mode = serde_json::from_value(mode.clone()).ok()?;
        // An old trigger guard cannot become an alternative to an action-time check.
        if spec.condition_mode == ConditionMode::Any && !condition_values.is_empty() {
            return None;
        }
    }
    // Older routines kept a time window among the trigger's own checks.
    for value in condition_values {
        spec.conditions.push(time_window(&value)?);
    }
    for value in raw
        .get("conditions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
    {
        spec.conditions.push(condition_from_value(value)?);
    }

    let mut actions: Vec<RoutineAction> = Vec::new();
    for step in &script {
        if let Some(ms) = delay_ms(step) {
            if !ms.is_multiple_of(1_000) {
                return None;
            }
            actions.push(RoutineAction::wait(u32::try_from(ms / 1_000).ok()?));
        } else if step.get("kind").and_then(Value::as_str) == Some("activate_scene") {
            let id = step.get("scene_id")?.as_str()?;
            actions.push(RoutineAction::scene(id, human_scene_name(id)));
        } else {
            actions.push(read_action(step)?);
        }
    }
    for action in raw.get("emit_actions")?.as_array()? {
        actions.push(read_action(action)?);
    }
    if actions.is_empty() {
        return None;
    }
    spec.set_actions(actions);
    Some(spec)
}

/// A scene's name from its id until the hub's scene list names it: `scene-movie-night` reads
/// `Movie Night`.
pub fn human_scene_name(id: &str) -> String {
    human_thing_name(id.strip_prefix("scene-").unwrap_or(id))
}

/// The label for a trigger subject: a person by name, the house as "Everyone", a device by room
/// and name.
pub fn subject_label(path: &str, change: DeviceChange) -> String {
    match change {
        DeviceChange::SomeoneHome | DeviceChange::EveryoneAway => "Everyone".to_owned(),
        DeviceChange::Arrives | DeviceChange::Leaves => {
            human_thing_name(path.rsplit('/').next().unwrap_or(path))
        }
        _ => thing_label_for_path(path),
    }
}

fn field_equals<'a>(predicate: &'a Value, pointer: &str) -> Option<&'a Value> {
    if predicate.get("op").and_then(Value::as_str) != Some("field_equals")
        || predicate.get("pointer").and_then(Value::as_str) != Some(pointer)
    {
        return None;
    }
    predicate.get("value")
}

fn delay_ms(step: &Value) -> Option<u64> {
    if step.get("kind").and_then(Value::as_str) != Some("delay") {
        return None;
    }
    step.get("ms").and_then(Value::as_u64)
}

fn time_window(predicate: &Value) -> Option<RoutineCondition> {
    if predicate.get("op").and_then(Value::as_str) != Some("time_of_day")
        || predicate.get("timestamp_pointer").is_some()
    {
        return None;
    }
    let read = |key: &str, max: u64| -> Option<u8> {
        u8::try_from(predicate.get(key)?.as_u64()?.min(max)).ok()
    };
    Some(RoutineCondition::TimeWindow {
        from_hour: read("hour", 23)?,
        from_minute: read("minute", 59)?,
        to_hour: read("end_hour", 23)?,
        to_minute: read("end_minute", 59)?,
    })
}

/// One request back into an editable action. Lights, locks, doors and notifications keep their
/// own controls; anything else stays the exact request it was.
fn read_action(value: &Value) -> Option<RoutineAction> {
    if value.get("kind").and_then(Value::as_str) != Some("emit_request")
        || value.get("idempotency_key_template").is_some()
    {
        return None;
    }
    let schema = value.get("schema").and_then(Value::as_str)?;
    let path = value.get("target_path").and_then(Value::as_str)?;
    let payload = value.get("payload_override").cloned().unwrap_or(Value::Null);
    let editable = match schema {
        "brightness@1" | "lock@1" | "notify.send.request@1" => true,
        "cover@1" | "blind@1" => payload
            .get("position")
            .and_then(Value::as_f64)
            .is_some_and(|p| p == 0.0 || p == 1.0),
        _ => false,
    };
    if editable && let Some(action) = routine_action_from_emit(value) {
        return Some(action);
    }
    Some(RoutineAction::device_request(
        thing_label_for_path(path),
        path,
        ActionRequest {
            schema: schema.to_owned(),
            payload,
        },
    ))
}
