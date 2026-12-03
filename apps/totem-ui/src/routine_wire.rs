//! Turns a routine as the editor holds it into the routine the hub runs, and back.
//!
//! [`compile`] writes a complete routine for the hub's routine engine, or says in plain words
//! what stops it. [`read`] reads one back only when every part of it is something the editor
//! can show and save again unchanged; anything else is left to the merge in `state.rs`, which
//! keeps what the editor cannot show.

use serde_json::{Value, json};

use crate::protocol::SubmitRequestBody;
use crate::routine_model::{
    ActionRequest, CHANGE_HOLD_MS, DEFAULT_SUN_PATH, DeviceChange, MAX_SUN_OFFSET_MIN,
    MAX_WAIT_SECONDS, SUN_TRANSITION_SCHEMA, TriggerSubject, all_of, change_hold,
    compose_transform, decompose_transform, script_delay, split_all,
};
use crate::state::{
    ActionKind, DEFAULT_REQUEST_DEADLINE_MS, RoutineAction, RoutineCondition, RoutineSpec, State,
    TriggerKind, human_thing_name, room_clause, routine_action_from_emit, resolve_action,
    thing_label_for_path,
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
}

/// One compiled action.
enum Step {
    Request(Value),
    Delay(u64),
}

/// The complete routine the hub runs for `spec`, or the sentence that says what stops it.
pub fn compile(state: &State, spec: &RoutineSpec, id: &str, enabled: bool) -> Result<Value, String> {
    let mut conditions = Vec::with_capacity(spec.conditions.len());
    for condition in &spec.conditions {
        if let Some(reason) = condition.unsupported_reason() {
            return Err(reason);
        }
        conditions.push(condition_predicate(condition));
    }

    let trigger = trigger(state, spec)?;
    let steps = steps(state, spec)?;

    let last_wait = steps.iter().rposition(|step| matches!(step, Step::Delay(_)));
    let split = last_wait.map_or(0, |index| index + 1);
    let mut script: Vec<Value> = Vec::new();
    if trigger.delay_ms > 0 {
        script.push(script_delay(trigger.delay_ms));
    }
    let mut emit: Vec<Value> = Vec::new();
    for (index, step) in steps.into_iter().enumerate() {
        let value = match step {
            Step::Request(value) => value,
            Step::Delay(ms) => script_delay(ms),
        };
        if index < split {
            script.push(value);
        } else {
            emit.push(value);
        }
    }

    let (filter, hold) = match trigger.hold {
        Some((predicate, duration_ms)) => {
            // Conditions sit inside the hold, so an event outside the window still resets it and
            // the next change inside the window fires.
            let mut parts = split_all(&predicate);
            parts.extend(conditions);
            (Vec::new(), Some(change_hold(all_of(parts), duration_ms)))
        }
        None => {
            let mut filter = trigger.filter;
            filter.extend(conditions);
            (filter, None)
        }
    };

    Ok(json!({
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
        "emit_actions": emit
    }))
}

/// What stops `spec` from being saved, as one sentence; `None` when it can be.
pub fn save_blocker(state: &State, spec: &RoutineSpec) -> Option<String> {
    compile(state, spec, "draft", true).err()
}

/// The requests "Run now" sends: every action before the first wait.
///
/// Returns the requests and how many actions come after a wait (those run only when the
/// routine itself is triggered, never by hand).
pub fn run_now(state: &State, spec: &RoutineSpec) -> Result<(Vec<SubmitRequestBody>, usize), String> {
    let actions = spec.actions();
    let first_wait = actions
        .iter()
        .position(|action| action.kind == ActionKind::Wait)
        .unwrap_or(actions.len());
    let mut bodies = Vec::new();
    for (index, action) in actions.iter().enumerate().take(first_wait) {
        let value = action_request(state, index, action)?;
        let body = SubmitRequestBody {
            path: value["target_path"].as_str().unwrap_or_default().to_owned(),
            schema: value["schema"].as_str().unwrap_or_default().to_owned(),
            payload: value["payload_override"].clone(),
            deadline_ms: DEFAULT_REQUEST_DEADLINE_MS,
            caused_by: None,
        };
        bodies.push(body);
    }
    let later = actions
        .iter()
        .skip(first_wait)
        .filter(|action| action.kind != ActionKind::Wait)
        .count();
    Ok((bodies, later))
}

fn condition_predicate(condition: &RoutineCondition) -> Value {
    match condition {
        RoutineCondition::TimeWindow {
            from_hour,
            from_minute,
            to_hour,
            to_minute,
        } => json!({
            "op": "time_of_day",
            "hour": (*from_hour).min(23),
            "minute": (*from_minute).min(59),
            "end_hour": (*to_hour).min(23),
            "end_minute": (*to_minute).min(59),
            "timezone": { "kind": "local" }
        }),
        // Refused by `unsupported_reason` before this is reached.
        _ => json!({ "op": "field_exists", "pointer": "__unsupported__" }),
    }
}

fn first_thing_emitting<'a>(state: &'a State, schema: &str, room: Option<&str>) -> Option<&'a str> {
    state
        .things
        .iter()
        .find(|thing| {
            thing.schemas_emitted.iter().any(|s| s == schema)
                && room.is_none_or(|room| {
                    crate::state::human_room_name(&crate::state::parent_prefix(&thing.primary_path))
                        .eq_ignore_ascii_case(room)
                })
        })
        .map(|thing| thing.primary_path.as_str())
}

fn trigger(state: &State, spec: &RoutineSpec) -> Result<Trigger, String> {
    match spec.trigger_kind {
        TriggerKind::Sunset | TriggerKind::Sunrise => {
            let event = if spec.trigger_kind == TriggerKind::Sunset {
                "sunset"
            } else {
                "sunrise"
            };
            if spec.sunset_offset_min < 0 {
                return Err(format!("Totem can't start a routine before {event} yet."));
            }
            if spec.sunset_offset_min > MAX_SUN_OFFSET_MIN {
                return Err(format!("Totem can wait up to an hour after {event}."));
            }
            let path = first_thing_emitting(state, "sun@1", None).unwrap_or(DEFAULT_SUN_PATH);
            Ok(Trigger {
                target_kind: "exact_path",
                target_value: path.to_owned(),
                schema: SUN_TRANSITION_SCHEMA.to_owned(),
                include_retained: false,
                filter: vec![json!({ "op": "field_equals", "pointer": "transition", "value": event })],
                hold: None,
                delay_ms: u64::from(spec.sunset_offset_min.unsigned_abs()) * 60_000,
            })
        }
        TriggerKind::TimeOfDay => {
            let (target_kind, target_value) = match first_thing_emitting(state, "clock.tick@1", None) {
                Some(path) => ("exact_path", path.to_owned()),
                None => ("path_glob", "/adapters/clock/**".to_owned()),
            };
            Ok(Trigger {
                target_kind,
                target_value,
                schema: "clock.tick@1".to_owned(),
                include_retained: false,
                filter: vec![json!({
                    "op": "time_of_day",
                    "hour": spec.time_hour.min(23),
                    "minute": spec.time_minute.min(59),
                    "timezone": { "kind": "local" }
                })],
                hold: None,
                delay_ms: 0,
            })
        }
        TriggerKind::Motion => {
            let path = first_thing_emitting(state, "motion@1", Some(&spec.room))
                .ok_or_else(|| no_sensor("motion sensor", &spec.room))?;
            Ok(Trigger {
                target_kind: "exact_path",
                target_value: path.to_owned(),
                schema: "motion@1".to_owned(),
                include_retained: false,
                filter: vec![json!({ "op": "field_equals", "pointer": "detected", "value": true })],
                hold: None,
                delay_ms: 0,
            })
        }
        TriggerKind::VacantFor => {
            let path = first_thing_emitting(state, "occupancy@1", Some(&spec.room))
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
            if !state.things.iter().any(|thing| thing.primary_path == subject.path) {
                return Err(format!("{} isn't on your hub any more. Choose another.", subject.label));
            }
            Ok(Trigger {
                target_kind: "exact_path",
                target_value: subject.path.clone(),
                schema: subject.change.schema().to_owned(),
                include_retained: false,
                filter: Vec::new(),
                hold: Some((subject.change.predicate(), CHANGE_HOLD_MS)),
                delay_ms: 0,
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

fn steps(state: &State, spec: &RoutineSpec) -> Result<Vec<Step>, String> {
    let actions = spec.actions();
    let mut steps = Vec::with_capacity(actions.len());
    for (index, action) in actions.iter().enumerate() {
        if action.kind == ActionKind::Wait {
            if action.wait_seconds == 0 || action.wait_seconds > MAX_WAIT_SECONDS {
                return Err(format!(
                    "Action {} waits too long. Totem can wait up to an hour at a time.",
                    index + 1
                ));
            }
            steps.push(Step::Delay(u64::from(action.wait_seconds) * 1_000));
        } else {
            steps.push(Step::Request(action_request(state, index, action)?));
        }
    }
    if !steps.iter().any(|step| matches!(step, Step::Request(_))) {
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
fn action_request(state: &State, index: usize, action: &RoutineAction) -> Result<Value, String> {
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
            resolve_action(state, action).ok_or_else(|| {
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
                .filter(|path| state.things.iter().any(|thing| thing.primary_path == *path))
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
        ActionKind::Light | ActionKind::Lock | ActionKind::Cover => {
            resolve_action(state, action).ok_or_else(missing_device)
        }
    }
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
    let condition_values: Vec<Value>;

    match (schema, &hold) {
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
                || hold.get("duration_ms").and_then(Value::as_u64) != Some(CHANGE_HOLD_MS)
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
            spec.subject = Some(TriggerSubject {
                path: target_value.to_owned(),
                label: subject_label(target_value, change),
                change,
            });
            condition_values = parts;
        }
        _ => return None,
    }

    for value in condition_values {
        spec.conditions.push(time_window(&value)?);
    }

    let mut actions: Vec<RoutineAction> = Vec::new();
    for step in &script {
        if let Some(ms) = delay_ms(step) {
            if !ms.is_multiple_of(1_000) {
                return None;
            }
            actions.push(RoutineAction::wait(u32::try_from(ms / 1_000).ok()?));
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
