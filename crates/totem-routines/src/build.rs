//! Turns what the sentence reader understood into a routine, and each action into the request
//! the hub sends.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::Home;
use crate::names::{human_room_name, human_thing_name, normalize_brightness_unit, parent_prefix, str_field, thing_label_for_path};
use crate::spec::{
    ActionKind, DEFAULT_REQUEST_DEADLINE_MS, MAX_ROUTINE_ACTIONS, MAX_ROUTINE_CONDITIONS, RoutineAction,
    RoutineCondition, RoutineSpec, TriggerKind,
};
use crate::thing::ThingRecord;

/// Placeholder schema for a colour the sentence reader named, before the home says how that
/// device takes a colour.
pub const PARSED_COLOUR_SCHEMA: &str = "parsed.colour";

/// Overlays a parsed routine onto the current draft.
///
/// A parsed trigger replaces the draft's trigger; parsed conditions are added to whatever the
/// draft already requires; a parsed action cascade replaces the draft's cascade outright,
/// because that is the thing the sentence actually asked for.
pub fn overlay_parsed_routine(
    draft: &RoutineSpec,
    parsed: &crate::reader::ParsedRoutine,
) -> RoutineSpec {
    let mut next = draft.clone();

    match &parsed.trigger {
        Some(crate::reader::ParsedTrigger::Sunset { offset_min }) => {
            next.trigger_kind = TriggerKind::Sunset;
            next.sunset_offset_min = (*offset_min).clamp(
                crate::model::MIN_SUN_OFFSET_MIN,
                crate::model::MAX_SUN_OFFSET_MIN,
            );
        }
        Some(crate::reader::ParsedTrigger::Sunrise { offset_min }) => {
            next.trigger_kind = TriggerKind::Sunrise;
            next.sunset_offset_min = (*offset_min).clamp(
                crate::model::MIN_SUN_OFFSET_MIN,
                crate::model::MAX_SUN_OFFSET_MIN,
            );
        }
        Some(crate::reader::ParsedTrigger::TimeOfDay { hour, minute }) => {
            next.trigger_kind = TriggerKind::TimeOfDay;
            next.time_hour = (*hour).min(23);
            next.time_minute = (*minute).min(59);
        }
        Some(crate::reader::ParsedTrigger::Motion { room }) => {
            next.trigger_kind = TriggerKind::Motion;
            next.room = room.clone();
        }
        Some(crate::reader::ParsedTrigger::VacantFor { room, minutes }) => {
            next.trigger_kind = TriggerKind::VacantFor;
            next.room = room.clone();
            next.vacant_minutes = (*minutes).clamp(1, 120);
        }
        Some(crate::reader::ParsedTrigger::DeviceChange { target, label, change }) => {
            next.trigger_kind = TriggerKind::Device;
            next.subject = Some(crate::model::TriggerSubject {
                path: target.clone(),
                label: label.clone(),
                change: *change,
            });
        }
        None => {}
    }
    if let Some(days) = parsed.days {
        next.days = days;
    }

    for condition in &parsed.conditions {
        let mapped = match condition {
            crate::reader::ParsedCondition::TimeWindow {
                from_hour,
                from_minute,
                to_hour,
                to_minute,
            } => RoutineCondition::TimeWindow {
                from_hour: *from_hour,
                from_minute: *from_minute,
                to_hour: *to_hour,
                to_minute: *to_minute,
            },
            crate::reader::ParsedCondition::AfterSunset => RoutineCondition::AfterSunset,
            crate::reader::ParsedCondition::Daytime => RoutineCondition::Daytime,
            crate::reader::ParsedCondition::DeviceState {
                target,
                schema,
                field,
                value,
            } => RoutineCondition::DeviceState {
                target: target.clone(),
                schema: schema.clone(),
                field: field.clone(),
                value: value.clone(),
            },
        };
        if next.conditions.len() < MAX_ROUTINE_CONDITIONS
            && !next.conditions.iter().any(|existing| existing.key() == mapped.key())
        {
            next.conditions.push(mapped);
        }
    }

    if !parsed.actions.is_empty() {
        next.set_actions(
            parsed
                .actions
                .iter()
                .take(MAX_ROUTINE_ACTIONS)
                .map(routine_action_from_parsed)
                .collect(),
        );
    }

    next
}

/// Projects one parsed action onto an editable [`RoutineAction`].
pub fn routine_action_from_parsed(action: &crate::reader::ParsedAction) -> RoutineAction {
    use crate::reader::ParsedVerb;

    let target = action.target_label.trim().to_owned();
    let target_path = action.target_path.clone();
    match action.verb {
        ParsedVerb::TurnOn => RoutineAction {
            kind: ActionKind::Light,
            target,
            target_path: target_path.clone(),
            turn_on: true,
            brightness_pct: 100,
            notify_message: String::new(),
            request: None,
            wait_seconds: 0,
        },
        ParsedVerb::TurnOff => RoutineAction {
            kind: ActionKind::Light,
            target,
            target_path: target_path.clone(),
            turn_on: false,
            brightness_pct: 100,
            notify_message: String::new(),
            request: None,
            wait_seconds: 0,
        },
        ParsedVerb::SetLevel => RoutineAction {
            kind: ActionKind::Light,
            target,
            target_path: target_path.clone(),
            turn_on: true,
            brightness_pct: action.level_pct.unwrap_or(100).clamp(1, 100),
            notify_message: String::new(),
            request: None,
            wait_seconds: 0,
        },
        ParsedVerb::Lock => RoutineAction {
            kind: ActionKind::Lock,
            target,
            target_path: target_path.clone(),
            turn_on: true,
            brightness_pct: 100,
            notify_message: String::new(),
            request: None,
            wait_seconds: 0,
        },
        ParsedVerb::Unlock => RoutineAction {
            kind: ActionKind::Lock,
            target,
            target_path: target_path.clone(),
            turn_on: false,
            brightness_pct: 100,
            notify_message: String::new(),
            request: None,
            wait_seconds: 0,
        },
        ParsedVerb::Open => RoutineAction {
            kind: ActionKind::Cover,
            target,
            target_path: target_path.clone(),
            turn_on: true,
            brightness_pct: 100,
            notify_message: String::new(),
            request: None,
            wait_seconds: 0,
        },
        ParsedVerb::Close => RoutineAction {
            kind: ActionKind::Cover,
            target,
            target_path: target_path.clone(),
            turn_on: false,
            brightness_pct: 100,
            notify_message: String::new(),
            request: None,
            wait_seconds: 0,
        },
        ParsedVerb::Scene => RoutineAction::scene(target_path.unwrap_or_default(), target),
        ParsedVerb::Wait => RoutineAction::wait(action.wait_seconds.unwrap_or(0)),
        ParsedVerb::Request => RoutineAction::device_request(
            target,
            target_path.unwrap_or_default(),
            action.request.clone().unwrap_or_else(|| crate::model::ActionRequest {
                schema: String::new(),
                payload: Value::Null,
            }),
        ),
        // The device's exact colour request is filled in from the home by
        // [`resolve_parsed_colours`]; until then it is a placeholder that can't be saved.
        ParsedVerb::Colour => RoutineAction::device_request(
            target,
            target_path.unwrap_or_default(),
            crate::model::ActionRequest {
                schema: PARSED_COLOUR_SCHEMA.to_owned(),
                payload: json!({ "colour": action.colour.clone().unwrap_or_default() }),
            },
        ),
        ParsedVerb::Notify => RoutineAction {
            kind: ActionKind::Notify,
            target: if target.is_empty() {
                "Household".to_owned()
            } else {
                target
            },
            target_path,
            turn_on: true,
            brightness_pct: 100,
            notify_message: action.message.clone().unwrap_or_default(),
            request: None,
            wait_seconds: 0,
        },
    }
}

/// Projects one `emit_actions` entry onto an editable action, or `None` when it cannot be.
pub fn routine_action_from_emit(action: &Value) -> Option<RoutineAction> {
    let schema = str_field(action, "schema")?;
    let target = str_field(action, "target_path").unwrap_or_default();
    let label = if target.trim().is_empty() {
        String::new()
    } else {
        thing_label_for_path(target)
    };
    // An `emit_fact` is not an editable request: re-emitting it as one would change what the
    // routine does, so it is preserved verbatim instead.
    if str_field(action, "kind") != Some("emit_request") {
        return None;
    }
    let target_path = (!target.trim().is_empty()).then(|| target.to_owned());
    let payload = action.get("payload_override");
    let field = |key: &str| payload.and_then(|p| p.get(key));

    let built = match schema {
        "switch@1" | "outlet@1" | "fan@1" => RoutineAction {
            kind: ActionKind::Light,
            target: label,
            target_path: target_path.clone(),
            turn_on: field("on").and_then(Value::as_bool).unwrap_or(true),
            brightness_pct: 100,
            notify_message: String::new(),
            request: None,
            wait_seconds: 0,
        },
        "brightness@1" => {
            let level = field("level").and_then(Value::as_f64).unwrap_or(1.0);
            RoutineAction {
                kind: ActionKind::Light,
                target: label,
                target_path: target_path.clone(),
                turn_on: level > 0.0,
                brightness_pct: ((normalize_brightness_unit(level) * 100.0).round() as u16)
                    .clamp(1, 100) as u8,
                notify_message: String::new(),
                request: None,
                wait_seconds: 0,
            }
        }
        "lock@1" => RoutineAction {
            kind: ActionKind::Lock,
            target: label,
            target_path: target_path.clone(),
            turn_on: field("locked").and_then(Value::as_bool).unwrap_or(true),
            brightness_pct: 100,
            notify_message: String::new(),
            request: None,
            wait_seconds: 0,
        },
        "cover@1" | "blind@1" => RoutineAction {
            kind: ActionKind::Cover,
            target: label,
            target_path: target_path.clone(),
            turn_on: field("position").and_then(Value::as_f64).unwrap_or(0.0) >= 0.5,
            brightness_pct: 100,
            notify_message: String::new(),
            request: None,
            wait_seconds: 0,
        },
        "notify.send.request@1" => RoutineAction {
            kind: ActionKind::Notify,
            target: if label.is_empty() {
                "Household".to_owned()
            } else {
                label
            },
            target_path: target_path.clone(),
            turn_on: true,
            brightness_pct: 100,
            notify_message: field("body")
                .or_else(|| field("message"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            request: None,
            wait_seconds: 0,
        },
        _ => return None,
    };
    Some(built)
}

/// Resolves the builder's action to one live Thing and its request schema + payload.
pub fn resolve_action(home: &dyn Home, action: &RoutineAction) -> Option<Value> {
    // An authoritative path wins over the label, so two adapters that share a room and device
    // name can never be confused for one another.
    let bound = action.target_path.as_deref().and_then(|path| {
        home
            .things()
            .iter()
            .find(|thing| thing.primary_path == path)
    });
    let (path, schema, payload) = match action.kind {
        ActionKind::Light => {
            let thing = bound
                .or_else(|| find_target_thing(home, &action.target, compilable_schemas(action.kind)))?;
            let accepts_brightness = thing.schemas_accepted.iter().any(|s| s == "brightness@1");
            // An outlet or fan takes the same `{ on }` payload as a switch, under its own schema.
            let on_schema = ["switch@1", "outlet@1", "fan@1"]
                .into_iter()
                .find(|schema| thing.schemas_accepted.iter().any(|s| s == schema));
            let path = thing.primary_path.clone();
            if action.turn_on {
                if accepts_brightness {
                    let level = f64::from(action.brightness_pct.min(100)) / 100.0;
                    (path, "brightness@1", json!({ "level": level }))
                } else {
                    (path, on_schema?, json!({ "on": true }))
                }
            } else if let Some(schema) = on_schema {
                (path, schema, json!({ "on": false }))
            } else if accepts_brightness {
                (path, "brightness@1", json!({ "level": 0.0 }))
            } else {
                return None;
            }
        }
        ActionKind::Lock => {
            let thing = bound
                .or_else(|| find_target_thing(home, &action.target, compilable_schemas(action.kind)))?;
            (
                thing.primary_path.clone(),
                "lock@1",
                json!({ "locked": action.turn_on }),
            )
        }
        ActionKind::Cover => {
            let thing = bound
                .or_else(|| find_target_thing(home, &action.target, compilable_schemas(action.kind)))?;
            let position = if action.turn_on { 1.0 } else { 0.0 };
            let schema = if thing.schemas_accepted.iter().any(|s| s == "blind@1") {
                "blind@1"
            } else {
                "cover@1"
            };
            (thing.primary_path.clone(), schema, json!({ "position": position }))
        }
        ActionKind::Device => {
            let thing = bound?;
            let request = action.request.as_ref()?;
            return Some(json!({
                "kind": "emit_request",
                "target_path": thing.primary_path,
                "schema": request.schema,
                "deadline_ms": DEFAULT_REQUEST_DEADLINE_MS,
                "payload_override": request.payload
            }));
        }
        ActionKind::Wait | ActionKind::Scene => return None,
        ActionKind::Notify => {
            let thing = home.things().iter().find(|t| {
                t.schemas_accepted
                    .iter()
                    .any(|s| s == "notify.send.request@1")
            })?;
            (
                thing.primary_path.clone(),
                "notify.send.request@1",
                // `notify.send.request@1` requires a non-empty `body` field.
                json!({ "body": action.notify_message }),
            )
        }
    };

    Some(json!({
        "kind": "emit_request",
        "target_path": path,
        "schema": schema,
        "deadline_ms": DEFAULT_REQUEST_DEADLINE_MS,
        "payload_override": payload
    }))
}

/// The accepted schemas a routine action of `kind` can actually be compiled against.
///
/// Offering and compiling share this one table, so a target that appears in the picker can
/// always be saved — an outlet-only or fan-only Thing is no longer offered and then silently
/// degraded to "local only".
pub fn compilable_schemas(kind: ActionKind) -> &'static [&'static str] {
    match kind {
        ActionKind::Light => &["brightness@1", "switch@1", "outlet@1", "fan@1"],
        ActionKind::Lock => &["lock@1"],
        ActionKind::Cover => &["cover@1", "blind@1"],
        ActionKind::Notify => &["notify.send.request@1"],
        // A device request names its own schema; a wait or a scene sends nothing itself.
        ActionKind::Device | ActionKind::Wait | ActionKind::Scene => &[],
    }
}

/// Finds the live Thing an action or condition refers to.
pub fn find_target_thing<'a>(
    home: &'a dyn Home,
    target: &str,
    accepted: &[&str],
) -> Option<&'a ThingRecord> {
    let wanted = target.trim();
    if wanted.is_empty() {
        return None;
    }
    let room_names = home.room_names();
    home.things().iter().find(|thing| {
        thing
            .schemas_accepted
            .iter()
            .any(|schema| accepted.contains(&schema.as_str()))
            && (thing_label_in_with_room_names(thing, home.layout(), &room_names)
                .eq_ignore_ascii_case(wanted)
                || crate::same_name::same(
                    &thing_label_in_with_room_names(thing, home.layout(), &room_names),
                    wanted,
                )
                || crate::rooms::name_of(thing, home.layout()).eq_ignore_ascii_case(wanted)
                || crate::same_name::same(&crate::rooms::name_of(thing, home.layout()), wanted)
                || thing_label(thing).eq_ignore_ascii_case(wanted)
                || human_thing_name(&thing.primary_path).eq_ignore_ascii_case(wanted)
                || thing.primary_path.eq_ignore_ascii_case(wanted))
    })
}

/// `"{Room} {Name}"` label used by the routine builder's target lists.
pub fn thing_label(thing: &ThingRecord) -> String {
    format!(
        "{} {}",
        human_room_name(&parent_prefix(&thing.primary_path)),
        human_thing_name(&thing.primary_path)
    )
}

/// `"{Room} {Name}"` with the room and name every other place shows ([`crate::rooms`]), or the
/// name alone for a device in no room.
pub fn thing_label_in(thing: &ThingRecord, layout: &crate::rooms::HomeLayout) -> String {
    let room_names = crate::rooms::suggested_room_path(
        crate::rooms::integration_of(thing.owner.as_deref()),
        &thing.primary_path,
    )
    .and_then(|room_path| {
        layout
            .device_names
            .get(&room_path)
            .and_then(|raw| crate::rooms::check_name(raw).ok())
            .map(|name| (room_path, name))
    })
    .into_iter()
    .collect();
    thing_label_in_with_room_names(thing, layout, &room_names)
}

/// Like [`thing_label_in`], preferring explicit room display names (such as retained `name@1`
/// facts on room group Things) over ASCII-slug reconstruction.
pub fn thing_label_in_with_room_names(
    thing: &ThingRecord,
    layout: &crate::rooms::HomeLayout,
    room_names: &BTreeMap<String, String>,
) -> String {
    let name = crate::rooms::name_of(thing, layout);
    match crate::rooms::room_of_with_names(thing, layout, room_names) {
        Some(room) => crate::rooms::room_and_name(&room, &name),
        None => name,
    }
}

