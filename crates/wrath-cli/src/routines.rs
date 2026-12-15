//! `wrath routines add`, `remove`, `on` and `off`: make and change routines from a terminal.
//!
//! A sentence is read by the same reader and builder the app uses ([`wrath_routines`]), against
//! the devices and scenes the hub lists, so "At sunset, turn on the porch light" means the same
//! thing in both. [`read_sentence`] is the pure part: it says what was understood, or in one
//! sentence why the hub can't run it, and never guesses.

use std::io::{BufRead, Write};

use serde_json::{json, Value};
use wrath_routines::build::{overlay_parsed_routine, PARSED_COLOUR_SCHEMA};
use wrath_routines::format::TempUnit;
use wrath_routines::reader::{describe_condition_in, parse_in_home};
use wrath_routines::rooms::{HomeLayout, LayoutRoom};
use wrath_routines::spec::RoutineSpec;
use wrath_routines::{HomeSnapshot, ThingRecord};

use crate::cli::RoutinesCommand;
use crate::everyday::{display_name, json_out, manage, pick_named, print, Hub, ROUTINE_LIST, SCENE_LIST};
use crate::problem::Problem;

const ROUTINE_UPSERT: &str = "flow.upsert.request@1";
const ROUTINE_REMOVE: &str = "flow.remove.request@1";

/// The example every "say it another way" message gives.
const EXAMPLE: &str = "\"At sunset, turn on the porch light\"";

type Done = Result<(), Problem>;

/// A sentence the hub can run, read into a routine.
#[derive(Debug, Clone, PartialEq)]
pub struct Reading {
    /// The routine, as the app's editor would hold it.
    pub spec: RoutineSpec,
    unit: TempUnit,
    /// The name it is saved under.
    pub name: String,
    /// The routine the hub runs, with the id `draft`.
    pub wire: Value,
    /// The conditions that must hold, in words, naming devices the way the hub lists them.
    pub conditions: Vec<String>,
}

impl Reading {
    /// What starts it, in words.
    pub fn when(&self) -> String {
        self.spec.trigger_summary_in(self.unit)
    }

    /// The conditions that must hold, in words.
    pub fn only_if(&self) -> Vec<String> {
        self.conditions.clone()
    }

    /// The actions in order, in words.
    pub fn then(&self) -> Vec<String> {
        self.spec
            .actions()
            .iter()
            .map(|action| action.summary_in(self.unit))
            .collect()
    }
}

/// Reads `sentence` against the home's devices and saved scenes (`(id, name)`).
///
/// Returns the routine, or the one sentence that says why there is none: something the reader
/// could not place, a missing trigger or action, or something the hub cannot run.
pub fn read_sentence(sentence: &str, home: &HomeSnapshot, scenes: &[(String, String)], unit: TempUnit) -> Result<Reading, String> {
    let outcome = parse_in_home(sentence, &home.things, scenes, &home.layout);
    if outcome.rejected {
        return Err(outcome
            .unresolved
            .first()
            .cloned()
            .unwrap_or_else(|| format!("Say what the routine should do and when, like {EXAMPLE}.")));
    }
    let parsed = &outcome.routine;
    let understood = parsed.trigger.is_some() || !parsed.conditions.is_empty() || !parsed.actions.is_empty();
    if !understood {
        return Err(format!("Wrath couldn't turn that into a routine. Try a sentence like {EXAMPLE}."));
    }
    if let Some(question) = outcome.unresolved.first() {
        return Err(format!("{question} Say it another way and try again."));
    }
    if parsed.trigger.is_none() {
        return Err(format!("Say when the routine should run, like {EXAMPLE}."));
    }
    if parsed.actions.is_empty() {
        return Err(format!("Say what the routine should do, like {EXAMPLE}."));
    }
    let spec = overlay_parsed_routine(&RoutineSpec::default(), parsed);
    if let Some(action) = spec
        .actions()
        .iter()
        .find(|action| action.request.as_ref().is_some_and(|r| r.schema == PARSED_COLOUR_SCHEMA))
    {
        return Err(format!(
            "Setting {} to a colour is chosen in the app for now. Make this routine in the app under Routines.",
            action.target
        ));
    }
    let wire = wrath_routines::wire::compile(home, &spec, "draft", true)?;
    let name = spec.suggested_name(unit);
    // Worded with the home's names and rooms, like the actions, never from the path alone.
    let conditions = parsed
        .conditions
        .iter()
        .map(|condition| describe_condition_in(condition, &home.things, &home.layout, unit))
        .collect();
    Ok(Reading { unit, spec, name, wire, conditions })
}

/// Why a routine read from a sentence would be refused by a device every time it runs: a
/// number in the hub set outside the range it takes, or a choice set to an option it does not
/// have, as `devices` (the hub's list) says. `None` when every change fits.
pub fn out_of_reach(spec: &RoutineSpec, devices: &[wrath_protocol::Device]) -> Option<String> {
    for action in spec.actions() {
        let Some(request) = action.request.as_ref() else { continue };
        let Some(device) = action
            .target_path
            .as_deref()
            .and_then(|path| devices.iter().find(|device| device.path.as_str() == path))
        else {
            continue;
        };
        let state = &device.state;
        let payload = &request.payload;
        match request.schema.as_str() {
            "helper.number.request@1" if payload.get("action").and_then(Value::as_str) == Some("set") => {
                let (Some(value), Some(min), Some(max)) = (
                    payload.get("value").and_then(Value::as_f64),
                    state.get("min").and_then(Value::as_f64),
                    state.get("max").and_then(Value::as_f64),
                ) else {
                    continue;
                };
                if value < min || value > max {
                    return Some(format!(
                        "{} takes {} to {}, so it can't be set to {}.",
                        device.name,
                        number_words(min),
                        number_words(max),
                        number_words(value)
                    ));
                }
            }
            "helper.select.request@1" => {
                let (Some(option), Some(options)) = (
                    payload.get("option").and_then(Value::as_str),
                    state.get("options").and_then(Value::as_array),
                ) else {
                    continue;
                };
                let options: Vec<&str> = options.iter().filter_map(Value::as_str).collect();
                if !options.contains(&option) {
                    return Some(format!(
                        "{} can be set to {}, so not to {option}.",
                        device.name,
                        options_words(&options)
                    ));
                }
            }
            _ => {}
        }
    }
    None
}

/// `21` for a whole number, `21.5` otherwise.
fn number_words(value: f64) -> String {
    if value.fract() == 0.0 && value.abs() < 1e15 { format!("{}", value as i64) } else { format!("{value}") }
}

/// `home, away or night`.
fn options_words(options: &[&str]) -> String {
    match options {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} or {last}", rest.join(", ")),
    }
}

/// The id a new routine called `name` is saved under, the way the app picks one: its name as
/// words, with a number only when another routine already has that id.
pub fn new_routine_id(name: &str, taken: &[&str]) -> String {
    wrath_routines::routine_name::routine_id(name, taken)
}

/// The name a new routine called `typed` (saved under `id`) is stored under: as typed, with
/// a number when another routine already has that name, the same name typed in another
/// Unicode form or letter case included.
pub fn unique_routine_name(flows: &[Value], typed: &str, id: &str) -> String {
    let taken: Vec<String> = flows.iter().map(display_name).collect();
    let free = |name: &str| !taken.iter().any(|other| wrath_routines::same_name::same(other, name));
    let stored = wrath_routines::routine_name::stored_name(typed, id);
    if free(&stored) {
        return stored;
    }
    let base = typed.split_whitespace().collect::<Vec<_>>().join(" ");
    (2..)
        .map(|n| format!("{base} {n}"))
        .find(|name| free(name))
        .expect("some number is free")
}

/// The name a person gave with `--name`, or the problem that says why it can't be used.
pub fn chosen_name(name: &str) -> Result<String, Problem> {
    routine_name_problem(name, "--name", "Nothing was saved.")
}

/// The one rule for a routine's name, the same as a device's or a room's: one line, something
/// a person can see, at most [`MAX_ROUTINE_NAME_CHARS`] characters as a person counts them.
/// Runs of spaces are read as one. `option` and `nothing` say how to fix it and what happened.
fn routine_name_problem(name: &str, option: &str, nothing: &str) -> Result<String, Problem> {
    if name.chars().any(char::is_control) {
        return Err(Problem::usage(
            "routine_name",
            format!("Use a routine name on one line, without tabs or line breaks. {nothing}"),
        ));
    }
    let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    if name.chars().all(wrath_routines::rooms::is_invisible) {
        return Err(Problem::usage(
            "routine_name",
            format!("Give the routine a name, like {option} \"Porch light\". {nothing}"),
        ));
    }
    if wrath_routines::same_name::visible_len(&name) > MAX_ROUTINE_NAME_CHARS {
        return Err(Problem::usage(
            "name_too_long",
            format!("Use a routine name of {MAX_ROUTINE_NAME_CHARS} characters or fewer. {nothing}"),
        ));
    }
    Ok(name)
}

/// The reading as lines a person reads.
pub fn reading_lines(reading: &Reading) -> String {
    let mut lines = format!("Wrath read this as:\n  When     {}\n", reading.when());
    for condition in reading.only_if() {
        lines.push_str(&format!("  Only if  {condition}\n"));
    }
    for action in reading.then() {
        lines.push_str(&format!("  Then     {action}\n"));
    }
    lines
}

/// Runs `wrath routines add`, `remove`, `on` or `off`.
pub async fn run<R: BufRead, W: Write, E: Write>(
    hub: &Hub,
    command: &RoutinesCommand,
    input: &mut R,
    interactive: bool,
    out: &mut W,
    err: &mut E,
) -> Done {
    let payload = manage(hub, ROUTINE_LIST, json!({}), "Routines").await?;
    let flows = payload.get("flows").and_then(Value::as_array).cloned().unwrap_or_default();
    match command {
        RoutinesCommand::Add { sentence, name, yes } => {
            let asked = AddAsked { sentence: sentence.join(" "), name: name.clone(), yes: *yes };
            add(hub, &flows, &asked, input, interactive, out, err).await
        }
        RoutinesCommand::Remove { routine, yes } => {
            remove(hub, &flows, &routine.join(" "), *yes, input, interactive, out, err).await
        }
        RoutinesCommand::On { routine } => switch(hub, &flows, &routine.join(" "), true, out).await,
        RoutinesCommand::Off { routine } => switch(hub, &flows, &routine.join(" "), false, out).await,
        RoutinesCommand::Rename { routine, to } => rename(hub, &flows, &routine.join(" "), to, out).await,
        RoutinesCommand::Run { .. } | RoutinesCommand::Show { .. } => Err(Problem::failed("internal", "This command was handled earlier.")),
    }
}

async fn home(hub: &Hub) -> Result<(HomeSnapshot, Vec<(String, String)>), Problem> {
    let paths = hub.client.list_paths().await.map_err(|e| hub.problem(&e))?.paths;
    let things: Vec<ThingRecord> = paths
        .iter()
        .filter_map(|record| serde_json::to_value(record).ok())
        .filter_map(|value| serde_json::from_value(value).ok())
        .collect();
    let listed = manage(hub, SCENE_LIST, json!({}), "Scenes").await?;
    let scenes: Vec<(String, String)> = listed
        .get("scenes")
        .and_then(Value::as_array)
        .map(|all| {
            all.iter()
                .filter_map(|scene| Some((scene.get("id")?.as_str()?.to_owned(), display_name(scene))))
                .collect()
        })
        .unwrap_or_default();
    let scene_ids = scenes.iter().map(|(id, _)| id.clone()).collect();
    let devices = hub.client.list_devices().await.map_err(|e| hub.problem(&e))?.devices;
    let rooms = hub.client.list_rooms().await.map_err(|e| hub.problem(&e))?.rooms;
    let layout = layout_from_hub(&devices, &rooms);
    Ok((HomeSnapshot { things, scene_ids, layout }, scenes))
}

/// The rooms and names the hub lists, as a layout the routine reader places devices with: every
/// device in the room the hub says, and the name the hub shows when a person gave it one.
pub fn layout_from_hub(devices: &[wrath_protocol::Device], rooms: &[wrath_protocol::Room]) -> HomeLayout {
    let mut layout = HomeLayout {
        rooms: rooms
            .iter()
            .map(|room| LayoutRoom {
                id: room.id.clone(),
                name: room.name.clone(),
            })
            .collect(),
        ..HomeLayout::default()
    };
    for device in devices {
        let path = device.path.as_str().to_owned();
        match (&device.room_id, device.room_source) {
            (Some(id), _) => {
                layout.device_rooms.insert(path.clone(), Some(id.clone()));
            }
            (None, Some(wrath_protocol::RoomSource::Assigned)) => {
                layout.device_rooms.insert(path.clone(), None);
            }
            (None, _) => {}
        }
        // Any name the reader could not make up from the path itself: one the person gave the
        // device, or the one it was added with ("Guest mode", never "Guest Mode").
        if wrath_routines::rooms::is_given_name(&path, &device.name) {
            layout.device_names.insert(path, device.name.clone());
        }
    }
    layout
}

fn read_answer<R: BufRead>(input: &mut R) -> Result<bool, Problem> {
    let mut line = String::new();
    input
        .read_line(&mut line)
        .map_err(|e| Problem::failed("input_failed", format!("Couldn't read standard input: {e}.")))?;
    Ok(line.trim().eq_ignore_ascii_case("yes"))
}

/// What `wrath routines add` was asked to do.
struct AddAsked {
    sentence: String,
    name: Option<String>,
    yes: bool,
}

async fn add<R: BufRead, W: Write, E: Write>(
    hub: &Hub,
    flows: &[Value],
    asked: &AddAsked,
    input: &mut R,
    interactive: bool,
    out: &mut W,
    err: &mut E,
) -> Done {
    let chosen = asked.name.as_deref().map(chosen_name).transpose()?;
    let yes = asked.yes;
    let (home, scenes) = home(hub).await?;
    let reading = read_sentence(&asked.sentence, &home, &scenes, hub.unit)
        .map_err(|reason| Problem::usage("routine_not_understood", format!("{reason} Nothing was saved.")))?;
    // A change its device would refuse every time it runs is said now, not at the first run.
    let devices = hub.client.list_devices().await.map_err(|e| hub.problem(&e))?.devices;
    if let Some(reason) = out_of_reach(&reading.spec, &devices) {
        return Err(Problem::usage("routine_not_understood", format!("{reason} Nothing was saved.")));
    }
    let taken: Vec<&str> = flows.iter().filter_map(|f| f.get("id").and_then(Value::as_str)).collect();
    let typed = chosen.as_deref().unwrap_or(&reading.name);
    let id = new_routine_id(typed, &taken);
    // Stored as typed ("Anna's lamp"), not read back from the id ("Anna s lamp").
    let name = unique_routine_name(flows, typed, &id);
    let summary = json!({
        "routine": { "id": id, "name": name },
        "when": reading.when(),
        "only_if": reading.only_if(),
        "then": reading.then(),
    });
    if hub.json {
        if !yes {
            json_out(out, &json!({ "saved": false, "reading": summary }))?;
            return Err(not_saved());
        }
    } else {
        print(out, &reading_lines(&reading))?;
        if !yes {
            if !interactive {
                return Err(not_saved());
            }
            let _ = write!(err, "Save it as {name}? Type yes to save it: ");
            let _ = err.flush();
            if !read_answer(input)? {
                return Err(Problem::failed("cancelled", "Nothing was saved."));
            }
        }
    }
    let mut wire = reading.wire;
    wire["id"] = Value::from(id.clone());
    wire["name"] = Value::from(name.clone());
    manage(hub, ROUTINE_UPSERT, json!({ "spec": wire }), "Routines").await?;
    if hub.json {
        return json_out(out, &json!({ "ok": true, "saved": true, "reading": summary }));
    }
    let note = asked.name.as_deref().map_or("", |typed| crate::rooms::spaces_note(typed, &name));
    print(
        out,
        &format!("Saved the routine {name}.{note} It is on. See it with: wrath routines\n"),
    )
}

fn not_saved() -> Problem {
    Problem::usage(
        "confirm_routine",
        "Nothing was saved. To save this routine, run the same command with --yes.",
    )
}

#[allow(clippy::too_many_arguments)]
async fn remove<R: BufRead, W: Write, E: Write>(
    hub: &Hub,
    flows: &[Value],
    query: &str,
    yes: bool,
    input: &mut R,
    interactive: bool,
    out: &mut W,
    err: &mut E,
) -> Done {
    let chosen = pick_named(flows, query, "routine")?;
    let id = chosen.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
    let name = display_name(chosen);
    if !yes {
        if !interactive {
            return Err(Problem::usage(
                "confirm_remove",
                format!("Removing {name} deletes it for good. To remove it, run: wrath routines remove \"{name}\" --yes"),
            ));
        }
        let _ = write!(err, "Remove the routine {name}? It is deleted for good. Type yes to remove it: ");
        let _ = err.flush();
        if !read_answer(input)? {
            return Err(Problem::failed("cancelled", "Nothing was removed."));
        }
    }
    let answer = manage(hub, ROUTINE_REMOVE, json!({ "id": id }), "Routines").await?;
    // It was running (waiting between its steps): what it had not done yet will not be done.
    let cut_short = answer.get("cut_short").and_then(Value::as_bool).unwrap_or(false);
    if hub.json {
        return json_out(
            out,
            &json!({ "ok": true, "routine": { "id": id, "name": name }, "removed": true, "cut_short": cut_short }),
        );
    }
    if cut_short {
        return print(
            out,
            &format!("Removed the routine {name}. It was running, so its steps it had not done yet will not be done.\n"),
        );
    }
    print(out, &format!("Removed the routine {name}.\n"))
}

/// Longest routine name a person may give, in characters: the one limit for every name a
/// person gives (a room's, a device's, a scene's). The engine keeps longer names saved before.
const MAX_ROUTINE_NAME_CHARS: usize = wrath_routines::rooms::MAX_NAME_CHARS;

/// The new name for `wrath routines rename`, or why it can't be used: blank, too long, or one
/// another routine already has (`except_id` is the routine being renamed).
pub fn new_routine_name(flows: &[Value], to: &str, except_id: &str) -> Result<String, Problem> {
    let name = routine_name_problem(to, "--to", "Nothing was changed.")?;
    let wanted = crate::home::find::normalize(&name);
    if let Some(other) = flows.iter().find(|flow| {
        flow.get("id").and_then(Value::as_str) != Some(except_id)
            && crate::home::find::normalize(&display_name(flow)) == wanted
    }) {
        return Err(Problem::usage(
            "name_taken",
            format!(
                "There is already a routine called {}. Choose another name. Nothing was changed.",
                display_name(other)
            ),
        ));
    }
    Ok(name)
}

/// `wrath routines rename`: the same routine (same id, so the same history, settings and on or
/// off) saved again with only its name changed.
async fn rename<W: Write>(hub: &Hub, flows: &[Value], query: &str, to: &str, out: &mut W) -> Done {
    let chosen = pick_named(flows, query, "routine")?;
    let id = chosen.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
    let old = display_name(chosen);
    let new = new_routine_name(flows, to, &id)?;
    if new == old {
        if hub.json {
            return json_out(out, &json!({ "ok": true, "routine": { "id": id, "name": new, "previous_name": old } }));
        }
        return print(out, &format!("{old} is already called that.\n"));
    }
    let mut spec = chosen.clone();
    spec["name"] = Value::from(new.clone());
    manage(hub, ROUTINE_UPSERT, json!({ "spec": spec }), "Routines").await?;
    if hub.json {
        return json_out(out, &json!({ "ok": true, "routine": { "id": id, "name": new, "previous_name": old } }));
    }
    print(
        out,
        &format!("Renamed {old} to {new}. It is the same routine: what it does and its history are unchanged.\n"),
    )
}

async fn switch<W: Write>(hub: &Hub, flows: &[Value], query: &str, on: bool, out: &mut W) -> Done {
    let chosen = pick_named(flows, query, "routine")?;
    let id = chosen.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
    let name = display_name(chosen);
    let word = if on { "on" } else { "off" };
    let was_on = chosen.get("enabled").and_then(Value::as_bool).unwrap_or(true);
    if was_on != on {
        let mut spec = chosen.clone();
        spec["enabled"] = Value::Bool(on);
        manage(hub, ROUTINE_UPSERT, json!({ "spec": spec }), "Routines").await?;
    }
    if hub.json {
        return json_out(out, &json!({ "ok": true, "routine": { "id": id, "name": name }, "enabled": on }));
    }
    let line = match (was_on == on, on) {
        (true, _) => format!("{name} is already {word}.\n"),
        (false, true) => format!("Turned on {name}. It runs when its trigger happens.\n"),
        (false, false) => format!("Turned off {name}. It is kept; turn it on with: wrath routines on \"{name}\"\n"),
    };
    print(out, &line)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thing(path: &str, emitted: &[&str], accepted: &[&str]) -> ThingRecord {
        serde_json::from_value(json!({
            "thing_id": { "id": path, "generation": 1 },
            "primary_path": path,
            "schemas_emitted": emitted,
            "schemas_accepted": accepted,
        }))
        .expect("a thing")
    }

    fn home() -> HomeSnapshot {
        HomeSnapshot {
            layout: HomeLayout::default(),
            things: vec![
                thing("/astronomy/sun", &["sun@1", "sun.transition@1"], &[]),
                thing("/helpers/porch-light", &["helper.boolean@1", "switch@1"], &["helper.boolean@1", "switch@1"]),
                thing("/helpers/guest-mode", &["helper.boolean@1", "switch@1"], &["helper.boolean@1", "switch@1"]),
                thing("/home/living/lamp", &["brightness@1", "color@1"], &["brightness@1", "color@1"]),
            ],
            scene_ids: Vec::new(),
        }
    }

    #[test]
    fn a_routine_name_follows_the_one_rule_for_names() {
        let long = chosen_name(&"R".repeat(41)).unwrap_err();
        assert_eq!(long.message, "Use a routine name of 40 characters or fewer. Nothing was saved.");
        assert_eq!(chosen_name(&"R".repeat(40)).unwrap(), "R".repeat(40));
        let renamed = new_routine_name(&[], &"R".repeat(41), "flow-x").unwrap_err();
        assert!(renamed.message.starts_with("Use a routine name of 40 characters or fewer."), "{}", renamed.message);
    }

    #[test]
    fn a_sunset_sentence_becomes_a_routine_the_hub_runs() {
        let reading = read_sentence("At sunset, turn on the porch light", &home(), &[], Default::default()).expect("understood");
        assert_eq!(reading.when(), "At sunset");
        assert_eq!(reading.then().len(), 1);
        assert!(reading.then()[0].starts_with("Turn on"), "{:?}", reading.then());
        assert!(reading.then()[0].contains("Porch Light"), "{:?}", reading.then());
        assert_eq!(reading.wire["trigger_route"]["filter"]["schema"]["value"], "sun.transition@1");
        assert_eq!(reading.wire["trigger_route"]["filter"]["target"]["value"], "/astronomy/sun");
        let action = &reading.wire["emit_actions"][0];
        assert_eq!(action["target_path"], "/helpers/porch-light");
        assert_eq!(action["payload_override"], json!({ "on": true }));
        assert_eq!(reading.wire["enabled"], true);
        let lines = reading_lines(&reading);
        assert!(lines.starts_with("Wrath read this as:\n  When     At sunset\n  Then     Turn on"), "{lines}");
    }

    #[test]
    fn a_time_a_condition_and_an_action_are_read_the_way_the_app_reads_them() {
        let reading = read_sentence(
            "At 10:30 pm, turn off the porch light only if guest mode is on",
            &home(),
            &[],
            Default::default(),
        )
        .expect("understood");
        assert_eq!(reading.when(), "Every day at 10:30 PM");
        assert_eq!(reading.only_if(), ["Guest Mode is on"]);
        assert_eq!(reading.then(), ["Turn off Porch Light"]);
        assert_eq!(reading.wire["conditions"][0]["path"], "/helpers/guest-mode");
        assert_eq!(reading.wire["emit_actions"][0]["payload_override"], json!({ "on": false }));
        let lines = reading_lines(&reading);
        assert!(lines.contains("  Only if  Guest Mode is on\n"), "{lines}");
    }

    #[test]
    fn what_is_not_understood_is_said_in_one_sentence_and_never_guessed() {
        let unknown = read_sentence("At sunset, turn on the patio light", &home(), &[], Default::default()).unwrap_err();
        assert!(unknown.contains("patio light"), "{unknown}");
        assert!(unknown.ends_with("Say it another way and try again."), "{unknown}");

        let nothing = read_sentence("make it nice", &home(), &[], Default::default()).unwrap_err();
        assert!(nothing.starts_with("Wrath couldn't turn that into a routine."), "{nothing}");

        let no_trigger = read_sentence("turn on the porch light", &home(), &[], Default::default()).unwrap_err();
        assert!(no_trigger.starts_with("Say when the routine should run"), "{no_trigger}");

        let empty = read_sentence("", &home(), &[], Default::default()).unwrap_err();
        assert!(empty.ends_with('?') || empty.ends_with('.'), "{empty}");

        for reason in [unknown, nothing, no_trigger] {
            assert!(!reason.contains('\n'), "one sentence: {reason}");
        }
    }

    #[test]
    fn a_routine_the_hub_cannot_run_is_refused_with_its_reason() {
        let mut no_sun = home();
        no_sun.things.retain(|t| t.primary_path != "/home/living/lamp");
        // Motion in a room with no motion sensor: the hub could not run it.
        let reason = read_sentence("When there is motion in the kitchen, turn on the porch light", &no_sun, &[], Default::default())
            .unwrap_err();
        assert!(reason.contains("kitchen") || reason.contains("Kitchen"), "{reason}");
    }

    #[test]
    fn colours_are_left_to_the_app_for_now() {
        let reason = read_sentence("At sunset, turn the lamp blue", &home(), &[], Default::default()).unwrap_err();
        assert!(reason.contains("colour") && reason.contains("app"), "{reason}");
    }

    #[test]
    fn a_routine_from_a_sentence_is_named_from_what_it_does() {
        let reading = read_sentence(
            "At sunset, turn on the porch light only if guest mode is on",
            &home(),
            &[],
            Default::default(),
        )
        .expect("understood");
        let id = new_routine_id(&reading.name, &[]);
        assert_eq!(display_name(&json!({ "id": id })), "Porch light at sunset");
    }

    #[test]
    fn new_routines_take_a_number_only_when_the_name_is_taken_like_the_app() {
        assert_eq!(new_routine_id("Porch light at sunset", &[]), "flow-porch-light-at-sunset");
        assert_eq!(
            new_routine_id("Porch light at sunset", &["flow-porch-light-at-sunset"]),
            "flow-porch-light-at-sunset-2"
        );
        assert_eq!(display_name(&json!({ "id": "flow-porch-light-at-sunset-2" })), "Porch light at sunset 2");
        assert_eq!(new_routine_id("!!!", &[]), "flow-routine");
        // The same name typed in another Unicode form or case is numbered like an exact one.
        let flows = vec![json!({ "id": "flow-caf", "name": "Caf\u{e9}" })];
        assert_eq!(unique_routine_name(&flows, "Cafe\u{301}", "flow-cafe"), "Cafe\u{301} 2");
        assert_eq!(unique_routine_name(&flows, "CAF\u{c9}", "flow-caf-2"), "CAF\u{c9} 2");
        assert_eq!(unique_routine_name(&flows, "Cafe", "flow-cafe"), "Cafe");
    }

    #[test]
    fn a_name_given_with_name_is_used_and_an_empty_one_is_refused() {
        let name = chosen_name("  Evening   porch ").expect("a name");
        assert_eq!(name, "Evening porch");
        assert_eq!(display_name(&json!({ "id": new_routine_id(&name, &[]) })), "Evening porch");
        assert!(chosen_name("   ").is_err());
        // Any name a device or a room may have, a routine may have too: one rule everywhere.
        assert_eq!(chosen_name("!!").expect("punctuation"), "!!");
        let fire = "\u{1f525}".repeat(40);
        assert_eq!(chosen_name(&fire).expect("forty emoji"), fire);
        assert_eq!(chosen_name("\u{5ba2}\u{5385}").expect("no Latin letters"), "\u{5ba2}\u{5385}");
        for typed in ["Tab\there", "Line\nBreak"] {
            let refused = chosen_name(typed).expect_err("one line");
            assert!(refused.message.contains("without tabs or line breaks"), "{}", refused.message);
        }
        assert!(chosen_name(&"a".repeat(MAX_ROUTINE_NAME_CHARS + 1)).is_err());
    }

    #[test]
    fn renaming_a_device_or_room_keeps_the_routine_its_name_and_its_device() {
        let sentence = "At sunset, turn on the porch light";
        let before = read_sentence(sentence, &home(), &[], Default::default()).expect("understood");
        let id = new_routine_id(&before.name, &[]);
        let mut renamed = home();
        renamed.layout.rooms.push(LayoutRoom { id: "porch".to_owned(), name: "Porch".to_owned() });
        renamed.layout.device_rooms.insert("/helpers/porch-light".to_owned(), Some("porch".to_owned()));
        renamed.layout.device_names.insert("/helpers/porch-light".to_owned(), "Lantern".to_owned());
        // The saved routine still compiles against the renamed home and still acts on the same
        // device; its name is the one it was saved with.
        let wire = wrath_routines::wire::compile(&renamed, &before.spec, &id, true).expect("still runs");
        assert_eq!(wire["emit_actions"][0]["target_path"], "/helpers/porch-light");
        assert_eq!(display_name(&json!({ "id": id })), "Porch light at sunset");
    }

    #[test]
    fn the_reader_places_devices_where_the_hub_lists_them() {
        let device = |path: &str, name: &str, own: &str, room: Option<(&str, &str)>, source: Option<&str>| {
            serde_json::from_value::<wrath_protocol::Device>(json!({
                "id": "0190a5c4-7d1e-7b3a-9f00-2c5e8d1a4b6f", "path": path, "name": name,
                "own_name": own, "room": room.map(|r| r.1), "room_id": room.map(|r| r.0),
                "room_source": source, "integration": "helpers", "kind": "switch",
                "available": true, "summary": "Off", "state": {}, "capabilities": []
            }))
            .expect("a device")
        };
        let devices = vec![
            device("/helpers/guest-mode", "Visitors", "Guest Mode", Some(("office", "Study")), Some("assigned")),
            device("/helpers/porch-light", "Porch Light", "Porch Light", None, Some("assigned")),
            device("/home/living/lamp", "Lamp", "Lamp", Some(("living", "Living")), Some("suggested")),
        ];
        let rooms: Vec<wrath_protocol::Room> = serde_json::from_value(json!([
            {"id": "office", "name": "Study", "device_count": 1},
            {"id": "living", "name": "Living", "device_count": 1}
        ]))
        .unwrap();
        let mut home = home();
        home.layout = layout_from_hub(&devices, &rooms);
        let reading = read_sentence("At 7 pm, turn off study visitors", &home, &[], Default::default()).expect("a routine");
        assert_eq!(reading.then(), ["Turn off Study Visitors"]);
        assert_eq!(home.layout.device_rooms.get("/helpers/porch-light"), Some(&None));
        assert!(!home.layout.device_names.contains_key("/home/living/lamp"));
    }

    #[test]
    fn a_name_the_person_typed_when_adding_a_device_is_read_back_exactly() {
        let device = |path: &str, name: &str| {
            serde_json::from_value::<wrath_protocol::Device>(json!({
                "id": "0190a5c4-7d1e-7b3a-9f00-2c5e8d1a4b6f", "path": path, "name": name,
                "own_name": name, "room": null, "room_id": null, "room_source": null,
                "integration": "helpers", "kind": "switch", "available": true,
                "summary": "Off", "state": {}, "capabilities": []
            }))
            .expect("a device")
        };
        // The hub lists the switch by the name it was added with, not one made from its path.
        let devices = vec![device("/helpers/guest-mode", "Guest mode"), device("/helpers/porch-light", "Porch Light")];
        let mut home = home();
        home.layout = layout_from_hub(&devices, &[]);
        let reading = read_sentence(
            "At 10:30 pm, turn off the porch light only if guest mode is on",
            &home,
            &[],
            Default::default(),
        )
        .expect("understood");
        assert_eq!(reading.only_if(), ["Guest mode is on"]);
        // A name the hub made up from the path needs no carrying.
        assert!(!home.layout.device_names.contains_key("/helpers/porch-light"));
    }
    #[test]
    fn a_number_or_choice_the_device_would_refuse_every_time_is_said_before_saving() {
        let things = vec![
            thing("/astronomy/sun", &["sun@1", "sun.transition@1"], &[]),
            thing("/helpers/volume", &["helper.number@1"], &["helper.number.request@1"]),
            thing("/helpers/house-mode", &["helper.select@1"], &["helper.select.request@1"]),
        ];
        let home = HomeSnapshot { layout: HomeLayout::default(), things, scene_ids: Vec::new() };
        let device = |path: &str, name: &str, state: Value| -> wrath_protocol::Device {
            serde_json::from_value(json!({
                "id": "01a248e3-74cc-77d5-bad8-972ebbcdd382", "path": path, "name": name, "own_name": name,
                "room": null, "integration": "helpers", "kind": "other", "available": true, "summary": "",
                "state": state, "capabilities": []
            }))
            .expect("a device")
        };
        let devices = vec![
            device("/helpers/volume", "Volume", json!({ "min": 0.0, "max": 100.0, "step": 1.0, "value": 42.0 })),
            device("/helpers/house-mode", "House mode", json!({ "option": "home", "options": ["home", "away", "night"] })),
        ];
        let reach = |sentence: &str| out_of_reach(&read_sentence(sentence, &home, &[], Default::default()).expect(sentence).spec, &devices);
        assert_eq!(reach("At 7am, set Volume to 30"), None);
        assert_eq!(reach("At 7am, set Volume to 150").as_deref(), Some("Volume takes 0 to 100, so it can't be set to 150."));
        assert_eq!(reach("At 7am, set House mode to away"), None);
        assert_eq!(
            reach("At 7am, set House mode to holiday").as_deref(),
            Some("House mode can be set to home, away or night, so not to holiday.")
        );
    }
}
