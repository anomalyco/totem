//! What a routine is called: the short name a person would give it, from what it does
//! ("Porch light at sunset"), the same in the app and the `wrath` command.
//!
//! The hub stores a routine's name as it was typed ([`stored_name`]) beside its id
//! (`flow-porch-light-at-sunset`). A routine saved before names were stored has only the id,
//! and its name is read back from it with [`name_from_id`]. A routine is
//! named once, when it is made: its actions follow device paths, so renaming a device or a room
//! later changes what the routine's sentence says but never its name or what it does.

use crate::format::TempUnit;
use crate::model::DeviceChange;
use crate::spec::{ActionKind, RoutineAction, RoutineSpec, TriggerKind};

/// Every routine id starts with this.
pub const ROUTINE_ID_PREFIX: &str = "flow-";

/// Names longer than this drop what starts the routine and keep what it does.
const MAX_NAME_CHARS: usize = 40;

/// The longest slug an id carries.
const MAX_SLUG_CHARS: usize = 48;

/// Words kept in capitals when a name is read back from an id.
const CAPITAL_WORDS: [&str; 6] = ["am", "pm", "tv", "ac", "led", "usb"];

/// The name a person would give `spec`, from what it does and what starts it:
/// `Porch light at sunset`, `Porch light off at 10:30 PM`, `Lock front door when everyone has
/// left`, `Notify when kitchen sensor detects a leak`.
///
/// It is in sentence case and short; when what starts it does not fit, the name says only what
/// it does.
pub fn routine_name(spec: &RoutineSpec, unit: TempUnit) -> String {
    let what = what_it_does(spec, unit);
    let when = when_it_runs(spec, &what);
    let full = match (what.is_empty(), when.is_empty()) {
        (false, false) => format!("{what} {when}"),
        (false, true) => what.clone(),
        (true, false) => format!("Routine {when}"),
        (true, true) => "Routine".to_owned(),
    };
    let chosen = if full.chars().count() <= MAX_NAME_CHARS || what.is_empty() {
        full
    } else {
        what
    };
    let cut = cut_at_word(&chosen, MAX_NAME_CHARS);
    // A name the person gave a device is kept as they wrote it ("Bed and Breakfast at
    // sunset"); only names made up from a device's path are put in sentence case.
    if names_a_given_name(spec, &cut) { cut } else { sentence_case(&cut) }
}

/// Whether `name` names a device of `spec` by a name a person gave it, not one read from its
/// path.
fn names_a_given_name(spec: &RoutineSpec, name: &str) -> bool {
    let given = |label: &str, path: &str| {
        let label = label.trim();
        !label.is_empty()
            && name.contains(label)
            && label != crate::names::human_thing_name(path)
            && label != crate::names::thing_label_for_path(path)
    };
    let action = spec
        .actions()
        .into_iter()
        .find(|a| a.kind != ActionKind::Wait)
        .is_some_and(|a| a.target_path.as_deref().is_some_and(|path| given(&a.target, path)));
    let subject = spec.subject.as_ref().is_some_and(|s| given(&s.label, &s.path));
    action || subject
}

/// The id a new routine called `name` is saved under: `flow-<name as words>`, with `-2`, `-3`
/// and so on only when a routine in `taken` already has that id.
pub fn routine_id(name: &str, taken: &[&str]) -> String {
    let mut slug = slugify(name);
    if slug.is_empty() {
        slug.push_str("routine");
    }
    // A slug that ends in `-1` keeps that number when read back (see `name_from_id`).
    if slug == "1" || slug.ends_with("-1") {
        slug.push_str("-1");
    }
    let bare = format!("{ROUTINE_ID_PREFIX}{slug}");
    if !taken.contains(&bare.as_str()) {
        return bare;
    }
    (2u32..)
        .map(|n| format!("{bare}-{n}"))
        .find(|id| !taken.contains(&id.as_str()))
        .expect("some number is free")
}

/// The name a routine is stored under: `name` as the person typed it ("Anna's lamp", capitals
/// kept), with the number [`routine_id`] gave `id` when another routine already had that name.
pub fn stored_name(name: &str, id: &str) -> String {
    let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    let bare = routine_id(&name, &[]);
    match id.strip_prefix(&bare).and_then(|rest| rest.strip_prefix('-')) {
        Some(n) if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) => format!("{name} {n}"),
        _ => name,
    }
}

/// The name a routine's id carries, in sentence case: `flow-porch-light-at-10-30-pm` reads
/// `Porch light at 10:30 PM`. Ids made before names were read this way ended in `-1`; that
/// number is dropped.
pub fn name_from_id(id: &str) -> String {
    let trimmed = id.trim();
    let body = ["flow-", "flow_", "routine-", "routine_"]
        .iter()
        .find_map(|prefix| trimmed.strip_prefix(prefix))
        .unwrap_or(trimmed);
    let mut words: Vec<String> = body
        .split(['-', '_', '.', ' '])
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    if words.len() > 1 && words.last().is_some_and(|last| last == "1") {
        words.pop();
    }
    let words = join_times(words);
    if words.is_empty() {
        return "Routine".to_owned();
    }
    let mut out = Vec::with_capacity(words.len());
    for (index, word) in words.iter().enumerate() {
        if CAPITAL_WORDS.contains(&word.as_str()) {
            out.push(word.to_ascii_uppercase());
        } else if index == 0 {
            out.push(capitalise(word));
        } else {
            out.push(word.clone());
        }
    }
    out.join(" ")
}

/// Joins `10 30 pm` into `10:30 pm`, the way [`routine_name`] writes a time.
fn join_times(words: Vec<String>) -> Vec<String> {
    let is_hour = |w: &str| w.parse::<u8>().is_ok_and(|h| (1..=12).contains(&h));
    let is_minute = |w: &str| w.len() == 2 && w.parse::<u8>().is_ok_and(|m| m < 60);
    let is_half = |w: &str| w == "am" || w == "pm";
    let mut out = Vec::with_capacity(words.len());
    let mut index = 0;
    while index < words.len() {
        let word = &words[index];
        if is_hour(word)
            && words.get(index + 1).is_some_and(|w| is_minute(w))
            && words.get(index + 2).is_some_and(|w| is_half(w))
        {
            out.push(format!("{word}:{}", words[index + 1]));
            index += 2;
            continue;
        }
        out.push(word.clone());
        index += 1;
    }
    out
}

/// What the routine does, from its first action that is not a wait.
fn what_it_does(spec: &RoutineSpec, unit: TempUnit) -> String {
    let actions = spec.actions();
    let Some(action) = actions.iter().find(|a| a.kind != ActionKind::Wait) else {
        return String::new();
    };
    action_words(action, unit)
}

fn action_words(action: &RoutineAction, unit: TempUnit) -> String {
    let target = action.target.trim();
    match action.kind {
        ActionKind::Light if target.is_empty() => "Lights".to_owned(),
        ActionKind::Light if action.turn_on => target.to_owned(),
        ActionKind::Light => format!("{target} off"),
        ActionKind::Lock | ActionKind::Cover if target.is_empty() => String::new(),
        ActionKind::Lock | ActionKind::Cover | ActionKind::Device => {
            // The summary is the verb and the device (`Lock Front Door`, `Start Robot Vacuum`).
            match (&action.request, action.kind) {
                (None, ActionKind::Device) => target.to_owned(),
                _ => action.summary_in(unit),
            }
        }
        ActionKind::Scene => target.to_owned(),
        ActionKind::Notify => "Notify".to_owned(),
        ActionKind::Wait => String::new(),
    }
}

/// What starts the routine, as the end of a name: `at sunset`, `at 7 AM`, `when front door
/// opens`. Never a temperature or an offset: an id cannot carry `°` or keep a minus sign.
fn when_it_runs(spec: &RoutineSpec, what: &str) -> String {
    match spec.trigger_kind {
        TriggerKind::Sunset | TriggerKind::Sunrise => {
            let event = if spec.trigger_kind == TriggerKind::Sunset {
                "sunset"
            } else {
                "sunrise"
            };
            match spec.sunset_offset_min {
                0 => format!("at {event}"),
                n if n < 0 => format!("before {event}"),
                _ => format!("after {event}"),
            }
        }
        TriggerKind::TimeOfDay => format!("at {}", short_time(spec.time_hour, spec.time_minute)),
        TriggerKind::Device | TriggerKind::Presence => match &spec.subject {
            Some(subject) => {
                let device = subject.label.trim();
                match subject.change {
                    DeviceChange::Motion => format!("on motion at {device}"),
                    DeviceChange::TempAbove(_) => format!("when {device} gets warm"),
                    DeviceChange::TempBelow(_) => format!("when {device} gets cold"),
                    change => format!("when {}", change.sentence(device, TempUnit::default())),
                }
            }
            None => String::new(),
        },
        TriggerKind::Motion => {
            let room = spec.room.trim();
            if room.is_empty() || what.to_lowercase().contains(&room.to_lowercase()) {
                "on motion".to_owned()
            } else {
                format!("on motion in {room}")
            }
        }
        TriggerKind::VacantFor if spec.room.trim().is_empty() => String::new(),
        TriggerKind::VacantFor => format!("when {} is empty", spec.room.trim()),
    }
}

/// `7 AM`, `10:30 PM`.
fn short_time(hour: u8, minute: u8) -> String {
    let half = if hour < 12 { "AM" } else { "PM" };
    let h12 = match hour % 12 {
        0 => 12,
        n => n,
    };
    if minute == 0 {
        format!("{h12} {half}")
    } else {
        format!("{h12}:{minute:02} {half}")
    }
}

/// The first word capitalised; every later word in lower case unless it is written another way
/// on purpose (`TV`, `PM`, `iPhone`).
fn sentence_case(text: &str) -> String {
    text.split(' ')
        .filter(|word| !word.is_empty())
        .enumerate()
        .map(|(index, word)| {
            if index == 0 {
                capitalise(word)
            } else if is_title_word(word) {
                word.to_lowercase()
            } else {
                word.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// `Porch`: a capital and then only small letters, a word written that way because it was in a
/// title.
fn is_title_word(word: &str) -> bool {
    let mut chars = word.chars();
    chars.next().is_some_and(char::is_uppercase)
        && word.chars().count() > 1
        && chars.all(|c| !c.is_uppercase())
}

fn capitalise(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// `text` cut to at most `max` characters, at the end of a word.
fn cut_at_word(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out = String::new();
    for word in text.split(' ') {
        let next = if out.is_empty() {
            word.chars().count()
        } else {
            out.chars().count() + 1 + word.chars().count()
        };
        if next > max {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    if out.is_empty() {
        text.chars().take(max).collect()
    } else {
        out
    }
}

/// Lower-case words joined by dashes, cut at a word to at most [`MAX_SLUG_CHARS`].
fn slugify(name: &str) -> String {
    let mut slug = String::new();
    for word in name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
    {
        let extra = if slug.is_empty() {
            word.len()
        } else {
            word.len() + 1
        };
        if slug.len() + extra > MAX_SLUG_CHARS {
            if slug.is_empty() {
                slug.push_str(&word[..MAX_SLUG_CHARS].to_ascii_lowercase());
            }
            break;
        }
        if !slug.is_empty() {
            slug.push('-');
        }
        slug.push_str(&word.to_ascii_lowercase());
    }
    slug
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ActionRequest, TriggerSubject};
    use serde_json::json;

    fn light(trigger: TriggerKind, target: &str, on: bool) -> RoutineSpec {
        RoutineSpec {
            trigger_kind: trigger,
            action_kind: ActionKind::Light,
            target: target.to_owned(),
            target_path: Some(format!("/helpers/{}", slugify(target))),
            turn_on: on,
            brightness_pct: 100,
            ..RoutineSpec::default()
        }
    }

    /// Saving the name and reading it back from the id gives the same words.
    fn saved(spec: &RoutineSpec) -> String {
        name_from_id(&routine_id(&routine_name(spec, Default::default()), &[]))
    }

    #[test]
    fn a_routine_is_named_from_what_it_does_and_when() {
        let sunset = light(TriggerKind::Sunset, "Porch Light", true);
        assert_eq!(routine_name(&sunset, Default::default()), "Porch light at sunset");
        assert_eq!(saved(&sunset), "Porch light at sunset");

        let mut late = light(TriggerKind::TimeOfDay, "Den Lamp", false);
        late.time_hour = 22;
        late.time_minute = 30;
        assert_eq!(routine_name(&late, Default::default()), "Den lamp off at 10:30 PM");
        assert_eq!(saved(&late), "Den lamp off at 10:30 PM");

        let mut morning = light(TriggerKind::TimeOfDay, "Kitchen", true);
        morning.time_hour = 7;
        morning.time_minute = 0;
        assert_eq!(saved(&morning), "Kitchen at 7 AM");

        let mut leaving = RoutineSpec {
            trigger_kind: TriggerKind::Presence,
            action_kind: ActionKind::Lock,
            target: "Front Door".to_owned(),
            turn_on: true,
            ..RoutineSpec::default()
        };
        leaving.subject = Some(TriggerSubject {
            path: "/presence/everyone".to_owned(),
            label: "Everyone".to_owned(),
            change: DeviceChange::EveryoneAway,
        });
        assert_eq!(
            routine_name(&leaving, Default::default()),
            "Lock front door when everyone has left"
        );

        let mut hot = RoutineSpec {
            trigger_kind: TriggerKind::Device,
            action_kind: ActionKind::Notify,
            ..RoutineSpec::default()
        };
        hot.subject = Some(TriggerSubject {
            path: "/home/hall/thermo".to_owned(),
            label: "Hall Thermo".to_owned(),
            change: DeviceChange::TempAbove(28),
        });
        assert_eq!(saved(&hot), "Notify when hall thermo gets warm");

        let vacuum = RoutineSpec {
            trigger_kind: TriggerKind::Sunrise,
            action_kind: ActionKind::Device,
            target: "Robot Vacuum".to_owned(),
            request: Some(ActionRequest {
                schema: "vacuum@1".to_owned(),
                payload: json!({ "action": "start" }),
            }),
            ..RoutineSpec::default()
        };
        assert_eq!(routine_name(&vacuum, Default::default()), "Start robot vacuum at sunrise");

        let tv = light(TriggerKind::Sunset, "Living TV", true);
        assert_eq!(routine_name(&tv, Default::default()), "Living TV at sunset");
        assert_eq!(saved(&tv), "Living TV at sunset");
    }

    #[test]
    fn a_name_the_person_gave_a_device_is_kept_as_written() {
        let mut spec = light(TriggerKind::Sunset, "Bed and Breakfast", true);
        spec.target_path = Some("/helpers/s1".to_owned());
        assert_eq!(routine_name(&spec, Default::default()), "Bed and Breakfast at sunset");
        spec.target = "iPhone Dock".to_owned();
        assert_eq!(routine_name(&spec, Default::default()), "iPhone Dock at sunset");
        spec.target = "Caf\u{e9}".to_owned();
        assert_eq!(routine_name(&spec, Default::default()), "Caf\u{e9} at sunset");
    }

    #[test]
    fn a_long_name_keeps_what_the_routine_does() {
        let mut spec = light(TriggerKind::Device, "Upstairs Landing Ceiling Light", true);
        spec.subject = Some(TriggerSubject {
            path: "/home/hall/door".to_owned(),
            label: "Back Garden Gate Contact Sensor".to_owned(),
            change: DeviceChange::Opens,
        });
        let name = routine_name(&spec, Default::default());
        assert_eq!(name, "Upstairs landing ceiling light");
        assert!(name.chars().count() <= MAX_NAME_CHARS);
        assert!(
            routine_id(&"word ".repeat(40), &[]).len() <= ROUTINE_ID_PREFIX.len() + MAX_SLUG_CHARS
        );
    }

    #[test]
    fn a_number_is_added_only_for_a_real_clash() {
        assert_eq!(
            routine_id("Porch light at sunset", &[]),
            "flow-porch-light-at-sunset"
        );
        assert_eq!(
            routine_id("Porch light at sunset", &["flow-porch-light-at-sunset"]),
            "flow-porch-light-at-sunset-2"
        );
        assert_eq!(
            routine_id(
                "Porch light at sunset",
                &["flow-porch-light-at-sunset", "flow-porch-light-at-sunset-2"]
            ),
            "flow-porch-light-at-sunset-3"
        );
        assert_eq!(
            name_from_id("flow-porch-light-at-sunset-2"),
            "Porch light at sunset 2"
        );
        assert_eq!(routine_id("!!!", &[]), "flow-routine");
        // A name that ends in 1 keeps it.
        assert_eq!(name_from_id(&routine_id("Floor 1", &[])), "Floor 1");
    }

    #[test]
    fn older_ids_read_as_names_without_their_number() {
        assert_eq!(
            name_from_id("flow-helpers-porch-light-at-sunset-1"),
            "Helpers porch light at sunset"
        );
        assert_eq!(name_from_id("flow-garage-motion"), "Garage motion");
        assert_eq!(name_from_id("flow_night_mode"), "Night mode");
        assert_eq!(name_from_id("flow-"), "Routine");
    }

    #[test]
    fn a_name_the_person_typed_is_kept_in_their_words() {
        assert_eq!(
            name_from_id(&routine_id("Evening porch", &[])),
            "Evening porch"
        );
    }
}
