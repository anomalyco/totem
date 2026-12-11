//! Deterministic, local natural-language parser for household routines.
//!
//! [`parse`] reads one plain-English sentence plus the real discovered [`ThingRecord`]s and
//! returns a structured candidate routine together with a clause-by-clause description of how
//! every phrase was understood.
//!
//! The parser is pure and total: no network, no clock, no randomness, no panics, and no mutation
//! of its inputs. It never guesses silently — any phrase it cannot resolve against the real
//! things becomes a question in [`ParseOutcome::unresolved`] and never reaches the routine.
//!
//! Vocabulary is deliberately small and schema-driven: what a verb is allowed to do is decided by
//! the schemas a Thing accepts, never by a hardcoded device taxonomy. Targets are resolved only
//! against eligible household things, so nothing is ever invented.
//!
//! Two behaviours are worth calling out because they are deliberate:
//!
//! * A routine has at most one trigger. A second trigger phrase is reported as a question rather
//!   than silently dropped or silently kept.
//! * A clause with no verb of its own inherits the previous action's verb (so
//!   `"lock Front Lock and Main Door"` produces two lock actions). The inherited verb is still
//!   checked against the target's accepted schemas, so an incompatible inheritance becomes a
//!   question.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

use crate::thing::ThingRecord;
use crate::names::{format_time_12h, human_room_name, human_thing_name, is_home_thing};
use crate::rooms::{self, HomeLayout};

/// Longest sentence accepted, in characters. Longer input is rejected, never truncated silently.
pub const MAX_SENTENCE_CHARS: usize = 280;

/// Longest single clause/phrase recorded in `unresolved`, in characters.
pub const MAX_PHRASE_CHARS: usize = 96;

/// Hard cap on actions produced from one sentence.
pub const MAX_PARSED_ACTIONS: usize = 8;

/// Hard cap on conditions produced from one sentence.
pub const MAX_PARSED_CONDITIONS: usize = 4;

/// What starts a routine (exactly one per routine; a `FlowSpec` has one trigger route).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedTrigger {
    /// Sun goes below the horizon, optionally offset in minutes (negative = before).
    Sunset {
        /// Minutes after sunset (`0..=MAX_SUN_OFFSET_MIN`).
        offset_min: i16,
    },
    /// Sun comes above the horizon, optionally some minutes later.
    Sunrise {
        /// Minutes after sunrise (`0..=MAX_SUN_OFFSET_MIN`).
        offset_min: i16,
    },
    /// A daily wall-clock instant in 24-hour time.
    TimeOfDay {
        /// Hour in 24-hour time (`0..=23`).
        hour: u8,
        /// Minute (`0..=59`).
        minute: u8,
    },
    /// Motion is detected in a named room.
    Motion {
        /// Human room name derived from the real things.
        room: String,
    },
    /// A named room has been vacant for `minutes`.
    VacantFor {
        /// Human room name derived from the real things.
        room: String,
        /// Minutes of vacancy before the routine runs.
        minutes: u16,
    },
    /// A device changes: it turns on or off, opens or closes, locks or unlocks.
    DeviceChange {
        /// `primary_path` of the device.
        target: String,
        /// The device as the hub lists it.
        label: String,
        /// What it does.
        change: crate::model::DeviceChange,
    },
}

/// One combinable `ONLY IF` condition.
///
/// `DeviceState` maps a plain-English state onto one schema field: `on`, `locked` and `open`
/// carry a boolean, while `level` carries `{"op": "gt"|"lt", "threshold": N}` where `N` is a
/// percentage, so `"above 50%"` and `"below 20%"` stay distinguishable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedCondition {
    /// Local wall-clock window, `from` inclusive to `to` exclusive; `to` may wrap past midnight.
    TimeWindow {
        /// Window start hour in 24-hour time.
        from_hour: u8,
        /// Window start minute.
        from_minute: u8,
        /// Window end hour in 24-hour time.
        to_hour: u8,
        /// Window end minute.
        to_minute: u8,
    },
    /// Sun is below the horizon.
    AfterSunset,
    /// Sun is above the horizon.
    Daytime,
    /// Another Thing is in a known state.
    DeviceState {
        /// `primary_path` of the resolved Thing.
        target: String,
        /// Schema the state is read from.
        schema: String,
        /// Field inside that schema (`on`, `locked`, `open` or `level`).
        field: String,
        /// Expected value: a boolean, or `{"op", "threshold"}` for a level comparison.
        value: Value,
    },
}

/// Verb for one `THEN` action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedVerb {
    /// Switch a thing on.
    TurnOn,
    /// Switch a thing off.
    TurnOff,
    /// Set a brightness percentage.
    SetLevel,
    /// Lock a lock.
    Lock,
    /// Unlock a lock.
    Unlock,
    /// Open a cover.
    Open,
    /// Close a cover.
    Close,
    /// Send a notification.
    Notify,
    /// Set a saved scene (`target_path` is the scene's id).
    Scene,
    /// Set a light to a named colour or white (`colour`).
    Colour,
    /// Wait before the next action (`wait_seconds`).
    Wait,
    /// Send a device an exact request (`request`): set a number or a choice, count a counter
    /// up, start a timer.
    Request,
}

/// One `THEN` action in the cascade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAction {
    /// Verb to perform.
    pub verb: ParsedVerb,
    /// Resolved Thing path when the phrase matched exactly one real Thing; `None` otherwise.
    pub target_path: Option<String>,
    /// Human label for the preview, e.g. `"Living Ceiling"`. Empty only for `Notify` with no
    /// target.
    pub target_label: String,
    /// `Some(1..=100)` for `SetLevel`; `None` otherwise.
    pub level_pct: Option<u8>,
    /// Notification body for `Notify`; `None` otherwise.
    pub message: Option<String>,
    /// The named colour or white for `Colour` (`blue`, `warm white`); `None` otherwise.
    pub colour: Option<String>,
    /// How long `Wait` waits, in seconds; `None` otherwise.
    pub wait_seconds: Option<u32>,
    /// The exact request for `Request`; `None` otherwise.
    pub request: Option<crate::model::ActionRequest>,
}

/// Which clause a description line belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClauseKind {
    /// The trigger clause.
    When,
    /// One `ONLY IF` condition.
    OnlyIf,
    /// One `THEN` action.
    Then,
}

/// One human-readable clause line for the proposal preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedClause {
    /// Which part of the routine this line describes.
    pub kind: ClauseKind,
    /// Plain-English clause, e.g. `"Motion is detected in Living Room"`.
    pub label: String,
    /// Honest resolution note, e.g. `"matched 1 of 1 dimmable things"`, or `None`.
    pub detail: Option<String>,
}

/// Structured candidate routine produced from a sentence.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedRoutine {
    /// The single trigger, when the sentence gave one.
    pub trigger: Option<ParsedTrigger>,
    /// Combinable conditions in source order.
    pub conditions: Vec<ParsedCondition>,
    /// Actions in source order.
    pub actions: Vec<ParsedAction>,
    /// Suggested routine name, or `None` when the sentence gives no usable name.
    pub name_hint: Option<String>,
    /// Days of the week a time or sun trigger runs on (Monday is bit 0), when the sentence
    /// named some.
    pub days: Option<u8>,
}

/// Complete, transparent result of parsing one sentence.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParseOutcome {
    /// The candidate routine; never contains anything the parser could not resolve.
    pub routine: ParsedRoutine,
    /// Clause lines in reading order: WHEN, then each ONLY IF, then each THEN.
    pub clauses: Vec<ParsedClause>,
    /// Phrases the parser could not resolve, phrased as questions. Never guessed.
    pub unresolved: Vec<String>,
    /// The same questions as [`Self::unresolved`], in order, with the answers a person can tap.
    pub questions: Vec<ParsedQuestion>,
    /// `true` when the input was rejected outright (empty or over `MAX_SENTENCE_CHARS`).
    pub rejected: bool,
}

/// Longest wait after sunrise or sunset the hub can run, in minutes.
pub const MAX_SUN_OFFSET_MIN: i16 = 60;
/// Longest start before sunrise or sunset the hub can run, in minutes.
pub const MAX_SUN_BEFORE_MIN: i16 = 120;

/// One open question with the answers that settle it.
///
/// A choice is a clause the parser could have produced if the sentence had been clearer. Every
/// question can also be answered by leaving the unclear phrase out; that answer is not listed
/// here because it changes nothing in the candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedQuestion {
    pub text: String,
    pub choices: Vec<ParsedChoice>,
}

/// One tappable answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedChoice {
    pub label: String,
    pub fix: ParsedFix,
}

/// What an answer adds to the candidate routine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedFix {
    /// Use this trigger.
    Trigger(ParsedTrigger),
    /// Add this condition.
    Condition(ParsedCondition),
    /// Add this action.
    Action(ParsedAction),
}

impl ParsedChoice {
    fn trigger(label: impl Into<String>, trigger: ParsedTrigger) -> Self {
        Self {
            label: label.into(),
            fix: ParsedFix::Trigger(trigger),
        }
    }

    fn action(label: impl Into<String>, action: ParsedAction) -> Self {
        Self {
            label: label.into(),
            fix: ParsedFix::Action(action),
        }
    }
}

/// Parses `sentence` against the real discovered `things`.
///
/// Deterministic and total: never panics, never mutates its inputs, and always returns a
/// `ParseOutcome`. `unresolved` is the only place ambiguity is allowed to go.
///
/// A sentence with no trigger phrase produces `trigger: None` and no question about it; the
/// caller decides whether a trigger-less routine is acceptable.
pub fn parse(sentence: &str, things: &[ThingRecord]) -> ParseOutcome {
    parse_with_scenes(sentence, things, &[])
}

/// [`parse`], also knowing the saved scenes as `(id, name)`, so "activate movie night" sets
/// that scene.
pub fn parse_with_scenes(
    sentence: &str,
    things: &[ThingRecord],
    scenes: &[(String, String)],
) -> ParseOutcome {
    parse_in_home(sentence, things, scenes, &HomeLayout::EMPTY)
}

/// [`parse_with_scenes`] in a home whose person set `layout`: devices are in the rooms and have
/// the names [`crate::rooms`] gives them, so "motion in the study" finds the sensor the person
/// moved there and "turn on visitors" the switch they renamed.
pub fn parse_in_home(
    sentence: &str,
    things: &[ThingRecord],
    scenes: &[(String, String)],
    layout: &HomeLayout,
) -> ParseOutcome {
    let room_names = rooms::extract_room_names_from_layout(things, layout);
    parse_in_home_with_room_names(sentence, things, scenes, layout, &room_names)
}

/// Like [`parse_in_home`], preferring explicit room display names (such as retained `name@1`
/// facts on room group Things) over ASCII-slug reconstruction.
pub fn parse_in_home_with_room_names(
    sentence: &str,
    things: &[ThingRecord],
    scenes: &[(String, String)],
    layout: &HomeLayout,
    room_names: &BTreeMap<String, String>,
) -> ParseOutcome {
    let count = sentence.chars().count();
    if count > MAX_SENTENCE_CHARS {
        let text = clip(
            &format!(
                "That sentence is {count} characters long. Keep it under {MAX_SENTENCE_CHARS} characters."
            ),
            MAX_PHRASE_CHARS,
        );
        return ParseOutcome {
            routine: ParsedRoutine::default(),
            clauses: Vec::new(),
            unresolved: vec![text.clone()],
            questions: vec![ParsedQuestion {
                text,
                choices: Vec::new(),
            }],
            rejected: true,
        };
    }

    // One Unicode form, so a name typed with an accent after its letter is the same name.
    let raw: Vec<char> = normalize_meridiem(&normalize_quotes(&sentence.nfc().collect::<Vec<char>>()));
    let cleaned = clean_chars(&raw);
    if cleaned.is_empty() {
        let text = "What should this routine do, and when should it run?".to_owned();
        return ParseOutcome {
            routine: ParsedRoutine::default(),
            clauses: Vec::new(),
            unresolved: vec![text.clone()],
            questions: vec![ParsedQuestion {
                text,
                choices: Vec::new(),
            }],
            rejected: true,
        };
    }

    let index = Index::build(things, layout, room_names);
    let known = known_names(&index, scenes);
    let spans = name_spans(&cleaned, &known);
    // A name the home has wins over the words the sentence is read with: every way of reading
    // the names found in it as names (or as words) is read, most names first, and the first
    // reading that leaves no question wins. When every reading leaves one, the one that leaves
    // the fewest does, reading as few names as it can.
    let mut best: Option<(usize, usize, ParseOutcome)> = None;
    for marks in name_readings(&spans) {
        let named = marks.iter().filter(|m| **m).count();
        let outcome = read_once(&cleaned, &spans, &marks, &known, things, scenes, layout, room_names, &index);
        let asked = outcome.unresolved.len();
        if asked == 0 {
            return outcome;
        }
        if best.as_ref().is_none_or(|(best_asked, best_named, _)| (asked, named) < (*best_asked, *best_named)) {
            best = Some((asked, named, outcome));
        }
    }
    best.map(|(_, _, outcome)| outcome).unwrap_or_default()
}

/// One reading of `cleaned`, with the name `spans` whose `marks` are set read as names.
#[allow(clippy::too_many_arguments)]
fn read_once(
    cleaned: &[char],
    spans: &[NameSpan],
    marks: &[bool],
    known: &[KnownName],
    things: &[ThingRecord],
    scenes: &[(String, String)],
    layout: &HomeLayout,
    room_names: &BTreeMap<String, String>,
    index: &Index,
) -> ParseOutcome {
    let (mut cleaned, names) = mark_names(cleaned, spans, marks, known);
    let days = extract_days(&mut cleaned);
    let cleaned = clean_chars(&cleaned);
    let lex = Lex::with_names(cleaned, names);
    let cleaned_text: String = lex.raw(0, lex.chars.len());
    let mut parser = Parser {
        lex: &lex,
        index,
        things,
        layout,
        room_names,
        trigger: None,
        trigger_detail: None,
        conditions: Vec::new(),
        cond_details: Vec::new(),
        actions: Vec::new(),
        act_details: Vec::new(),
        questions: Vec::new(),
        choices: Vec::new(),
        last_verb: None,
        scenes,
        neg_used: Vec::new(),
        unless: false,
        state_as_trigger: false,
    };

    for clause in build_clauses(&lex) {
        parser.process(&clause);
    }
    if days.is_some()
        && matches!(
            parser.trigger,
            Some(
                ParsedTrigger::Motion { .. }
                    | ParsedTrigger::VacantFor { .. }
                    | ParsedTrigger::DeviceChange { .. }
            )
        )
    {
        parser.ask(
            "Days of the week only go with a time, sunrise or sunset, so I left them out.".to_owned(),
        );
    }
    // A `not` (or `unless`, `don't`) the reading did not take into account would be read as
    // its opposite: refuse the sentence and say where.
    let clauses_built = build_clauses(&lex);
    if let Some(gi) = (0..lex.toks.len())
        .find(|gi| parser.is_negation(*gi) && !parser.neg_used.contains(gi))
    {
        let word = lex.toks[gi].raw.clone();
        let part = clauses_built
            .iter()
            .find(|clause| clause.toks.contains(&gi) || clause.marker_toks.contains(&gi))
            .map(|clause| {
                let mut all: Vec<usize> = clause.marker_toks.iter().chain(&clause.toks).copied().collect();
                all.sort_unstable();
                let first = all.first().copied().unwrap_or(gi);
                let last = all.last().copied().unwrap_or(gi);
                lex.raw(lex.tok_start(first), lex.tok_end(last))
            })
            .unwrap_or_else(|| word.clone());
        parser.questions.insert(
            0,
            format!(
                "I can't use \"{word}\" in \"{}\" yet. Say what should happen instead.",
                clip(&part, 48)
            ),
        );
        parser.choices.insert(0, Vec::new());
    }
    let days = days.filter(|_| {
        !matches!(
            parser.trigger,
            Some(
                ParsedTrigger::Motion { .. }
                    | ParsedTrigger::VacantFor { .. }
                    | ParsedTrigger::DeviceChange { .. }
            )
        )
    });

    let routine = ParsedRoutine {
        trigger: parser.trigger.clone(),
        conditions: parser.conditions.clone(),
        actions: parser.actions.clone(),
        name_hint: parser.name_hint(&cleaned_text),
        days,
    };
    let clauses = parser.clauses();
    let questions = parser
        .questions
        .iter()
        .cloned()
        .zip(parser.choices.iter().cloned())
        .map(|(text, choices)| ParsedQuestion { text, choices })
        .collect();
    let unresolved = parser.questions;

    ParseOutcome {
        routine,
        clauses,
        unresolved,
        questions,
        rejected: false,
    }
}

/// Plain-English label for one trigger, matching the wording `parse` emits.
pub fn describe_trigger(trigger: &ParsedTrigger) -> String {
    match trigger {
        ParsedTrigger::Sunset { offset_min } | ParsedTrigger::Sunrise { offset_min } => {
            let event = if matches!(trigger, ParsedTrigger::Sunset { .. }) {
                "sunset"
            } else {
                "sunrise"
            };
            let minutes = i32::from(*offset_min).abs();
            if minutes == 0 {
                format!("At {event}")
            } else if *offset_min > 0 {
                format!("{minutes} {} after {event}", plural_minutes(minutes))
            } else {
                format!("{minutes} {} before {event}", plural_minutes(minutes))
            }
        }
        ParsedTrigger::TimeOfDay { hour, minute } => {
            format!("Every day at {}", format_time_12h(*hour, *minute))
        }
        ParsedTrigger::Motion { room } => {
            format!("Motion is detected in {}", room_display(room))
        }
        ParsedTrigger::VacantFor { room, minutes } => {
            let count = i32::from(*minutes);
            format!("{room} is vacant for {count} {}", plural_minutes(count))
        }
        ParsedTrigger::DeviceChange { label, change, .. } => {
            change.sentence(label, crate::format::TempUnit::Celsius)
        }
    }
}

/// Plain-English label for one condition, matching the wording `parse` emits.
pub fn describe_condition(condition: &ParsedCondition, things: &[ThingRecord]) -> String {
    describe_condition_in(condition, things, &HomeLayout::EMPTY)
}

/// [`describe_condition`] in a home whose person set `layout`.
pub fn describe_condition_in(
    condition: &ParsedCondition,
    things: &[ThingRecord],
    layout: &HomeLayout,
) -> String {
    let room_names = rooms::extract_room_names_from_layout(things, layout);
    describe_condition_in_with_room_names(condition, things, layout, &room_names)
}

/// Like [`describe_condition_in`], preferring explicit room display names over ASCII-slug
/// reconstruction.
pub fn describe_condition_in_with_room_names(
    condition: &ParsedCondition,
    things: &[ThingRecord],
    layout: &HomeLayout,
    room_names: &BTreeMap<String, String>,
) -> String {
    match condition {
        ParsedCondition::TimeWindow {
            from_hour,
            from_minute,
            to_hour,
            to_minute,
        } => format!(
            "The time is between {} and {}",
            format_time_12h(*from_hour, *from_minute),
            format_time_12h(*to_hour, *to_minute)
        ),
        ParsedCondition::AfterSunset => "It's dark".to_owned(),
        ParsedCondition::Daytime => "It's daytime".to_owned(),
        ParsedCondition::DeviceState {
            field,
            value,
            ..
        } if field == "occupied" => {
            if value == &json!(true) {
                "Someone is home".to_owned()
            } else {
                "Nobody is home".to_owned()
            }
        }
        ParsedCondition::DeviceState {
            target,
            field,
            value,
            ..
        } => {
            let label = label_for_path(target, things, layout, room_names);
            format!("{label} is {}", describe_state(field, value))
        }
    }
}

/// Plain-English label for one action, matching the wording `parse` emits.
pub fn describe_action(action: &ParsedAction) -> String {
    match action.verb {
        ParsedVerb::TurnOn => format!("Turn on {}", action.target_label),
        ParsedVerb::TurnOff => format!("Turn off {}", action.target_label),
        ParsedVerb::SetLevel => match action.level_pct {
            Some(pct) => format!("Set {} to {pct}%", action.target_label),
            None => format!("Set {}", action.target_label),
        },
        ParsedVerb::Lock => format!("Lock {}", action.target_label),
        ParsedVerb::Unlock => format!("Unlock {}", action.target_label),
        ParsedVerb::Open => format!("Open {}", action.target_label),
        ParsedVerb::Close => format!("Close {}", action.target_label),
        ParsedVerb::Scene => format!("Set the scene {}", action.target_label),
        ParsedVerb::Colour => format!(
            "Set {} to {}",
            action.target_label,
            action.colour.as_deref().unwrap_or("a colour")
        ),
        ParsedVerb::Wait => format!(
            "Wait {}",
            crate::model::wait_label(action.wait_seconds.unwrap_or(0))
        ),
        ParsedVerb::Request => match &action.request {
            Some(request) => crate::model::request_summary(
                &action.target_label,
                request,
                crate::format::TempUnit::Celsius,
            ),
            None => format!("Change {}", action.target_label),
        },
        ParsedVerb::Notify => {
            if action.target_label.is_empty() {
                return "Send a notification".to_owned();
            }
            match action.message.as_deref() {
                Some(body) if !body.is_empty() => format!("Notify \"{body}\""),
                _ => "Send a notification".to_owned(),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Vocabulary tables
// ---------------------------------------------------------------------------

/// Path namespaces that never hold household things. Checked against the first and second path
/// segments so `/home/energy/grid-power` and `/energy/grid-power` are both rejected.
const NOISE_NAMESPACES: &[&str] = &[
    "adapters",
    "adapter",
    "system",
    "clock",
    "principals",
    "net",
    "vault",
    "recorder",
    "flow",
    "flows",
    "internal",
    "diagnostics",
    "astronomy",
    "energy",
    "weather",
    "unassigned",
    "hassio",
    "backup",
    "update",
    "updates",
    "tts",
    "automation",
    "automations",
];

/// Schemas that make a thing switchable on and off.
const ON_OFF_SCHEMAS: &[&str] = &[
    "switch@1",
    "switch.request@1",
    "brightness@1",
    "brightness.request@1",
    "outlet@1",
    "outlet.request@1",
    "fan@1",
    "fan.request@1",
];

/// Schemas that make a thing dimmable.
const LEVEL_SCHEMAS: &[&str] = &["brightness@1", "brightness.request@1"];

/// Schemas that make a thing lockable.
const LOCK_SCHEMAS: &[&str] = &["lock@1", "lock.request@1"];

/// Schemas that make a thing openable.
const COVER_SCHEMAS: &[&str] = &["cover@1", "cover.request@1", "blind@1", "blind.request@1"];

/// Schema a thing must accept before it can send a notification.
const NOTIFY_SCHEMA: &str = "notify.send.request@1";

/// Leading words that never help identify a thing.
const DETERMINERS: &[&str] = &[
    "the", "my", "our", "a", "an", "all", "every", "any", "some", "its", "this", "that", "those",
    "these",
];

/// Trailing words that never help identify a thing.
const TRAILERS: &[&str] = &["please", "too", "now", "then", "as", "well"];

/// Words allowed to surround a thing name inside a longer phrase.
const REVERSE_FILLER: &[&str] = &[
    "the", "my", "our", "a", "an", "all", "every", "some", "its", "this", "that", "light",
    "lights", "lamp", "lamps", "lighting", "fixture", "fixtures", "device", "sensor", "unit", "in",
    "of",
];

/// Words that end a room or target phrase.
const STOP_WORDS: &[&str] = &[
    "and", "then", "but", "also", "if", "when", "whenever", "only", "at", "to", "for", "is", "are",
    "was", "turn", "switch", "set", "dim", "lock", "unlock", "open", "close", "notify", "send",
    "tell", "please", "as", "soon", "provided", "that", "while", "during", "between", "from",
    "until", "on", "off",
];

/// Words stripped from the front of an action chunk.
const LEAD_FILLERS: &[&str] = &[
    "please", "also", "and", "then", "but", "just", "now", "if", "when",
];

/// Words stripped from the end of an action chunk.
const TRAIL_FILLERS: &[&str] = &["please", "too", "now", "as", "well", "then"];

/// Words stripped from the front of a condition phrase.
const CONDITION_FILLERS: &[&str] = &[
    "only", "if", "when", "but", "and", "also", "please", "provided", "that", "then", "it's", "it",
    "is", "are", "the", "a", "an", "my", "our", "time",
];

/// Clause-leading conjunctions recognised inside a clause.
const CONJUNCTIONS: &[&[&str]] = &[
    &["if", "and", "only", "if"],
    &["but", "only", "if"],
    &["and", "only", "if"],
    &["only", "if"],
    &["only", "when"],
    &["only", "during"],
    &["only", "between"],
    &["only", "while"],
    &["only", "from"],
    &["as", "soon", "as"],
    &["whenever"],
    &["provided", "that"],
    &["when"],
    &["if"],
];

/// Clause-splitting markers, longest first so `only if` wins over `if`.
const MARKERS: &[(&[&str], Marker)] = &[
    (&["if", "and", "only", "if"], Marker::OnlyIf),
    (&["but", "only", "if"], Marker::OnlyIf),
    (&["and", "only", "if"], Marker::OnlyIf),
    (&["only", "if"], Marker::OnlyIf),
    (&["only", "when"], Marker::OnlyIf),
    (&["only", "during"], Marker::OnlyIf),
    (&["only", "between"], Marker::OnlyIf),
    (&["only", "while"], Marker::OnlyIf),
    (&["only", "from"], Marker::OnlyIf),
    (&["unless"], Marker::Unless),
    (&["and", "then"], Marker::Then),
    (&["then"], Marker::Then),
    (&["as", "soon", "as"], Marker::Soft),
    (&["whenever"], Marker::Soft),
    (&["provided", "that"], Marker::Soft),
    (&["when"], Marker::Soft),
    (&["if"], Marker::Soft),
];

/// Notification phrasings, longest first.
const NOTIFY_PREFIXES: &[&[&str]] = &[
    &["notify", "me", "that"],
    &["notify", "that"],
    &["notify", "me"],
    &["notify"],
    &["send", "me", "a", "notification", "that"],
    &["send", "me", "a", "notification"],
    &["send", "a", "notification", "that"],
    &["send", "a", "notification"],
    &["send", "me", "a", "message", "that"],
    &["send", "me", "a", "message"],
    &["send", "a", "message", "that"],
    &["send", "a", "message"],
    &["send", "me", "an", "alert"],
    &["send", "an", "alert"],
    &["send", "a", "note"],
    &["send", "notification"],
    &["send", "message"],
    &["tell", "me", "that"],
    &["tell", "me"],
];

/// Action verb prefixes, longest first.
const VERB_PREFIXES: &[(&[&str], ParsedVerb)] = &[
    (&["turn", "on"], ParsedVerb::TurnOn),
    (&["switch", "on"], ParsedVerb::TurnOn),
    (&["turn", "off"], ParsedVerb::TurnOff),
    (&["switch", "off"], ParsedVerb::TurnOff),
    (&["set"], ParsedVerb::SetLevel),
    (&["dim"], ParsedVerb::SetLevel),
    (&["lock"], ParsedVerb::Lock),
    (&["unlock"], ParsedVerb::Unlock),
    (&["open"], ParsedVerb::Open),
    (&["close"], ParsedVerb::Close),
];

/// Time phrases that name a part of the day instead of an instant.
const VAGUE_TIMES: &[&[&str]] = &[
    &["at", "night"],
    &["at", "dawn"],
    &["at", "dusk"],
    &["at", "midday"],
    &["in", "the", "morning"],
    &["in", "the", "evening"],
    &["in", "the", "afternoon"],
];

/// Target phrases that name no device at all; they get a clearer question than "no match".
const VAGUE_TARGETS: &[&str] = &[
    "up",
    "everything",
    "it",
    "them",
    "that",
    "this",
    "things",
    "stuff",
    "everywhere",
    "house",
    "home",
    "room",
    "rooms",
];

/// Separator words between the two ends of a time window.
const WINDOW_SEPARATORS: &[&str] = &["and", "to", "until", "till", "til", "through"];

/// Two-word schedule prefixes absorbed into a time trigger (`every day at 7pm`).
const SCHEDULE_PAIRS: &[&[&str]] = &[
    &["every", "day"],
    &["each", "day"],
    &["every", "night"],
    &["each", "night"],
    &["every", "evening"],
    &["each", "evening"],
    &["every", "morning"],
    &["each", "morning"],
];

// ---------------------------------------------------------------------------
// Small text helpers
// ---------------------------------------------------------------------------

fn is_namespace_noise(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let mut segments = lower.split('/').filter(|s| !s.is_empty());
    let first = segments.next().unwrap_or("");
    let second = segments.next().unwrap_or("");
    NOISE_NAMESPACES.iter().any(|n| *n == first || *n == second)
}

fn is_noise_room(room: &str) -> bool {
    let lower = room.to_lowercase();
    NOISE_NAMESPACES.iter().any(|n| *n == lower) || lower == "external"
}

/// Lower-cases `s` and turns every non-alphanumeric character into a single space.
fn norm(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut space = true;
    for c in s.nfc() {
        if !(c.is_alphanumeric() || c == '\'' || (is_combining_mark(c) && !space)) {
            if !space {
                out.push(' ');
                space = true;
            }
            continue;
        }
        for lower in c.to_lowercase() {
            out.push(lower);
        }
        space = false;
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

fn strip_leading(s: &str, words: &[&str]) -> String {
    let mut parts: Vec<&str> = s.split(' ').filter(|p| !p.is_empty()).collect();
    while let Some(first) = parts.first().copied() {
        if words.contains(&first) {
            parts.remove(0);
        } else {
            break;
        }
    }
    parts.join(" ")
}

fn strip_trailing(s: &str, words: &[&str]) -> String {
    let mut parts: Vec<&str> = s.split(' ').filter(|p| !p.is_empty()).collect();
    while let Some(last) = parts.last().copied() {
        if words.contains(&last) {
            parts.pop();
        } else {
            break;
        }
    }
    parts.join(" ")
}

/// Normalised form used for matching a phrase against labels, names and paths.
fn clean_phrase(s: &str) -> String {
    let n = norm(s);
    let n = strip_leading(&n, DETERMINERS);
    strip_trailing(&n, TRAILERS)
}

/// The user's own words, with leading determiners and edge punctuation removed, for questions.
fn display_phrase(raw: &str) -> String {
    let mut parts: Vec<&str> = raw.split_whitespace().collect();
    while let Some(first) = parts.first().copied() {
        if DETERMINERS.contains(&first.to_lowercase().as_str()) {
            parts.remove(0);
        } else {
            break;
        }
    }
    let joined = parts.join(" ");
    let trimmed = joined.trim_matches(|c: char| !c.is_alphanumeric());
    if trimmed.is_empty() {
        joined
    } else {
        trimmed.to_owned()
    }
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('\u{2026}');
    out
}

fn plural_minutes(minutes: i32) -> &'static str {
    if minutes == 1 { "minute" } else { "minutes" }
}

fn contains_words(haystack: &str, needle: &str) -> bool {
    let hay: Vec<&str> = haystack.split(' ').filter(|w| !w.is_empty()).collect();
    let nee: Vec<&str> = needle.split(' ').filter(|w| !w.is_empty()).collect();
    if nee.is_empty() || nee.len() > hay.len() {
        return false;
    }
    hay.windows(nee.len()).any(|w| w == nee.as_slice())
}

fn is_reverse_filler(word: &str, rooms: &[String]) -> bool {
    REVERSE_FILLER.contains(&word) || rooms.iter().any(|r| norm(r) == word)
}

fn reverse_contains(phrase: &str, name: &str, rooms: &[String]) -> bool {
    let words: Vec<&str> = phrase.split(' ').filter(|w| !w.is_empty()).collect();
    let target: Vec<&str> = name.split(' ').filter(|w| !w.is_empty()).collect();
    if target.is_empty() || target.len() > words.len() {
        return false;
    }
    for start in 0..=(words.len() - target.len()) {
        if words[start..start + target.len()] != target[..] {
            continue;
        }
        let leftovers_ok = words
            .iter()
            .enumerate()
            .all(|(i, w)| (i >= start && i < start + target.len()) || is_reverse_filler(w, rooms));
        if leftovers_ok {
            return true;
        }
    }
    false
}

fn room_display(room: &str) -> String {
    let lower = room.to_lowercase();
    if lower.ends_with("room") || lower.ends_with("area") || lower.ends_with("zone") {
        room.to_owned()
    } else {
        format!("{room} Room")
    }
}

fn label_for_path(
    path: &str,
    things: &[ThingRecord],
    layout: &HomeLayout,
    room_names: &BTreeMap<String, String>,
) -> String {
    let Some(thing) = things.iter().find(|t| t.primary_path == path) else {
        return human_thing_name(path);
    };
    let name = rooms::name_of(thing, layout);
    match rooms::room_of_with_names(thing, layout, room_names) {
        Some(room) => rooms::room_and_name(&room, &name),
        None => name,
    }
}

fn describe_state(field: &str, value: &Value) -> String {
    match (field, value) {
        ("on", Value::Bool(true)) => "on".to_owned(),
        ("on", Value::Bool(false)) => "off".to_owned(),
        ("locked", Value::Bool(true)) => "locked".to_owned(),
        ("locked", Value::Bool(false)) => "unlocked".to_owned(),
        ("open", Value::Bool(true)) => "open".to_owned(),
        ("open", Value::Bool(false)) => "closed".to_owned(),
        ("occupied", Value::Bool(true)) => "home".to_owned(),
        ("occupied", Value::Bool(false)) => "away".to_owned(),
        ("home", Value::Bool(true)) => "home".to_owned(),
        ("home", Value::Bool(false)) => "away".to_owned(),
        ("celsius", v) => {
            let op = v.get("op").and_then(Value::as_str).unwrap_or("");
            let threshold = v.get("threshold").and_then(Value::as_f64).unwrap_or(0.0);
            if op == "lt" {
                format!("below {threshold:.0}°C")
            } else {
                format!("above {threshold:.0}°C")
            }
        }
        ("value", v) => {
            let op = v.get("op").and_then(Value::as_str).unwrap_or("");
            let threshold = v.get("threshold").and_then(Value::as_f64).unwrap_or(0.0);
            if op == "lt" {
                format!("below {threshold}")
            } else {
                format!("above {threshold}")
            }
        }
        ("option", Value::String(option)) => option.clone(),
        ("level", v) => {
            let op = v.get("op").and_then(Value::as_str).unwrap_or("");
            let threshold = v.get("threshold").and_then(Value::as_u64);
            match (op, threshold) {
                ("gt", Some(n)) => format!("above {n}%"),
                ("lt", Some(n)) => format!("below {n}%"),
                _ => format!("at level {}", v),
            }
        }
        _ => format!("{field} {value}"),
    }
}

fn verb_schemas(verb: ParsedVerb) -> &'static [&'static str] {
    match verb {
        ParsedVerb::TurnOn | ParsedVerb::TurnOff => ON_OFF_SCHEMAS,
        ParsedVerb::SetLevel => LEVEL_SCHEMAS,
        ParsedVerb::Lock | ParsedVerb::Unlock => LOCK_SCHEMAS,
        ParsedVerb::Open | ParsedVerb::Close => COVER_SCHEMAS,
        ParsedVerb::Notify => &["notify.send.request@1"],
        ParsedVerb::Scene => &[],
        ParsedVerb::Colour => &["color@1", "color.request@1", "color_temp@1", "color_temp.request@1"],
        ParsedVerb::Wait | ParsedVerb::Request => &[],
    }
}

fn verb_imperative(verb: ParsedVerb) -> &'static str {
    match verb {
        ParsedVerb::TurnOn => "turn on",
        ParsedVerb::TurnOff => "turn off",
        ParsedVerb::SetLevel => "set a level on",
        ParsedVerb::Lock => "lock",
        ParsedVerb::Unlock => "unlock",
        ParsedVerb::Open => "open",
        ParsedVerb::Close => "close",
        ParsedVerb::Notify => "notify",
        ParsedVerb::Scene => "set",
        ParsedVerb::Colour => "set the colour of",
        ParsedVerb::Wait => "wait for",
        ParsedVerb::Request => "change",
    }
}

fn verb_past(verb: ParsedVerb) -> &'static str {
    match verb {
        ParsedVerb::TurnOn => "turned on",
        ParsedVerb::TurnOff => "turned off",
        ParsedVerb::SetLevel => "set to a level",
        ParsedVerb::Lock => "locked",
        ParsedVerb::Unlock => "unlocked",
        ParsedVerb::Open => "opened",
        ParsedVerb::Close => "closed",
        ParsedVerb::Notify => "notified",
        ParsedVerb::Scene => "set",
        ParsedVerb::Colour => "set to a colour",
        ParsedVerb::Wait => "waited for",
        ParsedVerb::Request => "changed",
    }
}

fn state_word(field: &str) -> &'static str {
    match field {
        "on" => "whether it's on or off",
        "locked" => "whether it's locked",
        "open" => "whether it's open",
        "celsius" => "its temperature",
        "value" => "its number",
        "option" => "which choice is set",
        _ => "its brightness",
    }
}

// ---------------------------------------------------------------------------
// Tokeniser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokKind {
    Word,
    Num,
    Punct,
    /// A name the home has, read whole (see [`name_spans`]).
    Name,
}

#[derive(Debug, Clone)]
struct Tok {
    start: usize,
    end: usize,
    raw: String,
    lower: String,
    kind: TokKind,
    quoted: bool,
    is_quote: bool,
    /// For a [`TokKind::Name`], which of the sentence's names it is.
    name: Option<usize>,
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '\''
}

fn is_quote_char(c: char) -> bool {
    c == '"' || c == '\u{201c}' || c == '\u{201d}'
}

fn closing_quote(c: char) -> char {
    if c == '\u{201c}' { '\u{201d}' } else { c }
}

fn make_tok(
    chars: &[char],
    start: usize,
    end: usize,
    kind: TokKind,
    quoted: bool,
    is_quote: bool,
) -> Tok {
    let raw: String = chars
        .get(start..end)
        .map(|s| s.iter().collect())
        .unwrap_or_default();
    let lower = raw.to_lowercase();
    Tok {
        start,
        end,
        raw,
        lower,
        kind,
        quoted,
        is_quote,
        name: None,
    }
}

fn tokenize(chars: &[char]) -> Vec<Tok> {
    let mut toks: Vec<Tok> = Vec::new();
    let mut open: Option<char> = None;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if let Some(close) = open {
            if c == close {
                open = None;
                toks.push(make_tok(chars, i, i + 1, TokKind::Punct, false, true));
                i += 1;
                continue;
            }
        } else if is_quote_char(c) {
            open = Some(closing_quote(c));
            toks.push(make_tok(chars, i, i + 1, TokKind::Punct, false, true));
            i += 1;
            continue;
        }
        let quoted = open.is_some();
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if let Some(k) = placeholder_index(c) {
            let mut tok = make_tok(chars, i, i + 1, TokKind::Name, quoted, false);
            tok.name = Some(k);
            toks.push(tok);
            i += 1;
            continue;
        }
        if is_word_char(c) && !is_quote_char(c) {
            let mut j = i;
            while j < chars.len() && is_word_char(chars[j]) && !is_quote_char(chars[j]) {
                j += 1;
            }
            let all_digits = chars[i..j].iter().all(|c| c.is_ascii_digit());
            let kind = if all_digits {
                TokKind::Num
            } else {
                TokKind::Word
            };
            toks.push(make_tok(chars, i, j, kind, quoted, false));
            i = j;
            continue;
        }
        toks.push(make_tok(chars, i, i + 1, TokKind::Punct, quoted, false));
        i += 1;
    }
    toks
}

struct Lex {
    chars: Vec<char>,
    toks: Vec<Tok>,
    /// The names read whole, by the index a [`TokKind::Name`] token carries.
    names: Vec<MarkedName>,
}

impl Lex {
    fn with_names(chars: Vec<char>, names: Vec<MarkedName>) -> Self {
        let mut toks = tokenize(&chars);
        for tok in &mut toks {
            if let Some(name) = tok.name.and_then(|k| names.get(k)) {
                tok.raw.clone_from(&name.text);
            }
        }
        Self { chars, toks, names }
    }

    /// The name token `gi` is, when it is one.
    fn name_at(&self, gi: usize) -> Option<&MarkedName> {
        self.toks.get(gi).and_then(|t| t.name).and_then(|k| self.names.get(k))
    }

    fn tok_is(&self, gi: usize, word: &str) -> bool {
        match self.toks.get(gi) {
            Some(tok) => {
                !tok.quoted && !tok.is_quote && tok.kind != TokKind::Punct && tok.lower == word
            }
            None => false,
        }
    }

    /// Matches `words` against the clause-local token list starting at `i`.
    fn seq(&self, t: &[usize], i: usize, words: &[&str]) -> bool {
        for (k, w) in words.iter().enumerate() {
            match t.get(i + k) {
                Some(gi) => {
                    if !self.tok_is(*gi, w) {
                        return false;
                    }
                }
                None => return false,
            }
        }
        true
    }

    /// Matches `words` against global token indices starting at `i`.
    fn seq_global(&self, i: usize, words: &[&str]) -> bool {
        words.iter().enumerate().all(|(k, w)| self.tok_is(i + k, w))
    }

    fn word(&self, gi: usize) -> &str {
        self.toks.get(gi).map_or("", |t| t.lower.as_str())
    }

    fn kind(&self, gi: usize) -> TokKind {
        self.toks.get(gi).map_or(TokKind::Punct, |t| t.kind)
    }

    fn quoted(&self, gi: usize) -> bool {
        self.toks.get(gi).is_some_and(|t| t.quoted)
    }

    fn is_quote_tok(&self, gi: usize) -> bool {
        self.toks.get(gi).is_some_and(|t| t.is_quote)
    }

    fn tok_start(&self, gi: usize) -> usize {
        self.toks.get(gi).map_or(0, |t| t.start)
    }

    fn tok_end(&self, gi: usize) -> usize {
        self.toks.get(gi).map_or(0, |t| t.end)
    }

    fn is_punct(&self, gi: usize, c: char) -> bool {
        self.toks.get(gi).is_some_and(|t| {
            t.kind == TokKind::Punct && !t.quoted && !t.is_quote && t.raw == c.to_string()
        })
    }

    /// The sentence's own text from character `a` to `b`, names as typed.
    fn raw(&self, a: usize, b: usize) -> String {
        let mut out = String::new();
        for c in self.chars.get(a..b).unwrap_or_default() {
            match placeholder_index(*c).and_then(|k| self.names.get(k)) {
                Some(name) => out.push_str(&name.text),
                None => out.push(*c),
            }
        }
        out
    }

    /// Joins the original text of `t` with single spaces.
    fn text(&self, t: &[usize]) -> String {
        let parts: Vec<&str> = t
            .iter()
            .filter_map(|gi| self.toks.get(*gi))
            .map(|tok| tok.raw.as_str())
            .collect();
        parts.join(" ")
    }
}

/// Typed quotes read like plain ones: a curly apostrophe inside a word (`it’s`) is an
/// apostrophe, single quotes around a name (`'Porch Light'`, `‘Porch Light’`) are double
/// quotes, and quotes around the whole sentence are dropped.
fn normalize_quotes(chars: &[char]) -> Vec<char> {
    let single = |c: char| matches!(c, '\'' | '\u{2018}' | '\u{2019}');
    let wordy = |c: Option<&char>| c.is_some_and(|c| c.is_alphanumeric());
    let mut out: Vec<char> = chars.to_vec();
    // An apostrophe inside a word.
    for (i, c) in out.iter_mut().enumerate() {
        if single(*c) && wordy(i.checked_sub(1).and_then(|p| chars.get(p))) && wordy(chars.get(i + 1)) {
            *c = '\'';
        }
    }
    // A pair of single quotes around a phrase.
    let mut i = 0;
    while i < out.len() {
        let opens = single(out[i])
            && !wordy(i.checked_sub(1).and_then(|p| out.get(p)))
            && wordy(out.get(i + 1));
        if opens
            && let Some(close) = (i + 2..out.len()).find(|j| {
                single(out[*j]) && wordy(out.get(j - 1)) && !wordy(out.get(j + 1))
            })
        {
            out[i] = '"';
            out[close] = '"';
            i = close + 1;
            continue;
        }
        i += 1;
    }
    // Quotes around the whole sentence, with or without a full stop after them.
    let double = |c: char| matches!(c, '"' | '\u{201c}' | '\u{201d}');
    let start = out.iter().position(|c| !c.is_whitespace());
    let end = out.iter().rposition(|c| !c.is_whitespace() && !matches!(c, '.' | '!' | '?'));
    if let (Some(start), Some(end)) = (start, end)
        && end > start
        && double(out[start])
        && double(out[end])
        && !out[start + 1..end].iter().any(|c| double(*c))
    {
        out[start] = ' ';
        out[end] = ' ';
    }
    out
}

fn clean_chars(chars: &[char]) -> Vec<char> {
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut space = true;
    for c in chars {
        if c.is_whitespace() {
            if !space {
                out.push(' ');
                space = true;
            }
            continue;
        }
        if c.is_control() {
            continue;
        }
        out.push(*c);
        space = false;
    }
    while out.last() == Some(&' ') {
        out.pop();
    }
    out
}

// ---------------------------------------------------------------------------
// Names the home has
// ---------------------------------------------------------------------------

/// The first of the private-use characters that stand for a name read whole.
const PLACEHOLDER_BASE: u32 = 0xF_0000;
/// How many names one sentence can read whole.
const MAX_PLACEHOLDERS: usize = 0xFFFD;

fn placeholder(k: usize) -> Option<char> {
    if k >= MAX_PLACEHOLDERS {
        return None;
    }
    char::from_u32(PLACEHOLDER_BASE + u32::try_from(k).ok()?)
}

fn placeholder_index(c: char) -> Option<usize> {
    let k = (c as u32).checked_sub(PLACEHOLDER_BASE)? as usize;
    (k < MAX_PLACEHOLDERS).then_some(k)
}

/// A name some devices or scenes have, in the form names are compared in.
#[derive(Debug, Clone)]
struct KnownName {
    key: Vec<char>,
    /// Devices called this (indices into [`Index::things`]).
    devices: Vec<usize>,
    /// Scenes called this (indices into the scenes).
    scenes: Vec<usize>,
}

/// A name read whole in one reading of a sentence.
#[derive(Debug, Clone)]
struct MarkedName {
    /// The words as the person typed them.
    text: String,
    devices: Vec<usize>,
    scenes: Vec<usize>,
}

/// Where a known name is in the sentence.
#[derive(Debug, Clone, Copy)]
struct NameSpan {
    start: usize,
    end: usize,
    known: usize,
    /// In quotes of its own: always read as a name.
    quoted: bool,
}

/// Every name the home's devices and scenes have: a device by its name and by its room and
/// name, a scene by its name.
fn known_names(index: &Index, scenes: &[(String, String)]) -> Vec<KnownName> {
    let mut out: Vec<KnownName> = Vec::new();
    let mut add = |name: &str, device: Option<usize>, scene: Option<usize>| {
        let key: Vec<char> = crate::same_name::key(name).chars().collect();
        if key.is_empty() {
            return;
        }
        let at = match out.iter().position(|known| known.key == key) {
            Some(at) => at,
            None => {
                out.push(KnownName { key, devices: Vec::new(), scenes: Vec::new() });
                out.len() - 1
            }
        };
        if let Some(device) = device.filter(|d| !out[at].devices.contains(d)) {
            out[at].devices.push(device);
        }
        if let Some(scene) = scene.filter(|s| !out[at].scenes.contains(s)) {
            out[at].scenes.push(scene);
        }
    };
    for (i, thing) in index.things.iter().enumerate() {
        add(&thing.name, Some(i), None);
        add(&thing.label, Some(i), None);
    }
    for (i, (_, name)) in scenes.iter().enumerate() {
        add(name, None, Some(i));
    }
    // Longest first, so "Bed and Breakfast" is found before "Bed".
    out.sort_by_key(|known| std::cmp::Reverse(known.key.len()));
    out
}

/// Whether `chars` from `at` spell `key` (compared lower case), and where the match ends.
fn spells(chars: &[char], at: usize, key: &[char]) -> Option<usize> {
    let mut k = 0;
    let mut j = at;
    while k < key.len() {
        let c = *chars.get(j)?;
        for lower in c.to_lowercase() {
            if key.get(k) != Some(&lower) {
                return None;
            }
            k += 1;
        }
        j += 1;
    }
    Some(j)
}

/// The known names `chars` spells, left to right, longest first, never overlapping. A name
/// starts and ends where a word does, unless its own first or last character is not a letter.
fn name_spans(chars: &[char], known: &[KnownName]) -> Vec<NameSpan> {
    let wordy = |c: Option<&char>| c.is_some_and(|c| is_word_char(*c) || is_combining_mark(*c));
    let quote = |c: Option<&char>| c.is_some_and(|c| is_quote_char(*c));
    // Where explicit quotes open and close.
    let mut inside = vec![false; chars.len()];
    let mut open = false;
    for (i, c) in chars.iter().enumerate() {
        if is_quote_char(*c) {
            open = !open;
        } else {
            inside[i] = open;
        }
    }
    let mut out: Vec<NameSpan> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let before = i.checked_sub(1).and_then(|p| chars.get(p));
        let found = known.iter().enumerate().find_map(|(k, name)| {
            let end = spells(chars, i, &name.key)?;
            let starts_ok = !(wordy(before) && wordy(chars.get(i)));
            let ends_ok = !(wordy(chars.get(end - 1)) && wordy(chars.get(end)));
            (starts_ok && ends_ok).then_some((k, end))
        });
        let Some((k, end)) = found else {
            i += 1;
            continue;
        };
        let quoted = quote(before) && quote(chars.get(end));
        // Words inside a quoted message stay words, unless the quotes are the name's own.
        if inside[i] && !quoted {
            i = end;
            continue;
        }
        out.push(NameSpan { start: i, end, known: k, quoted });
        i = end;
    }
    out
}

/// The ways of reading `spans`: each is read as a name (`true`) or as words. A quoted name is
/// always a name. Readings with more names come first.
fn name_readings(spans: &[NameSpan]) -> Vec<Vec<bool>> {
    let free: Vec<usize> = (0..spans.len()).filter(|i| !spans[*i].quoted).collect();
    let all: Vec<bool> = vec![true; spans.len()];
    let with = |unmarked: &[usize]| -> Vec<bool> {
        let mut marks = all.clone();
        for i in unmarked {
            marks[*i] = false;
        }
        marks
    };
    let mut out: Vec<Vec<bool>> = Vec::new();
    if free.len() <= 6 {
        let mut subsets: Vec<u32> = (0..(1_u32 << free.len())).collect();
        // Fewest names read as words first.
        subsets.sort_by_key(|bits| bits.count_ones());
        for bits in subsets {
            let unmarked: Vec<usize> =
                (0..free.len()).filter(|b| bits & (1 << b) != 0).map(|b| free[b]).collect();
            out.push(with(&unmarked));
        }
    } else {
        out.push(all.clone());
        for one in &free {
            out.push(with(std::slice::from_ref(one)));
        }
        out.push(with(&free));
    }
    out
}

/// `chars` with each marked span replaced by one character that stands for its name.
fn mark_names(
    chars: &[char],
    spans: &[NameSpan],
    marks: &[bool],
    known: &[KnownName],
) -> (Vec<char>, Vec<MarkedName>) {
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut names: Vec<MarkedName> = Vec::new();
    let mut i = 0;
    for (span, marked) in spans.iter().zip(marks) {
        if !*marked {
            continue;
        }
        let Some(stand_in) = placeholder(names.len()) else { break };
        out.extend_from_slice(&chars[i..span.start]);
        out.push(stand_in);
        let name = &known[span.known];
        names.push(MarkedName {
            text: chars[span.start..span.end].iter().collect(),
            devices: name.devices.clone(),
            scenes: name.scenes.clone(),
        });
        i = span.end;
    }
    out.extend_from_slice(&chars[i..]);
    (out, names)
}

/// `8:00 p.m.` as `8:00 pm`: an `a.m.` or `p.m.` right after a number loses its dots.
fn normalize_meridiem(chars: &[char]) -> Vec<char> {
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        let after_number = out.iter().rev().find(|c| !c.is_whitespace()).is_some_and(char::is_ascii_digit);
        let dotted = matches!(chars.get(i), Some('a' | 'A' | 'p' | 'P'))
            && chars.get(i + 1) == Some(&'.')
            && matches!(chars.get(i + 2), Some('m' | 'M'))
            && chars.get(i + 3) == Some(&'.');
        if after_number && dotted {
            out.push(chars[i]);
            out.push(chars[i + 2]);
            i += 4;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Day names, Monday first.
const DAY_NAMES: [&str; 7] = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"];

/// Short day names, Monday first.
const DAY_SHORT_NAMES: [&[&str]; 7] = [
    &["mon"],
    &["tue", "tues"],
    &["wed"],
    &["thu", "thur", "thurs"],
    &["fri"],
    &["sat"],
    &["sun"],
];

/// Finds the days of the week a sentence names (`on weekdays`, `every Monday and Friday`,
/// `Monday to Friday`, `on weekends`), blanks those words out of `chars` so the rest of the
/// sentence reads as before, and returns them as a bit set (Monday is bit 0).
fn extract_days(chars: &mut [char]) -> Option<u8> {
    // Word spans outside quotes, lowercased.
    let mut spans: Vec<(usize, usize, String)> = Vec::new();
    let mut quoted = false;
    let mut start: Option<usize> = None;
    for (i, c) in chars.iter().enumerate() {
        if *c == '"' {
            quoted = !quoted;
        }
        let in_word = !quoted && (c.is_alphanumeric() || *c == '\'');
        match (in_word, start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                spans.push((s, i, chars[s..i].iter().collect::<String>().to_lowercase()));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        spans.push((s, chars.len(), chars[s..].iter().collect::<String>().to_lowercase()));
    }
    let full_day = |word: &str| {
        let bare = word.trim_end_matches('s');
        DAY_NAMES.iter().position(|day| *day == bare || *day == word)
    };
    let short_day = |word: &str| DAY_SHORT_NAMES.iter().position(|names| names.contains(&word));
    let words: Vec<&str> = spans.iter().map(|s| s.2.as_str()).collect();
    // A short name (`Mon`, `Sun`) is a day only next to a word that goes with days, so "the sun
    // is up" keeps its sun.
    let day_at = |i: usize| -> Option<usize> {
        let word = words.get(i)?;
        if let Some(day) = full_day(word) {
            return Some(day);
        }
        let day = short_day(word)?;
        let near_day = |k: Option<usize>| {
            k.and_then(|k| words.get(k))
                .is_some_and(|w| full_day(w).is_some() || short_day(w).is_some())
        };
        let before = i.checked_sub(1).and_then(|k| words.get(k)).copied();
        let after = words.get(i + 1).copied();
        let joins = |w: Option<&str>| {
            matches!(w, Some("to" | "through" | "thru" | "till" | "until" | "and" | "or"))
        };
        let leads = matches!(before, Some("on" | "every" | "each" | "from")) || joins(before);
        (leads || joins(after) || near_day(i.checked_sub(1)) || near_day(Some(i + 1))).then_some(day)
    };
    let day_of = |i: usize| day_at(i);
    // Only a dash (with or without spaces) between two words: `Mon-Fri`, an en dash between
    // full day names, or any other dash a keyboard or an editor puts there (two hyphens, a
    // non-breaking hyphen, a minus sign).
    let dash_between = |i: usize| -> bool {
        let (Some(left), Some(right)) = (spans.get(i), spans.get(i + 1)) else {
            return false;
        };
        let between: String = chars[left.1..right.0].iter().filter(|c| !c.is_whitespace()).collect();
        matches!(
            between.as_str(),
            "-" | "--" | "\u{2010}" | "\u{2011}" | "\u{2012}" | "\u{2013}" | "\u{2014}" | "\u{2015}" | "\u{2212}"
        )
    };
    // Character ranges to blank besides the words: the dash of a range.
    let mut dashes: Vec<(usize, usize)> = Vec::new();
    let mut days = 0_u8;
    let mut used: Vec<usize> = Vec::new();
    let mut i = 0;
    while i < spans.len() {
        let word = spans[i].2.as_str();
        let found: Option<(u8, usize)> = if matches!(word, "weekday" | "weekdays") {
            Some((0x1F, i))
        } else if matches!(word, "weekend" | "weekends") {
            Some((0x60, i))
        } else if let Some(first) = day_of(i) {
            // `monday to friday`, `monday through friday`, `mon-fri`
            let joiner = spans.get(i + 1).map(|s| s.2.as_str());
            let range = match (joiner, day_of(i + 2)) {
                (Some("to" | "through" | "thru" | "till" | "until"), Some(last)) => Some((last, i + 2)),
                _ if dash_between(i) => day_of(i + 1).map(|last| {
                    dashes.push((spans[i].1, spans[i + 1].0));
                    (last, i + 1)
                }),
                _ => None,
            };
            match range {
                Some((last, last_word)) => {
                    let mut set = 0_u8;
                    let mut day = first;
                    loop {
                        set |= 1 << day;
                        if day == last {
                            break;
                        }
                        day = (day + 1) % 7;
                    }
                    Some((set, last_word))
                }
                None => Some((1 << first, i)),
            }
        } else {
            None
        };
        match found {
            Some((set, last)) => {
                days |= set;
                // A lead word (`on`, `every`, `each`) and joining `and` / `or` go too, and an
                // `only` before them (`only on weekdays`).
                if i > 0
                    && matches!(spans[i - 1].2.as_str(), "on" | "every" | "each" | "and" | "or" | "from")
                    && !used.contains(&(i - 1))
                {
                    used.push(i - 1);
                    if i > 1 && spans[i - 2].2 == "only" && !used.contains(&(i - 2)) {
                        used.push(i - 2);
                    }
                } else if i > 0 && spans[i - 1].2 == "only" && !used.contains(&(i - 1)) {
                    used.push(i - 1);
                }
                for k in i..=last {
                    used.push(k);
                }
                i = last + 1;
            }
            None => i += 1,
        }
    }
    if days == 0 {
        return None;
    }
    for k in used {
        let (s, e, _) = spans[k];
        for c in &mut chars[s..e] {
            *c = ' ';
        }
    }
    for (s, e) in dashes {
        for c in &mut chars[s..e] {
            *c = ' ';
        }
    }
    // A comma left between day names reads as nothing.
    for i in 0..chars.len() {
        if chars[i] == ',' {
            let before = chars[..i].iter().rev().find(|c| **c != ' ');
            let after = chars[i + 1..].iter().find(|c| **c != ' ');
            if before.is_none_or(|c| *c == ',') || after.is_none_or(|c| *c == ',') {
                chars[i] = ' ';
            }
        }
    }
    Some(days)
}

/// Lowest and highest temperature a thermostat is set to, in Celsius.
const THERMOSTAT_CELSIUS: (f64, f64) = (5.0, 35.0);

/// What a thermostat is set to, read from what follows "to": a mode (`heat`, `cool`, `auto`,
/// `off`) or a temperature, in Celsius or Fahrenheit, with or without a degree sign or unit.
/// A number with no unit is Celsius, unless only Fahrenheit makes it a room's temperature
/// (`72`). The answer is the payload; a temperature no thermostat takes is a question.
fn read_thermostat_setting(raw: &str) -> Result<Value, String> {
    let text: String = raw
        .trim()
        .trim_end_matches(['.', '!'])
        .to_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '°' | 'º' | '˚'))
        .collect();
    let mode = match text.as_str() {
        "heat" | "heating" => Some("heat"),
        "cool" | "cooling" => Some("cool"),
        "auto" | "automatic" => Some("auto"),
        "off" => Some("off"),
        _ => None,
    };
    if let Some(mode) = mode {
        return Ok(json!({ "mode": mode }));
    }
    let split = text.find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-')).unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let shown = raw.trim();
    let Ok(value) = number.parse::<f64>() else {
        return Err(format!(
            "What should the thermostat be set to? Say a temperature, like 21 or 70°F, or heat, cool, auto or off, not \"{}\".",
            clip(shown, 24)
        ));
    };
    let unit = unit.strip_prefix("degrees").or_else(|| unit.strip_prefix("degree")).or_else(|| unit.strip_prefix("deg")).unwrap_or(unit);
    let fahrenheit = match unit {
        "c" | "celsius" | "centigrade" => false,
        "f" | "fahrenheit" => true,
        "" => {
            let (low, high) = THERMOSTAT_CELSIUS;
            !(low..=high).contains(&value) && (41.0..=95.0).contains(&value)
        }
        _ => {
            return Err(format!(
                "What unit is \"{}\"? Say it in °C or °F, like 21°C or 70°F.",
                clip(shown, 24)
            ))
        }
    };
    let celsius = if fahrenheit { (value - 32.0) * 5.0 / 9.0 } else { value };
    let celsius = (celsius * 10.0).round() / 10.0;
    let (low, high) = THERMOSTAT_CELSIUS;
    if !(low..=high).contains(&celsius) {
        return Err(format!(
            "A thermostat is set between {low:.0} and {high:.0} °C (41 and 95 °F), not \"{}\". What temperature should it be?",
            clip(shown, 24)
        ));
    }
    Ok(json!({ "target_celsius": celsius }))
}

// ---------------------------------------------------------------------------
// Thing index
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cat {
    Light,
    Lock,
    Cover,
    Switch,
    Fan,
}

fn category_of(word: &str) -> Option<Cat> {
    match word {
        "light" | "lights" | "lighting" | "lamp" | "lamps" | "bulb" | "bulbs" => Some(Cat::Light),
        "lock" | "locks" => Some(Cat::Lock),
        "cover" | "covers" | "blind" | "blinds" | "shade" | "shades" | "door" | "doors" => {
            Some(Cat::Cover)
        }
        "switch" | "switches" | "outlet" | "outlets" | "plug" | "plugs" | "socket" | "sockets" => {
            Some(Cat::Switch)
        }
        "fan" | "fans" => Some(Cat::Fan),
        _ => None,
    }
}

fn category_schemas(cat: Cat) -> &'static [&'static str] {
    match cat {
        Cat::Light => LEVEL_SCHEMAS,
        Cat::Lock => LOCK_SCHEMAS,
        Cat::Cover => COVER_SCHEMAS,
        Cat::Switch => ON_OFF_SCHEMAS,
        Cat::Fan => &["fan@1", "fan.request@1"],
    }
}

#[derive(Debug, Clone)]
struct Indexed {
    path: String,
    path_norm: String,
    label: String,
    label_norm: String,
    /// The device's name as the hub lists it.
    name: String,
    name_norm: String,
    room: String,
    accepted: Vec<String>,
    emitted: Vec<String>,
    aliases: Vec<String>,
}

impl Indexed {
    fn accepts_any(&self, names: &[&str]) -> Option<String> {
        for name in names {
            if self.accepted.iter().any(|s| s == name) {
                return Some((*name).to_owned());
            }
        }
        None
    }

    fn reports_any(&self, names: &[&str]) -> Option<String> {
        for name in names {
            if self.emitted.iter().any(|s| s == name) {
                return Some((*name).to_owned());
            }
        }
        None
    }
}

#[derive(Debug, Clone)]
enum Pick {
    One(usize),
    Many(Vec<usize>),
    None,
}

fn collapse(list: Vec<usize>) -> Pick {
    let mut out: Vec<usize> = Vec::new();
    for i in list {
        if !out.contains(&i) {
            out.push(i);
        }
    }
    let single = if out.len() == 1 {
        out.first().copied()
    } else {
        None
    };
    match single {
        Some(i) => Pick::One(i),
        None if out.is_empty() => Pick::None,
        None => Pick::Many(out),
    }
}

struct Index {
    things: Vec<Indexed>,
    rooms: Vec<String>,
    root_room: Option<String>,
}

fn root_room_of(things: &[Indexed]) -> Option<String> {
    let mut root: Option<String> = None;
    for thing in things {
        let segment = thing.path.split('/').find(|s| !s.is_empty()).unwrap_or("");
        if segment.is_empty() {
            return None;
        }
        let human = human_room_name(&format!("/{segment}"));
        match &root {
            None => root = Some(human),
            Some(existing) => {
                if *existing != human {
                    return None;
                }
            }
        }
    }
    root
}

impl Index {
    fn build(
        things: &[ThingRecord],
        layout: &HomeLayout,
        room_names: &BTreeMap<String, String>,
    ) -> Self {
        let mut out: Vec<Indexed> = Vec::new();
        let mut rooms: Vec<String> = Vec::new();
        for thing in things {
            if !is_home_thing(thing) {
                continue;
            }
            if is_namespace_noise(&thing.primary_path) {
                continue;
            }
            // The room and name every other place shows (see `crate::rooms`): a device in
            // no room is named by its name alone.
            let room = rooms::room_of_with_names(thing, layout, room_names).unwrap_or_default();
            if is_noise_room(&room) {
                continue;
            }
            let name = rooms::name_of(thing, layout);
            if name.is_empty() {
                continue;
            }
            let label = rooms::room_and_name(&room, &name);
            if !room.is_empty() && !rooms.contains(&room) {
                rooms.push(room.clone());
            }
            out.push(Indexed {
                path: thing.primary_path.clone(),
                path_norm: norm(&thing.primary_path),
                label_norm: norm(&label),
                label,
                name_norm: norm(&name),
                name,
                room,
                accepted: thing.schemas_accepted.clone(),
                emitted: thing.schemas_emitted.clone(),
                aliases: thing.aliases.iter().map(|a| norm(a)).collect(),
            });
        }
        let root_room = root_room_of(&out);
        Self {
            things: out,
            rooms,
            root_room,
        }
    }

    fn resolve(&self, phrase: &str) -> Pick {
        let p = clean_phrase(phrase);
        if p.is_empty() {
            return Pick::None;
        }

        let mut exact: Vec<usize> = Vec::new();
        for (i, thing) in self.things.iter().enumerate() {
            if thing.label_norm == p
                || thing.name_norm == p
                || thing.path_norm == p
                || thing.aliases.contains(&p)
            {
                exact.push(i);
            }
        }
        if !exact.is_empty() {
            return collapse(exact);
        }
        // A looser spelling (no accents) finds a device only while one could be meant; more
        // than one is a question.
        let loose = crate::same_name::loose_key(&p);
        let loosely: Vec<usize> = (0..self.things.len())
            .filter(|i| {
                let thing = &self.things[*i];
                crate::same_name::loose_key(&thing.label_norm) == loose
                    || crate::same_name::loose_key(&thing.name_norm) == loose
            })
            .collect();
        if !loosely.is_empty() {
            return collapse(loosely);
        }

        // `the porch lights`, `the fans`: the plural of one device's own name.
        if let Some(singular) = p.strip_suffix('s').filter(|s| !s.ends_with('s')) {
            let named: Vec<usize> = (0..self.things.len())
                .filter(|i| {
                    let thing = &self.things[*i];
                    thing.label_norm == singular || thing.name_norm == singular
                })
                .collect();
            if !named.is_empty() {
                return collapse(named);
            }
        }

        if let Some(pick) = self.resolve_category(&p) {
            return pick;
        }
        // A kind of device on its own (`light`, `lamps`) is never narrowed to the one device
        // whose name happens to contain the word.
        if !p.contains(' ') && category_of(&p).is_some() {
            return Pick::None;
        }

        let mut forward: Vec<usize> = Vec::new();
        for (i, thing) in self.things.iter().enumerate() {
            if contains_words(&thing.label_norm, &p)
                || contains_words(&thing.name_norm, &p)
                || contains_words(&thing.path_norm, &p)
            {
                forward.push(i);
            }
        }
        if !forward.is_empty() {
            return collapse(forward);
        }

        let mut reverse: Vec<usize> = Vec::new();
        for (i, thing) in self.things.iter().enumerate() {
            if reverse_contains(&p, &thing.name_norm, &self.rooms)
                || reverse_contains(&p, &thing.label_norm, &self.rooms)
            {
                reverse.push(i);
            }
        }
        if !reverse.is_empty() {
            return collapse(reverse);
        }

        Pick::None
    }

    fn resolve_category(&self, p: &str) -> Option<Pick> {
        let words: Vec<&str> = p.split(' ').filter(|w| !w.is_empty()).collect();
        if words.is_empty() {
            return None;
        }

        if words.len() >= 3 && words[1] == "in" {
            let cat = category_of(words[0])?;
            let room_text = words[2..].join(" ");
            if let Pick::One(room) = self.resolve_room(&room_text) {
                let list = self.category_in_room(cat, room);
                if !list.is_empty() {
                    return Some(collapse(list));
                }
            }
            return None;
        }

        let last = words[words.len() - 1];
        let cat = category_of(last)?;
        if words.len() == 1 {
            let list = self.category_all(cat);
            if list.is_empty() {
                return None;
            }
            return Some(collapse(list));
        }
        let room_text = words[..words.len() - 1].join(" ");
        if let Pick::One(room) = self.resolve_room(&room_text) {
            let list = self.category_in_room(cat, room);
            if !list.is_empty() {
                return Some(collapse(list));
            }
        }
        None
    }

    fn category_all(&self, cat: Cat) -> Vec<usize> {
        let names = category_schemas(cat);
        (0..self.things.len())
            .filter(|i| self.things[*i].accepts_any(names).is_some())
            .collect()
    }

    fn category_in_room(&self, cat: Cat, room: usize) -> Vec<usize> {
        let names = category_schemas(cat);
        let room_name = self.rooms.get(room).cloned().unwrap_or_default();
        (0..self.things.len())
            .filter(|i| {
                self.things[*i].room == room_name && self.things[*i].accepts_any(names).is_some()
            })
            .collect()
    }

    fn resolve_room(&self, phrase: &str) -> Pick {
        let p = clean_phrase(phrase);
        if p.is_empty() {
            return Pick::None;
        }
        let mut exact: Vec<usize> = Vec::new();
        for (i, room) in self.rooms.iter().enumerate() {
            if norm(room) == p {
                exact.push(i);
            }
        }
        if !exact.is_empty() {
            return collapse(exact);
        }
        let mut reverse: Vec<usize> = Vec::new();
        for (i, room) in self.rooms.iter().enumerate() {
            if contains_words(&p, &norm(room)) {
                reverse.push(i);
            }
        }
        if !reverse.is_empty() {
            return collapse(reverse);
        }
        let mut forward: Vec<usize> = Vec::new();
        for (i, room) in self.rooms.iter().enumerate() {
            if contains_words(&norm(room), &p) {
                forward.push(i);
            }
        }
        if !forward.is_empty() {
            return collapse(forward);
        }
        Pick::None
    }

    fn first_notify(&self) -> Option<usize> {
        (0..self.things.len()).find(|i| self.things[*i].accepted.iter().any(|s| s == NOTIFY_SCHEMA))
    }


}

// ---------------------------------------------------------------------------
// Clause splitting
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Marker {
    None,
    OnlyIf,
    /// `unless`: the conditions that follow must not hold.
    Unless,
    Then,
    Soft,
}

#[derive(Debug, Clone)]
struct Clause {
    marker: Marker,
    /// The marker's own words, when it has some.
    marker_toks: Vec<usize>,
    toks: Vec<usize>,
}

fn match_marker(lex: &Lex, i: usize) -> Option<(usize, Marker)> {
    for (words, marker) in MARKERS {
        if lex.seq_global(i, words) {
            return Some((words.len(), *marker));
        }
    }
    None
}

fn build_clauses(lex: &Lex) -> Vec<Clause> {
    let mut out: Vec<Clause> = Vec::new();
    let mut marker = Marker::None;
    let mut marker_toks: Vec<usize> = Vec::new();
    let mut toks: Vec<usize> = Vec::new();
    let mut i = 0;
    while i < lex.toks.len() {
        let tok = &lex.toks[i];
        if tok.quoted || tok.is_quote {
            toks.push(i);
            i += 1;
            continue;
        }
        if tok.kind == TokKind::Punct && (tok.raw == "," || tok.raw == ";") {
            if !toks.is_empty() {
                out.push(Clause {
                    marker,
                    marker_toks: std::mem::take(&mut marker_toks),
                    toks: std::mem::take(&mut toks),
                });
            }
            // `unless it is dark, and the fan is on, ...` keeps reading conditions only
            // up to the comma; a comma ends the marker as before.
            marker = Marker::None;
            marker_toks.clear();
            i += 1;
            continue;
        }
        if let Some((len, found)) = match_marker(lex, i) {
            if !toks.is_empty() {
                out.push(Clause {
                    marker,
                    marker_toks: std::mem::take(&mut marker_toks),
                    toks: std::mem::take(&mut toks),
                });
            }
            marker = found;
            marker_toks = (i..i + len).collect();
            i += len;
            continue;
        }
        toks.push(i);
        i += 1;
    }
    if !toks.is_empty() {
        out.push(Clause { marker, marker_toks, toks });
    }
    out
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClockRead {
    Missing,
    Ok(u8, u8),
    /// An hour and minute that could be morning or evening.
    Ambiguous(u32, u32),
    Invalid,
}

/// A wait of `seconds` before the next action.
fn wait_action(seconds: u32) -> ParsedAction {
    ParsedAction {
        verb: ParsedVerb::Wait,
        target_path: None,
        target_label: String::new(),
        level_pct: None,
        message: None,
        colour: None,
        wait_seconds: Some(seconds),
        request: None,
    }
}

/// `true` for `not`, `never`, `unless`, `except`, `without` and the `n't` forms.
fn is_negation_word(word: &str) -> bool {
    matches!(word, "not" | "never" | "unless" | "except" | "without") || word.ends_with("n't")
}

/// The exact opposite of `condition`, when the hub can check it: dark and daytime swap, a
/// time window becomes the rest of the day, and a device's on, locked or open state flips.
/// A level, a temperature or who is home has no exact opposite here.
fn opposite(condition: &ParsedCondition) -> Option<ParsedCondition> {
    match condition {
        ParsedCondition::AfterSunset => Some(ParsedCondition::Daytime),
        ParsedCondition::Daytime => Some(ParsedCondition::AfterSunset),
        ParsedCondition::TimeWindow {
            from_hour,
            from_minute,
            to_hour,
            to_minute,
        } => ((from_hour, from_minute) != (to_hour, to_minute)).then_some(ParsedCondition::TimeWindow {
            from_hour: *to_hour,
            from_minute: *to_minute,
            to_hour: *from_hour,
            to_minute: *from_minute,
        }),
        ParsedCondition::DeviceState {
            target,
            schema,
            field,
            value: Value::Bool(value),
        } if matches!(field.as_str(), "on" | "locked" | "open") => Some(ParsedCondition::DeviceState {
            target: target.clone(),
            schema: schema.clone(),
            field: field.clone(),
            value: Value::Bool(!value),
        }),
        ParsedCondition::DeviceState { .. } => None,
    }
}

/// An hour said as a word: `one` to `twelve`.
fn word_hour(word: &str) -> Option<u32> {
    const WORDS: [&str; 12] = [
        "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven",
        "twelve",
    ];
    WORDS.iter().position(|w| *w == word).and_then(|p| u32::try_from(p + 1).ok())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LevelRead {
    Missing,
    Pct(u32),
    Bare(u32),
}

#[derive(Debug, Default)]
struct ChunkOut {
    action: Option<ParsedAction>,
    detail: Option<String>,
    questions: Vec<String>,
    /// Answers for the first entry of `questions`.
    choices: Vec<ParsedChoice>,
    bare: Option<usize>,
    verb: Option<ParsedVerb>,
    level: Option<u8>,
    /// Actions that follow `action` from the same words (`for 10 minutes`: a wait, then off).
    then: Vec<ParsedAction>,
}

#[derive(Debug)]
struct DeviceTry {
    end: usize,
    outcome: Result<(ParsedCondition, Option<String>), String>,
    /// `not` / `isn't` read inside the phrase (global token indices).
    negations: Vec<usize>,
}

struct Parser<'a> {
    lex: &'a Lex,
    index: &'a Index,
    things: &'a [ThingRecord],
    /// What the person set: rooms and names.
    layout: &'a HomeLayout,
    /// Authoritative room display names from room group Things.
    room_names: &'a BTreeMap<String, String>,
    trigger: Option<ParsedTrigger>,
    trigger_detail: Option<String>,
    conditions: Vec<ParsedCondition>,
    cond_details: Vec<Option<String>>,
    actions: Vec<ParsedAction>,
    act_details: Vec<Option<String>>,
    questions: Vec<String>,
    /// The answers for each entry of `questions`, index for index.
    choices: Vec<Vec<ParsedChoice>>,
    last_verb: Option<ParsedVerb>,
    /// Saved scenes as `(id, name)`.
    scenes: &'a [(String, String)],
    /// The `not`, `isn't` and `unless` words a reading took into account (global token
    /// indices). Any other one means the sentence says something this reader can't, so it is
    /// refused rather than read without it.
    neg_used: Vec<usize>,
    /// Reading the conditions after `unless`: each must not hold.
    unless: bool,
    /// Reading the words after `when`: a device's state there means its change.
    state_as_trigger: bool,
}

impl Parser<'_> {
    // -- recording -------------------------------------------------------

    fn ask(&mut self, question: String) {
        self.ask_with(question, Vec::new());
    }

    /// Records a refusal whose way forward names the device again: said whole, as long as two
    /// phrases, so the suggestion is never cut off.
    fn refuse_with_way_forward(&mut self, refusal: String) {
        let refusal = clip(&refusal, 2 * MAX_PHRASE_CHARS);
        if !self.questions.contains(&refusal) {
            self.questions.push(refusal);
            self.choices.push(Vec::new());
        }
    }

    /// Records a question together with the answers that settle it.
    fn ask_with(&mut self, question: String, choices: Vec<ParsedChoice>) {
        let clipped = clip(&question, MAX_PHRASE_CHARS);
        if !self.questions.contains(&clipped) {
            self.questions.push(clipped);
            self.choices.push(choices);
        }
    }

    fn record_trigger(&mut self, trigger: ParsedTrigger, detail: Option<String>, _source: &str) {
        if let Some(existing) = &self.trigger {
            let question = format!(
                "A routine can only have one trigger. Should I keep \"{}\" or use \"{}\"?",
                describe_trigger(existing),
                describe_trigger(&trigger)
            );
            let choices = vec![
                ParsedChoice::trigger(describe_trigger(existing), existing.clone()),
                ParsedChoice::trigger(describe_trigger(&trigger), trigger),
            ];
            // Both triggers are shown whole: cutting the second one off hides the choice.
            let question = clip(&question, 2 * MAX_PHRASE_CHARS);
            if !self.questions.contains(&question) {
                self.questions.push(question);
                self.choices.push(choices);
            }
            return;
        }
        self.trigger = Some(trigger);
        self.trigger_detail = detail;
    }

    fn push_condition(&mut self, condition: ParsedCondition, detail: Option<String>, source: &str) {
        // The hub checks every condition just before the routine acts: the time, the sun's
        // latest report, or another device's latest state.
        if self.conditions.contains(&condition) {
            return;
        }
        if self.conditions.len() >= MAX_PARSED_CONDITIONS {
            let question = format!(
                "I can only combine {MAX_PARSED_CONDITIONS} conditions. What should I do with \"{}\"?",
                clip(&display_phrase(source), 32)
            );
            self.ask(question);
            return;
        }
        self.conditions.push(condition);
        self.cond_details.push(detail);
    }

    /// `true` for a word that turns what follows around: `not`, `never`, `unless`, `isn't`,
    /// `don't`.
    fn is_negation(&self, gi: usize) -> bool {
        if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) || self.lex.kind(gi) == TokKind::Punct {
            return false;
        }
        is_negation_word(self.lex.word(gi))
    }

    fn used_negations(&mut self, negations: &[usize]) {
        self.neg_used.extend_from_slice(negations);
    }

    /// Adds `condition`, or its opposite when `negations` (and `unless`) say so. An opposite
    /// the hub can't check exactly is refused, never read as the condition itself.
    fn push_condition_negated(
        &mut self,
        condition: ParsedCondition,
        detail: Option<String>,
        source: &str,
        negations: &[usize],
    ) {
        self.used_negations(negations);
        let negate = (negations.len() % 2 == 1) != self.unless;
        if !negate {
            self.push_condition(condition, detail, source);
            return;
        }
        match opposite(&condition) {
            Some(opposite) => self.push_condition(opposite, detail, source),
            None => {
                let lead = if self.unless { "unless " } else { "" };
                let words: Vec<&str> = source.split_whitespace().collect();
                let skip = words
                    .iter()
                    .take_while(|w| CONDITION_FILLERS.contains(&w.to_lowercase().as_str()))
                    .count();
                self.ask(format!(
                    "I can't check \"{lead}{}\" yet. Say what must be true instead.",
                    clip(&words[skip.min(words.len())..].join(" "), 40)
                ));
            }
        }
    }

    fn push_action(
        &mut self,
        action: ParsedAction,
        detail: Option<String>,
        verb: Option<ParsedVerb>,
        source: &str,
    ) {
        if self.actions.len() >= MAX_PARSED_ACTIONS {
            let question = format!(
                "I can only keep {MAX_PARSED_ACTIONS} actions. What should I do with \"{}\"?",
                clip(&display_phrase(source), 32)
            );
            self.ask(question);
            return;
        }
        self.actions.push(action);
        self.act_details.push(detail);
        self.last_verb = match verb {
            Some(ParsedVerb::Notify | ParsedVerb::Wait) | None => None,
            Some(v) => Some(v),
        };
    }

    fn clauses(&self) -> Vec<ParsedClause> {
        let mut out: Vec<ParsedClause> = Vec::new();
        if let Some(trigger) = &self.trigger {
            out.push(ParsedClause {
                kind: ClauseKind::When,
                label: describe_trigger(trigger),
                detail: self.trigger_detail.clone(),
            });
        }
        for (condition, detail) in self.conditions.iter().zip(self.cond_details.iter()) {
            out.push(ParsedClause {
                kind: ClauseKind::OnlyIf,
                label: describe_condition_in_with_room_names(condition, self.things, self.layout, self.room_names),
                detail: detail.clone(),
            });
        }
        for (action, detail) in self.actions.iter().zip(self.act_details.iter()) {
            out.push(ParsedClause {
                kind: ClauseKind::Then,
                label: describe_action(action),
                detail: detail.clone(),
            });
        }
        out
    }

    fn name_hint(&self, cleaned: &str) -> Option<String> {
        if !self.questions.is_empty() || self.actions.is_empty() {
            return None;
        }
        if cleaned.ends_with('?') {
            return None;
        }
        let words: Vec<&str> = cleaned.split(' ').filter(|w| !w.is_empty()).collect();
        if words.len() > 9 {
            return None;
        }
        let titled: Vec<String> = words
            .iter()
            .map(|w| title_word(w))
            .filter(|w| !w.is_empty())
            .collect();
        if titled.is_empty() {
            return None;
        }
        let joined = titled.join(" ");
        if joined.chars().count() > 48 {
            return None;
        }
        Some(joined)
    }

    // -- token helpers ---------------------------------------------------

    fn w(&self, t: &[usize], k: usize) -> &str {
        match t.get(k) {
            Some(gi) => self.lex.word(*gi),
            None => "",
        }
    }

    /// The sentence's own text from token `a` up to token `b`, spacing as typed.
    fn raw_range(&self, t: &[usize], a: usize, b: usize) -> String {
        let end = b.min(t.len());
        if a >= end {
            return String::new();
        }
        self.lex.raw(self.lex.tok_start(t[a]), self.lex.tok_end(t[end - 1]))
    }

    fn text_range(&self, t: &[usize], a: usize, b: usize) -> String {
        if a >= b || a >= t.len() {
            return String::new();
        }
        let end = b.min(t.len());
        self.lex.text(&t[a..end])
    }

    fn is_sep_tok(&self, gi: usize) -> bool {
        if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) {
            return false;
        }
        if self.lex.kind(gi) == TokKind::Punct {
            return self.lex.word(gi) == "," || self.lex.word(gi) == ";";
        }
        matches!(self.lex.word(gi), "and" | "then" | "but" | "also")
    }

    fn is_action_sep(&self, gi: usize) -> bool {
        if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) {
            return false;
        }
        if self.lex.kind(gi) == TokKind::Punct {
            return matches!(self.lex.word(gi), "," | ";" | "+");
        }
        matches!(self.lex.word(gi), "and" | "then" | "but" | "also")
    }

    fn is_lead_filler(&self, gi: usize) -> bool {
        if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) {
            return false;
        }
        if self.lex.kind(gi) == TokKind::Punct {
            return true;
        }
        LEAD_FILLERS.contains(&self.lex.word(gi))
    }

    fn is_trail_filler(&self, gi: usize) -> bool {
        if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) {
            return false;
        }
        if self.lex.kind(gi) == TokKind::Punct {
            return false;
        }
        TRAIL_FILLERS.contains(&self.lex.word(gi))
    }

    fn trim_chunk(&self, chunk: &[usize]) -> Vec<usize> {
        let mut a = 0;
        let mut b = chunk.len();
        while a < b && self.is_lead_filler(chunk[a]) {
            a += 1;
        }
        while b > a && self.is_trail_filler(chunk[b - 1]) {
            b -= 1;
        }
        chunk[a..b].to_vec()
    }

    fn phrase_end(&self, t: &[usize], k: usize, max: usize) -> usize {
        let mut j = k;
        while j < t.len() && j - k < max {
            let gi = t[j];
            if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) {
                break;
            }
            if self.lex.kind(gi) == TokKind::Punct {
                break;
            }
            if STOP_WORDS.contains(&self.lex.word(gi)) {
                break;
            }
            j += 1;
        }
        j
    }

    fn phrase_start(&self, t: &[usize], k: usize) -> usize {
        let mut s = k;
        while s > 0 && k - s < 3 {
            let prev = t[s - 1];
            if self.lex.quoted(prev) || self.lex.is_quote_tok(prev) {
                break;
            }
            if self.lex.kind(prev) == TokKind::Punct {
                break;
            }
            if STOP_WORDS.contains(&self.lex.word(prev)) {
                break;
            }
            s -= 1;
        }
        s
    }

    fn conj_len(&self, t: &[usize], i: usize) -> Option<usize> {
        for words in CONJUNCTIONS {
            if self.lex.seq(t, i, words) {
                return Some(words.len());
            }
        }
        None
    }

    fn unit_minutes(&self, word: &str) -> Option<u32> {
        match word {
            "minute" | "minutes" | "min" | "mins" => Some(1),
            "hour" | "hours" | "hr" | "hrs" => Some(60),
            _ => None,
        }
    }

    fn num_at(&self, t: &[usize], i: usize) -> Option<u32> {
        let word = self.w(t, i);
        if word.is_empty() || !word.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        word.parse().ok()
    }

    fn read_duration(&self, t: &[usize], i: usize) -> Option<(u32, usize)> {
        if i >= t.len() {
            return None;
        }
        let word = self.w(t, i).to_owned();
        if word == "half" {
            let w1 = self.w(t, i + 1).to_owned();
            if w1 == "an" || w1 == "a" {
                let mult = self.unit_minutes(self.w(t, i + 2))?;
                let half = mult / 2;
                if half == 0 {
                    return None;
                }
                return Some((half, i + 3));
            }
            let mult = self.unit_minutes(&w1)?;
            let half = mult / 2;
            if half == 0 {
                return None;
            }
            return Some((half, i + 2));
        }
        if word == "an" || word == "a" {
            let mult = self.unit_minutes(self.w(t, i + 1))?;
            return Some((mult, i + 2));
        }
        let digits: String = word.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            return None;
        }
        let value: u32 = digits.parse().ok()?;
        let rest: String = word.chars().skip(digits.len()).collect();
        if !rest.is_empty() {
            let mult = self.unit_minutes(&rest)?;
            return value.checked_mul(mult).map(|v| (v, i + 1));
        }
        if i + 1 < t.len()
            && let Some(mult) = self.unit_minutes(self.w(t, i + 1))
        {
            return value.checked_mul(mult).map(|v| (v, i + 2));
        }
        None
    }

    fn read_duration_back(&self, t: &[usize], k: usize) -> Option<(usize, u32)> {
        if k == 0 {
            return None;
        }
        let unit = self.w(t, k - 1).to_owned();
        let mult = self.unit_minutes(&unit)?;
        if k < 2 {
            return None;
        }
        let p2 = self.w(t, k - 2).to_owned();
        if p2.chars().all(|c| c.is_ascii_digit()) && !p2.is_empty() {
            let value: u32 = p2.parse().ok()?;
            return value.checked_mul(mult).map(|v| (k - 2, v));
        }
        if p2 == "an" || p2 == "a" {
            if k >= 3 && self.w(t, k - 3) == "half" {
                let half = mult / 2;
                if half == 0 {
                    return None;
                }
                return Some((k - 3, half));
            }
            return Some((k - 2, mult));
        }
        if p2 == "half" {
            let half = mult / 2;
            if half == 0 {
                return None;
            }
            return Some((k - 2, half));
        }
        None
    }

    fn read_level(&self, t: &[usize], i: usize) -> (LevelRead, usize) {
        if i >= t.len() {
            return (LevelRead::Missing, i);
        }
        let gi = t[i];
        if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) || self.lex.kind(gi) == TokKind::Punct {
            return (LevelRead::Missing, i);
        }
        let word = self.lex.word(gi).to_owned();
        let digits: String = word.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            return (LevelRead::Missing, i);
        }
        let Ok(value) = digits.parse::<u32>() else {
            return (LevelRead::Missing, i);
        };
        let rest: String = word.chars().skip(digits.len()).collect();
        if rest == "%" || rest == "percent" || rest == "pct" {
            return (LevelRead::Pct(value), i + 1);
        }
        if !rest.is_empty() {
            return (LevelRead::Missing, i);
        }
        if i + 1 < t.len() {
            let next = self.lex.word(t[i + 1]);
            if next == "%" || next == "percent" || next == "pct" {
                return (LevelRead::Pct(value), i + 2);
            }
        }
        (LevelRead::Bare(value), i + 1)
    }

    fn read_clock(&self, t: &[usize], i: usize) -> (ClockRead, usize) {
        if i >= t.len() {
            return (ClockRead::Missing, i);
        }
        let gi = t[i];
        if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) || self.lex.kind(gi) == TokKind::Punct {
            return (ClockRead::Missing, i);
        }
        let word = self.lex.word(gi).to_owned();
        match word.as_str() {
            "noon" => return (ClockRead::Ok(12, 0), i + 1),
            "midnight" => return (ClockRead::Ok(0, 0), i + 1),
            _ => {}
        }
        // `quarter past six`, `half past seven`, `quarter to eight`.
        if matches!(word.as_str(), "quarter" | "half") {
            let toward = match self.w(t, i + 1) {
                "past" | "after" => false,
                "to" | "before" if word == "quarter" => true,
                _ => return (ClockRead::Missing, i),
            };
            let Some(hour) = self.hour_word(t, i + 2) else {
                return (ClockRead::Missing, i);
            };
            let (hour, minute) = match (word.as_str(), toward) {
                ("quarter", false) => (hour, 15),
                ("half", _) => (hour, 30),
                _ => (if hour == 1 { 12 } else { hour - 1 }, 45),
            };
            let mut end = i + 3;
            if self.w(t, end) == "o'clock" {
                end += 1;
            }
            let (half_day, end) = self.read_half_day(t, end);
            return Self::twelve_hour(hour, minute, half_day, end);
        }
        // `seven`, `seven o'clock`, `seven in the morning`.
        if let Some(hour) = word_hour(&word) {
            let mut end = i + 1;
            let said_oclock = self.w(t, end) == "o'clock";
            if said_oclock {
                end += 1;
            }
            let (half_day, end) = self.read_half_day(t, end);
            if half_day.is_none() && !said_oclock {
                // A bare number word is a time only when something says so.
                return (ClockRead::Missing, i);
            }
            return Self::twelve_hour(hour, 0, half_day, end);
        }
        let digits: String = word.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() || digits.len() > 4 {
            return (ClockRead::Missing, i);
        }
        let rest: String = word.chars().skip(digits.len()).collect();
        let mut suffix: Option<bool> = None;
        if rest == "am" || rest == "a.m." {
            suffix = Some(false);
        } else if rest == "pm" || rest == "p.m." {
            suffix = Some(true);
        } else if !rest.is_empty() {
            return (ClockRead::Invalid, i + 1);
        }

        let Ok(hour) = digits.parse::<u32>() else {
            return (ClockRead::Invalid, i + 1);
        };

        let mut end = i + 1;
        let mut minute: Option<u32> = None;
        if end + 1 < t.len() && self.lex.is_punct(t[end], ':') {
            // `30`, or `30am` / `30PM` written against the minutes.
            let candidate = self.lex.word(t[end + 1]).to_owned();
            let minute_digits: String = candidate.chars().take_while(|c| c.is_ascii_digit()).collect();
            let after: String = candidate.chars().skip(minute_digits.len()).collect();
            let half_day = match after.as_str() {
                "" => None,
                "am" => Some(false),
                "pm" => Some(true),
                _ => return (ClockRead::Invalid, end + 2),
            };
            if minute_digits.len() != 2 || suffix.is_some() {
                return (ClockRead::Invalid, end + 2);
            }
            match minute_digits.parse::<u32>() {
                Ok(value) => {
                    minute = Some(value);
                    suffix = half_day;
                    end += 2;
                }
                Err(_) => return (ClockRead::Invalid, end + 2),
            }
        }

        if suffix.is_none() && end < t.len() {
            match self.lex.word(t[end]) {
                "am" | "a.m." => {
                    suffix = Some(false);
                    end += 1;
                }
                "pm" | "p.m." => {
                    suffix = Some(true);
                    end += 1;
                }
                _ => {}
            }
        }
        if suffix.is_none() && hour <= 12 {
            if minute.is_none() && self.w(t, end) == "o'clock" {
                end += 1;
            }
            let (half_day, next) = self.read_half_day(t, end);
            if half_day.is_some() {
                return Self::twelve_hour(hour, minute.unwrap_or(0), half_day, next);
            }
        }

        if minute.is_none() && suffix.is_none() && end < t.len() {
            let next = self.lex.word(t[end]);
            if next == "%" || next == "percent" || next == "pct" {
                return (ClockRead::Missing, i);
            }
        }

        match (suffix, minute) {
            (Some(pm), m) => {
                if hour == 0 || hour > 12 {
                    return (ClockRead::Invalid, end);
                }
                if let Some(m) = m
                    && m > 59
                {
                    return (ClockRead::Invalid, end);
                }
                let converted = if pm {
                    if hour == 12 { 12 } else { hour + 12 }
                } else if hour == 12 {
                    0
                } else {
                    hour
                };
                (ClockRead::Ok(converted as u8, m.unwrap_or(0) as u8), end)
            }
            (None, Some(m)) => {
                if hour > 23 || m > 59 {
                    return (ClockRead::Invalid, end);
                }
                (ClockRead::Ok(hour as u8, m as u8), end)
            }
            (None, None) => {
                if hour > 23 {
                    return (ClockRead::Invalid, end);
                }
                if hour == 0 || hour > 12 {
                    return (ClockRead::Ok(hour as u8, 0), end);
                }
                (ClockRead::Ambiguous(hour, 0), end)
            }
        }
    }

    /// An hour said as a number or a word, `1` to `12`.
    fn hour_word(&self, t: &[usize], i: usize) -> Option<u32> {
        let word = self.w(t, i);
        word_hour(word).or_else(|| word.parse::<u32>().ok().filter(|h| (1..=12).contains(h)))
    }

    /// `in the morning` (before noon) or `in the afternoon` / `in the evening` (after noon),
    /// after a time: `(Some(pm), end)`, or `(None, i)` when there is none.
    fn read_half_day(&self, t: &[usize], i: usize) -> (Option<bool>, usize) {
        if self.w(t, i) != "in" || self.w(t, i + 1) != "the" {
            return (None, i);
        }
        match self.w(t, i + 2) {
            "morning" => (Some(false), i + 3),
            "afternoon" | "evening" => (Some(true), i + 3),
            _ => (None, i),
        }
    }

    /// A time on a twelve-hour clock: exact with `half_day`, otherwise morning or evening is
    /// asked.
    fn twelve_hour(hour: u32, minute: u32, half_day: Option<bool>, end: usize) -> (ClockRead, usize) {
        if !(1..=12).contains(&hour) || minute > 59 {
            return (ClockRead::Invalid, end);
        }
        match half_day {
            Some(pm) => {
                let converted = match (pm, hour) {
                    (true, 12) => 12,
                    (true, h) => h + 12,
                    (false, 12) => 0,
                    (false, h) => h,
                };
                (ClockRead::Ok(converted as u8, minute as u8), end)
            }
            None => (ClockRead::Ambiguous(hour, minute), end),
        }
    }

    fn looks_conditional(&self, t: &[usize], j: usize) -> bool {
        let p1 = self.w(t, j.wrapping_sub(1)).to_owned();
        let p2 = self.w(t, j.wrapping_sub(2)).to_owned();
        let p3 = self.w(t, j.wrapping_sub(3)).to_owned();
        if matches!(
            p1.as_str(),
            "is" | "was" | "it's" | "gets" | "becomes" | "be"
        ) {
            return true;
        }
        if matches!(p1.as_str(), "after" | "before" | "at")
            && matches!(p2.as_str(), "it's" | "is" | "it" | "sun" | "the" | "not")
        {
            return true;
        }
        p1 == "the" && p2 == "sun" && matches!(p3.as_str(), "is" | "was")
    }

    /// `at 7 am every day`, `at sunset daily`: the schedule words after a time go with it, as
    /// they do before it.
    fn absorb_schedule_after(&self, t: &[usize], end: usize) -> usize {
        let mut e = end;
        loop {
            if SCHEDULE_PAIRS.iter().any(|w| self.lex.seq(t, e, w)) {
                e += 2;
                continue;
            }
            if matches!(self.w(t, e), "daily" | "nightly") {
                e += 1;
                continue;
            }
            break;
        }
        e
    }

    fn absorb_schedule(&self, t: &[usize], start: usize) -> usize {
        let mut s = start;
        loop {
            if s >= 2 && SCHEDULE_PAIRS.iter().any(|w| self.lex.seq(t, s - 2, w)) {
                s -= 2;
                continue;
            }
            if s >= 1 && matches!(self.lex.word(t[s - 1]), "daily" | "nightly") {
                s -= 1;
                continue;
            }
            break;
        }
        s
    }

    fn pick_room(&self, text: &str) -> Result<String, String> {
        let cleaned = clean_phrase(text);
        if matches!(
            cleaned.as_str(),
            "home" | "house" | "nobody" | "no one" | "anyone"
        ) {
            return match &self.index.root_room {
                Some(room) => Ok(room.clone()),
                None => Err(
                    "Which room should I watch? I couldn't find a \"Home\" zone in your things."
                        .to_owned(),
                ),
            };
        }
        match self.index.resolve_room(text) {
            Pick::One(i) => Ok(self.index.rooms[i].clone()),
            Pick::Many(list) => {
                let names: Vec<String> = list
                    .iter()
                    .take(4)
                    .map(|i| self.index.rooms[*i].clone())
                    .collect();
                Err(format!(
                    "\"{}\" matches {} rooms. Which one: {}?",
                    clip(&display_phrase(text), 24),
                    list.len(),
                    names.join(", ")
                ))
            }
            Pick::None => Err(format!(
                "Which room is \"{}\"? I found no matching room.",
                clip(&display_phrase(text), 32)
            )),
        }
    }

    fn lone_room(&self) -> Option<String> {
        let n = self.lex.toks.len();
        let mut found: Vec<String> = Vec::new();
        let mut i = 0;
        while i < n {
            for room in &self.index.rooms {
                let words: Vec<String> = norm(room).split(' ').map(str::to_owned).collect();
                if words.is_empty() || i + words.len() > n {
                    continue;
                }
                let hit = words
                    .iter()
                    .enumerate()
                    .all(|(k, w)| self.lex.word(i + k) == w.as_str());
                if hit && !found.contains(room) {
                    found.push(room.clone());
                }
            }
            i += 1;
        }
        if found.len() == 1 {
            found.first().cloned()
        } else {
            None
        }
    }

    // -- trigger detectors ------------------------------------------------

    fn try_trigger_at(&mut self, t: &[usize], j: usize) -> Option<(usize, usize)> {
        if j >= t.len() {
            return None;
        }
        if let Some(end) = self.try_motion(t, j) {
            return Some((j, end));
        }
        if let Some((start, end)) = self.try_vacancy(t, j) {
            return Some((start, end));
        }
        if let Some(end) = self.try_nobody_home(t, j) {
            return Some((j, end));
        }
        if let Some((start, end)) = self.try_sunset(t, j) {
            return Some((start, end));
        }
        self.try_clock(t, j)
    }

    /// `the porch light turns on`, `the front door opens`, `the back door is unlocked`: a
    /// device's change starts the routine. Read only after `when`, `if` or `as soon as`.
    fn try_device_change(&mut self, t: &[usize], j: usize) -> Option<usize> {
        use crate::model::DeviceChange;
        const CHANGES: &[(&[&str], DeviceChange)] = &[
            (&["turns", "on"], DeviceChange::TurnsOn),
            (&["is", "turned", "on"], DeviceChange::TurnsOn),
            (&["goes", "on"], DeviceChange::TurnsOn),
            (&["comes", "on"], DeviceChange::TurnsOn),
            (&["switches", "on"], DeviceChange::TurnsOn),
            (&["turns", "off"], DeviceChange::TurnsOff),
            (&["is", "turned", "off"], DeviceChange::TurnsOff),
            (&["goes", "off"], DeviceChange::TurnsOff),
            (&["switches", "off"], DeviceChange::TurnsOff),
            (&["opens"], DeviceChange::Opens),
            (&["is", "opened"], DeviceChange::Opens),
            (&["closes"], DeviceChange::Closes),
            (&["is", "closed"], DeviceChange::Closes),
            (&["locks"], DeviceChange::Locks),
            (&["is", "locked"], DeviceChange::Locks),
            (&["unlocks"], DeviceChange::Unlocks),
            (&["is", "unlocked"], DeviceChange::Unlocks),
        ];
        let limit = (j + 7).min(t.len());
        if self.state_as_trigger {
            // `when the porch light is on`: a state, not a change. Say how to start the
            // routine when it changes instead of reading it as a device called "porch light is".
            const STATES: &[(&[&str], DeviceChange)] = &[
                (&["is", "on"], DeviceChange::TurnsOn),
                (&["is", "off"], DeviceChange::TurnsOff),
                (&["is", "open"], DeviceChange::Opens),
            ];
            let state = (j + 1..limit).find_map(|v| {
                STATES
                    .iter()
                    .find(|(words, _)| self.lex.seq(t, v, words) && v + words.len() <= t.len())
                    .map(|(words, change)| (v, words.len(), *change))
            });
            if let Some((at, words, change)) = state
                && let Pick::One(i) = self.resolve_toks(&t[j..at])
            {
                let label = self.index.things[i].label.clone();
                let says = change.sentence(&label, crate::format::TempUnit::Celsius);
                self.ask(format!("To start it when {label} changes, say \"when {says}\"."));
                return Some(at + words);
            }
        }
        if let Some(end) = self.try_value_change(t, j, limit) {
            return Some(end);
        }
        let (verb_at, words, change) = (j + 1..limit).find_map(|v| {
            CHANGES
                .iter()
                .find(|(words, _)| self.lex.seq(t, v, words))
                .map(|(words, change)| (v, words.len(), *change))
        })?;
        // Only a device's name comes before the verb.
        if (j..verb_at).any(|k| {
            let gi = t[k];
            (self.lex.kind(gi) == TokKind::Punct && !self.lex.quoted(gi))
                || matches!(
                    self.lex.word(gi),
                    "and" | "then" | "if" | "when" | "only" | "at" | "is" | "are" | "turn" | "switch"
                )
        }) {
            return None;
        }
        let end = verb_at + words;
        let text = self.text_range(t, j, verb_at);
        match self.resolve_toks(&t[j..verb_at]) {
            Pick::One(i) => {
                let thing = &self.index.things[i];
                if thing.reports_any(&[change.schema()]).is_none() {
                    let what = change.sentence("it", crate::format::TempUnit::Celsius);
                    self.ask(format!("{} can't tell the hub when {what}.", thing.label));
                    return Some(end);
                }
                let trigger = ParsedTrigger::DeviceChange {
                    target: thing.path.clone(),
                    label: thing.label.clone(),
                    change,
                };
                let source = self.text_range(t, j, end);
                self.record_trigger(trigger, None, &source);
            }
            Pick::Many(list) => self.ask(self.ambiguous_question(&text, &list)),
            Pick::None => self.ask(self.unknown_question(&text)),
        }
        Some(end)
    }

    /// `Visits reaches 5`, `Volume goes above 50`: a counter or number in the hub starts the
    /// routine. `Tea timer finishes` and `House mode changes` can't start one yet, and say so.
    fn try_value_change(&mut self, t: &[usize], j: usize, limit: usize) -> Option<usize> {
        use crate::model::DeviceChange;
        enum Said {
            Reaches,
            Above,
            Below,
            Finishes,
            Changes,
        }
        const PHRASES: &[(&[&str], u8)] = &[
            (&["reaches"], 0),
            (&["gets", "to"], 0),
            (&["goes", "above"], 1),
            (&["goes", "over"], 1),
            (&["rises", "above"], 1),
            (&["gets", "above"], 1),
            (&["goes", "below"], 2),
            (&["goes", "under"], 2),
            (&["drops", "below"], 2),
            (&["falls", "below"], 2),
            (&["gets", "below"], 2),
            (&["finishes"], 3),
            (&["ends"], 3),
            (&["is", "done"], 3),
            (&["is", "finished"], 3),
            (&["runs", "out"], 3),
            (&["changes"], 4),
        ];
        let (at, len, said) = (j + 1..limit).find_map(|v| {
            PHRASES.iter().find(|(words, _)| self.lex.seq(t, v, words)).map(|(words, kind)| {
                let said = match kind {
                    0 => Said::Reaches,
                    1 => Said::Above,
                    2 => Said::Below,
                    3 => Said::Finishes,
                    _ => Said::Changes,
                };
                (v, words.len(), said)
            })
        })?;
        // Only a device's name comes before the words.
        if (j..at).any(|k| {
            let gi = t[k];
            (self.lex.kind(gi) == TokKind::Punct && !self.lex.quoted(gi))
                || matches!(self.lex.word(gi), "and" | "then" | "if" | "when" | "only" | "at" | "is" | "are")
        }) {
            return None;
        }
        let text = self.text_range(t, j, at);
        let i = match self.resolve_toks(&t[j..at]) {
            Pick::One(i) => i,
            Pick::Many(list) => {
                self.ask(self.ambiguous_question(&text, &list));
                return Some(t.len());
            }
            Pick::None => return None,
        };
        let thing = self.index.things[i].clone();
        let counter = thing.reports_any(&["helper.counter@1"]).is_some();
        let number = thing.reports_any(&["helper.number@1"]).is_some();
        let label = thing.label.clone();
        let whole = self.whole_number(t, at + len);
        let change = match (said, whole) {
            (Said::Finishes, _) => {
                self.refuse_with_way_forward(format!(
                    "I can't start a routine when {label} finishes yet. Start it at a time, or when a device turns on or off."
                ));
                return Some(t.len());
            }
            (Said::Changes, _) => {
                let instead = if counter || number {
                    format!("say \"when {label} goes above\" a number")
                } else {
                    format!("use \"only if {label} is ...\" with another trigger")
                };
                self.refuse_with_way_forward(format!("I can't start a routine when {label} changes yet: {instead}."));
                return Some(t.len());
            }
            _ if !counter && !number => return None,
            (_, None) => {
                self.ask(format!("Which number should {label} reach? Say it in digits, like 5."));
                return Some(t.len());
            }
            (Said::Reaches, Some((n, _))) if counter => DeviceChange::CountReaches(n),
            (Said::Reaches | Said::Above, Some((n, _))) => DeviceChange::ValueAbove { counter, threshold: n },
            (Said::Below, Some((n, _))) => DeviceChange::ValueBelow { counter, threshold: n },
        };
        let end = whole.map_or(at + len, |(_, end)| end);
        let trigger = ParsedTrigger::DeviceChange { target: thing.path.clone(), label, change };
        let source = self.text_range(t, j, end);
        self.record_trigger(trigger, None, &source);
        Some(end)
    }

    fn try_motion(&mut self, t: &[usize], j: usize) -> Option<usize> {
        let gi = t[j];
        if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) || self.lex.kind(gi) == TokKind::Punct {
            return None;
        }
        let word = self.lex.word(gi).to_owned();
        if !matches!(word.as_str(), "motion" | "movement") {
            return None;
        }
        let mut k = j + 1;
        if matches!(self.w(t, k), "is" | "was" | "gets") {
            k += 1;
        }
        if matches!(
            self.w(t, k),
            "detected" | "sensed" | "seen" | "triggered" | "present"
        ) {
            k += 1;
        }
        let mut has_in = false;
        if matches!(self.w(t, k), "in" | "inside") {
            has_in = true;
            k += 1;
        }
        let end = self.phrase_end(t, k, 4);
        if !has_in && end == k {
            let choices = self.motion_room_choices();
            self.ask_with("In which room should I watch for motion?".to_owned(), choices);
            return Some(k.max(j + 1));
        }
        let source = self.text_range(t, j, end);
        let room = if end > k {
            let mut chosen: Option<String> = None;
            let mut len = end - k;
            while len > 0 {
                let text = self.text_range(t, k, k + len);
                if let Ok(room) = self.pick_room(&text) {
                    chosen = Some(room);
                    break;
                }
                len -= 1;
            }
            match chosen {
                Some(room) => Ok(room),
                None => Err(format!(
                    "Which room is \"{}\"? I found no matching room.",
                    clip(&display_phrase(&source), 32)
                )),
            }
        } else {
            match self.lone_room() {
                Some(room) => Ok(room),
                None => Err("In which room should I watch for motion?".to_owned()),
            }
        };
        match room {
            Ok(room) => {
                self.record_trigger(ParsedTrigger::Motion { room }, None, &source);
            }
            Err(question) => {
                let choices = self.motion_room_choices();
                self.ask_with(question, choices);
            }
        }
        Some(end.max(j + 1))
    }

    /// Rooms whose things report `schema`, in name order.
    fn rooms_reporting(&self, schema: &str) -> Vec<String> {
        let mut rooms: Vec<String> = self
            .things
            .iter()
            .filter(|thing| thing.schemas_emitted.iter().any(|s| s == schema))
            .filter_map(|thing| rooms::room_of_with_names(thing, self.layout, self.room_names))
            .filter(|room| !room.is_empty() && !is_noise_room(room))
            .collect();
        rooms.sort();
        rooms.dedup();
        rooms
    }

    /// One answer per room that has a motion sensor.
    fn motion_room_choices(&self) -> Vec<ParsedChoice> {
        self.rooms_reporting("motion@1")
            .into_iter()
            .take(6)
            .map(|room| {
                ParsedChoice::trigger(room.clone(), ParsedTrigger::Motion { room })
            })
            .collect()
    }

    /// One answer per room that has an occupancy sensor, keeping `minutes`.
    fn vacancy_room_choices(&self, minutes: u16) -> Vec<ParsedChoice> {
        self.rooms_reporting("occupancy@1")
            .into_iter()
            .take(6)
            .map(|room| {
                ParsedChoice::trigger(room.clone(), ParsedTrigger::VacantFor { room, minutes })
            })
            .collect()
    }

    /// Common vacancy lengths for `room`.
    fn vacancy_minute_choices(room: &str) -> Vec<ParsedChoice> {
        [5_u16, 10, 15, 30]
            .into_iter()
            .map(|minutes| {
                ParsedChoice::trigger(
                    format!("{minutes} min"),
                    ParsedTrigger::VacantFor {
                        room: room.to_owned(),
                        minutes,
                    },
                )
            })
            .collect()
    }

    fn try_vacancy(&mut self, t: &[usize], j: usize) -> Option<(usize, usize)> {
        let gi = t[j];
        if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) || self.lex.kind(gi) == TokKind::Punct {
            return None;
        }
        let state = self.lex.word(gi).to_owned();
        if !matches!(state.as_str(), "vacant" | "empty" | "unoccupied") {
            return None;
        }
        let n = t.len();
        let p1 = self.w(t, j.wrapping_sub(1)).to_owned();
        let mut room_range: Option<(usize, usize)> = None;
        let start;
        if j >= 1 && matches!(p1.as_str(), "is" | "are") {
            let s = self.phrase_start(t, j - 1);
            room_range = Some((s, j - 1));
            start = s;
        } else if j >= 2 && p1 == "been" && self.w(t, j - 2) == "has" {
            let s = self.phrase_start(t, j - 2);
            room_range = Some((s, j - 2));
            start = s;
        } else if j >= 3
            && self.unit_minutes(&p1).is_some()
            && self.num_at(t, j - 2).is_some()
            && self.w(t, j - 3) == "after"
        {
            start = j - 3;
        } else {
            return None;
        }

        let mut end = j + 1;
        let mut minutes: Option<u32> = None;
        if end < n && self.w(t, end) == "for" {
            match self.read_duration(t, end + 1) {
                Some((value, next)) => {
                    minutes = Some(value);
                    end = next;
                }
                None => {
                    if self.num_at(t, end + 1).is_some() {
                        let phrase = self.text_range(t, end, end + 3);
                        self.ask(format!(
                            "Is \"{}\" in minutes or hours? I need a duration in minutes.",
                            clip(&display_phrase(&phrase), 24)
                        ));
                        end += 2;
                    }
                }
            }
        }

        let source = self.text_range(t, start, end);
        let room = match room_range {
            Some((a, b)) => {
                let text = self.text_range(t, a, b);
                self.pick_room(&text)
            }
            None => match self.lone_room() {
                Some(room) => Ok(room),
                None => Err(format!(
                    "Which room should I watch for vacancy? I couldn't tell from \"{}\".",
                    clip(&display_phrase(&source), 32)
                )),
            },
        };
        let room = match room {
            Ok(room) => room,
            Err(question) => {
                let keep = minutes
                    .and_then(|m| u16::try_from(m).ok())
                    .filter(|m| *m >= 1)
                    .unwrap_or(10);
                let choices = self.vacancy_room_choices(keep);
                self.ask_with(question, choices);
                return Some((start, end.max(j + 1)));
            }
        };
        let minutes = match minutes.and_then(|m| u16::try_from(m).ok()) {
            Some(m) if m >= 1 => m,
            _ => {
                self.ask_with(
                    format!("For how many minutes should {room} be vacant?"),
                    Self::vacancy_minute_choices(&room),
                );
                return Some((start, end.max(j + 1)));
            }
        };
        self.record_trigger(ParsedTrigger::VacantFor { room, minutes }, None, &source);
        Some((start, end.max(j + 1)))
    }

    fn try_nobody_home(&mut self, t: &[usize], j: usize) -> Option<usize> {
        let gi = t[j];
        if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) || self.lex.kind(gi) == TokKind::Punct {
            return None;
        }
        let word = self.lex.word(gi).to_owned();
        let n = t.len();
        let end = if word == "nobody" && self.w(t, j + 1) == "is" && self.w(t, j + 2) == "home" {
            j + 3
        } else if (word == "nobody" || word == "nobody's") && self.w(t, j + 1) == "home" {
            j + 2
        } else if word == "no"
            && self.w(t, j + 1) == "one"
            && self.w(t, j + 2) == "is"
            && self.w(t, j + 3) == "home"
        {
            j + 4
        } else {
            return None;
        };

        let mut end = end;
        let mut minutes: Option<u32> = None;
        if end < n
            && self.w(t, end) == "for"
            && let Some((value, next)) = self.read_duration(t, end + 1)
        {
            minutes = Some(value);
            end = next;
        }

        let source = self.text_range(t, j, end);
        let room = match &self.index.root_room {
            Some(room) => room.clone(),
            None => {
                let keep = minutes
                    .and_then(|m| u16::try_from(m).ok())
                    .filter(|m| *m >= 1)
                    .unwrap_or(10);
                let choices = self.vacancy_room_choices(keep);
                self.ask_with(
                    "Which room should I watch for vacancy? I couldn't find a sensor for the whole home."
                        .to_owned(),
                    choices,
                );
                return Some(end.max(j + 1));
            }
        };
        let minutes = match minutes.and_then(|m| u16::try_from(m).ok()) {
            Some(m) if m >= 1 => m,
            _ => {
                self.ask_with(
                    format!("For how many minutes should {room} be vacant?"),
                    Self::vacancy_minute_choices(&room),
                );
                return Some(end.max(j + 1));
            }
        };
        self.record_trigger(ParsedTrigger::VacantFor { room, minutes }, None, &source);
        Some(end.max(j + 1))
    }

    fn try_sunset(&mut self, t: &[usize], j: usize) -> Option<(usize, usize)> {
        let gi = t[j];
        if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) || self.lex.kind(gi) == TokKind::Punct {
            return None;
        }
        let word = self.lex.word(gi).to_owned();
        let mut start;
        let mut end;
        let mut offset: i64 = 0;
        let rise = matches!(word.as_str(), "sunrise" | "sunup")
            || (word == "sun" && matches!(self.w(t, j + 1), "rises" | "comes"));
        let event = if rise { "sunrise" } else { "sunset" };

        if matches!(word.as_str(), "sunset" | "sunrise" | "sunup") {
            if self.looks_conditional(t, j) {
                return None;
            }
            let prev = self.w(t, j.wrapping_sub(1)).to_owned();
            match prev.as_str() {
                "at" => {
                    start = j - 1;
                }
                "after" | "before" => {
                    let negative = prev == "before";
                    match self.read_duration_back(t, j - 1) {
                        Some((ds, value)) => {
                            start = ds;
                            offset = if negative {
                                -i64::from(value)
                            } else {
                                i64::from(value)
                            };
                        }
                        None => {
                            // "Before sunset" with no amount is not "at sunset": ask how long.
                            start = self.absorb_schedule(t, j - 1);
                            let sun = |offset_min: i16| {
                                if rise {
                                    ParsedTrigger::Sunrise { offset_min }
                                } else {
                                    ParsedTrigger::Sunset { offset_min }
                                }
                            };
                            let step: i16 = if negative { -30 } else { 30 };
                            let direction = if negative { "before" } else { "after" };
                            self.ask_with(
                                format!(
                                    "How long {direction} {event} should it start? Say it like \"30 minutes {direction} {event}\"."
                                ),
                                vec![
                                    ParsedChoice::trigger(format!("At {event}"), sun(0)),
                                    ParsedChoice::trigger(
                                        format!("30 minutes {direction} {event}"),
                                        sun(step),
                                    ),
                                ],
                            );
                            return Some((start, j + 1));
                        }
                    }
                }
                _ => return None,
            }
            end = j + 1;
            // `sunset plus 30 minutes`, `sunrise minus 15 minutes`.
            if prev == "at"
                && matches!(self.w(t, end), "plus" | "minus")
                && let Some((value, next)) = self.read_duration(t, end + 1)
            {
                let value = i64::from(value);
                offset = if self.w(t, end) == "minus" { -value } else { value };
                end = next;
            }
        } else if word == "sun" && self.w(t, j + 1) == "sets" {
            start = j;
            end = j + 2;
        } else if word == "sun" && self.w(t, j + 1) == "goes" && self.w(t, j + 2) == "down" {
            start = j;
            end = j + 3;
        } else if word == "sun" && self.w(t, j + 1) == "rises" {
            start = j;
            end = j + 2;
        } else if word == "sun" && self.w(t, j + 1) == "comes" && self.w(t, j + 2) == "up" {
            start = j;
            end = j + 3;
        } else {
            return None;
        }

        start = self.absorb_schedule(t, start);
        end = self.absorb_schedule_after(t, end);
        let source = self.text_range(t, start, end);
        let sun = |offset_min: i16| {
            if rise {
                ParsedTrigger::Sunrise { offset_min }
            } else {
                ParsedTrigger::Sunset { offset_min }
            }
        };

        // The hub starts up to two hours before the sun crosses the horizon (from the sun's own
        // forecast), or waits up to an hour after it.
        let offset_min = i16::try_from(offset).unwrap_or(i16::MAX);
        if offset_min < -MAX_SUN_BEFORE_MIN {
            self.ask_with(
                format!("Totem can start up to two hours before {event}. How early should it start?"),
                vec![
                    ParsedChoice::trigger(format!("At {event}"), sun(0)),
                    ParsedChoice::trigger(format!("2 hours before {event}"), sun(-MAX_SUN_BEFORE_MIN)),
                ],
            );
            return Some((start, end.max(j + 1)));
        }
        if offset_min > MAX_SUN_OFFSET_MIN {
            self.ask_with(
                format!("Totem can wait up to an hour after {event}. How long should it wait?"),
                vec![
                    ParsedChoice::trigger(format!("At {event}"), sun(0)),
                    ParsedChoice::trigger(format!("1 hour after {event}"), sun(MAX_SUN_OFFSET_MIN)),
                ],
            );
            return Some((start, end.max(j + 1)));
        }
        self.record_trigger(sun(offset_min), None, &source);
        Some((start, end.max(j + 1)))
    }

    fn try_clock(&mut self, t: &[usize], j: usize) -> Option<(usize, usize)> {
        let gi = t[j];
        if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) {
            return None;
        }
        if self.lex.word(gi) != "at" {
            return None;
        }
        let (read, end) = self.read_clock(t, j + 1);
        match read {
            ClockRead::Missing => None,
            ClockRead::Ok(hour, minute) => {
                let start = self.absorb_schedule(t, j);
                let end = self.absorb_schedule_after(t, end);
                let source = self.text_range(t, start, end);
                self.record_trigger(ParsedTrigger::TimeOfDay { hour, minute }, None, &source);
                // `at 7am and 8pm`: two times are two triggers.
                if self.w(t, end) == "and"
                    && let (ClockRead::Ok(h2, m2), second_end) = self.read_clock(t, end + 1)
                {
                    let second = self.text_range(t, end + 1, second_end);
                    self.record_trigger(ParsedTrigger::TimeOfDay { hour: h2, minute: m2 }, None, &second);
                    return Some((start, second_end));
                }
                Some((start, end.max(j + 1)))
            }
            ClockRead::Ambiguous(hour, minute) => {
                let start = self.absorb_schedule(t, j);
                let source = self.raw_range(t, start, end);
                let minute = minute as u8;
                let morning_hour = (hour % 12) as u8;
                let evening_hour = (hour % 12 + 12) as u8;
                let morning = format_time_12h(morning_hour, minute);
                let evening = format_time_12h(evening_hour, minute);
                let at = |hour: u8| ParsedTrigger::TimeOfDay { hour, minute };
                self.ask_with(
                    format!(
                        "Do you mean {morning} or {evening}? \"{}\" is ambiguous.",
                        clip(&display_phrase(&source), 24)
                    ),
                    vec![
                        ParsedChoice::trigger(morning.clone(), at(morning_hour)),
                        ParsedChoice::trigger(evening.clone(), at(evening_hour)),
                    ],
                );
                Some((start, end.max(j + 1)))
            }
            ClockRead::Invalid => {
                let start = self.absorb_schedule(t, j);
                let source = self.raw_range(t, start, end);
                self.ask(format!(
                    "What time does \"{}\" mean? I need a time like 7:30 PM or 19:30.",
                    clip(&display_phrase(&source), 24)
                ));
                Some((start, end.max(j + 1)))
            }
        }
    }

    fn try_vague_time(&mut self, t: &[usize], j: usize) -> Option<usize> {
        let word = self.w(t, j).to_owned();
        if !self.lex.quoted(t[j]) && matches!(word.as_str(), "tomorrow" | "today" | "tonight") {
            self.ask(format!(
                "A routine runs every day or on the days you name, not just {word}. Say a time, like \"At 7 AM\"."
            ));
            return Some(j + 1);
        }
        if word == "in"
            && let Some((_, end)) = self.read_duration(t, j + 1)
        {
            let phrase = self.raw_range(t, j, end);
            self.ask(format!(
                "A routine can't start \"{}\". Say a time, like \"At 7 AM\".",
                clip(&phrase, 24)
            ));
            return Some(end);
        }
        for words in VAGUE_TIMES {
            if self.lex.seq(t, j, words) {
                let end = j + words.len();
                let phrase = self.text_range(t, j, end);
                self.ask(format!(
                    "What time should this run? I can't tell what \"{}\" means.",
                    clip(&display_phrase(&phrase), 24)
                ));
                return Some(end);
            }
        }
        None
    }

    // -- condition detectors ---------------------------------------------

    fn try_bare_condition(&mut self, t: &[usize], j: usize) -> Option<usize> {
        let gi = t[j];
        if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) || self.lex.kind(gi) == TokKind::Punct {
            return None;
        }
        let w0 = self.lex.word(gi).to_owned();
        let w1 = self.w(t, j + 1).to_owned();
        let w2 = self.w(t, j + 2).to_owned();
        let w3 = self.w(t, j + 3).to_owned();

        let found: Option<(ParsedCondition, usize)> = if w0 == "after"
            && (w1 == "dark" || (w1 == "sunset" && self.looks_conditional(t, j + 1)))
        {
            Some((ParsedCondition::AfterSunset, j + 2))
        } else if (w0 == "during" || w0 == "in") && w1 == "the" && (w2 == "day" || w2 == "daytime")
        {
            Some((ParsedCondition::Daytime, j + 3))
        } else if w0 == "during" && (w1 == "day" || w1 == "daytime") {
            Some((ParsedCondition::Daytime, j + 2))
        } else if w0 == "it's" && w1 == "dark" {
            Some((ParsedCondition::AfterSunset, j + 2))
        } else if w0 == "it's" && (w1 == "daytime" || w1 == "daylight") {
            Some((ParsedCondition::Daytime, j + 2))
        } else if w0 == "it's" && w1 == "after" && (w2 == "sunset" || w2 == "dark") {
            Some((ParsedCondition::AfterSunset, j + 3))
        } else if w0 == "it"
            && w1 == "is"
            && (w2 == "dark" || (w2 == "after" && (w3 == "sunset" || w3 == "dark")))
        {
            let end = if w2 == "dark" { j + 3 } else { j + 4 };
            Some((ParsedCondition::AfterSunset, end))
        } else if w0 == "it" && w1 == "is" && (w2 == "daytime" || w2 == "daylight") {
            Some((ParsedCondition::Daytime, j + 3))
        } else if let Some((occupied, end)) = self.household_words(t, j) {
            match self.household_path() {
                Some(path) => Some((
                    ParsedCondition::DeviceState {
                        target: path,
                        schema: "presence.house@1".to_owned(),
                        field: "occupied".to_owned(),
                        value: json!(occupied),
                    },
                    end,
                )),
                None => {
                    self.ask("Nothing on your hub follows who is home, so I can't check that.".to_owned());
                    return Some(end);
                }
            }
        } else {
            None
        };

        let (condition, end) = found?;
        let source = self.text_range(t, j, end);
        self.push_condition(condition, None, &source);
        Some(end)
    }

    /// `someone is home`, `anyone's home`, `nobody is home`, `everyone is away`: `(occupied, end)`.
    fn household_words(&self, t: &[usize], j: usize) -> Option<(bool, usize)> {
        let w = |k: usize| self.w(t, j + k).to_owned();
        let (who, mut k) = (w(0), 1);
        let someone = matches!(who.as_str(), "someone" | "somebody" | "anyone" | "anybody");
        let nobody = matches!(who.as_str(), "nobody" | "noone");
        let everyone = matches!(who.as_str(), "everyone" | "everybody");
        if !(someone || nobody || everyone) {
            return None;
        }
        if matches!(w(k).as_str(), "is" | "are" | "has") {
            k += 1;
        }
        // Only the readings that say exactly whether anyone is home: "someone is home" (or
        // "nobody is home") and "everyone is away". "Everyone is home" and "someone is away"
        // say something the hub can't check.
        match w(k).as_str() {
            "home" | "in" if someone => Some((true, j + k + 1)),
            "home" | "in" if nobody => Some((false, j + k + 1)),
            "away" | "out" | "gone" | "left" if everyone => Some((false, j + k + 1)),
            _ => None,
        }
    }

    /// The thing that reports whether anyone is home, if the hub has one.
    fn household_path(&self) -> Option<String> {
        self.index
            .things
            .iter()
            .find(|thing| thing.emitted.iter().any(|s| s == "presence.house@1"))
            .map(|thing| thing.path.clone())
    }

    fn strip_filler(&self, t: &[usize], p: usize, n: usize) -> usize {
        let mut k = p;
        while k < n {
            let gi = t[k];
            if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) {
                break;
            }
            if self.lex.kind(gi) == TokKind::Punct {
                break;
            }
            if !CONDITION_FILLERS.contains(&self.lex.word(gi)) {
                break;
            }
            k += 1;
        }
        k
    }

    fn try_window(
        &self,
        t: &[usize],
        k: usize,
        n: usize,
    ) -> Option<Result<(ParsedCondition, usize), (String, usize)>> {
        if k >= n {
            return None;
        }
        let word = self.w(t, k).to_owned();
        let keyword = word == "between" || word == "from";
        let first = if keyword { k + 1 } else { k };
        let (r1, e1) = self.read_clock(t, first);
        let (h1, m1) = match r1 {
            ClockRead::Ok(h, m) => (h, m),
            ClockRead::Missing => return None,
            ClockRead::Ambiguous(hour, minute) => {
                if !keyword {
                    return None;
                }
                let morning = format_time_12h((hour % 12) as u8, minute as u8);
                let evening = format_time_12h((hour % 12 + 12) as u8, minute as u8);
                return Some(Err((
                    format!(
                        "Do you mean {morning} or {evening}? I need a start time for the window."
                    ),
                    e1.max(first + 1),
                )));
            }
            ClockRead::Invalid => {
                if !keyword {
                    return None;
                }
                return Some(Err((
                    "What start time should the window use? I need a time like 7:30 PM.".to_owned(),
                    e1.max(first + 1),
                )));
            }
        };
        if e1 >= n {
            return None;
        }
        let sep = self.w(t, e1).to_owned();
        if !WINDOW_SEPARATORS.contains(&sep.as_str()) {
            return None;
        }
        let (r2, e2) = self.read_clock(t, e1 + 1);
        let (h2, m2) = match r2 {
            ClockRead::Ok(h, m) => (h, m),
            ClockRead::Missing => return None,
            ClockRead::Ambiguous(hour, minute) => {
                let morning = format_time_12h((hour % 12) as u8, minute as u8);
                let evening = format_time_12h((hour % 12 + 12) as u8, minute as u8);
                return Some(Err((
                    format!(
                        "Do you mean {morning} or {evening}? I need an end time for the window."
                    ),
                    e2.max(e1 + 2),
                )));
            }
            ClockRead::Invalid => {
                return Some(Err((
                    "What end time should the window use? I need a time like 7:30 PM.".to_owned(),
                    e2.max(e1 + 2),
                )));
            }
        };
        Some(Ok((
            ParsedCondition::TimeWindow {
                from_hour: h1,
                from_minute: m1,
                to_hour: h2,
                to_minute: m2,
            },
            e2,
        )))
    }

    fn try_device(&self, t: &[usize], k: usize, n: usize) -> Option<DeviceTry> {
        let mut m = k;
        while m < n {
            let gi = t[m];
            if !self.lex.quoted(gi)
                && !self.lex.is_quote_tok(gi)
                && self.lex.kind(gi) != TokKind::Punct
                && matches!(self.lex.word(gi), "is" | "are" | "isn't" | "aren't")
            {
                break;
            }
            m += 1;
        }
        if m >= n || m == k {
            return None;
        }
        let target_text = self.text_range(t, k, m);
        let mut negations: Vec<usize> = Vec::new();
        if self.is_negation(t[m]) {
            negations.push(t[m]);
        }
        let mut s = m + 1;
        while s < n && self.is_negation(t[s]) {
            negations.push(t[s]);
            s += 1;
        }
        if s >= n {
            return None;
        }
        let word = self.w(t, s).to_owned();
        // A number, counter or choice that lives in the hub: `Volume is above 40`, `House mode
        // is away`.
        if let Pick::One(i) = self.resolve_toks(&t[k..m]) {
            let thing = &self.index.things[i];
            let value_schema = thing.reports_any(&["helper.number@1", "helper.counter@1"]);
            let above = matches!(word.as_str(), "above" | "over" | "more");
            let below = matches!(word.as_str(), "below" | "under" | "less");
            if let Some(schema) = value_schema.filter(|_| above || below) {
                let mut p = s + 1;
                if self.w(t, p) == "than" {
                    p += 1;
                }
                if let Some((threshold, end)) = self.whole_number(t, p) {
                    let op = if above { "gt" } else { "lt" };
                    let condition = ParsedCondition::DeviceState {
                        target: thing.path.clone(),
                        schema,
                        field: "value".to_owned(),
                        value: json!({ "op": op, "threshold": threshold }),
                    };
                    return Some(DeviceTry { end, outcome: Ok((condition, None)), negations });
                }
            }
            if let Some(schema) = thing.reports_any(&["helper.select@1"]) {
                let mut end = s;
                while end < n
                    && self.lex.kind(t[end]) != TokKind::Punct
                    && !matches!(self.w(t, end), "and" | "then" | "but" | "or")
                {
                    end += 1;
                }
                if end > s {
                    let option = self.lex.raw(self.lex.tok_start(t[s]), self.lex.tok_end(t[end - 1]));
                    let condition = ParsedCondition::DeviceState {
                        target: thing.path.clone(),
                        schema,
                        field: "option".to_owned(),
                        value: json!(option),
                    };
                    return Some(DeviceTry { end, outcome: Ok((condition, None)), negations });
                }
            }
        }
        let (field, value, end): (&str, Value, usize) = match word.as_str() {
            "on" => ("on", json!(true), s + 1),
            "off" => ("on", json!(false), s + 1),
            "locked" => ("locked", json!(true), s + 1),
            "unlocked" => ("locked", json!(false), s + 1),
            "open" | "opened" => ("open", json!(true), s + 1),
            "closed" => ("open", json!(false), s + 1),
            "above" | "over" | "brighter" | "more" | "below" | "under" | "dimmer" | "less" => {
                let op = if matches!(word.as_str(), "above" | "over" | "brighter" | "more") {
                    "gt"
                } else {
                    "lt"
                };
                let mut p = s + 1;
                if self.w(t, p) == "than" {
                    p += 1;
                }
                let (read, next) = self.read_level(t, p);
                let degrees = matches!(self.w(t, next), "degrees" | "degree" | "°c" | "c" | "celsius");
                match read {
                    LevelRead::Bare(v) if degrees => {
                        ("celsius", json!({ "op": op, "threshold": v as f64 }), next + 1)
                    }
                    LevelRead::Pct(v) => ("level", json!({ "op": op, "threshold": v }), next),
                    LevelRead::Bare(v) => {
                        return Some(DeviceTry {
                            end: next.max(p + 1),
                            outcome: Err(format!(
                                "What percentage should \"{}\" be compared with? \"{v}\" has no % sign.",
                                clip(&display_phrase(&target_text), 24)
                            )),
                            negations,
                        });
                    }
                    LevelRead::Missing => {
                        return Some(DeviceTry {
                            end: p.max(s + 1),
                            outcome: Err(format!(
                                "What percentage should \"{}\" be compared with?",
                                clip(&display_phrase(&target_text), 24)
                            )),
                            negations,
                        });
                    }
                }
            }
            _ => return None,
        };

        let candidates: &[&str] = match field {
            "on" => &["switch@1", "brightness@1", "outlet@1", "fan@1"],
            "locked" => &["lock@1"],
            "open" => &["contact@1", "cover@1", "blind@1"],
            "celsius" => &["temperature@1"],
            _ => &["brightness@1"],
        };

        let outcome = match self.resolve_toks(&t[k..m]) {
            Pick::One(i) => {
                let thing = &self.index.things[i];
                match thing.reports_any(candidates) {
                    Some(schema) => Ok((
                        ParsedCondition::DeviceState {
                            target: thing.path.clone(),
                            schema: schema.clone(),
                            field: field.to_owned(),
                            value,
                        },
                        None,
                    )),
                    None => Err(format!(
                        "{} doesn't report {}, so I can't check it.",
                        thing.label,
                        state_word(field)
                    )),
                }
            }
            Pick::Many(list) => Err(self.ambiguous_question(&target_text, &list)),
            Pick::None => Err(self.unknown_question(&target_text)),
        };
        Some(DeviceTry { end, outcome, negations })
    }

    /// Daylight or dark: `it is dark`, `it's daytime`, `after sunset`, `the sun is up`, with
    /// any `not` read between where the phrase starts and the word that says it.
    fn try_sun_day(&self, t: &[usize], k: usize, n: usize) -> Option<(ParsedCondition, usize, Vec<usize>)> {
        let negations_before = |i: usize| -> Vec<usize> {
            (k..i).map(|j| t[j]).filter(|gi| self.is_negation(*gi)).collect()
        };
        let mut i = k;
        while i < n {
            let gi = t[i];
            if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) {
                i += 1;
                continue;
            }
            let word = self.lex.word(gi).to_owned();
            if word == "dark" {
                return Some((ParsedCondition::AfterSunset, i + 1, negations_before(i)));
            }
            if word == "daytime" || word == "daylight" {
                return Some((ParsedCondition::Daytime, i + 1, negations_before(i)));
            }
            if word == "day" {
                let preceded = (k..i).any(|j| matches!(self.w(t, j), "during" | "in" | "the"));
                if preceded {
                    return Some((ParsedCondition::Daytime, i + 1, negations_before(i)));
                }
            }
            if word == "sunset" {
                if i > k && self.w(t, i - 1) == "after" {
                    return Some((ParsedCondition::AfterSunset, i + 1, negations_before(i)));
                }
                return None;
            }
            if word == "sun" && matches!(self.w(t, i + 1), "is" | "isn't") {
                let mut negations = negations_before(i);
                let mut j = i + 1;
                while j < n && (self.w(t, j) == "is" || self.is_negation(t[j])) {
                    if self.is_negation(t[j]) {
                        negations.push(t[j]);
                    }
                    j += 1;
                }
                match self.w(t, j) {
                    "up" | "above" | "out" => return Some((ParsedCondition::Daytime, j + 1, negations)),
                    "down" | "below" => return Some((ParsedCondition::AfterSunset, j + 1, negations)),
                    _ => {}
                }
            }
            i += 1;
        }
        None
    }

    fn try_condition_prefix(&mut self, t: &[usize], p: usize, n: usize) -> Option<usize> {
        let mut k = self.strip_filler(t, p, n);
        // `not between 6am and 9am`, `it isn't dark`.
        let mut negations: Vec<usize> = Vec::new();
        while k < n && self.is_negation(t[k]) {
            negations.push(t[k]);
            k = self.strip_filler(t, k + 1, n);
        }
        if k >= n {
            return None;
        }

        if let Some(result) = self.try_window(t, k, n) {
            return Some(match result {
                Ok((condition, end)) => {
                    let source = self.raw_range(t, p, end);
                    self.push_condition_negated(condition, None, &source, &negations);
                    end.max(p + 1)
                }
                Err((question, end)) => {
                    self.ask(question);
                    end.max(p + 1)
                }
            });
        }

        // `someone is home`, `everyone is away`, `nobody is home`.
        if let Some((occupied, end)) = self.household_words(t, k) {
            let source = self.raw_range(t, p, end);
            match self.household_path() {
                Some(path) => {
                    let condition = ParsedCondition::DeviceState {
                        target: path,
                        schema: "presence.house@1".to_owned(),
                        field: "occupied".to_owned(),
                        value: json!(occupied),
                    };
                    self.push_condition_negated(condition, None, &source, &negations);
                }
                None => {
                    self.used_negations(&negations);
                    self.ask("Nothing on your hub follows who is home, so I can't check that.".to_owned());
                }
            }
            return Some(end.max(p + 1));
        }

        if let Some(device) = self.try_device(t, k, n) {
            let mut all = negations.clone();
            all.extend(device.negations.iter().copied());
            match device.outcome {
                Ok((condition, detail)) => {
                    let source = self.raw_range(t, p, device.end);
                    self.push_condition_negated(condition, detail, &source, &all);
                    return Some(device.end.max(p + 1));
                }
                Err(question) => {
                    if let Some((condition, end, inner)) = self.try_sun_day(t, k, n) {
                        let mut all = negations.clone();
                        all.extend(inner);
                        let source = self.raw_range(t, p, end);
                        self.push_condition_negated(condition, None, &source, &all);
                        return Some(end.max(p + 1));
                    }
                    self.used_negations(&all);
                    self.ask(question);
                    return Some(device.end.max(p + 1));
                }
            }
        }

        if let Some((condition, end, inner)) = self.try_sun_day(t, k, n) {
            let mut all = negations.clone();
            all.extend(inner);
            let source = self.raw_range(t, p, end);
            self.push_condition_negated(condition, None, &source, &all);
            return Some(end.max(p + 1));
        }

        None
    }

    fn parse_conditions(&mut self, t: &[usize]) {
        let n = t.len();
        let mut p = 0;
        let mut leftovers: Vec<usize> = Vec::new();
        while p < n {
            let gi = t[p];
            if self.is_sep_tok(gi) {
                p += 1;
                continue;
            }
            match self.try_condition_prefix(t, p, n) {
                Some(end) if end > p => p = end,
                _ => {
                    leftovers.push(gi);
                    p += 1;
                }
            }
        }
        if !leftovers.is_empty() {
            for chunk in self.split_actions(&leftovers) {
                let before = (self.actions.len(), self.conditions.len(), self.questions.len());
                self.handle_chunk(&chunk, false);
                let after = (self.actions.len(), self.conditions.len(), self.questions.len());
                // A phrase that became nothing is never dropped: the routine would then run
                // without a condition the sentence gave it.
                let trimmed = self.trim_chunk(&chunk);
                if before == after && !trimmed.is_empty() {
                    let question = self.cannot_check(&trimmed);
                    self.ask(question);
                }
            }
        }
    }

    /// The refusal for a condition phrase this reader can't check.
    fn cannot_check(&self, chunk: &[usize]) -> String {
        let start = self.strip_filler(chunk, 0, chunk.len()).min(chunk.len().saturating_sub(1));
        let phrase = clip(&display_phrase(&self.raw_range(chunk, start, chunk.len())), 32);
        let one_sided = (0..chunk.len()).any(|i| {
            matches!(self.w(chunk, i), "before" | "after")
                && matches!(self.read_clock(chunk, i + 1).0, ClockRead::Ok(..) | ClockRead::Ambiguous(..))
        });
        if one_sided {
            format!("I can't check \"{phrase}\" on its own. Say a window, like \"between 6 AM and 9 AM\".")
        } else {
            format!("I can't check \"{phrase}\" yet.")
        }
    }

    // -- action parsing ---------------------------------------------------

    /// The one name read whole among `toks`, once quotes, leading determiners and trailing
    /// fillers are set aside.
    fn name_tok(&self, toks: &[usize]) -> Option<&MarkedName> {
        let rest: Vec<usize> = toks.iter().copied().filter(|gi| !self.lex.is_quote_tok(*gi)).collect();
        let plain = |gi: usize| !self.lex.quoted(gi) && self.lex.kind(gi) != TokKind::Name;
        let mut a = 0;
        while a < rest.len() && plain(rest[a]) && DETERMINERS.contains(&self.lex.word(rest[a])) {
            a += 1;
        }
        let mut b = rest.len();
        while b > a && plain(rest[b - 1]) && TRAILERS.contains(&self.lex.word(rest[b - 1])) {
            b -= 1;
        }
        if b != a + 1 {
            return None;
        }
        self.lex.name_at(rest[a])
    }

    /// The device `toks` names: a name read whole is the devices with that name; other words
    /// are matched the way [`Index::resolve`] matches them.
    fn resolve_toks(&self, toks: &[usize]) -> Pick {
        if let Some(name) = self.name_tok(toks)
            && !name.devices.is_empty()
        {
            return collapse(name.devices.clone());
        }
        self.index.resolve(&self.lex.text(toks))
    }

    /// The question for a phrase that names no device: the words that were not understood,
    /// and the names closest to them.
    fn unknown_question(&self, phrase: &str) -> String {
        let shown = display_phrase(phrase);
        let mut question = format!("Which device is \"{}\"? I couldn't find it.", clip(&shown, 32));
        let names = crate::same_name::closest(&shown, self.index.things.iter().map(|t| t.name.as_str()), 3);
        let mut listed: Vec<&str> = Vec::new();
        for name in names {
            let mut trial = listed.clone();
            trial.push(name);
            let lead = if trial.len() == 1 { " The closest name is " } else { " The closest names are " };
            if question.chars().count() + lead.chars().count() + trial.join(", ").chars().count() + 1 > MAX_PHRASE_CHARS {
                break;
            }
            listed = trial;
        }
        if !listed.is_empty() {
            let lead = if listed.len() == 1 { " The closest name is " } else { " The closest names are " };
            question.push_str(&format!("{lead}{}.", listed.join(", ")));
        }
        question
    }

    fn ambiguous_question(&self, phrase: &str, list: &[usize]) -> String {
        let names: Vec<String> = list
            .iter()
            .take(4)
            .map(|i| self.index.things[*i].label.clone())
            .collect();
        let mut joined = names.join(", ");
        if list.len() > 4 {
            joined.push_str(", \u{2026}");
        }
        format!(
            "\"{}\" matches {} devices. Which one: {joined}?",
            clip(&display_phrase(phrase), 24),
            list.len()
        )
    }

    fn incompatible_question(&self, thing: &Indexed, verb: ParsedVerb) -> String {
        format!(
            "{} can't be {}.",
            thing.label,
            verb_past(verb)
        )
    }

    /// Resolution notes are not shown: the clause itself names the device and what happens.
    fn action_detail(&self, _verb: ParsedVerb, _thing: &Indexed, _schema: &str) -> Option<String> {
        None
    }

    fn finish_action(&self, idx: usize, verb: ParsedVerb, level: Option<u8>) -> ChunkOut {
        let thing = &self.index.things[idx];
        if verb == ParsedVerb::SetLevel && level.is_none() {
            return ChunkOut {
                questions: vec![format!("What percentage should {} be set to?", thing.label)],
                ..ChunkOut::default()
            };
        }
        match thing.accepts_any(verb_schemas(verb)) {
            Some(schema) => {
                let action = ParsedAction {
                    verb,
                    target_path: Some(thing.path.clone()),
                    target_label: thing.label.clone(),
                    level_pct: level,
                    message: None,
                    colour: None,
                    wait_seconds: None,
                    request: None,
                };
                let detail = self.action_detail(verb, thing, &schema);
                ChunkOut {
                    action: Some(action),
                    detail,
                    verb: Some(verb),
                    level,
                    ..ChunkOut::default()
                }
            }
            None => ChunkOut {
                questions: vec![self.incompatible_question(thing, verb)],
                ..ChunkOut::default()
            },
        }
    }

    fn split_level(&self, toks: &[usize]) -> (Option<LevelRead>, Vec<usize>) {
        let mut found: Option<(usize, LevelRead)> = None;
        for p in 0..toks.len() {
            let gi = toks[p];
            if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) {
                continue;
            }
            if !matches!(self.lex.word(gi), "to" | "at") {
                continue;
            }
            let (read, _) = self.read_level(toks, p + 1);
            if read == LevelRead::Missing {
                continue;
            }
            found = Some((p, read));
        }
        match found {
            Some((p, read)) => (Some(read), toks[..p].to_vec()),
            None => (None, toks.to_vec()),
        }
    }

    fn strip_of_phrase(&self, rest: &[usize]) -> Vec<usize> {
        const OF_FORMS: &[&[&str]] = &[
            &["the", "brightness", "of"],
            &["the", "level", "of"],
            &["brightness", "of"],
            &["level", "of"],
        ];
        for words in OF_FORMS {
            if self.lex.seq(rest, 0, words) {
                return rest[words.len()..].to_vec();
            }
        }
        rest.to_vec()
    }

    fn split_verb(&self, body: &[usize]) -> (Option<ParsedVerb>, Vec<usize>) {
        for (words, verb) in VERB_PREFIXES {
            if self.lex.seq(body, 0, words) {
                let rest = self.strip_of_phrase(&body[words.len()..]);
                return (Some(*verb), rest);
            }
        }
        // `the guest mode is on` says how a device is, not what to do with it.
        let says_state = body.iter().any(|gi| {
            !self.lex.quoted(*gi) && matches!(self.lex.word(*gi), "is" | "are" | "isn't" | "aren't")
        });
        if body.len() >= 2 && !says_state {
            let last = self.lex.word(body[body.len() - 1]);
            // `turn the fan off`, `switch the porch light on`, `porch light on`.
            let lead = usize::from(
                body.len() >= 3 && matches!(self.lex.word(body[0]), "turn" | "switch"),
            );
            if last == "on" {
                return (Some(ParsedVerb::TurnOn), body[lead..body.len() - 1].to_vec());
            }
            if last == "off" {
                return (Some(ParsedVerb::TurnOff), body[lead..body.len() - 1].to_vec());
            }
        }
        (None, body.to_vec())
    }

    /// `activate movie night`, `set the movie night scene`, `run scene good night`.
    ///
    /// The verb decides between a scene and a device with the same name: "turn on" is the
    /// device, "activate" or "set the scene" the scene, and "set" or "start" alone asks which.
    fn try_scene(&self, toks: &[usize]) -> Option<ChunkOut> {
        if self.scenes.is_empty() {
            return None;
        }
        let plain = |gi: usize| !self.lex.quoted(gi) && !self.lex.is_quote_tok(gi) && self.lex.kind(gi) != TokKind::Name;
        let words: Vec<&str> = toks.iter().map(|gi| self.lex.word(*gi)).collect();
        let mut start = 0;
        for lead in [
            &["turn", "on"][..],
            &["switch", "on"],
            &["activate"],
            &["set"],
            &["start"],
            &["run"],
            &["apply"],
            &["recall"],
        ] {
            if words.len() > lead.len() && words[..lead.len()] == *lead && toks[..lead.len()].iter().all(|gi| plain(*gi)) {
                start = lead.len();
                break;
            }
        }
        let lead = words[..start].join(" ");
        let rest: Vec<usize> = toks[start..]
            .iter()
            .copied()
            .filter(|gi| !self.lex.is_quote_tok(*gi))
            .filter(|gi| !(plain(*gi) && matches!(self.lex.word(*gi), "the" | "my" | "our" | "scene")))
            .collect();
        let said_scene = toks[start..].iter().any(|gi| plain(*gi) && self.lex.word(*gi) == "scene");
        if rest.is_empty() || (start == 0 && !said_scene) {
            return None;
        }
        let (scenes, devices): (Vec<usize>, Vec<usize>) = match rest.as_slice() {
            [only] if self.lex.name_at(*only).is_some() => {
                let name = self.lex.name_at(*only)?;
                (name.scenes.clone(), name.devices.clone())
            }
            _ => {
                if rest.iter().any(|gi| !plain(*gi)) {
                    return None;
                }
                let wanted: Vec<&str> = rest.iter().map(|gi| self.lex.word(*gi)).collect();
                let wanted = wanted.join(" ");
                let norm = |name: &str| {
                    norm(name)
                        .split(' ')
                        .filter(|w| !w.is_empty() && *w != "scene" && *w != "the")
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                let scenes = (0..self.scenes.len()).filter(|i| norm(&self.scenes[*i].1) == wanted).collect();
                let devices = (0..self.index.things.len())
                    .filter(|i| {
                        let thing = &self.index.things[*i];
                        thing.name_norm == norm(&wanted) || thing.label_norm == norm(&wanted)
                    })
                    .collect();
                (scenes, devices)
            }
        };
        let scene = *scenes.first()?;
        let (id, name) = &self.scenes[scene];
        let action = ParsedAction {
            verb: ParsedVerb::Scene,
            target_path: Some(id.clone()),
            target_label: name.clone(),
            level_pct: None,
            message: None,
            colour: None,
            wait_seconds: None,
            request: None,
        };
        let scene_out = ChunkOut {
            action: Some(action.clone()),
            verb: Some(ParsedVerb::Scene),
            ..ChunkOut::default()
        };
        if said_scene || devices.is_empty() {
            return Some(scene_out);
        }
        match lead.as_str() {
            // "turn on" is said of a device.
            "turn on" | "switch on" => None,
            "activate" | "apply" | "recall" => Some(scene_out),
            // "set Name" or "start Name": the scene, or the device of that name? Asked.
            _ => {
                let mut choices = vec![ParsedChoice::action(format!("Set the scene {name}"), action)];
                for device in devices.iter().take(4) {
                    if let Some(turn_on) = self.finish_action(*device, ParsedVerb::TurnOn, None).action {
                        choices.push(ParsedChoice::action(format!("Turn on the device {}", turn_on.target_label), turn_on));
                    }
                }
                Some(ChunkOut {
                    questions: vec![format!(
                        "\"{}\" is a scene and a device. Say \"set the scene {name}\" or \"turn on {name}\".",
                        clip(name, 32)
                    )],
                    choices,
                    ..ChunkOut::default()
                })
            }
        }
    }

    /// A whole number said at `toks[k]`, with an optional `%` or `percent` after it: the
    /// number and where it ends.
    fn whole_number(&self, toks: &[usize], k: usize) -> Option<(i32, usize)> {
        let gi = *toks.get(k)?;
        if self.lex.quoted(gi) || self.lex.kind(gi) != TokKind::Num {
            return None;
        }
        let value: i32 = self.lex.word(gi).parse().ok()?;
        let mut end = k + 1;
        if matches!(self.w(toks, end), "%" | "percent") {
            end += 1;
        }
        Some((value, end))
    }

    /// A number said at `toks[k..]` (`21`, `21.5`, `30%`) that runs to the end of `toks`.
    fn number_to_end(&self, toks: &[usize], k: usize) -> Option<f64> {
        let first = *toks.get(k)?;
        if self.lex.quoted(first) || self.lex.kind(first) != TokKind::Num {
            return None;
        }
        let mut text = self.lex.word(first).to_owned();
        let mut end = k + 1;
        if self.lex.is_punct(*toks.get(end).unwrap_or(&usize::MAX), '.')
            && toks.get(end + 1).is_some_and(|gi| self.lex.kind(*gi) == TokKind::Num)
        {
            text.push('.');
            text.push_str(self.lex.word(toks[end + 1]));
            end += 2;
        }
        if matches!(self.w(toks, end), "%" | "percent") {
            end += 1;
        }
        (end == toks.len()).then(|| text.parse().ok()).flatten()
    }

    /// `set Volume to 30`, `set the House mode to away`, `start the Tea timer`, `count Visits
    /// up`, `reset Visits`: a number, choice, counter or timer that lives in the hub. `None`
    /// when the device named is not one of those, so the words are read another way.
    fn try_helper(&self, toks: &[usize]) -> Option<ChunkOut> {
        let plain = |gi: usize| !self.lex.quoted(gi) && !self.lex.is_quote_tok(gi) && self.lex.kind(gi) != TokKind::Name;
        let word = |k: usize| toks.get(k).filter(|gi| plain(**gi)).map_or("", |gi| self.lex.word(*gi));
        let n = toks.len();
        if n < 2 {
            return None;
        }
        let request = |schema: &str, payload: Value| crate::model::ActionRequest { schema: schema.to_owned(), payload };
        const TIMER: &str = "helper.timer.request@1";
        const COUNTER: &str = "helper.counter.request@1";
        const NUMBER: &str = "helper.number.request@1";
        const SELECT: &str = "helper.select.request@1";
        let (target, wanted): (&[usize], Vec<crate::model::ActionRequest>) = match word(0) {
            verb @ ("start" | "pause" | "resume" | "cancel" | "finish" | "stop") => {
                let action = if verb == "stop" { "cancel" } else { verb };
                (&toks[1..], vec![request(TIMER, json!({ "action": action }))])
            }
            "increment" => (&toks[1..], vec![request(COUNTER, json!({ "action": "increment" }))]),
            "decrement" => (&toks[1..], vec![request(COUNTER, json!({ "action": "decrement" }))]),
            "reset" => (&toks[1..], vec![request(COUNTER, json!({ "action": "reset" }))]),
            "count" if matches!(word(n - 1), "up" | "down") && n > 2 => {
                let action = if word(n - 1) == "up" { "increment" } else { "decrement" };
                (&toks[1..n - 1], vec![request(COUNTER, json!({ "action": action }))])
            }
            "set" | "change" => {
                let to = (2..n.saturating_sub(1)).rev().find(|p| word(*p) == "to")?;
                let mut wanted = Vec::new();
                if let Some(value) = self.number_to_end(toks, to + 1) {
                    wanted.push(request(NUMBER, json!({ "action": "set", "value": value })));
                }
                let option = self.lex.raw(self.lex.tok_start(toks[to + 1]), self.lex.tok_end(toks[n - 1]));
                let option = option.trim().trim_matches(|c: char| is_quote_char(c)).trim();
                if !option.is_empty() {
                    wanted.push(request(SELECT, json!({ "action": "select", "option": option })));
                }
                (&toks[1..to], wanted)
            }
            _ => return None,
        };
        let Pick::One(i) = self.resolve_toks(target) else {
            return None;
        };
        let thing = &self.index.things[i];
        let request = wanted.into_iter().find(|r| thing.accepts_any(&[r.schema.as_str()]).is_some())?;
        Some(ChunkOut {
            action: Some(ParsedAction {
                verb: ParsedVerb::Request,
                target_path: Some(thing.path.clone()),
                target_label: thing.label.clone(),
                level_pct: None,
                message: None,
                colour: None,
                wait_seconds: None,
                request: Some(request),
            }),
            verb: Some(ParsedVerb::Request),
            ..ChunkOut::default()
        })
    }

    /// The thermostat `toks` names: a device that takes a thermostat's settings, or, for
    /// "the heating" or "the air conditioning", the home's one thermostat.
    fn thermostat_named(&self, toks: &[usize]) -> Option<(usize, &'static str)> {
        const SCHEMAS: &[&str] = &["thermostat@1", "thermostat.request@1"];
        let schema_of = |i: usize| {
            let thing = &self.index.things[i];
            SCHEMAS.iter().copied().find(|schema| thing.accepted.iter().any(|s| s == schema))
        };
        if let Pick::One(i) = self.resolve_toks(toks) {
            return schema_of(i).map(|schema| (i, schema));
        }
        let words: Vec<&str> = toks
            .iter()
            .filter(|gi| !self.lex.quoted(**gi))
            .map(|gi| self.lex.word(*gi))
            .filter(|w| !DETERMINERS.contains(w))
            .collect();
        let general = matches!(
            words.join(" ").as_str(),
            "heating" | "heat" | "heater" | "cooling" | "air conditioning" | "ac" | "a c" | "aircon"
        );
        if !general {
            return None;
        }
        let mut all = (0..self.index.things.len()).filter_map(|i| schema_of(i).map(|schema| (i, schema)));
        let first = all.next()?;
        all.next().is_none().then_some(first)
    }

    /// `set the thermostat to 22`, `to 72°F`, `to heat`, `turn off the thermostat`, `turn the
    /// heating off`: a thermostat's temperature or mode. `None` when the device named is not a
    /// thermostat, so the words are read another way.
    fn try_thermostat(&self, toks: &[usize]) -> Option<ChunkOut> {
        let word = |k: usize| toks.get(k).filter(|gi| !self.lex.quoted(**gi)).map_or("", |gi| self.lex.word(*gi));
        let n = toks.len();
        if n < 2 {
            return None;
        }
        // (the thermostat's words, what it is set to)
        let (target, value): (&[usize], String) = match word(0) {
            "set" | "change" | "turn" | "put" => {
                if word(0) == "turn" && word(1) == "off" {
                    (&toks[2..], "off".to_owned())
                } else if word(0) == "turn" && word(n - 1) == "off" {
                    (&toks[1..n - 1], "off".to_owned())
                } else {
                    let to = (2..n).rev().find(|p| word(*p) == "to")?;
                    if to + 1 >= n {
                        return None;
                    }
                    let raw = self.lex.raw(self.lex.tok_start(toks[to + 1]), self.lex.tok_end(toks[n - 1]));
                    (&toks[1..to], raw)
                }
            }
            "switch" if word(1) == "off" => (&toks[2..], "off".to_owned()),
            _ => return None,
        };
        let (i, schema) = self.thermostat_named(target)?;
        let thing = &self.index.things[i];
        let payload = match read_thermostat_setting(&value) {
            Ok(payload) => payload,
            Err(question) => {
                return Some(ChunkOut {
                    questions: vec![question],
                    ..ChunkOut::default()
                })
            }
        };
        Some(ChunkOut {
            action: Some(ParsedAction {
                verb: ParsedVerb::Request,
                target_path: Some(thing.path.clone()),
                target_label: thing.label.clone(),
                level_pct: None,
                message: None,
                colour: None,
                wait_seconds: None,
                request: Some(crate::model::ActionRequest { schema: schema.to_owned(), payload }),
            }),
            verb: Some(ParsedVerb::Request),
            ..ChunkOut::default()
        })
    }

    /// `set the living lamp to blue`, `turn the hall light warm white`.
    fn try_colour(&self, toks: &[usize]) -> Option<ChunkOut> {
        if toks.iter().any(|gi| self.lex.quoted(*gi)) {
            return None;
        }
        let words: Vec<&str> = toks.iter().map(|gi| self.lex.word(*gi)).collect();
        let lead = match words.first().copied()? {
            "set" | "make" | "turn" | "change" | "switch" => 1,
            _ => return None,
        };
        // The colour is the last word or two: `blue`, `warm white`.
        let (colour, take) = crate::model::NAMED_WHITES
            .iter()
            .map(|(name, _)| ((*name).to_owned(), 2))
            .chain(crate::model::NAMED_COLOURS.iter().map(|(name, _)| ((*name).to_owned(), 1)))
            .find(|(name, n)| {
                words.len() > lead + n && words[words.len() - n..].join(" ") == *name
            })?;
        let mut end = words.len() - take;
        for filler in ["to", "in"] {
            if end > lead && words[end - 1] == filler {
                end -= 1;
            }
        }
        if end <= lead {
            return None;
        }
        let target = self.lex.text(&toks[lead..end]);
        let target_toks = &toks[lead..end];
        let white = crate::model::NAMED_WHITES.iter().any(|(name, _)| *name == colour);
        let schemas: &[&str] = if white {
            &["color_temp@1", "color_temp.request@1"]
        } else {
            &["color@1", "color.request@1"]
        };
        let out = match self.resolve_toks(target_toks) {
            Pick::One(i) => {
                let thing = &self.index.things[i];
                match thing.accepts_any(schemas) {
                    Some(_) => ChunkOut {
                        action: Some(ParsedAction {
                            verb: ParsedVerb::Colour,
                            target_path: Some(thing.path.clone()),
                            target_label: thing.label.clone(),
                            level_pct: None,
                            message: None,
                            colour: Some(colour.clone()),
                            wait_seconds: None,
                            request: None,
                        }),
                        verb: Some(ParsedVerb::Colour),
                        ..ChunkOut::default()
                    },
                    None => ChunkOut {
                        questions: vec![format!("{} can't be set to {colour}.", thing.label)],
                        ..ChunkOut::default()
                    },
                }
            }
            Pick::Many(list) => ChunkOut {
                questions: vec![self.ambiguous_question(&target, &list)],
                ..ChunkOut::default()
            },
            Pick::None => ChunkOut {
                questions: vec![self.unknown_question(&target)],
                ..ChunkOut::default()
            },
        };
        Some(out)
    }

    fn try_notify(&self, toks: &[usize]) -> Option<ChunkOut> {
        let mut body_start: Option<usize> = None;
        for words in NOTIFY_PREFIXES {
            if self.lex.seq(toks, 0, words) {
                body_start = Some(words.len());
                break;
            }
        }
        let k = body_start?;
        let body = &toks[k..];
        if body.is_empty() {
            return Some(ChunkOut {
                questions: vec!["What should the notification say?".to_owned()],
                ..ChunkOut::default()
            });
        }

        let mut questions: Vec<String> = Vec::new();
        let raw = if self.lex.is_quote_tok(body[0]) {
            let open_end = self.lex.tok_end(body[0]);
            let close = body
                .iter()
                .enumerate()
                .skip(1)
                .find(|(_, gi)| self.lex.is_quote_tok(**gi))
                .map(|(n, _)| n);
            match close {
                Some(n) => {
                    let tail = self.trim_chunk(&body[n + 1..]);
                    if !tail.is_empty() {
                        questions.push(format!(
                            "I ignored \"{}\" after the notification text. Should I do something with it?",
                            clip(&display_phrase(&self.lex.text(&tail)), 24)
                        ));
                    }
                    self.lex.raw(open_end, self.lex.tok_start(body[n]))
                }
                None => {
                    questions.push(
                        "The notification text is missing its closing quote. Is that right?"
                            .to_owned(),
                    );
                    self.lex
                        .raw(open_end, self.lex.tok_end(body[body.len() - 1]))
                }
            }
        } else {
            self.lex.raw(
                self.lex.tok_start(body[0]),
                self.lex.tok_end(body[body.len() - 1]),
            )
        };

        let text = raw.trim();
        if text.is_empty() {
            questions.push("What should the notification say?".to_owned());
            return Some(ChunkOut {
                questions,
                ..ChunkOut::default()
            });
        }

        let mut message = text.to_owned();
        if message.chars().count() > MAX_PHRASE_CHARS {
            message = clip(&message, MAX_PHRASE_CHARS);
            questions.push(format!(
                "The notification text was longer than {MAX_PHRASE_CHARS} characters, so I shortened it. Is that OK?"
            ));
        }

        match self.index.first_notify() {
            Some(i) => {
                let thing = &self.index.things[i];
                let action = ParsedAction {
                    verb: ParsedVerb::Notify,
                    target_path: Some(thing.path.clone()),
                    target_label: thing.label.clone(),
                    level_pct: None,
                    message: Some(message),
                    colour: None,
                    wait_seconds: None,
                    request: None,
                };
                let detail = None;
                Some(ChunkOut {
                    action: Some(action),
                    detail,
                    questions,
                    verb: Some(ParsedVerb::Notify),
                    ..ChunkOut::default()
                })
            }
            None => {
                questions.push(
                    "Nothing on your hub can send notifications yet, so I left the notification out."
                        .to_owned(),
                );
                Some(ChunkOut {
                    questions,
                    ..ChunkOut::default()
                })
            }
        }
    }

    fn parse_chunk(&self, toks: &[usize]) -> ChunkOut {
        if let Some(out) = self.try_wait(toks) {
            return out;
        }
        // `turn on the fan for 10 minutes`: on, a wait, then off again.
        let Some((body, minutes)) = self.split_for_duration(toks) else {
            return self.parse_chunk_inner(toks);
        };
        let mut out = self.parse_chunk_inner(&body);
        let Some(action) = out.action.clone() else {
            return out;
        };
        let opposite = match action.verb {
            ParsedVerb::TurnOn => Some(ParsedVerb::TurnOff),
            ParsedVerb::TurnOff => Some(ParsedVerb::TurnOn),
            _ => None,
        };
        let seconds = minutes.saturating_mul(60);
        let question = match opposite {
            None => Some(format!(
                "I can't keep \"{}\" for a set time yet. Say what to do afterwards instead.",
                clip(&display_phrase(&self.raw_range(toks, 0, toks.len())), 32)
            )),
            Some(_) if seconds == 0 || seconds > crate::model::MAX_WAIT_SECONDS => {
                Some("Totem can wait up to an hour at a time. How long should it stay that way?".to_owned())
            }
            Some(_) => None,
        };
        if let Some(question) = question {
            return ChunkOut {
                questions: vec![question],
                ..ChunkOut::default()
            };
        }
        let mut undo = action.clone();
        undo.verb = opposite.unwrap_or(action.verb);
        undo.level_pct = None;
        out.then = vec![wait_action(seconds), undo];
        out
    }

    /// `wait 5 minutes`, `wait for half an hour`.
    fn try_wait(&self, toks: &[usize]) -> Option<ChunkOut> {
        if self.w(toks, 0) != "wait" || self.lex.quoted(toks[0]) {
            return None;
        }
        let k = if self.w(toks, 1) == "for" { 2 } else { 1 };
        let question = match self.read_duration(toks, k) {
            Some((minutes, end)) if end == toks.len() => {
                let seconds = minutes.saturating_mul(60);
                if seconds == 0 || seconds > crate::model::MAX_WAIT_SECONDS {
                    "Totem can wait up to an hour at a time. How long should it wait?".to_owned()
                } else {
                    return Some(ChunkOut {
                        action: Some(wait_action(seconds)),
                        verb: Some(ParsedVerb::Wait),
                        ..ChunkOut::default()
                    });
                }
            }
            _ => "How long should it wait? Say it like \"wait 5 minutes\".".to_owned(),
        };
        Some(ChunkOut {
            questions: vec![question],
            ..ChunkOut::default()
        })
    }

    /// Splits `... for 10 minutes` off the end of an action: `(the action's words, minutes)`.
    fn split_for_duration(&self, toks: &[usize]) -> Option<(Vec<usize>, u32)> {
        let p = (1..toks.len()).rev().find(|p| {
            self.w(toks, *p) == "for" && !self.lex.quoted(toks[*p])
        })?;
        let (minutes, end) = self.read_duration(toks, p + 1)?;
        (end == toks.len()).then(|| (toks[..p].to_vec(), minutes))
    }

    /// The device of the last action, for `it` (`turn on the porch light, then turn it off`).
    fn last_device(&self) -> Option<usize> {
        let path = self.actions.iter().rev().find_map(|action| {
            matches!(
                action.verb,
                ParsedVerb::TurnOn
                    | ParsedVerb::TurnOff
                    | ParsedVerb::SetLevel
                    | ParsedVerb::Lock
                    | ParsedVerb::Unlock
                    | ParsedVerb::Open
                    | ParsedVerb::Close
            )
            .then_some(action.target_path.as_deref())
            .flatten()
        })?;
        self.index.things.iter().position(|thing| thing.path == path)
    }

    fn parse_chunk_inner(&self, toks: &[usize]) -> ChunkOut {
        if let Some(out) = self.try_notify(toks) {
            return out;
        }
        if let Some(out) = self.try_scene(toks) {
            return out;
        }
        if let Some(out) = self.try_helper(toks) {
            return out;
        }
        if let Some(out) = self.try_thermostat(toks) {
            return out;
        }
        if let Some(out) = self.try_colour(toks) {
            return out;
        }

        let (level, body) = self.split_level(toks);
        let (verb, target) = self.split_verb(&body);
        let source = self.lex.text(toks);

        if target.is_empty() {
            let question = match verb {
                Some(v) => format!(
                    "What should I {}? I couldn't tell from \"{}\".",
                    verb_imperative(v),
                    clip(&display_phrase(&source), 32)
                ),
                None => format!(
                    "What should I do with \"{}\"?",
                    clip(&display_phrase(&source), 32)
                ),
            };
            return ChunkOut {
                questions: vec![question],
                ..ChunkOut::default()
            };
        }

        let mut pct: Option<u8> = None;
        if let Some(read) = level {
            match read {
                LevelRead::Pct(value) => {
                    if !(1..=100).contains(&value) {
                        return ChunkOut {
                            questions: vec![format!(
                                "What level should \"{}\" be set to? {value}% is outside 1–100%.",
                                clip(&display_phrase(&source), 32)
                            )],
                            ..ChunkOut::default()
                        };
                    }
                    pct = u8::try_from(value).ok();
                }
                LevelRead::Bare(value) => {
                    return ChunkOut {
                        questions: vec![format!(
                            "What percentage should \"{}\" be set to? \"{value}\" has no % sign.",
                            clip(&display_phrase(&source), 32)
                        )],
                        ..ChunkOut::default()
                    };
                }
                LevelRead::Missing => {}
            }
        }

        let verb = match (verb, pct) {
            (Some(v), Some(_)) => {
                if !matches!(
                    v,
                    ParsedVerb::TurnOn | ParsedVerb::TurnOff | ParsedVerb::SetLevel
                ) {
                    return ChunkOut {
                        questions: vec![format!(
                            "I can't combine \"{}\" with a level. What should I do with \"{}\"?",
                            verb_imperative(v),
                            clip(&display_phrase(&source), 32)
                        )],
                        ..ChunkOut::default()
                    };
                }
                Some(ParsedVerb::SetLevel)
            }
            (Some(v), None) => Some(v),
            (None, Some(_)) => Some(ParsedVerb::SetLevel),
            (None, None) => None,
        };

        if verb.is_none() && pct.is_none() {
            let looks_like_state = target.iter().any(|gi| {
                !self.lex.quoted(*gi)
                    && !self.lex.is_quote_tok(*gi)
                    && matches!(self.lex.word(*gi), "is" | "are")
            });
            if looks_like_state {
                return ChunkOut::default();
            }
        }

        let text = self.lex.text(&target);
        // `every light`, `all the lights`: the hub can't tell which devices those are, and
        // one of them is not all of them.
        if let Some(first) = target.first()
            && !self.lex.quoted(*first)
            && matches!(self.lex.word(*first), "all" | "every" | "each" | "any")
        {
            // `every 47 minutes`, `every two hours`: a repeat, not a set of devices.
            let repeats = target.iter().any(|gi| {
                matches!(
                    self.lex.word(*gi),
                    "second" | "seconds" | "minute" | "minutes" | "min" | "mins" | "hour" | "hours"
                )
            });
            if repeats {
                return ChunkOut {
                    questions: vec![format!(
                        "I can't repeat a routine \"{}\" yet. Use a time of day, like \"At 7am\", or sunrise or sunset.",
                        clip(&self.raw_range(&target, 0, target.len()), 32)
                    )],
                    ..ChunkOut::default()
                };
            }
            return ChunkOut {
                questions: vec![format!(
                    "I can't act on \"{}\" yet. Name each device instead.",
                    clip(&self.raw_range(&target, 0, target.len()), 32)
                )],
                ..ChunkOut::default()
            };
        }
        if clean_phrase(&text) == "it"
            && let Some(idx) = self.last_device()
        {
            return match verb {
                Some(v) => self.finish_action(idx, v, pct),
                None => ChunkOut {
                    bare: Some(idx),
                    level: pct,
                    ..ChunkOut::default()
                },
            };
        }
        let idx = match self.resolve_toks(&target) {
            Pick::One(i) => i,
            Pick::Many(list) => {
                // Each candidate that can take the verb becomes an answer.
                let choices = match verb {
                    Some(v) => list
                        .iter()
                        .take(6)
                        .filter_map(|i| {
                            let fin = self.finish_action(*i, v, pct);
                            let action = fin.action?;
                            Some(ParsedChoice::action(self.index.things[*i].label.clone(), action))
                        })
                        .collect(),
                    None => Vec::new(),
                };
                return ChunkOut {
                    questions: vec![self.ambiguous_question(&text, &list)],
                    choices,
                    ..ChunkOut::default()
                };
            }
            Pick::None => {
                let cleaned = clean_phrase(&text);
                if cleaned.is_empty() {
                    return ChunkOut {
                        questions: vec![format!(
                            "What should I do with \"{}\"?",
                            clip(&display_phrase(&source), 32)
                        )],
                        ..ChunkOut::default()
                    };
                }
                if !cleaned.contains(' ') && category_of(&cleaned).is_some() {
                    return ChunkOut {
                        questions: vec![format!(
                            "Which {cleaned} do you mean? Name it the way your hub lists it."
                        )],
                        ..ChunkOut::default()
                    };
                }
                if VAGUE_TARGETS.contains(&cleaned.as_str()) {
                    let what = verb.map_or("act on", verb_imperative);
                    return ChunkOut {
                        questions: vec![format!(
                            "Which device should I {what}? \"{}\" doesn't name one.",
                            clip(&display_phrase(&text), 24)
                        )],
                        ..ChunkOut::default()
                    };
                }
                return ChunkOut {
                    questions: vec![self.unknown_question(&text)],
                    ..ChunkOut::default()
                };
            }
        };

        match verb {
            Some(v) => self.finish_action(idx, v, pct),
            None => ChunkOut {
                bare: Some(idx),
                level: pct,
                ..ChunkOut::default()
            },
        }
    }

    fn chunk_parses(&self, chunk: &[usize]) -> bool {
        let trimmed = self.trim_chunk(chunk);
        if trimmed.is_empty() {
            return false;
        }
        let out = self.parse_chunk(&trimmed);
        out.action.is_some() || out.bare.is_some()
    }

    fn split_actions(&self, run: &[usize]) -> Vec<Vec<usize>> {
        let seps: Vec<usize> = (0..run.len())
            .filter(|i| self.is_action_sep(run[*i]))
            .collect();
        let mut out: Vec<Vec<usize>> = Vec::new();
        let mut start = 0usize;
        for (idx, p) in seps.iter().enumerate() {
            let p = *p;
            if p < start {
                continue;
            }
            if p == start {
                start = p + 1;
                continue;
            }
            let left = &run[start..p];
            if self.chunk_parses(left) {
                out.push(left.to_vec());
                start = p + 1;
                continue;
            }
            let extends = seps
                .get(idx + 1..)
                .map(|rest| rest.iter().any(|q| self.chunk_parses(&run[start..*q])))
                .unwrap_or(false);
            if extends {
                continue;
            }
            out.push(left.to_vec());
            start = p + 1;
        }
        if start < run.len() {
            out.push(run[start..].to_vec());
        }
        // Nothing in it was understood either way: ask about the words together, so the
        // question names them as typed ("Bedd and Brekfast", not "Bedd").
        if out.len() > 1 && out.iter().all(|piece| !self.chunk_parses(piece)) && !self.chunk_parses(run) {
            return vec![run.to_vec()];
        }
        out
    }

    fn handle_chunk(&mut self, chunk: &[usize], allow_condition: bool) {
        let trimmed = self.trim_chunk(chunk);
        if trimmed.is_empty() {
            return;
        }
        // A toggle depends on how the device is when the routine runs; a routine says which
        // way to turn it.
        if !self.lex.quoted(trimmed[0]) && matches!(self.lex.word(trimmed[0]), "toggle" | "toggles" | "flip") {
            self.ask("A routine can't toggle a device: say turn on or turn off instead.".to_owned());
            return;
        }
        let source = self.lex.text(&trimmed);
        let out = self.parse_chunk(&trimmed);
        let asked = !out.questions.is_empty();
        for (index, question) in out.questions.into_iter().enumerate() {
            if index == 0 {
                self.ask_with(question, out.choices.clone());
            } else {
                self.ask(question);
            }
        }
        if let Some(action) = out.action {
            self.push_action(action, out.detail, out.verb, &source);
            for action in out.then {
                let verb = action.verb;
                self.push_action(action, None, Some(verb), &source);
            }
            return;
        }
        if let Some(idx) = out.bare {
            match self.last_verb {
                Some(v) if v != ParsedVerb::Notify => {
                    let fin = self.finish_action(idx, v, out.level);
                    for question in fin.questions {
                        self.ask(question);
                    }
                    if let Some(action) = fin.action {
                        self.push_action(action, fin.detail, fin.verb, &source);
                    }
                }
                _ => self.ask(format!(
                    "What should I do with \"{}\"?",
                    clip(&display_phrase(&source), 32)
                )),
            }
            return;
        }
        if allow_condition && !asked {
            self.parse_conditions(&trimmed);
        }
    }

    // -- clause processing ------------------------------------------------

    fn runs(&self, t: &[usize], spans: &[(usize, usize)]) -> Vec<Vec<usize>> {
        let mut out: Vec<Vec<usize>> = Vec::new();
        let mut cur: Vec<usize> = Vec::new();
        let mut i = 0;
        let mut si = 0;
        while i < t.len() {
            while si < spans.len() && spans[si].1 <= i {
                si += 1;
            }
            if si < spans.len() && spans[si].0 <= i {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                i = spans[si].1.max(i + 1);
                si += 1;
                continue;
            }
            cur.push(t[i]);
            i += 1;
        }
        if !cur.is_empty() {
            out.push(cur);
        }
        out
    }

    fn scan(&mut self, t: &[usize]) -> Vec<(usize, usize)> {
        let n = t.len();
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let mut i = 0;
        while i < n {
            let gi = t[i];
            if self.lex.quoted(gi) || self.lex.is_quote_tok(gi) {
                i += 1;
                continue;
            }
            let floor = spans.last().map_or(0, |s| s.1);
            if let Some(len) = self.conj_len(t, i) {
                let mut k = i + len;
                let mut guard = 0;
                while k < n && guard < 2 && DETERMINERS.contains(&self.w(t, k)) {
                    k += 1;
                    guard += 1;
                }
                if let Some(end) = self.try_device_change(t, k) {
                    spans.push((i, end.max(i + 1)));
                    i = end.max(i + 1);
                    continue;
                }
                if let Some((start, end)) = self.try_trigger_at(t, k) {
                    let s = start.max(floor).min(i);
                    let e = end.max(s + 1);
                    spans.push((s, e));
                    i = e;
                    continue;
                }
                if let Some(end) = self.try_condition_prefix(t, i, n) {
                    let e = end.max(i + 1);
                    spans.push((i, e));
                    i = e;
                    continue;
                }
                spans.push((i, k));
                i = k;
                continue;
            }
            if let Some((start, end)) = self.try_trigger_at(t, i) {
                let s = start.max(floor).min(i);
                let e = end.max(s + 1);
                spans.push((s, e));
                i = e;
                continue;
            }
            if let Some(end) = self.try_bare_condition(t, i) {
                let e = end.max(i + 1);
                spans.push((i, e));
                i = e;
                continue;
            }
            if let Some(end) = self.try_vague_time(t, i) {
                let e = end.max(i + 1);
                spans.push((i, e));
                i = e;
                continue;
            }
            i += 1;
        }
        spans
    }

    fn process(&mut self, clause: &Clause) {
        if clause.toks.is_empty() {
            return;
        }
        if clause.marker == Marker::OnlyIf {
            self.parse_conditions(&clause.toks);
            return;
        }
        if clause.marker == Marker::Unless {
            // `unless it is dark`: the opposite of one condition. The opposite of two joined
            // conditions ("unless it is dark and the fan is on") is an either-or the hub can't
            // check, so it is refused.
            let before = self.conditions.len();
            let asked = self.questions.len();
            self.unless = true;
            self.parse_conditions(&clause.toks);
            self.unless = false;
            self.used_negations(&clause.marker_toks);
            if self.conditions.len() > before + 1 {
                self.conditions.truncate(before);
                self.cond_details.truncate(before);
                self.ask(
                    "I can't use \"unless\" with more than one condition yet. Say what must be true instead.".to_owned(),
                );
            } else if self.conditions.len() == before && self.questions.len() == asked {
                self.ask("I can't tell what should not be true after \"unless\".".to_owned());
            }
            return;
        }
        let mut toks: &[usize] = &clause.toks;
        // `when the porch light is on` reads as a change only after `when`; after `if` it is
        // a condition.
        self.state_as_trigger = clause.marker == Marker::Soft
            && clause
                .marker_toks
                .first()
                .is_some_and(|gi| matches!(self.lex.word(*gi), "when" | "whenever" | "as"));
        if clause.marker == Marker::Soft {
            // `when the porch light turns on, ...`
            let mut k = 0;
            while k < toks.len() && k < 2 && DETERMINERS.contains(&self.w(toks, k)) {
                k += 1;
            }
            if let Some(end) = self.try_device_change(toks, k) {
                toks = &toks[end.min(toks.len())..];
            }
        }
        self.state_as_trigger = false;
        let spans = self.scan(toks);
        for run in self.runs(toks, &spans) {
            for chunk in self.split_actions(&run) {
                self.handle_chunk(&chunk, true);
            }
        }
    }
}

fn title_word(word: &str) -> String {
    let filtered: String = word
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '\'' || *c == '-')
        .collect();
    let mut chars = filtered.chars();
    match chars.next() {
        Some(first) => {
            let mut out = String::new();
            for upper in first.to_uppercase() {
                out.push(upper);
            }
            out.push_str(chars.as_str());
            out
        }
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::thing::ThingId;
    use std::collections::BTreeMap;

    fn thing(n: u32, path: &str, emitted: &[&str], accepted: &[&str]) -> ThingRecord {
        ThingRecord {
            thing_id: ThingId {
                id: format!("0196a100-0000-7000-8000-{n:012x}"),
                generation: 1,
            },
            primary_path: path.to_owned(),
            aliases: Vec::new(),
            schemas_emitted: emitted.iter().map(|s| (*s).to_owned()).collect(),
            schemas_accepted: accepted.iter().map(|s| (*s).to_owned()).collect(),
            owner: Some("/adapters/homekit-controller".to_owned()),
            created_at: "2026-12-01T08:00:00Z".to_owned(),
            mount_timestamps: BTreeMap::new(),
        }
    }

    fn fixtures() -> Vec<ThingRecord> {
        vec![
            thing(
                1,
                "/home/living/ceiling",
                &["switch@1", "brightness@1"],
                &["switch@1", "brightness@1"],
            ),
            thing(
                2,
                "/home/living/thermostat",
                &["thermostat@1"],
                &["thermostat@1"],
            ),
            thing(
                3,
                "/home/living/ambient",
                &["temperature@1", "humidity@1"],
                &["notify.send.request@1"],
            ),
            thing(4, "/home/entry/front-lock", &["lock@1"], &["lock@1"]),
            thing(5, "/home/entry/front-door", &["contact@1"], &[]),
            thing(
                6,
                "/home/kitchen/pendants",
                &["switch@1", "brightness@1"],
                &["switch@1", "brightness@1"],
            ),
            thing(7, "/home/kitchen/counter", &["switch@1"], &["switch@1"]),
            thing(8, "/home/garage/main-door", &["cover@1"], &["cover@1"]),
            thing(
                9,
                "/home/studio/desk-lamp",
                &["switch@1", "brightness@1"],
                &["switch@1", "brightness@1"],
            ),
            thing(10, "/home/studio/motion", &["motion@1"], &[]),
            thing(11, "/home/energy/grid-power", &["energy@1"], &[]),
            thing(12, "/home/weather/outdoor", &["weather@1"], &[]),
        ]
    }

    #[test]
    fn rejects_empty_and_over_long_input() {
        let things = fixtures();
        for input in ["", "   ", "\t\n "] {
            let out = parse(input, &things);
            assert!(out.rejected, "expected rejection for {input:?}");
            assert!(out.routine == ParsedRoutine::default());
            assert!(out.clauses.is_empty());
            assert_eq!(out.unresolved.len(), 1);
            assert!(out.unresolved[0].ends_with('?'));
        }

        let long = "x".repeat(MAX_SENTENCE_CHARS + 1);
        let out = parse(&long, &things);
        assert!(out.rejected);
        assert!(out.routine == ParsedRoutine::default());
        assert!(out.unresolved[0].contains("characters"));

        let exact = format!(
            "turn on living ceiling{}",
            " ".repeat(MAX_SENTENCE_CHARS - 22)
        );
        assert_eq!(exact.chars().count(), MAX_SENTENCE_CHARS);
        assert!(!parse(&exact, &things).rejected);
    }

    #[test]
    fn parses_motion_trigger_and_dimmable_action_with_level() {
        let things = fixtures();
        let out = parse(
            "When motion is detected in Studio, turn on Desk Lamp to 80%",
            &things,
        );
        assert_eq!(out.unresolved, Vec::<String>::new());
        assert!(!out.rejected);
        assert_eq!(
            out.routine.trigger,
            Some(ParsedTrigger::Motion {
                room: "Studio".to_owned()
            })
        );
        assert_eq!(out.routine.actions.len(), 1);
        let action = &out.routine.actions[0];
        assert_eq!(action.verb, ParsedVerb::SetLevel);
        assert_eq!(action.level_pct, Some(80));
        assert_eq!(
            action.target_path.as_deref(),
            Some("/home/studio/desk-lamp")
        );
        assert_eq!(action.target_label, "Studio Desk Lamp");
        assert_eq!(action.message, None);
        assert_eq!(out.clauses.len(), 2);
        assert_eq!(out.clauses[0].kind, ClauseKind::When);
        assert_eq!(out.clauses[0].label, "Motion is detected in Studio Room");
        assert_eq!(out.clauses[1].kind, ClauseKind::Then);
        assert_eq!(out.clauses[1].label, "Set Studio Desk Lamp to 80%");
        // Resolution notes never show schemas, paths or match counts.
        assert!(out.clauses.iter().all(|clause| clause.detail.is_none()));
    }

    #[test]
    fn parses_multiple_actions_in_one_sentence_in_source_order() {
        let things = fixtures();
        let out = parse(
            "At sunset, turn on Living Ceiling and lock Front Lock then close Main Door",
            &things,
        );
        assert_eq!(out.unresolved, Vec::<String>::new());
        assert_eq!(
            out.routine.trigger,
            Some(ParsedTrigger::Sunset { offset_min: 0 })
        );
        let verbs: Vec<ParsedVerb> = out.routine.actions.iter().map(|a| a.verb).collect();
        assert_eq!(
            verbs,
            vec![ParsedVerb::TurnOn, ParsedVerb::Lock, ParsedVerb::Close]
        );
        let labels: Vec<&str> = out
            .routine
            .actions
            .iter()
            .map(|a| a.target_label.as_str())
            .collect();
        assert_eq!(
            labels,
            vec!["Living Ceiling", "Entry Front Lock", "Garage Main Door"]
        );
        assert_eq!(out.clauses.len(), 4);
    }

    #[test]
    fn parses_time_trigger_hoisted_from_the_end() {
        let things = fixtures();
        let out = parse("Turn off Kitchen Pendants at 11pm", &things);
        assert_eq!(out.unresolved, Vec::<String>::new());
        assert_eq!(
            out.routine.trigger,
            Some(ParsedTrigger::TimeOfDay {
                hour: 23,
                minute: 0
            })
        );
        assert_eq!(out.routine.actions.len(), 1);
        assert_eq!(out.routine.actions[0].verb, ParsedVerb::TurnOff);
        assert_eq!(out.routine.actions[0].target_label, "Kitchen Pendants");
        assert_eq!(out.clauses[0].label, "Every day at 11:00 PM");
    }

    #[test]
    fn parses_combined_only_if_conditions() {
        let things = fixtures();
        // The hub checks the sun and other devices just before the routine acts.
        let out = parse(
            "When motion is detected in Studio, only if it's after sunset and only if Front Lock is locked, turn on Desk Lamp to 60%",
            &things,
        );
        assert_eq!(out.questions, Vec::new());
        assert_eq!(out.routine.conditions.len(), 2);
        assert_eq!(out.routine.conditions[0], ParsedCondition::AfterSunset);
        assert!(matches!(
            &out.routine.conditions[1],
            ParsedCondition::DeviceState { field, .. } if field == "locked"
        ));
        assert_eq!(out.routine.actions.len(), 1);
        assert_eq!(out.routine.actions[0].level_pct, Some(60));

        let window = parse(
            "At sunset, turn on Living Ceiling only between 10pm and 6am",
            &things,
        );
        assert_eq!(window.unresolved, Vec::<String>::new());
        assert_eq!(
            window.routine.conditions,
            vec![ParsedCondition::TimeWindow {
                from_hour: 22,
                from_minute: 0,
                to_hour: 6,
                to_minute: 0
            }]
        );
        assert_eq!(
            window.clauses[1].label,
            "The time is between 10:00 PM and 6:00 AM"
        );
    }

    #[test]
    fn unresolved_device_becomes_a_question_not_a_guess() {
        let things = fixtures();
        let out = parse("At sunset, turn on the patio light", &things);
        assert_eq!(
            out.routine.trigger,
            Some(ParsedTrigger::Sunset { offset_min: 0 })
        );
        assert!(out.routine.actions.is_empty());
        assert_eq!(out.unresolved.len(), 1);
        assert!(out.unresolved[0].contains("patio light"));
        assert!(out.unresolved[0].contains("couldn't find it"));
        assert!(out.clauses.iter().all(|c| c.kind != ClauseKind::Then));
    }

    #[test]
    fn ambiguous_phrase_lists_candidates_and_emits_no_action() {
        let things = fixtures();
        let out = parse("At sunset, turn on the lights", &things);
        assert!(out.routine.actions.is_empty());
        assert_eq!(out.unresolved.len(), 1);
        let question = &out.unresolved[0];
        assert!(question.contains("matches 3 devices"));
        assert!(question.contains("Which one"));
        assert!(question.contains("Living Ceiling"));
        assert!(question.contains("Kitchen Pendants"));
        assert!(question.contains("Studio Desk Lamp"));
    }

    #[test]
    fn energy_and_weather_namespaces_never_become_rooms_or_motion_sources() {
        let things = fixtures();
        assert!(is_namespace_noise("/home/energy/grid-power"));
        assert!(is_namespace_noise("/home/weather/outdoor"));
        assert!(is_namespace_noise("/energy/grid-power"));
        assert!(is_namespace_noise("/weather/outdoor"));
        assert!(!is_namespace_noise("/home/living/ceiling"));

        for sentence in [
            "When motion is detected in Energy, turn on Living Ceiling",
            "When motion is detected in Weather, turn on Living Ceiling",
            "When Energy is vacant for 5 minutes, turn on Living Ceiling",
        ] {
            let out = parse(sentence, &things);
            assert!(
                out.routine.trigger.is_none(),
                "unexpected trigger for {sentence:?}"
            );
            assert!(!out.unresolved.is_empty());
            assert!(
                out.unresolved[0].to_lowercase().contains("energy")
                    || out.unresolved[0].to_lowercase().contains("weather")
            );
        }

        let out = parse("At sunset, turn on Grid Power", &things);
        assert!(out.routine.actions.is_empty());
        assert!(out.unresolved[0].contains("couldn't find it"));
    }

    #[test]
    fn verb_incompatible_with_accepted_schemas_is_unresolved() {
        let things = fixtures();
        let out = parse("At sunset, turn on Front Door", &things);
        assert!(out.routine.actions.is_empty());
        assert_eq!(out.unresolved.len(), 1);
        assert!(out.unresolved[0].contains("can't be turned on"));
        assert!(!out.unresolved[0].contains('@'), "no message types in a question");

        let level = parse("At sunset, set Front Lock to 50%", &things);
        assert!(level.routine.actions.is_empty());
        assert!(level.unresolved[0].contains("can't be set to a level"));
    }

    #[test]
    fn parses_sunset_offset_both_directions() {
        let things = fixtures();
        let after = parse("Turn on Living Ceiling 15 minutes after sunset", &things);
        assert_eq!(after.unresolved, Vec::<String>::new());
        assert_eq!(
            after.routine.trigger,
            Some(ParsedTrigger::Sunset { offset_min: 15 })
        );
        assert_eq!(after.clauses[0].label, "15 minutes after sunset");
        assert_eq!(after.routine.actions.len(), 1);

        // Before the sun crosses the horizon, up to two hours: the hub reads its forecast.
        let before = parse("Turn on Living Ceiling 10 minutes before sunset", &things);
        assert_eq!(before.unresolved, Vec::<String>::new());
        assert_eq!(
            before.routine.trigger,
            Some(ParsedTrigger::Sunset { offset_min: -10 })
        );
        let too_early = parse("Turn on Living Ceiling 3 hours before sunset", &things);
        assert_eq!(too_early.routine.trigger, None);
        assert!(too_early.unresolved[0].contains("up to two hours before sunset"));
        assert_eq!(
            too_early.questions[0].choices[1].fix,
            ParsedFix::Trigger(ParsedTrigger::Sunset { offset_min: -120 })
        );

        let sunrise = parse("Turn on Living Ceiling 20 minutes after sunrise", &things);
        assert_eq!(sunrise.unresolved, Vec::<String>::new());
        assert_eq!(
            sunrise.routine.trigger,
            Some(ParsedTrigger::Sunrise { offset_min: 20 })
        );
        assert_eq!(sunrise.clauses[0].label, "20 minutes after sunrise");

        let half = parse("Turn on Living Ceiling half an hour after sunset", &things);
        assert_eq!(
            half.routine.trigger,
            Some(ParsedTrigger::Sunset { offset_min: 30 })
        );
    }

    #[test]
    fn notify_body_keeps_quoted_text_with_and_inside() {
        let things = fixtures();
        let out = parse(
            "At sunset, notify \"Front door was left unlocked and the alarm is off\"",
            &things,
        );
        assert_eq!(out.unresolved, Vec::<String>::new());
        assert_eq!(out.routine.actions.len(), 1);
        let action = &out.routine.actions[0];
        assert_eq!(action.verb, ParsedVerb::Notify);
        assert_eq!(
            action.message.as_deref(),
            Some("Front door was left unlocked and the alarm is off")
        );
        assert_eq!(action.target_path.as_deref(), Some("/home/living/ambient"));
        assert_eq!(
            out.clauses[1].label,
            "Notify \"Front door was left unlocked and the alarm is off\""
        );

        let that = parse("At 9am, notify me that \"Dinner is ready\"", &things);
        assert_eq!(that.unresolved, Vec::<String>::new());
        assert_eq!(that.routine.actions.len(), 1);
        assert_eq!(
            that.routine.actions[0].message.as_deref(),
            Some("Dinner is ready")
        );
        assert_eq!(
            that.routine.trigger,
            Some(ParsedTrigger::TimeOfDay { hour: 9, minute: 0 })
        );
    }

    #[test]
    fn parse_is_deterministic_for_repeated_calls() {
        let things = fixtures();
        let sentence = "When motion is detected in Studio, only if it's after sunset, turn on Desk Lamp to 80% and lock Front Lock";
        let first = parse(sentence, &things);
        for _ in 0..5 {
            assert_eq!(parse(sentence, &things), first);
        }
    }

    #[test]
    fn never_panics_on_hostile_input() {
        let things = fixtures();
        let long_token = "x".repeat(10_000);
        let hostile = [
            "\u{1f305} turn on the lights \u{1f305}".to_owned(),
            "turn on \u{0}\u{1}\u{7} Living Ceiling".to_owned(),
            long_token,
            "!!!???...".to_owned(),
            "TURn ON the KITCHEN lights".to_owned(),
            "\u{645}\u{631}\u{62d}\u{628}\u{627} \u{634}\u{63a}\u{644} \u{627}\u{644}\u{623}\u{636}\u{648}\u{627}\u{621}".to_owned(),
            "turn on \"unterminated".to_owned(),
            "   \t\n  ".to_owned(),
            "at 99:99 turn on Living Ceiling".to_owned(),
            "notify \"\"".to_owned(),
            "set Living Ceiling to %".to_owned(),
            "only if the the the is is is".to_owned(),
            "when motion is detected in".to_owned(),
            "at".to_owned(),
            ",".to_owned(),
            "and and and".to_owned(),
            "lock".to_owned(),
            "to 100%".to_owned(),
        ];
        for input in hostile {
            let out = parse(&input, &things);
            assert!(out.clauses.len() <= MAX_PARSED_ACTIONS + MAX_PARSED_CONDITIONS + 1);
            for question in &out.unresolved {
                assert!(question.chars().count() <= MAX_PHRASE_CHARS);
            }
        }
        assert!(parse("   \t\n  ", &things).rejected);
        assert!(parse(&"x".repeat(10_000), &things).rejected);
    }

    #[test]
    fn describe_helpers_match_the_clauses_parse_emits() {
        let things = fixtures();
        let out = parse(
            "When motion is detected in Studio, only between 10pm and 6am, turn on Desk Lamp to 80% and lock Front Lock",
            &things,
        );
        assert_eq!(out.unresolved, Vec::<String>::new());
        assert_eq!(out.clauses.len(), 4);
        assert_eq!(
            out.clauses[0].label,
            describe_trigger(out.routine.trigger.as_ref().expect("trigger"))
        );
        assert_eq!(
            out.clauses[1].label,
            describe_condition(&out.routine.conditions[0], &things)
        );
        assert_eq!(
            out.clauses[2].label,
            describe_action(&out.routine.actions[0])
        );
        assert_eq!(
            out.clauses[3].label,
            describe_action(&out.routine.actions[1])
        );

        assert_eq!(
            describe_trigger(&ParsedTrigger::Sunset { offset_min: 0 }),
            "At sunset"
        );
        assert_eq!(
            describe_trigger(&ParsedTrigger::Sunset { offset_min: 15 }),
            "15 minutes after sunset"
        );
        assert_eq!(
            describe_trigger(&ParsedTrigger::Sunset { offset_min: -10 }),
            "10 minutes before sunset"
        );
        assert_eq!(
            describe_trigger(&ParsedTrigger::TimeOfDay {
                hour: 22,
                minute: 0
            }),
            "Every day at 10:00 PM"
        );
        assert_eq!(
            describe_trigger(&ParsedTrigger::Motion {
                room: "Living".to_owned()
            }),
            "Motion is detected in Living Room"
        );
        assert_eq!(
            describe_trigger(&ParsedTrigger::VacantFor {
                room: "Garage".to_owned(),
                minutes: 5
            }),
            "Garage is vacant for 5 minutes"
        );

        assert_eq!(
            describe_condition(&ParsedCondition::AfterSunset, &things),
            "It's dark"
        );
        assert_eq!(
            describe_condition(&ParsedCondition::Daytime, &things),
            "It's daytime"
        );
        assert_eq!(
            describe_condition(
                &ParsedCondition::TimeWindow {
                    from_hour: 22,
                    from_minute: 0,
                    to_hour: 6,
                    to_minute: 0
                },
                &things
            ),
            "The time is between 10:00 PM and 6:00 AM"
        );
        assert_eq!(
            describe_condition(
                &ParsedCondition::DeviceState {
                    target: "/home/entry/front-lock".to_owned(),
                    schema: "lock@1".to_owned(),
                    field: "locked".to_owned(),
                    value: json!(true),
                },
                &things
            ),
            "Entry Front Lock is locked"
        );
        assert_eq!(
            describe_condition(
                &ParsedCondition::DeviceState {
                    target: "/home/living/ceiling".to_owned(),
                    schema: "brightness@1".to_owned(),
                    field: "level".to_owned(),
                    value: json!({ "op": "gt", "threshold": 50 }),
                },
                &things
            ),
            "Living Ceiling is above 50%"
        );

        let mk = |verb: ParsedVerb, label: &str, level: Option<u8>, message: Option<&str>| {
            ParsedAction {
                verb,
                target_path: Some("/home/living/ceiling".to_owned()),
                target_label: label.to_owned(),
                level_pct: level,
                message: message.map(str::to_owned),
                colour: None,
                wait_seconds: None,
                request: None,
            }
        };
        assert_eq!(
            describe_action(&mk(ParsedVerb::TurnOn, "Living Ceiling", None, None)),
            "Turn on Living Ceiling"
        );
        assert_eq!(
            describe_action(&mk(ParsedVerb::TurnOff, "Kitchen Pendants", None, None)),
            "Turn off Kitchen Pendants"
        );
        assert_eq!(
            describe_action(&mk(ParsedVerb::SetLevel, "Living Ceiling", Some(80), None)),
            "Set Living Ceiling to 80%"
        );
        assert_eq!(
            describe_action(&mk(ParsedVerb::Lock, "Front Lock", None, None)),
            "Lock Front Lock"
        );
        assert_eq!(
            describe_action(&mk(ParsedVerb::Unlock, "Front Lock", None, None)),
            "Unlock Front Lock"
        );
        assert_eq!(
            describe_action(&mk(ParsedVerb::Open, "Main Door", None, None)),
            "Open Main Door"
        );
        assert_eq!(
            describe_action(&mk(ParsedVerb::Close, "Main Door", None, None)),
            "Close Main Door"
        );
        assert_eq!(
            describe_action(&mk(
                ParsedVerb::Notify,
                "Living Ambient",
                None,
                Some("Front door was left unlocked")
            )),
            "Notify \"Front door was left unlocked\""
        );
        assert_eq!(
            describe_action(&mk(
                ParsedVerb::Notify,
                "",
                None,
                Some("Front door was left unlocked")
            )),
            "Send a notification"
        );
    }

    #[test]
    fn action_and_condition_caps_are_enforced() {
        let things = fixtures();
        let mut sentence = String::from("At sunset");
        for _ in 0..10 {
            sentence.push_str(", turn on Living Ceiling");
        }
        let out = parse(&sentence, &things);
        assert_eq!(out.routine.actions.len(), MAX_PARSED_ACTIONS);
        assert!(
            out.unresolved
                .iter()
                .any(|q| q.contains("only keep 8 actions"))
        );

        let mut sentence = String::from("At sunset, turn on Living Ceiling");
        for window in [
            "between 10pm and 6am",
            "between 9pm and 5am",
            "between 8pm and 4am",
            "between 7pm and 3am",
            "between 6pm and 2am",
            "between 5pm and 1am",
        ] {
            sentence.push_str(" only ");
            sentence.push_str(window);
        }
        let out = parse(&sentence, &things);
        assert_eq!(out.routine.conditions.len(), MAX_PARSED_CONDITIONS);
        assert!(
            out.unresolved
                .iter()
                .any(|q| q.contains("only combine 4 conditions"))
        );
        assert_eq!(out.routine.actions.len(), 1);
    }

    #[test]
    fn parses_vacancy_triggers() {
        let things = fixtures();
        let out = parse(
            "When Garage is vacant for 5 minutes, turn off Kitchen Pendants",
            &things,
        );
        assert_eq!(out.unresolved, Vec::<String>::new());
        assert_eq!(
            out.routine.trigger,
            Some(ParsedTrigger::VacantFor {
                room: "Garage".to_owned(),
                minutes: 5
            })
        );
        assert_eq!(out.clauses[0].label, "Garage is vacant for 5 minutes");

        let home = parse(
            "When nobody is home for 10 minutes, turn off Kitchen Pendants",
            &things,
        );
        assert_eq!(home.unresolved, Vec::<String>::new());
        assert_eq!(
            home.routine.trigger,
            Some(ParsedTrigger::VacantFor {
                room: "Home".to_owned(),
                minutes: 10
            })
        );

        let no_duration = parse("When Garage is vacant, turn off Kitchen Pendants", &things);
        assert!(no_duration.routine.trigger.is_none());
        assert!(
            no_duration
                .unresolved
                .iter()
                .any(|q| q.contains("how many minutes"))
        );
    }

    #[test]
    fn unsupported_time_phrases_become_questions() {
        let things = fixtures();
        let dusk = parse("Turn on Living Ceiling at dusk", &things);
        assert!(dusk.routine.trigger.is_none());
        assert!(dusk.unresolved[0].contains("dusk"));

        let ambiguous = parse("Turn on Living Ceiling at 7", &things);
        assert!(ambiguous.routine.trigger.is_none());
        assert!(ambiguous.unresolved[0].contains("7:00 AM"));
        assert!(ambiguous.unresolved[0].contains("7:00 PM"));

        let invalid = parse("Turn on Living Ceiling at 25:00", &things);
        assert!(invalid.routine.trigger.is_none());
        assert!(invalid.unresolved[0].contains("What time"));

        let night = parse("Lock Front Lock at night", &things);
        assert!(night.routine.trigger.is_none());
        assert!(night.unresolved.iter().any(|q| q.contains("at night")));
    }

    #[test]
    fn a_repeat_every_few_minutes_says_the_frequency_is_not_understood() {
        let things = fixtures();
        for sentence in [
            "Every forty-seven minutes, turn on Living Ceiling",
            "Every 47 minutes, turn on Living Ceiling",
            "Every 2 hours, turn on Living Ceiling",
        ] {
            let read = parse(sentence, &things);
            assert!(read.routine.trigger.is_none(), "{sentence}");
            let said = read.unresolved.join(" ");
            assert!(!said.contains("Name each device"), "{sentence}: {said}");
            assert!(said.contains("repeat"), "{sentence}: {said}");
            assert!(said.contains("time of day"), "{sentence}: {said}");
        }
    }

    #[test]
    fn levels_outside_the_range_are_questions() {
        let things = fixtures();
        let high = parse("At sunset, set Living Ceiling to 150%", &things);
        assert!(high.routine.actions.is_empty());
        assert!(high.unresolved[0].contains("150%"));

        let zero = parse("At sunset, dim Living Ceiling to 0%", &things);
        assert!(zero.routine.actions.is_empty());
        assert!(zero.unresolved[0].contains("0%"));

        let bare = parse("At sunset, set Living Ceiling to 50", &things);
        assert!(bare.routine.actions.is_empty());
        assert!(bare.unresolved[0].contains("no % sign"));

        let ok = parse("At sunset, dim Living Ceiling to 35%", &things);
        assert_eq!(ok.unresolved, Vec::<String>::new());
        assert_eq!(ok.routine.actions[0].verb, ParsedVerb::SetLevel);
        assert_eq!(ok.routine.actions[0].level_pct, Some(35));
    }

    #[test]
    fn second_trigger_is_reported_never_merged() {
        let things = fixtures();
        let out = parse(
            "When motion is detected in Studio, turn on Desk Lamp at 11pm",
            &things,
        );
        assert_eq!(
            out.routine.trigger,
            Some(ParsedTrigger::Motion {
                room: "Studio".to_owned()
            })
        );
        assert_eq!(out.routine.actions.len(), 1);
        assert!(
            out.unresolved
                .iter()
                .any(|q| q.contains("only have one trigger"))
        );
    }

    #[test]
    fn name_hint_is_title_case_only_when_nothing_is_unresolved() {
        let things = fixtures();
        let clean = parse("Turn on Living Ceiling at sunset", &things);
        assert_eq!(clean.unresolved, Vec::<String>::new());
        assert_eq!(
            clean.routine.name_hint.as_deref(),
            Some("Turn On Living Ceiling At Sunset")
        );

        let unclear = parse("At sunset, turn on the lights", &things);
        assert_eq!(unclear.routine.name_hint, None);

        let no_action = parse("At sunset", &things);
        assert_eq!(no_action.routine.name_hint, None);
    }

    #[test]
    fn device_state_daylight_and_people_conditions_are_understood() {
        let things = fixtures();
        let door = parse(
            "At sunset, turn on Living Ceiling only if Front Lock is locked",
            &things,
        );
        assert_eq!(door.questions, Vec::new());
        assert_eq!(door.routine.actions.len(), 1);
        assert_eq!(
            describe_condition(&door.routine.conditions[0], &things),
            "Entry Front Lock is locked"
        );

        let day = parse(
            "When motion is detected in Studio, turn on Desk Lamp only if it's daytime",
            &things,
        );
        assert_eq!(day.questions, Vec::new());
        assert_eq!(day.routine.conditions, vec![ParsedCondition::Daytime]);

        let days = parse("Every weekday at 7am, turn on Living Ceiling", &things);
        assert_eq!(days.unresolved, Vec::<String>::new());
        assert_eq!(days.routine.days, Some(0x1F));
        assert_eq!(days.routine.trigger, Some(ParsedTrigger::TimeOfDay { hour: 7, minute: 0 }));
        let range = parse("At 6:30 PM Monday to Thursday, turn on Living Ceiling", &things);
        assert_eq!(range.unresolved, Vec::<String>::new());
        assert_eq!(range.routine.days, Some(0x0F));
        // A hyphenated range is a range too: "Mon-Fri" is Monday through Friday, never Monday
        // and Friday.
        for sentence in [
            "At 7 am Mon-Fri, turn on Living Ceiling",
            "At 7 am Mon - Fri, turn on Living Ceiling",
            "At 7 am Monday\u{2013}Friday, turn on Living Ceiling",
            "At 7 am on Mon-Fri, turn on Living Ceiling",
            // Every dash a keyboard or an editor puts between two days is the same range.
            "At 7 am Mon--Fri, turn on Living Ceiling",
            "At 7 am Mon\u{2010}Fri, turn on Living Ceiling",
            "At 7 am Mon\u{2011}Fri, turn on Living Ceiling",
            "At 7 am Mon\u{2012}Fri, turn on Living Ceiling",
            "At 7 am Mon\u{2014}Fri, turn on Living Ceiling",
            "At 7 am Mon \u{2212} Fri, turn on Living Ceiling",
        ] {
            let hyphen = parse(sentence, &things);
            assert_eq!(hyphen.unresolved, Vec::<String>::new(), "{sentence}");
            assert_eq!(hyphen.routine.days, Some(0x1F), "{sentence}");
            assert_eq!(hyphen.routine.trigger, Some(ParsedTrigger::TimeOfDay { hour: 7, minute: 0 }), "{sentence}");
        }
        // "every day" after the time reads as it does before it, and "p.m." as "pm".
        for (sentence, hour) in [
            ("At 7 AM every day, turn on Living Ceiling", 7),
            ("At noon every day, turn on Living Ceiling", 12),
            ("At 7 am daily, turn on Living Ceiling", 7),
            ("At 8:00 p.m., turn on Living Ceiling", 20),
            ("At 8 P.M. turn on Living Ceiling", 20),
            ("At 6:15 a.m. every day, turn on Living Ceiling", 6),
        ] {
            let every = parse(sentence, &things);
            assert_eq!(every.unresolved, Vec::<String>::new(), "{sentence}");
            assert_eq!(every.questions, Vec::new(), "{sentence}");
            let minute = if sentence.contains(":15") { 15 } else { 0 };
            assert_eq!(every.routine.trigger, Some(ParsedTrigger::TimeOfDay { hour, minute }), "{sentence}");
            assert_eq!(every.routine.actions.len(), 1, "{sentence}");
        }
        // A toggle is not a routine's action: the answer says so, never that the device is unknown.
        let toggle = parse("At sunset, toggle Living Ceiling", &things);
        assert_eq!(toggle.questions.len(), 1, "{:?}", toggle.questions);
        assert!(toggle.questions[0].text.contains("turn on or turn off"), "{:?}", toggle.questions);
        assert!(!toggle.questions[0].text.contains("Which device"), "{:?}", toggle.questions);
        // Days after a device's change are not understood yet: the answer says that, and never
        // reads "only" as part of the device's name.
        let device_days = parse("When motion is detected in Studio, turn on Desk Lamp only on weekdays", &things);
        let asked: Vec<&str> = device_days.questions.iter().map(|q| q.text.as_str()).collect();
        assert!(asked.iter().any(|q| q.contains("Days of the week only go with a time")), "{asked:?}");
        assert!(!asked.iter().any(|q| q.contains("Which device")), "{asked:?}");
        let sun = parse("At sunset every day, turn on Living Ceiling", &things);
        assert_eq!(sun.unresolved, Vec::<String>::new());
        assert_eq!(sun.routine.trigger, Some(ParsedTrigger::Sunset { offset_min: 0 }));
        let weekend = parse("At 9 am Sat-Sun, turn on Living Ceiling", &things);
        assert_eq!(weekend.routine.days, Some(0x60));
        let around = parse("At 9 am Fri-Mon, turn on Living Ceiling", &things);
        assert_eq!(around.routine.days, Some(0x71));

        // A quoted message keeps its day names.
        let quoted = parse("At 8am on weekends notify \"Sunday brunch\"", &things);
        assert_eq!(quoted.routine.days, Some(0x60));

        for question in door.questions.iter().chain(day.questions.iter()) {
            assert!(question.text.chars().count() <= MAX_PHRASE_CHARS);
        }
    }

    #[test]
    fn ambiguous_times_and_rooms_come_with_answers() {
        let things = fixtures();
        let time = parse("Turn on Living Ceiling at 7", &things);
        let labels: Vec<&str> = time.questions[0].choices.iter().map(|c| c.label.as_str()).collect();
        assert_eq!(labels, vec!["7:00 AM", "7:00 PM"]);

        let motion = parse("When motion is detected, turn on Desk Lamp", &things);
        assert!(
            motion
                .questions
                .iter()
                .any(|q| q.choices.iter().any(|c| c.label == "Studio"))
        );
    }
}
