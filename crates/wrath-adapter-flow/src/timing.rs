//! When a routine runs around a restart, a missed time and the far north's polar days, and
//! what the hub keeps to say so.
//!
//! - The routines engine waits for the hub to finish starting (its integrations have come up,
//!   or a bounded wait passed) before any routine acts, so a device is never asked before it
//!   is there. A step whose device is still missing then is recorded as failed, with why.
//! - A routine at a time of day that came while the hub was not running runs late when the hub
//!   is back within [`LATE_RUN_WINDOW_MINUTES`], and is otherwise recorded as missed. It never
//!   runs twice for one time: each routine's last handled time is kept ([`ScheduleMarks`]) and
//!   claimed before it acts.
//! - A sunrise or sunset routine on a day the sun does not rise or set is recorded as not
//!   happening today.
//!
//! Every such outcome is kept as the routine's last run ([`RoutineRun`]), listed with the
//! routines, and published as a `routine.run@1` fact so it shows in the home's activity.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wrath_adapter_sdk::wrath_core::{Event, Schema, SchemaName};

use crate::eval::{evaluate_predicate_on_payload, resolve_field};
use crate::spec::{FilterPredicate, FlowSpec, TimeZoneSpec};
use crate::zone::{floor_minute, HomeZone};

/// Schema of the fact the engine publishes when a routine did not run as planned.
pub const ROUTINE_RUN_SCHEMA: &str = "routine.run@1";

/// How late a time routine still runs after the hub comes back, in minutes. Later than this,
/// it is recorded as missed: a routine that turns the heating down at 6 AM should not do it at
/// noon.
pub const LATE_RUN_WINDOW_MINUTES: i64 = 15;

/// Furthest back the engine looks for a time a routine missed while the hub was down.
pub const MAX_MISSED_LOOKBACK_DAYS: i64 = 8;

/// The `routine.run@1` schema name.
pub fn routine_run_schema_name() -> SchemaName {
    SchemaName::parse(ROUTINE_RUN_SCHEMA).expect("static schema valid")
}

/// The `routine.run@1` schema descriptor.
pub fn routine_run_schema() -> Schema {
    Schema::new(
        routine_run_schema_name(),
        json!({
            "type": "object",
            "required": ["routine_id", "routine_name", "outcome", "summary", "at"],
            "properties": {
                "routine_id": { "type": "string" },
                "routine_name": { "type": "string" },
                "mode": { "type": "string", "enum": ["active", "shadow"] },
                "outcome": { "type": "string", "enum": ["ran", "ran_late", "missed", "failed", "skipped", "not_today"] },
                "summary": { "type": "string" },
                "at": { "type": "string", "format": "date-time" },
                "due_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(false)
    .with_description("What happened when a routine was due and did not run as planned")
}

/// How a routine's last run went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunOutcome {
    /// It ran when it was due.
    Ran,
    /// It ran, later than its time: the hub was not running then, or the clocks went forward
    /// past its time.
    RanLate,
    /// Its time came while the hub was not running, too long ago to run it now.
    Missed,
    /// It started, and a step could not be done.
    Failed,
    /// It was due and one of its conditions did not hold.
    Skipped,
    /// What starts it does not happen today (no sunrise in a polar night).
    NotToday,
}

impl RunOutcome {
    /// Whether a person should hear of it in the home's activity: anything but an ordinary
    /// run or an ordinary condition that did not hold.
    pub fn is_notable(self) -> bool {
        !matches!(self, Self::Ran | Self::Skipped)
    }
}

/// What happened the last time a routine was due.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutineRun {
    /// How it went.
    pub outcome: RunOutcome,
    /// In words, for a person: "Ran at 7:04 AM instead of 7:00 AM: the hub was not running at
    /// 7:00 AM."
    pub summary: String,
    /// When this happened.
    pub at: DateTime<Utc>,
    /// When it was due, for a routine at a time of day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_at: Option<DateTime<Utc>>,
}

/// Only the engine owns the recent outcomes. A late refusal corrects the
/// matching execution rather than becoming a second run.
#[derive(Default)]
pub(super) struct RecentRuns(std::collections::VecDeque<(Option<crate::EventId>, RoutineRun)>);

impl RecentRuns {
    pub(super) fn latest(&self) -> Option<&RoutineRun> {
        self.0.front().map(|(_, run)| run)
    }

    pub(super) fn for_trigger(&self, trigger: crate::EventId) -> Option<&RoutineRun> {
        self.0
            .iter()
            .find(|(id, _)| *id == Some(trigger))
            .map(|(_, run)| run)
    }

    pub(super) fn record(&mut self, trigger: Option<crate::EventId>, run: RoutineRun) {
        if let Some(previous) = self
            .0
            .iter_mut()
            .find(|(id, _)| trigger.is_some() && *id == trigger)
        {
            previous.1 = run;
            return;
        }
        self.0.push_front((trigger, run));
        self.0.truncate(5);
    }

    pub(super) fn summaries(&self) -> impl Iterator<Item = &RoutineRun> {
        self.0.iter().map(|(_, run)| run)
    }
}

/// The name a routine is shown by: the one it was given, else the words of its id
/// (`flow-porch-light-at-7` reads `Porch light at 7`).
pub fn routine_display_name(spec: &FlowSpec) -> String {
    if let Some(name) = spec.name.as_deref().map(str::trim).filter(|name| !name.is_empty()) {
        return name.to_owned();
    }
    let body = ["flow-", "flow_", "routine-", "routine_"]
        .iter()
        .find_map(|prefix| spec.id.strip_prefix(prefix))
        .unwrap_or(&spec.id);
    let words = body.split(['-', '_']).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ");
    let mut chars = words.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
        None => spec.id.clone(),
    }
}

/// The `routine.run@1` payload for `run` of routine `id` called `name`.
pub fn routine_run_payload(id: &str, name: &str, run: &RoutineRun) -> Value {
    let mut payload = json!({
        "routine_id": id,
        "routine_name": name,
        "outcome": run.outcome,
        "summary": run.summary,
        "at": run.at,
    });
    if let Some(due) = run.due_at {
        payload["due_at"] = json!(due);
    }
    payload
}

/// What the engine keeps across restarts so a time routine runs once for each time it is due.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleMarks {
    /// Every time up to this one was seen by a running hub: a routine due then ran, or was
    /// handled, while the hub ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_through: Option<DateTime<Utc>>,
    /// Each time routine's last handled due time (the start of its minute).
    #[serde(default)]
    pub handled: BTreeMap<String, DateTime<Utc>>,
    /// Runs the hub stopped while they ran (a routine waiting between its steps when the hub
    /// was stopped), by routine, with when: told as each one's last run when the hub starts
    /// again, then forgotten.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cut_short: BTreeMap<String, DateTime<Utc>>,
}

impl ScheduleMarks {
    /// Claims `due` (any instant in the minute it is due) for routine `id`: `true` when that
    /// minute was not yet handled, and is now; `false` when it already was.
    pub fn claim(&mut self, id: &str, due: DateTime<Utc>) -> bool {
        let minute = floor_minute(due);
        match self.handled.get(id) {
            Some(handled) if *handled >= minute => false,
            _ => {
                self.handled.insert(id.to_owned(), minute);
                true
            }
        }
    }

    /// The earliest time after which routine `id` could have missed a time: nothing up to its
    /// last handled time, nor up to when the hub was last seen running, is missed.
    pub fn missed_after(&self, id: &str) -> Option<DateTime<Utc>> {
        match (self.hub_through.map(floor_minute), self.handled.get(id).copied()) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }

    /// Forgets routines that are gone.
    pub fn keep_only(&mut self, ids: &[&str]) {
        self.handled.retain(|id, _| ids.contains(&id.as_str()));
    }
}

/// Whether `spec` is a routine at a time of day: started by the clock, at an exact time in
/// some zone.
pub fn is_time_routine(spec: &FlowSpec) -> bool {
    spec.trigger_route.filter.schema.matches(&SchemaName::parse("clock.tick@1").expect("static"))
        && spec.filter_predicates.iter().any(has_exact_time)
}

fn has_exact_time(predicate: &FilterPredicate) -> bool {
    match predicate {
        FilterPredicate::TimeOfDay { end_hour: None, end_minute: None, timestamp_pointer: None, .. } => true,
        FilterPredicate::All { predicates } => predicates.iter().any(has_exact_time),
        _ => false,
    }
}

/// The exact local time `spec` runs at, for its words ("7:00 AM"), when it has one.
pub fn exact_time_of(spec: &FlowSpec) -> Option<(u8, u8, TimeZoneSpec)> {
    fn find(predicate: &FilterPredicate) -> Option<(u8, u8, TimeZoneSpec)> {
        match predicate {
            FilterPredicate::TimeOfDay { hour, minute, end_hour: None, end_minute: None, timezone, .. } => {
                Some((*hour, *minute, *timezone))
            }
            FilterPredicate::All { predicates } => predicates.iter().find_map(find),
            _ => None,
        }
    }
    spec.filter_predicates.iter().find_map(find)
}

/// A copy of `tick` (a `clock.tick@1` event) as if it fired at `at`.
pub fn tick_at(tick: &Event, at: DateTime<Utc>) -> Event {
    let mut event = tick.clone();
    let mut payload = event.payload.clone();
    if let Some(fields) = payload.as_object_mut() {
        fields.insert("emitted_at".to_owned(), Value::from(at.to_rfc3339()));
    } else {
        payload = json!({ "emitted_at": at.to_rfc3339() });
    }
    event.payload = payload;
    event.timestamp = at;
    event
}

/// The time an event happened as a time routine reads it: its `emitted_at`, else its own
/// timestamp.
pub fn tick_time(event: &Event) -> DateTime<Utc> {
    resolve_field(&event.payload, "emitted_at")
        .and_then(Value::as_str)
        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
        .map_or(event.timestamp, |at| at.with_timezone(&Utc))
}

/// The time of day for whatever `trigger` sets off: a clock tick's own time, which is the hub's
/// clock, or the time now for anything else.
pub fn time_of(trigger: &Event) -> DateTime<Utc> {
    if trigger.schema == wrath_adapter_sdk::schemas::clock_tick() {
        tick_time(trigger)
    } else {
        Utc::now()
    }
}

/// The latest minute in `(after, through]` at which time routine `spec` was due, read with
/// `tick` as the clock event, or `None`. Looks back at most [`MAX_MISSED_LOOKBACK_DAYS`].
pub fn latest_due(
    spec: &FlowSpec,
    tick: &Event,
    zone: &HomeZone,
    after: DateTime<Utc>,
    through: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    let after = floor_minute(after).max(through - Duration::days(MAX_MISSED_LOOKBACK_DAYS));
    let mut minute = floor_minute(through);
    while minute > after {
        let event = tick_at(tick, minute);
        if spec
            .filter_predicates
            .iter()
            .all(|predicate| evaluate_predicate_on_payload(predicate, &event, &event.payload, zone))
        {
            return Some(minute);
        }
        minute -= Duration::minutes(1);
    }
    None
}

/// Which sun event `spec` waits for: `"sunrise"` or `"sunset"`, at the event or before it.
pub fn sun_event_of(spec: &FlowSpec) -> Option<&'static str> {
    let schema = spec.trigger_route.filter.schema.clone();
    let named = |name: &str| SchemaName::parse(name).is_ok_and(|name| schema.matches(&name));
    let mut found = None;
    for predicate in &spec.filter_predicates {
        match predicate {
            FilterPredicate::FieldEquals { pointer, value } if named("sun.transition@1") => {
                if pointer.trim_start_matches('/') == "transition" {
                    found = match value.as_str() {
                        Some("sunrise") => Some("sunrise"),
                        Some("sunset") => Some("sunset"),
                        _ => found,
                    };
                }
            }
            FilterPredicate::TimestampAhead { pointer, .. } if named("sun@1") => {
                found = match pointer.trim_start_matches('/') {
                    "next_rising" => Some("sunrise"),
                    "next_setting" => Some("sunset"),
                    _ => found,
                };
            }
            _ => {}
        }
    }
    found
}

/// Why a sunrise or sunset routine does not happen today, from the sun's latest report:
/// `None` on an ordinary day.
///
/// The sun says whether it rises and sets on the home's own day (`rises_today`, `sets_today`);
/// a report without those is read from its `today` word alone.
pub fn sun_not_today(event: &str, sun: &Value) -> Option<&'static str> {
    let flag = |key: &str| sun.get(key).and_then(Value::as_bool);
    if let (Some(rises), Some(sets)) = (flag("rises_today"), flag("sets_today")) {
        let up = flag("above_horizon").unwrap_or(false);
        return match event {
            "sunrise" if rises => None,
            "sunrise" if !sets && up => Some("the sun stays up all day here today, so it does not rise"),
            "sunrise" => Some("the sun does not rise here today"),
            "sunset" if sets => None,
            "sunset" if !rises && !up => Some("the sun stays down all day here today, so it does not set"),
            "sunset" => Some("the sun does not set here today"),
            _ => None,
        };
    }
    match (event, sun.get("today").and_then(Value::as_str)) {
        ("sunrise", Some("no_sunrise")) => Some("the sun does not rise here today"),
        ("sunset", Some("no_sunset")) => Some("the sun does not set here today"),
        // In a polar day there is no sunrise either (the sun is already up), and in a polar
        // night no sunset.
        ("sunrise", Some("no_sunset")) => Some("the sun stays up all day here today, so it does not rise"),
        ("sunset", Some("no_sunrise")) => Some("the sun stays down all day here today, so it does not set"),
        _ => None,
    }
}

/// Whether a sunrise or sunset routine whose last run is `last` should be told it does not run
/// today: never once it ran (or was told) on the home's day `now` falls on.
pub fn tell_not_today(zone: &HomeZone, last: Option<&RoutineRun>, now: DateTime<Utc>) -> bool {
    last.is_none_or(|run| zone.local_date(run.at) != zone.local_date(now))
}

/// What a run its conditions stopped says: that a condition did not hold, or, when the hub has
/// no reading for `missing`, that it could not tell. `at_words` is " at 7:00 AM" or empty.
pub fn skipped_summary(at_words: &str, missing: Option<&crate::conditions::StateCondition>) -> String {
    use crate::conditions::StateCondition;
    match missing {
        None => format!("Didn't run{at_words}: one of its conditions did not hold."),
        Some(StateCondition::Sun { daytime }) => format!(
            "Didn't run{at_words}: the hub could not tell whether it's {}, because the sun has not reported yet.",
            if *daytime { "daytime" } else { "dark" }
        ),
        Some(StateCondition::State { path, .. }) => format!(
            "Didn't run{at_words}: the hub could not tell whether one of its conditions holds, because {path} has not reported yet."
        ),
        Some(StateCondition::Time { .. }) => format!("Didn't run{at_words}: one of its conditions did not hold."),
    }
}

/// `at` in words for a run record: "7:00 AM", with the day when it is not `today`'s.
pub fn when_words(zone: &HomeZone, at: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let clock = zone.clock_words(at);
    let day = zone.local_date(at);
    if day == zone.local_date(now) {
        clock
    } else if Some(day) == zone.local_date(now).pred_opt() {
        format!("{clock} yesterday")
    } else {
        format!("{clock} on {}", day.format("%a %-d %b"))
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use wrath_adapter_sdk::wrath_core::{
        GrantTarget, Origin, Path, PathGlob, PrincipalId, RouteFilter, SchemaPattern, ThingId,
    };

    use super::*;
    use crate::spec::{DayOfWeek, EmitAction, TransformSpec, TriggerRoute};

    fn utc(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, mo, d, h, mi, 9).unwrap()
    }

    fn tick() -> Event {
        Event::fact(
            ThingId::mint(),
            Path::new("/adapters/clock/minute").unwrap(),
            SchemaName::parse("clock.tick@1").unwrap(),
            json!({ "schedule": "minute", "interval_ms": 60_000, "sequence": 1 }),
            PrincipalId::new("/adapters/clock").unwrap(),
            Origin::Adapter,
        )
    }

    fn at_seven(days: Option<Vec<DayOfWeek>>) -> FlowSpec {
        let mut filter_predicates = vec![FilterPredicate::at_time_local(7, 0)];
        if let Some(days) = days {
            filter_predicates.push(FilterPredicate::DayOfWeek { days, timezone: TimeZoneSpec::Local, timestamp_pointer: None });
        }
        FlowSpec {
            id: "flow-porch-at-7".to_owned(),
            name: None,
            enabled: true,
            trigger_route: TriggerRoute::new(RouteFilter::new(
                GrantTarget::PathGlob(PathGlob::new("/adapters/clock/**").unwrap()),
                SchemaPattern::Exact(SchemaName::parse("clock.tick@1").unwrap()),
            )),
            filter_predicates,
            transform: TransformSpec::Identity,
            condition_mode: Default::default(),
            conditions: Vec::new(),
            emit_actions: vec![EmitAction::EmitFact {
                target_path: Path::new("/helpers/porch").unwrap(),
                schema: SchemaName::parse("switch@1").unwrap(),
                payload_override: Some(json!({ "on": true })),
                idempotency_key_template: None,
            }],
        }
    }

    #[test]
    fn a_time_is_claimed_once() {
        let mut marks = ScheduleMarks::default();
        assert!(marks.claim("a", utc(2026, 12, 5, 7, 0)));
        assert!(!marks.claim("a", utc(2026, 12, 5, 7, 0) + Duration::seconds(40)), "same minute");
        assert!(!marks.claim("a", utc(2026, 12, 5, 6, 0)), "an earlier time");
        assert!(marks.claim("a", utc(2026, 12, 6, 7, 0)));
        assert!(marks.claim("b", utc(2026, 12, 5, 7, 0)), "each routine its own");
    }

    #[test]
    fn the_latest_time_a_routine_was_due_is_found_in_its_zone() {
        let zone = HomeZone::named("Asia/Dhaka").unwrap();
        let spec = at_seven(None);
        assert!(is_time_routine(&spec));
        // 7:00 in Dhaka is 01:00 UTC.
        let due = latest_due(&spec, &tick(), &zone, utc(2026, 12, 4, 0, 0), utc(2026, 12, 5, 1, 30));
        assert_eq!(due, Some(Utc.with_ymd_and_hms(2026, 12, 5, 1, 0, 0).unwrap()));
        let none = latest_due(&spec, &tick(), &zone, utc(2026, 12, 5, 1, 5), utc(2026, 12, 5, 1, 30));
        assert_eq!(none, None);
        // Weekdays are read locally too: Saturday 5 Dec is skipped by a weekday routine.
        let weekdays = at_seven(Some(vec![DayOfWeek::Mon, DayOfWeek::Tue, DayOfWeek::Wed, DayOfWeek::Thu, DayOfWeek::Fri]));
        let due = latest_due(&weekdays, &tick(), &zone, utc(2026, 12, 1, 0, 0), utc(2026, 12, 5, 1, 30));
        assert_eq!(due, Some(Utc.with_ymd_and_hms(2026, 12, 4, 1, 0, 0).unwrap()));
    }

    #[test]
    fn missed_times_start_after_both_marks() {
        let mut marks = ScheduleMarks { hub_through: Some(utc(2026, 12, 5, 6, 58)), ..ScheduleMarks::default() };
        assert_eq!(marks.missed_after("a"), Some(Utc.with_ymd_and_hms(2026, 12, 5, 6, 58, 0).unwrap()));
        marks.claim("a", utc(2026, 12, 5, 7, 0));
        assert_eq!(marks.missed_after("a"), Some(Utc.with_ymd_and_hms(2026, 12, 5, 7, 0, 0).unwrap()));
        assert_eq!(ScheduleMarks::default().missed_after("a"), None);
    }

    #[test]
    fn a_sun_routine_knows_its_event_and_a_polar_day_says_why() {
        let mut spec = at_seven(None);
        spec.trigger_route.filter.schema = SchemaPattern::Exact(SchemaName::parse("sun.transition@1").unwrap());
        spec.filter_predicates = vec![FilterPredicate::FieldEquals { pointer: "transition".into(), value: json!("sunrise") }];
        assert_eq!(sun_event_of(&spec), Some("sunrise"));
        assert!(!is_time_routine(&spec));
        assert_eq!(sun_not_today("sunrise", &json!({ "today": "no_sunrise" })), Some("the sun does not rise here today"));
        assert_eq!(sun_not_today("sunrise", &json!({ "above_horizon": true })), None);
    }

    #[test]
    fn the_sun_says_which_of_sunrise_and_sunset_happen_on_the_homes_day() {
        // The day the polar night begins the sun still sets: only a sunrise routine is told.
        let first_night = json!({ "above_horizon": false, "rises_today": false, "sets_today": true, "today": "no_sunrise" });
        assert_eq!(sun_not_today("sunrise", &first_night), Some("the sun does not rise here today"));
        assert_eq!(sun_not_today("sunset", &first_night), None);
        let polar_day = json!({ "above_horizon": true, "rises_today": false, "sets_today": false, "today": "no_sunset" });
        assert_eq!(sun_not_today("sunrise", &polar_day), Some("the sun stays up all day here today, so it does not rise"));
        assert_eq!(sun_not_today("sunset", &polar_day), Some("the sun does not set here today"));
        let ordinary = json!({ "above_horizon": false, "rises_today": true, "sets_today": true });
        assert_eq!(sun_not_today("sunrise", &ordinary), None);
    }

    #[test]
    fn a_routine_that_ran_today_is_never_told_it_does_not_run_today() {
        let zone = HomeZone::named("UTC").unwrap();
        let now = utc(2026, 12, 5, 22, 18);
        let ran = RoutineRun { outcome: RunOutcome::Ran, summary: "Ran.".into(), at: utc(2026, 12, 5, 22, 18), due_at: None };
        assert!(!tell_not_today(&zone, Some(&ran), now));
        let told = RoutineRun { outcome: RunOutcome::NotToday, summary: "Won't run today.".into(), at: utc(2026, 12, 5, 1, 0), due_at: None };
        assert!(!tell_not_today(&zone, Some(&told), now));
        let yesterday = RoutineRun { at: utc(2026, 12, 4, 22, 18), ..ran };
        assert!(tell_not_today(&zone, Some(&yesterday), now));
        assert!(tell_not_today(&zone, None, now));
    }

    #[test]
    fn a_condition_without_its_reading_could_not_be_told() {
        let dark = crate::conditions::StateCondition::Sun { daytime: false };
        assert_eq!(
            skipped_summary(" at 7:00 AM", Some(&dark)),
            "Didn't run at 7:00 AM: the hub could not tell whether it's dark, because the sun has not reported yet."
        );
        assert_eq!(skipped_summary("", None), "Didn't run: one of its conditions did not hold.");
    }

    #[test]
    fn times_in_words_name_the_day_when_it_is_not_today() {
        let zone = HomeZone::named("UTC").unwrap();
        let now = utc(2026, 12, 5, 12, 0);
        assert_eq!(when_words(&zone, utc(2026, 12, 5, 7, 0), now), "7:00 AM");
        assert_eq!(when_words(&zone, utc(2026, 12, 4, 19, 30), now), "7:30 PM yesterday");
        assert_eq!(when_words(&zone, utc(2026, 12, 1, 7, 0), now), "7:00 AM on Tue 1 Dec");
    }
}
