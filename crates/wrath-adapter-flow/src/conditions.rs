//! Conditions on the home's current state, checked when a flow is about to act.
//!
//! A [`FilterPredicate`] only ever sees the one event that triggered a flow. A
//! [`StateCondition`] looks at the latest state other things have reported (the sun, a
//! lock, a thermostat) and at the time the flow is about to act. The engine checks a
//! flow's conditions once its trigger and any hold have fired, just before the first
//! action, and again on request when a flow is run by hand.
//!
//! Everything here is pure: the state comes in through [`StateLookup`] and the time is
//! passed in, so the live engine and the dry-run simulator decide identically. A state
//! that has never been observed never satisfies a condition (fail closed).

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wrath_adapter_sdk::wrath_core::{Event, Path, SchemaName};

use crate::scene::SceneStateCache;
use crate::spec::{validate_predicate_public, ConditionMode, FilterPredicate};

/// Schema whose latest report says whether the sun is above the horizon.
pub const SUN_STATE_SCHEMA: &str = "sun@1";

/// A check on the home's current state.
#[derive(utoipa::ToSchema, Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StateCondition {
    /// The time the flow is about to act matches `predicate`: a `time_of_day` window, a
    /// `day_of_week` set, or `not` / `any` / `all` of those.
    Time { predicate: FilterPredicate },
    /// The sun is up (`daytime: true`) or down (`daytime: false`), from the latest
    /// `sun@1` report.
    Sun { daytime: bool },
    /// The latest report from the thing at `path` under `schema` satisfies `predicate`.
    State {
        path: Path,
        schema: SchemaName,
        predicate: FilterPredicate,
    },
}

impl StateCondition {
    /// Validates the condition's predicate.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Time { predicate } => {
                if !is_time_only(predicate, 0) {
                    return Err(
                        "a time condition may only use time_of_day and day_of_week without a timestamp_pointer"
                            .to_string(),
                    );
                }
                validate_predicate_public(predicate)
            }
            Self::Sun { .. } => Ok(()),
            Self::State { predicate, .. } => validate_predicate_public(predicate),
        }
    }

    /// Short description used in dry-run traces.
    pub fn describe(&self) -> String {
        match self {
            Self::Time { .. } => "time".to_string(),
            Self::Sun { daytime: true } => "sun is up".to_string(),
            Self::Sun { daytime: false } => "sun is down".to_string(),
            Self::State { path, schema, .. } => format!("state of {path} ({schema})"),
        }
    }
}

fn is_time_only(predicate: &FilterPredicate, depth: usize) -> bool {
    if depth > 16 {
        return false;
    }
    match predicate {
        FilterPredicate::TimeOfDay {
            timestamp_pointer, ..
        }
        | FilterPredicate::DayOfWeek {
            timestamp_pointer, ..
        } => timestamp_pointer.is_none(),
        FilterPredicate::Not { predicate } => is_time_only(predicate, depth + 1),
        FilterPredicate::Any { predicates } | FilterPredicate::All { predicates } => {
            !predicates.is_empty() && predicates.iter().all(|p| is_time_only(p, depth + 1))
        }
        _ => false,
    }
}

/// Where conditions read the latest reported state from.
pub trait StateLookup {
    /// The latest payload reported at `path` under `schema`.
    fn latest(&self, path: &Path, schema: &SchemaName) -> Option<Value>;
    /// The latest payload reported under `schema` by any thing (the first in path order).
    fn latest_of_schema(&self, schema: &SchemaName) -> Option<Value>;
}

impl StateLookup for SceneStateCache {
    fn latest(&self, path: &Path, schema: &SchemaName) -> Option<Value> {
        SceneStateCache::latest(self, path, schema).cloned()
    }

    fn latest_of_schema(&self, schema: &SchemaName) -> Option<Value> {
        SceneStateCache::latest_of_schema(self, schema).cloned()
    }
}

/// A plain, ordered map of observed states, used by the dry-run simulator and tests.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ObservedStates {
    states: BTreeMap<(String, String), Value>,
}

impl ObservedStates {
    /// Maximum number of `(path, schema)` keys kept.
    pub const MAX_KEYS: usize = 4_096;

    pub fn new() -> Self {
        Self::default()
    }

    /// Records the latest payload for `(path, schema)`. New keys beyond
    /// [`Self::MAX_KEYS`] are ignored.
    pub fn set(&mut self, path: &Path, schema: &SchemaName, payload: Value) {
        let key = (path.as_str().to_string(), schema.as_str().to_string());
        if !self.states.contains_key(&key) && self.states.len() >= Self::MAX_KEYS {
            return;
        }
        self.states.insert(key, payload);
    }

    /// Records `event` when it is a Fact.
    pub fn observe(&mut self, event: &Event) {
        if matches!(event.kind, wrath_adapter_sdk::wrath_core::EventKind::Fact) {
            self.set(&event.path, &event.schema, event.payload.clone());
        }
    }

    pub fn len(&self) -> usize {
        self.states.len()
    }

    pub fn is_empty(&self) -> bool {
        self.states.is_empty()
    }
}

impl StateLookup for ObservedStates {
    fn latest(&self, path: &Path, schema: &SchemaName) -> Option<Value> {
        self.states
            .get(&(path.as_str().to_string(), schema.as_str().to_string()))
            .cloned()
    }

    fn latest_of_schema(&self, schema: &SchemaName) -> Option<Value> {
        self.states
            .iter()
            .find(|((_, s), _)| s == schema.as_str())
            .map(|(_, payload)| payload.clone())
    }
}

/// Whether `condition` holds at `now`, given the triggering event and the observed state,
/// reading local times in `zone`.
pub fn evaluate_condition(
    condition: &StateCondition,
    trigger: &Event,
    now: DateTime<Utc>,
    lookup: &dyn StateLookup,
    zone: &crate::zone::HomeZone,
) -> bool {
    match condition {
        StateCondition::Time { predicate } => {
            let clock = json!({ "emitted_at": now.to_rfc3339() });
            is_time_only(predicate, 0)
                && crate::eval::evaluate_predicate_on_payload(predicate, trigger, &clock, zone)
        }
        StateCondition::Sun { daytime } => sun_is_up(lookup, now).is_some_and(|up| up == *daytime),
        StateCondition::State {
            path,
            schema,
            predicate,
        } => lookup.latest(path, schema).is_some_and(|payload| {
            crate::eval::evaluate_predicate_on_payload(predicate, trigger, &payload, zone)
        }),
    }
}

/// Whether the sun is up at `now`, by the last sun report: `None` when there is none, or when
/// the report is past the change it said comes next (it set, or rose, since). That report is
/// the last one kept from a Sun integration that was removed or stopped, and says nothing about
/// now.
fn sun_is_up(lookup: &dyn StateLookup, now: DateTime<Utc>) -> Option<bool> {
    let schema = SchemaName::parse(SUN_STATE_SCHEMA).ok()?;
    let payload = lookup.latest_of_schema(&schema)?;
    let up = payload.get("above_horizon").and_then(Value::as_bool)?;
    let next_change = payload
        .get(if up { "next_setting" } else { "next_rising" })
        .and_then(Value::as_str)
        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok());
    match next_change {
        Some(change) if now >= change.with_timezone(&Utc) => None,
        _ => Some(up),
    }
}

/// Whether the hub has no reading to tell if `condition` holds: no sun report for a sun
/// condition, no report from the device a state condition reads. A time always has an answer.
pub fn reading_missing(condition: &StateCondition, lookup: &dyn StateLookup) -> bool {
    match condition {
        StateCondition::Time { .. } => false,
        StateCondition::Sun { .. } => SchemaName::parse(SUN_STATE_SCHEMA).map_or(true, |schema| {
            lookup
                .latest_of_schema(&schema)
                .and_then(|payload| payload.get("above_horizon").and_then(Value::as_bool))
                .is_none()
        }),
        StateCondition::State { path, schema, .. } => lookup.latest(path, schema).is_none(),
    }
}

/// [`reading_missing`] at `now`: a sun report past the change it said comes next is no
/// reading either.
pub fn reading_missing_at(condition: &StateCondition, lookup: &dyn StateLookup, now: DateTime<Utc>) -> bool {
    match condition {
        StateCondition::Sun { .. } => sun_is_up(lookup, now).is_none(),
        other => reading_missing(other, lookup),
    }
}

impl ConditionMode {
    /// Return the first failed check only if the whole group fails. Consume checks
    /// lazily so replay traces end at the same deciding check as live runs.
    pub(crate) fn first_unmet(self, mut checks: impl Iterator<Item = bool>) -> Option<usize> {
        match self {
            Self::All => checks.position(|holds| !holds),
            Self::Any => match checks.next() {
                Some(false) if !checks.any(|holds| holds) => Some(0),
                _ => None,
            },
        }
    }
}

/// Index of the first failed check when the conditions block the run.
pub fn first_unmet_condition(
    conditions: &[StateCondition],
    mode: ConditionMode,
    trigger: &Event,
    now: DateTime<Utc>,
    lookup: &dyn StateLookup,
    zone: &crate::zone::HomeZone,
) -> Option<usize> {
    mode.first_unmet(conditions.iter().map(|c| evaluate_condition(c, trigger, now, lookup, zone)))
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use wrath_adapter_sdk::wrath_core::{Origin, PrincipalId, ThingId};

    use super::*;
    use crate::spec::{DayOfWeek, TimeZoneSpec};

    fn path(raw: &str) -> Path {
        Path::new(raw).unwrap()
    }

    fn schema(raw: &str) -> SchemaName {
        SchemaName::parse(raw).unwrap()
    }

    fn trigger() -> Event {
        Event::fact(
            ThingId::mint(),
            path("/adapters/clock/minute"),
            schema("clock.tick@1"),
            json!({}),
            PrincipalId::root(),
            Origin::Adapter,
        )
    }

    fn at(hour: u32, minute: u32) -> DateTime<Utc> {
        // 2026-12-07 is a Monday.
        Utc.with_ymd_and_hms(2026, 12, 7, hour, minute, 0).unwrap()
    }

    fn home() -> ObservedStates {
        let mut states = ObservedStates::new();
        states.set(&path("/astronomy/sun"), &schema("sun@1"), json!({ "above_horizon": true }));
        states.set(&path("/entry/front"), &schema("lock@1"), json!({ "locked": true }));
        states.set(&path("/hall/thermo"), &schema("temperature@1"), json!({ "celsius": 21.5 }));
        states.set(&path("/people/house"), &schema("presence.house@1"), json!({ "occupied": false }));
        states
    }

    #[test]
    fn a_sun_reading_past_its_own_next_change_is_no_reading() {
        // The last report, kept after the Sun integration was removed: up, setting at 16:50.
        let mut stale = ObservedStates::new();
        stale.set(
            &path("/astronomy/sun"),
            &schema("sun@1"),
            json!({ "above_horizon": true, "next_setting": "2026-12-07T16:50:00Z", "next_rising": "2026-12-08T07:40:00Z" }),
        );
        let night = StateCondition::Sun { daytime: false };
        let day = StateCondition::Sun { daytime: true };
        // Before it sets, the report still holds.
        assert!(!reading_missing_at(&night, &stale, at(15, 0)));
        assert!(evaluate_condition(&day, &trigger(), at(15, 0), &stale, &crate::zone::HomeZone::System));
        // After, nothing tells whether it is dark: neither "it isn't dark" nor "it is day".
        assert!(reading_missing_at(&night, &stale, at(17, 55)));
        assert!(!evaluate_condition(&day, &trigger(), at(17, 55), &stale, &crate::zone::HomeZone::System));
        assert!(!evaluate_condition(&night, &trigger(), at(17, 55), &stale, &crate::zone::HomeZone::System));
    }

    #[test]
    fn a_condition_without_its_reading_says_so_rather_than_that_it_is_false() {
        let empty = ObservedStates::new();
        let night = StateCondition::Sun { daytime: false };
        assert!(reading_missing(&night, &empty));
        assert!(!reading_missing(&night, &home()));
        let locked = StateCondition::State {
            path: path("/entry/back"),
            schema: schema("lock@1"),
            predicate: FilterPredicate::FieldEquals { pointer: "/locked".into(), value: json!(true) },
        };
        assert!(reading_missing(&locked, &home()));
        let time = StateCondition::Time {
            predicate: FilterPredicate::DayOfWeek {
                days: vec![DayOfWeek::Mon],
                timezone: TimeZoneSpec::Utc,
                timestamp_pointer: None,
            },
        };
        assert!(!reading_missing(&time, &empty));
    }

    #[test]
    fn the_sun_condition_reads_the_latest_sun_report() {
        let states = home();
        let day = StateCondition::Sun { daytime: true };
        let night = StateCondition::Sun { daytime: false };
        assert!(evaluate_condition(&day, &trigger(), at(12, 0), &states, &crate::zone::HomeZone::System));
        assert!(!evaluate_condition(&night, &trigger(), at(12, 0), &states, &crate::zone::HomeZone::System));

        let mut dark = states.clone();
        dark.set(&path("/astronomy/sun"), &schema("sun@1"), json!({ "above_horizon": false }));
        assert!(evaluate_condition(&night, &trigger(), at(23, 0), &dark, &crate::zone::HomeZone::System));
        assert!(!evaluate_condition(&day, &trigger(), at(23, 0), &dark, &crate::zone::HomeZone::System));
    }

    #[test]
    fn an_unknown_state_never_holds() {
        let empty = ObservedStates::new();
        for condition in [
            StateCondition::Sun { daytime: true },
            StateCondition::Sun { daytime: false },
            StateCondition::State {
                path: path("/entry/front"),
                schema: schema("lock@1"),
                predicate: FilterPredicate::FieldEquals {
                    pointer: "locked".into(),
                    value: json!(true),
                },
            },
        ] {
            assert!(!evaluate_condition(&condition, &trigger(), at(12, 0), &empty, &crate::zone::HomeZone::System));
        }
    }

    #[test]
    fn device_conditions_read_another_things_latest_state() {
        let states = home();
        let locked = StateCondition::State {
            path: path("/entry/front"),
            schema: schema("lock@1"),
            predicate: FilterPredicate::FieldEquals {
                pointer: "locked".into(),
                value: json!(true),
            },
        };
        let warm = StateCondition::State {
            path: path("/hall/thermo"),
            schema: schema("temperature@1"),
            predicate: FilterPredicate::GreaterThan {
                pointer: "celsius".into(),
                threshold: 25.0,
            },
        };
        let someone_home = StateCondition::State {
            path: path("/people/house"),
            schema: schema("presence.house@1"),
            predicate: FilterPredicate::FieldEquals {
                pointer: "occupied".into(),
                value: json!(true),
            },
        };
        assert!(evaluate_condition(&locked, &trigger(), at(8, 0), &states, &crate::zone::HomeZone::System));
        assert!(!evaluate_condition(&warm, &trigger(), at(8, 0), &states, &crate::zone::HomeZone::System));
        assert!(!evaluate_condition(&someone_home, &trigger(), at(8, 0), &states, &crate::zone::HomeZone::System));
        assert_eq!(
            first_unmet_condition(&[locked.clone(), warm, someone_home], ConditionMode::All, &trigger(), at(8, 0), &states, &crate::zone::HomeZone::System),
            Some(1)
        );
        assert_eq!(first_unmet_condition(&[locked], ConditionMode::All, &trigger(), at(8, 0), &states, &crate::zone::HomeZone::System), None);
    }

    #[test]
    fn time_conditions_read_the_time_the_flow_acts_not_the_trigger_time() {
        let window = StateCondition::Time {
            predicate: FilterPredicate::time_window(22, 0, 6, 0, TimeZoneSpec::Utc),
        };
        let weekdays = StateCondition::Time {
            predicate: FilterPredicate::DayOfWeek {
                days: vec![
                    DayOfWeek::Mon,
                    DayOfWeek::Tue,
                    DayOfWeek::Wed,
                    DayOfWeek::Thu,
                    DayOfWeek::Fri,
                ],
                timezone: TimeZoneSpec::Utc,
                timestamp_pointer: None,
            },
        };
        let states = ObservedStates::new();
        assert!(evaluate_condition(&window, &trigger(), at(23, 30), &states, &crate::zone::HomeZone::System));
        assert!(!evaluate_condition(&window, &trigger(), at(12, 0), &states, &crate::zone::HomeZone::System));
        assert!(evaluate_condition(&weekdays, &trigger(), at(12, 0), &states, &crate::zone::HomeZone::System));
        let saturday = Utc.with_ymd_and_hms(2026, 12, 12, 12, 0, 0).unwrap();
        assert!(!evaluate_condition(&weekdays, &trigger(), saturday, &states, &crate::zone::HomeZone::System));
    }

    #[test]
    fn a_time_condition_only_accepts_time_predicates() {
        let bad = StateCondition::Time {
            predicate: FilterPredicate::FieldEquals {
                pointer: "on".into(),
                value: json!(true),
            },
        };
        assert!(bad.validate().is_err());
        assert!(!evaluate_condition(&bad, &trigger(), at(12, 0), &ObservedStates::new(), &crate::zone::HomeZone::System));
        let good = StateCondition::Time {
            predicate: FilterPredicate::Not {
                predicate: Box::new(FilterPredicate::time_window(1, 0, 5, 0, TimeZoneSpec::Local)),
            },
        };
        assert!(good.validate().is_ok());
    }

    #[test]
    fn conditions_round_trip_through_json() {
        let conditions = vec![
            StateCondition::Sun { daytime: false },
            StateCondition::State {
                path: path("/entry/front"),
                schema: schema("lock@1"),
                predicate: FilterPredicate::FieldEquals {
                    pointer: "locked".into(),
                    value: json!(false),
                },
            },
        ];
        let raw = serde_json::to_value(&conditions).unwrap();
        assert_eq!(raw[0], json!({ "kind": "sun", "daytime": false }));
        assert_eq!(raw[1]["kind"], "state");
        let back: Vec<StateCondition> = serde_json::from_value(raw).unwrap();
        assert_eq!(back, conditions);
    }
}
