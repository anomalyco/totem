//! Pure `ClockTick -> ThingDelta` reducer for the NOAA Sun Adapter.
//!
//! The whole adapter is one function: a validated [`SolarCoordinates`] and a
//! [`ClockTick`] go in, a new [`SunState`] and a list of [`ThingDelta`] values come out.
//! Nothing here reads a wall clock, opens a socket, subscribes to a bus or keeps interior
//! mutability, so the same tick sequence always replays to byte-identical output.
//!
//! Outputs:
//! - one `sun@1` upsert ([`totem_adapter_sdk::SunPosition`]) per tick, with whether the sun
//!   rises and sets on the home's own day (`"rises_today"`, `"sets_today"`), plus `"today"`
//!   when it does not (`"no_sunrise"`, `"no_sunset"`; in a polar night or day, the one that
//!   fits the sun being down or up all day), and
//! - one `sun.transition@1` event ([`SunTransition`]) on the first tick at or after the sunrise
//!   or sunset the previous tick reported (`next_rising`, `next_setting`), so "at sunset"
//!   happens when the sun device says sunset is, never at a different horizon.

use chrono::{DateTime, Duration, NaiveDate, Utc};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};
use totem_adapter_sdk::pure::{PureReducer, SchemaTag, ThingDelta, ThingKey};
use totem_adapter_sdk::{ClockTick, SunPosition};

use crate::noaa::{compute_solar_position, sunrise_sunset_for_date, SolarCoordinates};

/// Canonical schema tag for the solar position state (`sun@1`).
pub const SUN_SCHEMA_TAG: &str = "sun@1";

/// Canonical schema tag for horizon crossing events (`sun.transition@1`).
pub const SUN_TRANSITION_SCHEMA: &str = "sun.transition@1";

/// Default thing key (relative to the adapter's owned prefix) for the sun.
pub const DEFAULT_SUN_KEY: &str = "sun";

/// Direction of a solar horizon crossing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SolarTransitionKind {
    /// The sun rose above the horizon since the previous tick.
    Sunrise,
    /// The sun set below the horizon since the previous tick.
    Sunset,
}

/// Payload for `sun.transition@1`, emitted on the first tick at or after the sunrise or sunset
/// the sun reported on the tick before.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SunTransition {
    /// Direction of the crossing.
    pub transition: SolarTransitionKind,
    /// Solar elevation in degrees at the moment of the tick.
    pub elevation: f64,
    /// Solar azimuth in degrees at the moment of the tick.
    pub azimuth: f64,
    /// When the sunrise or sunset was, as the sun reported it beforehand.
    pub occurred_at: DateTime<Utc>,
}

/// Everything the reducer remembers between ticks.
///
/// `None` means "no observation yet": the first tick establishes what is next without
/// claiming a crossing.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SunState {
    /// Whether the sun was above the horizon on the previous tick.
    pub above_horizon: Option<bool>,
    /// The next sunrise the previous tick reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_rising: Option<DateTime<Utc>>,
    /// The next sunset the previous tick reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_setting: Option<DateTime<Utc>>,
}

/// What `"today"` says on a `sun@1` report when the sun does not rise in the next day.
pub const NO_SUNRISE_TODAY: &str = "no_sunrise";

/// What `"today"` says on a `sun@1` report when the sun does not set in the next day.
pub const NO_SUNSET_TODAY: &str = "no_sunset";

/// Whether the sun rises and whether it sets on one of the home's days.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SunDay {
    /// A sunrise falls on that day, earlier or later than now.
    pub rises: bool,
    /// A sunset falls on that day, earlier or later than now.
    pub sets: bool,
}

/// The home's day `at` falls on, in `zone` (the computer's own zone when `None`).
fn home_date(zone: Option<Tz>, at: DateTime<Utc>) -> NaiveDate {
    match zone {
        Some(zone) => at.with_timezone(&zone).date_naive(),
        None => at.with_timezone(&chrono::Local).date_naive(),
    }
}

/// Whether the sun rises and sets at `coordinates` on the home's day that `at` falls on: the
/// day from the home's midnight to the next, in `zone`, never "the next 24 hours".
pub fn sun_day(coordinates: SolarCoordinates, zone: Option<Tz>, at: DateTime<Utc>) -> SunDay {
    let today = home_date(zone, at);
    let mut day = SunDay { rises: false, sets: false };
    // A local day spans parts of up to three UTC days, and a crossing worked out for one UTC
    // date can fall on the date before or after it.
    for offset in -2..=2 {
        let Some(date) = today.checked_add_signed(Duration::days(offset)) else { continue };
        let (rising, setting) = sunrise_sunset_for_date(coordinates, date);
        day.rises |= rising.is_some_and(|r| home_date(zone, r) == today);
        day.sets |= setting.is_some_and(|s| home_date(zone, s) == today);
    }
    day
}

/// What `"today"` says for `day`: `None` when the sun rises and sets, else what does not
/// happen. With neither, the sun is down all day (`"no_sunrise"`) or up all day
/// (`"no_sunset"`), as `above_horizon` says.
pub fn today_word(above_horizon: bool, day: SunDay) -> Option<&'static str> {
    match (day.rises, day.sets) {
        (true, true) => None,
        (false, true) => Some(NO_SUNRISE_TODAY),
        (true, false) => Some(NO_SUNSET_TODAY),
        (false, false) if above_horizon => Some(NO_SUNSET_TODAY),
        (false, false) => Some(NO_SUNRISE_TODAY),
    }
}

/// A pure NOAA solar reducer: `(SunState, ClockTick) -> (SunState, [ThingDelta])`.
#[derive(Debug, Clone, PartialEq)]
pub struct SunReducer {
    coordinates: SolarCoordinates,
    thing_key: ThingKey,
    /// The home's time zone, which says where its day starts and ends; the computer's own
    /// zone when `None`.
    zone: Option<Tz>,
}

impl SunReducer {
    /// Creates a reducer for `coordinates`, writing to the default `sun` thing key.
    pub fn new(coordinates: SolarCoordinates) -> Self {
        Self {
            coordinates,
            thing_key: ThingKey::new(DEFAULT_SUN_KEY).expect("static sun key valid"),
            zone: None,
        }
    }

    /// Reads "today" as the home's day in `zone`.
    pub fn with_zone(mut self, zone: Tz) -> Self {
        self.zone = Some(zone);
        self
    }

    /// Overrides the relative thing key the reducer writes to.
    pub fn with_thing_key(mut self, key: ThingKey) -> Self {
        self.thing_key = key;
        self
    }

    /// The coordinates every tick is evaluated at.
    pub fn coordinates(&self) -> SolarCoordinates {
        self.coordinates
    }

    /// The relative thing key the reducer writes to.
    pub fn thing_key(&self) -> &ThingKey {
        &self.thing_key
    }
}

impl PureReducer for SunReducer {
    type State = SunState;
    type Input = ClockTick;
    type Output = ThingDelta;

    fn step(&self, state: &SunState, input: ClockTick) -> (SunState, Vec<ThingDelta>) {
        let now = input.emitted_at;
        let pos: SunPosition = compute_solar_position(self.coordinates, now);

        // The sunrise and sunset the sun last reported, once their time has come. Both can
        // have passed when ticks are far apart; they are told in the order they happened.
        let mut crossings: Vec<(DateTime<Utc>, SolarTransitionKind)> = [
            (state.next_rising, SolarTransitionKind::Sunrise),
            (state.next_setting, SolarTransitionKind::Sunset),
        ]
        .into_iter()
        .filter_map(|(when, kind)| when.filter(|when| *when <= now).map(|when| (when, kind)))
        .collect();
        crossings.sort_by_key(|(when, _)| *when);
        let next = SunState {
            above_horizon: Some(pos.above_horizon),
            next_rising: pos.next_rising,
            next_setting: pos.next_setting,
        };

        let mut report = serde_json::to_value(&pos).expect("SunPosition serializes");
        let day = sun_day(self.coordinates, self.zone, now);
        if let Some(fields) = report.as_object_mut() {
            fields.insert("rises_today".to_owned(), serde_json::Value::from(day.rises));
            fields.insert("sets_today".to_owned(), serde_json::Value::from(day.sets));
            if let Some(today) = today_word(pos.above_horizon, day) {
                fields.insert("today".to_owned(), serde_json::Value::from(today));
            }
        }
        let mut deltas = Vec::with_capacity(1 + crossings.len());
        deltas.push(ThingDelta::Upsert {
            key: self.thing_key.clone(),
            schemas: vec![SchemaTag::new(SUN_SCHEMA_TAG).expect("static sun@1 tag")],
            state: report,
        });

        for (when, kind) in crossings {
            let event = SunTransition {
                transition: kind,
                elevation: pos.elevation,
                azimuth: pos.azimuth,
                occurred_at: when,
            };
            deltas.push(ThingDelta::Emit {
                key: self.thing_key.clone(),
                schema: SchemaTag::new(SUN_TRANSITION_SCHEMA).expect("static sun.transition@1 tag"),
                payload: serde_json::to_value(&event).expect("SunTransition serializes"),
            });
        }

        (next, deltas)
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn london() -> SolarCoordinates {
        SolarCoordinates::new(51.5074, -0.1278).expect("valid London coordinates")
    }

    fn arctic() -> SolarCoordinates {
        SolarCoordinates::new(78.0, 15.0).expect("valid arctic coordinates")
    }

    fn at(year: i32, month: u32, day: u32, hour: u32, minute: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(year, month, day, hour, minute, 0)
            .single()
            .expect("valid UTC instant")
    }

    fn tick(sequence: u64, emitted_at: DateTime<Utc>) -> ClockTick {
        ClockTick {
            schedule: "sun-poll".to_string(),
            interval_ms: 60_000,
            sequence,
            emitted_at,
        }
    }

    fn transitions(deltas: &[ThingDelta]) -> Vec<SunTransition> {
        deltas
            .iter()
            .filter_map(|delta| match delta {
                ThingDelta::Emit { payload, .. } => serde_json::from_value(payload.clone()).ok(),
                _ => None,
            })
            .collect()
    }

    fn positions(deltas: &[ThingDelta]) -> Vec<SunPosition> {
        deltas
            .iter()
            .filter_map(|delta| match delta {
                ThingDelta::Upsert { state, .. } => serde_json::from_value(state.clone()).ok(),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn midday_to_dusk_emits_sun_and_a_sunset_transition() {
        let reducer = SunReducer::new(london());

        let (midday_state, midday) =
            reducer.step(&SunState::default(), tick(1, at(2026, 6, 21, 12, 0)));
        assert_eq!(midday_state.above_horizon, Some(true));
        assert_eq!(midday.len(), 1, "the first tick only publishes sun@1");
        assert!(
            transitions(&midday).is_empty(),
            "no crossing on first sight"
        );
        let midday_pos = positions(&midday);
        assert_eq!(midday_pos.len(), 1);
        assert!(midday_pos[0].above_horizon);
        assert!(midday_pos[0].elevation > 60.0);

        let dusk_at = at(2026, 6, 21, 21, 0);
        let (dusk_state, dusk) = reducer.step(&midday_state, tick(2, dusk_at));
        assert_eq!(dusk_state.above_horizon, Some(false));
        assert_eq!(dusk.len(), 2, "sun@1 plus one transition");

        let dusk_pos = positions(&dusk);
        assert_eq!(dusk_pos.len(), 1);
        assert!(!dusk_pos[0].above_horizon);
        assert!(matches!(dusk[0], ThingDelta::Upsert { .. }));
        assert_eq!(dusk[0].key().as_str(), DEFAULT_SUN_KEY);

        let crossings = transitions(&dusk);
        assert_eq!(crossings.len(), 1);
        assert!(matches!(dusk[1], ThingDelta::Emit { .. }));
        assert_eq!(crossings[0].transition, SolarTransitionKind::Sunset);
        assert_eq!(
            Some(crossings[0].occurred_at),
            midday_pos[0].next_setting,
            "the sunset the sun reported at midday"
        );
        assert!(crossings[0].occurred_at <= dusk_at);
        assert_eq!(crossings[0].elevation, dusk_pos[0].elevation);
        assert_eq!(crossings[0].azimuth, dusk_pos[0].azimuth);
    }

    #[test]
    fn dusk_to_dawn_emits_sun_and_a_sunrise_transition() {
        let reducer = SunReducer::new(london());

        // Establish "below the horizon" from a real tick rather than hand-made state.
        let (dusk_state, _) = reducer.step(&SunState::default(), tick(1, at(2026, 6, 21, 21, 0)));
        assert_eq!(dusk_state.above_horizon, Some(false));

        let dawn_at = at(2026, 6, 22, 6, 0);
        let (dawn_state, dawn) = reducer.step(&dusk_state, tick(2, dawn_at));
        assert_eq!(dawn_state.above_horizon, Some(true));
        assert_eq!(dawn.len(), 2);

        let dawn_pos = positions(&dawn);
        assert_eq!(dawn_pos.len(), 1);
        assert!(dawn_pos[0].above_horizon);

        let crossings = transitions(&dawn);
        assert_eq!(crossings.len(), 1);
        assert_eq!(crossings[0].transition, SolarTransitionKind::Sunrise);
        assert_eq!(crossings[0].occurred_at, dusk_state.next_rising.expect("reported at dusk"));
        assert!(crossings[0].occurred_at <= dawn_at);
    }

    #[test]
    fn consecutive_daytime_ticks_emit_no_transition() {
        let reducer = SunReducer::new(london());

        let (first_state, first) =
            reducer.step(&SunState::default(), tick(1, at(2026, 6, 21, 11, 0)));
        let (second_state, second) = reducer.step(&first_state, tick(2, at(2026, 6, 21, 12, 0)));
        let (third_state, third) = reducer.step(&second_state, tick(3, at(2026, 6, 21, 13, 0)));

        assert_eq!(first_state.above_horizon, Some(true));
        assert_eq!(second_state.above_horizon, Some(true));
        assert_eq!(third_state.above_horizon, Some(true));

        for deltas in [&first, &second, &third] {
            assert_eq!(deltas.len(), 1, "one sun@1 upsert per tick");
            assert!(transitions(deltas).is_empty(), "no spurious crossings");
        }
    }

    #[test]
    fn deterministic_replay_is_byte_identical() {
        let reducer = SunReducer::new(london());
        let ticks = vec![
            tick(1, at(2026, 6, 21, 12, 0)),
            tick(2, at(2026, 6, 21, 21, 0)),
            tick(3, at(2026, 6, 21, 23, 30)),
            tick(4, at(2026, 6, 22, 6, 0)),
            tick(5, at(2026, 6, 22, 12, 0)),
        ];

        let run = || {
            let mut state = SunState::default();
            let mut all = Vec::new();
            for input in ticks.clone() {
                let (next, deltas) = reducer.step(&state, input);
                state = next;
                all.extend(deltas);
            }
            (state, all)
        };

        let (first_state, first_deltas) = run();
        let (second_state, second_deltas) = run();

        assert_eq!(first_state, second_state);
        assert_eq!(
            serde_json::to_string(&first_state).expect("state serializes"),
            serde_json::to_string(&second_state).expect("state serializes")
        );
        assert_eq!(first_deltas, second_deltas);
        assert_eq!(
            serde_json::to_string(&first_deltas).expect("deltas serialize"),
            serde_json::to_string(&second_deltas).expect("deltas serialize")
        );
        assert_eq!(first_deltas.len(), 7, "five ticks plus two crossings");
    }

    #[test]
    fn polar_day_and_polar_night_emit_no_spurious_transitions() {
        let reducer = SunReducer::new(arctic());

        // Polar day: the sun never sets, so no crossing can be observed.
        let (summer_state, summer_first) =
            reducer.step(&SunState::default(), tick(1, at(2026, 6, 21, 0, 0)));
        let (summer_state, summer_second) =
            reducer.step(&summer_state, tick(2, at(2026, 6, 21, 12, 0)));
        assert_eq!(summer_state.above_horizon, Some(true));
        for deltas in [&summer_first, &summer_second] {
            assert_eq!(deltas.len(), 1);
            assert!(transitions(deltas).is_empty());
            let pos = positions(deltas);
            assert_eq!(pos.len(), 1);
            assert!(pos[0].above_horizon);
            assert!(pos[0].next_rising.is_none());
            assert!(pos[0].next_setting.is_none());
        }

        // Polar night: the sun never rises, so no crossing can be observed.
        let (winter_state, winter_first) =
            reducer.step(&SunState::default(), tick(3, at(2026, 12, 21, 0, 0)));
        let (winter_state, winter_second) =
            reducer.step(&winter_state, tick(4, at(2026, 12, 21, 12, 0)));
        assert_eq!(winter_state.above_horizon, Some(false));
        for deltas in [&winter_first, &winter_second] {
            assert_eq!(deltas.len(), 1);
            assert!(transitions(deltas).is_empty());
            let pos = positions(deltas);
            assert_eq!(pos.len(), 1);
            assert!(!pos[0].above_horizon);
            assert!(pos[0].next_rising.is_none());
            assert!(pos[0].next_setting.is_none());
        }
    }

    #[test]
    fn today_says_what_does_not_happen_on_the_homes_day() {
        let both = SunDay { rises: true, sets: true };
        assert_eq!(today_word(true, both), None);
        assert_eq!(today_word(false, SunDay { rises: false, sets: true }), Some(NO_SUNRISE_TODAY));
        assert_eq!(today_word(true, SunDay { rises: true, sets: false }), Some(NO_SUNSET_TODAY));
        assert_eq!(today_word(true, SunDay { rises: false, sets: false }), Some(NO_SUNSET_TODAY));
        assert_eq!(today_word(false, SunDay { rises: false, sets: false }), Some(NO_SUNRISE_TODAY));
    }

    #[test]
    fn reducer_exposes_its_coordinates_and_key() {
        let coords = london();
        let reducer = SunReducer::new(coords);
        assert_eq!(reducer.coordinates(), coords);
        assert_eq!(reducer.thing_key().as_str(), DEFAULT_SUN_KEY);

        let custom = ThingKey::new("astronomy/sun").expect("valid key");
        let reducer = reducer.with_thing_key(custom.clone());
        assert_eq!(reducer.thing_key(), &custom);
        let (_, deltas) = reducer.step(&SunState::default(), tick(1, at(2026, 6, 21, 12, 0)));
        assert!(deltas.iter().all(|delta| delta.key() == &custom));
    }
}
