//! "At sunrise" and "At sunset" happen when the hub says they do.
//!
//! The sun device shows the next sunrise and sunset it worked out (`next_rising`,
//! `next_setting`). A routine on sunrise or sunset must start on the first clock tick at or
//! after that time, never minutes before or after it. Driven tick by tick, no wall clock.

use chrono::{DateTime, Duration, TimeZone, Utc};
use totem_adapter_sdk::pure::{PureReducer, ThingDelta};
use totem_adapter_sdk::{ClockTick, SunPosition};
use totem_adapter_sun::{SolarCoordinates, SolarTransitionKind, SunReducer, SunState, SunTransition};

fn tick(sequence: u64, emitted_at: DateTime<Utc>) -> ClockTick {
    ClockTick { schedule: "minute".to_owned(), interval_ms: 60_000, sequence, emitted_at }
}

struct Seen {
    at: DateTime<Utc>,
    position: SunPosition,
    transitions: Vec<SunTransition>,
}

/// Every tick from `start` for `minutes` minutes, one a minute.
fn drive(coords: SolarCoordinates, start: DateTime<Utc>, minutes: i64) -> Vec<Seen> {
    let reducer = SunReducer::new(coords);
    let mut state = SunState::default();
    let mut seen = Vec::new();
    for n in 0..minutes {
        let at = start + Duration::minutes(n);
        let (next, deltas) = reducer.step(&state, tick(u64::try_from(n).unwrap() + 1, at));
        state = next;
        let mut position = None;
        let mut transitions = Vec::new();
        for delta in deltas {
            match delta {
                ThingDelta::Upsert { state, .. } => position = serde_json::from_value(state).ok(),
                ThingDelta::Emit { payload, .. } => transitions.push(serde_json::from_value(payload).unwrap()),
                ThingDelta::Remove { .. } => {}
            }
        }
        seen.push(Seen { at, position: position.expect("one sun report a tick"), transitions });
    }
    seen
}

/// The tick a `kind` transition happened on, and the time the hub showed for it on the tick
/// before.
fn fired(seen: &[Seen], kind: SolarTransitionKind) -> (DateTime<Utc>, DateTime<Utc>, SunTransition) {
    let index = seen
        .iter()
        .position(|s| s.transitions.iter().any(|t| t.transition == kind))
        .unwrap_or_else(|| panic!("no {kind:?} in the ticks driven"));
    assert!(index > 0, "a crossing is only told from a tick before it");
    let shown = match kind {
        SolarTransitionKind::Sunrise => seen[index - 1].position.next_rising,
        SolarTransitionKind::Sunset => seen[index - 1].position.next_setting,
    }
    .expect("the hub showed when it would happen");
    let transition = seen[index].transitions.iter().find(|t| t.transition == kind).unwrap().clone();
    (seen[index].at, shown, transition)
}

fn assert_on_the_first_tick_after(seen: &[Seen], kind: SolarTransitionKind) {
    let (at, shown, transition) = fired(seen, kind);
    assert!(at >= shown, "{kind:?} fired at {at}, before the {shown} the hub showed");
    assert!(
        at - shown < Duration::minutes(1),
        "{kind:?} fired at {at}, more than a tick after the {shown} the hub showed"
    );
    assert_eq!(transition.occurred_at, shown, "the transition says when it happened");
}

#[test]
fn sunset_far_north_fires_on_the_first_tick_after_the_time_the_hub_shows() {
    // 65 degrees north in December: the sun sinks slowly, so the horizon and the almanac's
    // sunset are minutes apart. Ticks at :09 past each minute, as a hub started then sends.
    let coords = SolarCoordinates::new(65.0, -39.7).unwrap();
    let start = Utc.with_ymd_and_hms(2026, 12, 5, 16, 0, 9).unwrap();
    let seen = drive(coords, start, 60);
    assert_on_the_first_tick_after(&seen, SolarTransitionKind::Sunset);
}

#[test]
fn sunrise_at_52_north_fires_on_the_first_tick_after_the_time_the_hub_shows() {
    let coords = SolarCoordinates::new(52.37, -140.3).unwrap();
    let start = Utc.with_ymd_and_hms(2026, 12, 5, 16, 50, 59).unwrap();
    let seen = drive(coords, start, 60);
    assert_on_the_first_tick_after(&seen, SolarTransitionKind::Sunrise);
}

#[test]
fn sunrise_and_sunset_in_amsterdam_fire_once_each_a_day() {
    let coords = SolarCoordinates::new(52.37, 4.90).unwrap();
    let start = Utc.with_ymd_and_hms(2026, 12, 5, 0, 0, 30).unwrap();
    let seen = drive(coords, start, 2 * 24 * 60);
    let count = |kind| seen.iter().flat_map(|s| &s.transitions).filter(|t| t.transition == kind).count();
    assert_eq!(count(SolarTransitionKind::Sunrise), 2);
    assert_eq!(count(SolarTransitionKind::Sunset), 2);
    assert_on_the_first_tick_after(&seen, SolarTransitionKind::Sunrise);
    assert_on_the_first_tick_after(&seen, SolarTransitionKind::Sunset);
}

#[test]
fn polar_day_and_night_say_so_and_never_cross() {
    let midsummer = Utc.with_ymd_and_hms(2026, 6, 21, 0, 0, 0).unwrap();
    let midwinter = Utc.with_ymd_and_hms(2026, 12, 21, 0, 0, 0).unwrap();
    for (coords, start, word) in [
        (SolarCoordinates::new(78.0, 15.0).unwrap(), midsummer, "no_sunset"),
        (SolarCoordinates::new(78.0, 15.0).unwrap(), midwinter, "no_sunrise"),
        (SolarCoordinates::new(-90.0, 0.0).unwrap(), midwinter, "no_sunset"),
        (SolarCoordinates::new(90.0, 0.0).unwrap(), midwinter, "no_sunrise"),
    ] {
        let reducer = SunReducer::new(coords);
        let mut state = SunState::default();
        for n in 0..(24 * 6) {
            let (next, deltas) = reducer.step(&state, tick(n + 1, start + Duration::minutes(10 * i64::try_from(n).unwrap())));
            state = next;
            for delta in deltas {
                match delta {
                    ThingDelta::Upsert { state, .. } => {
                        assert_eq!(state["today"], serde_json::json!(word), "{coords:?} {state}");
                    }
                    ThingDelta::Emit { payload, .. } => panic!("{coords:?}: no crossing in a polar day or night: {payload}"),
                    ThingDelta::Remove { .. } => {}
                }
            }
        }
    }
    // An ordinary day says nothing.
    let reducer = SunReducer::new(SolarCoordinates::new(52.37, 4.90).unwrap());
    let (_, deltas) = reducer.step(&SunState::default(), tick(1, midwinter));
    let ThingDelta::Upsert { state, .. } = &deltas[0] else { panic!("a report first") };
    assert!(state.get("today").is_none(), "{state}");
}
