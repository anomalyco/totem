//! "Today" is the home's own day: a sunrise that just happened is today's, even when the next
//! one is a little more than a day away.

use chrono::{DateTime, Duration, TimeZone, Utc};
use serde_json::Value;
use totem_adapter_sdk::pure::PureReducer;
use totem_adapter_sdk::{ClockTick, ThingDelta};
use totem_adapter_sun::{SolarCoordinates, SunReducer, SunState};

fn tick(sequence: u64, emitted_at: DateTime<Utc>) -> ClockTick {
    ClockTick { schedule: "sun".into(), interval_ms: 60_000, sequence, emitted_at }
}

fn report(deltas: &[ThingDelta]) -> Value {
    deltas
        .iter()
        .find_map(|delta| match delta {
            ThingDelta::Upsert { state, .. } => Some(state.clone()),
            _ => None,
        })
        .expect("a sun report")
}

/// 30 N 126 E on 5 December 2026: the sun rose at 22:17:43 UTC and next rises just over a day
/// later. The tick right after sunrise must not say there is no sunrise today, in the home's
/// zone whatever it is.
#[test]
fn the_tick_after_sunrise_says_the_sun_rose_today() {
    let coords = SolarCoordinates::new(30.0, 126.0).unwrap();
    let before = Utc.with_ymd_and_hms(2026, 12, 5, 22, 17, 0).unwrap();
    let after = Utc.with_ymd_and_hms(2026, 12, 5, 22, 18, 26).unwrap();
    for zone in [chrono_tz::America::Los_Angeles, chrono_tz::Asia::Shanghai, chrono_tz::UTC] {
        let reducer = SunReducer::new(coords).with_zone(zone);
        let (state, _) = reducer.step(&SunState::default(), tick(1, before));
        let (_, deltas) = reducer.step(&state, tick(2, after));
        let sun = report(&deltas);
        assert!(sun.get("today").is_none(), "{zone}: {sun}");
        assert_eq!(sun["rises_today"], Value::Bool(true), "{zone}: {sun}");
        assert_eq!(sun["sets_today"], Value::Bool(true), "{zone}: {sun}");
    }
}

/// Every tick of an ordinary week says the sun rises and sets today.
#[test]
fn an_ordinary_week_never_says_no_sunrise_or_sunset() {
    let coords = SolarCoordinates::new(52.37, 4.9).unwrap();
    let reducer = SunReducer::new(coords).with_zone(chrono_tz::Europe::Amsterdam);
    let start = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 30).unwrap();
    let mut state = SunState::default();
    for n in 0..(7 * 24 * 12) {
        let (next, deltas) = reducer.step(&state, tick(n + 1, start + Duration::minutes(5 * i64::try_from(n).unwrap())));
        state = next;
        let sun = report(&deltas);
        assert!(sun.get("today").is_none(), "{sun}");
    }
}
