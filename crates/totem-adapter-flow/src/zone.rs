//! The home's one time zone, and what "7 AM" means in it, daylight saving included.
//!
//! A routine's "at 7 AM", its weekdays and its "only between" windows are read in the home's
//! time zone (`TimeZoneSpec::Local`). The hub is given a zone by name (`Europe/Amsterdam`);
//! without one it uses the computer's own. Zones come from the IANA database built into the
//! hub, so working out a local time never needs the network.
//!
//! Daylight saving, for a routine at an exact time:
//! - Clocks go forward and the time never happens (02:30 on a night 02:00 becomes 03:00): the
//!   routine runs once, at the first minute after the jump (03:00), and says why.
//! - Clocks go back and the time happens twice (02:30 on a night 03:00 becomes 02:00): the
//!   routine runs once, the first time.

use chrono::{DateTime, Datelike, Duration, LocalResult, NaiveDate, NaiveDateTime, NaiveTime, Offset, TimeZone, Timelike, Utc};
use chrono_tz::Tz;

/// The time zone a home's routines, weekdays and day headers are read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HomeZone {
    /// The computer's own zone, as `chrono::Local` reads it (the `TZ` variable or the system
    /// setting).
    #[default]
    System,
    /// A zone from the IANA database, by name.
    Named(Tz),
}

/// Why a zone name was not taken.
pub fn unknown_zone(name: &str) -> String {
    format!(
        "\"{name}\" is not a time zone the hub knows. Use a name from the time zone database, like Europe/Amsterdam or America/New_York."
    )
}

impl HomeZone {
    /// The zone called `name` (`Europe/Amsterdam`, `UTC`), or why there is none.
    pub fn named(name: &str) -> Result<Self, String> {
        name.trim()
            .parse::<Tz>()
            .map(Self::Named)
            .map_err(|_| unknown_zone(name.trim()))
    }

    /// The computer's own zone: by name when the computer says which it is and the hub knows
    /// it, else as `chrono::Local` reads it.
    pub fn of_this_computer() -> Self {
        if let Ok(name) = std::env::var("TZ") {
            let name = name.trim().trim_start_matches(':');
            if let Ok(zone) = Self::named(name) {
                return zone;
            }
            return Self::System;
        }
        iana_time_zone::get_timezone()
            .ok()
            .and_then(|name| Self::named(&name).ok())
            .unwrap_or(Self::System)
    }

    /// The zone's name, as a person sets it (`Europe/Amsterdam`), or `None` when the hub only
    /// knows it as the computer's own.
    pub fn name(&self) -> Option<&'static str> {
        match self {
            Self::System => None,
            Self::Named(tz) => Some(tz.name()),
        }
    }

    /// Minutes east of UTC at `at`.
    pub fn offset_minutes_at(&self, at: DateTime<Utc>) -> i32 {
        let seconds = match self {
            Self::System => at.with_timezone(&chrono::Local).offset().fix().local_minus_utc(),
            Self::Named(tz) => at.with_timezone(tz).offset().fix().local_minus_utc(),
        };
        seconds / 60
    }

    /// The local wall-clock time at `at`.
    pub fn local(&self, at: DateTime<Utc>) -> NaiveDateTime {
        match self {
            Self::System => at.with_timezone(&chrono::Local).naive_local(),
            Self::Named(tz) => at.with_timezone(tz).naive_local(),
        }
    }

    /// The instants local time `when` is: none in a spring-forward gap, two when the clocks
    /// go back.
    fn instants(&self, when: NaiveDateTime) -> LocalResult<DateTime<Utc>> {
        match self {
            Self::System => chrono::Local.from_local_datetime(&when).map(|t| t.with_timezone(&Utc)),
            Self::Named(tz) => tz.from_local_datetime(&when).map(|t| t.with_timezone(&Utc)),
        }
    }

    /// When `hour:minute` happens on local `date`, for a routine at that exact time: the
    /// first time when the clocks go back, and the end of the jump when they go forward past
    /// it. `None` only for a date the calendar cannot hold.
    pub fn exact_time_on(&self, date: NaiveDate, hour: u8, minute: u8) -> Option<ExactTime> {
        let time = NaiveTime::from_hms_opt(u32::from(hour), u32::from(minute), 0)?;
        let wanted = date.and_time(time);
        match self.instants(wanted) {
            LocalResult::Single(at) => Some(ExactTime { at, moved_by_clock_change: false }),
            LocalResult::Ambiguous(first, _) => Some(ExactTime { at: first, moved_by_clock_change: false }),
            LocalResult::None => {
                // The first whole minute after the jump: clocks only ever jump forward by
                // whole minutes, and never by more than a day.
                (1..=24 * 60).find_map(|step| match self.instants(wanted + Duration::minutes(step)) {
                    LocalResult::Single(at) | LocalResult::Ambiguous(at, _) => {
                        Some(ExactTime { at, moved_by_clock_change: true })
                    }
                    LocalResult::None => None,
                })
            }
        }
    }

    /// Whether a routine at exactly `hour:minute` is due in the minute `at` falls in.
    pub fn exact_minute_matches(&self, at: DateTime<Utc>, hour: u8, minute: u8) -> bool {
        self.due_exact(at, hour, minute).is_some()
    }

    /// The time a routine at exactly `hour:minute` is due when the minute `at` falls in is its
    /// minute, or `None`.
    pub fn due_exact(&self, at: DateTime<Utc>, hour: u8, minute: u8) -> Option<ExactTime> {
        let date = self.local(at).date();
        let tick_minute = floor_minute(at);
        // Today's time, and (for a jump past midnight's neighbours) yesterday's.
        [Some(date), date.pred_opt()]
            .into_iter()
            .flatten()
            .filter_map(|day| self.exact_time_on(day, hour, minute))
            .find(|due| floor_minute(due.at) == tick_minute)
    }

    /// The local day `at` falls on.
    pub fn local_date(&self, at: DateTime<Utc>) -> NaiveDate {
        self.local(at).date()
    }

    /// The weekday `at` falls on, locally.
    pub fn weekday(&self, at: DateTime<Utc>) -> chrono::Weekday {
        self.local(at).weekday()
    }

    /// The local hour and minute at `at`.
    pub fn hour_minute(&self, at: DateTime<Utc>) -> (u32, u32) {
        let local = self.local(at);
        (local.hour(), local.minute())
    }

    /// `at` in local words: `7:00 AM`.
    pub fn clock_words(&self, at: DateTime<Utc>) -> String {
        let (hour, minute) = self.hour_minute(at);
        clock_words(hour, minute)
    }
}

/// `hour:minute` in words: `7:00 AM`, `12:30 PM`.
pub fn clock_words(hour: u32, minute: u32) -> String {
    let suffix = if hour >= 12 { "PM" } else { "AM" };
    let twelve = match hour % 12 {
        0 => 12,
        h => h,
    };
    format!("{twelve}:{minute:02} {suffix}")
}

/// When a routine at an exact time is due on a given day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExactTime {
    /// The instant it runs.
    pub at: DateTime<Utc>,
    /// The time did not happen that day because the clocks went forward, so it runs at the
    /// end of the jump instead.
    pub moved_by_clock_change: bool,
}

/// The start of the minute `at` falls in.
pub fn floor_minute(at: DateTime<Utc>) -> DateTime<Utc> {
    let seconds = at.timestamp().div_euclid(60) * 60;
    DateTime::from_timestamp(seconds, 0).unwrap_or(at)
}

/// The offsets a zone used from `from` to `to`: the offset at `from`, then each change, as
/// `(instant it starts, minutes east of UTC)`. Small enough to send to the app, so it reads
/// past days in the home's zone without a zone database of its own.
pub fn offset_changes(zone: &HomeZone, from: DateTime<Utc>, to: DateTime<Utc>) -> Vec<(DateTime<Utc>, i32)> {
    let mut changes = vec![(from, zone.offset_minutes_at(from))];
    let mut cursor = from;
    // Hour steps find every change (offsets change at most a few times a year, and never
    // twice within an hour); each is then pinned to its minute.
    while cursor < to {
        let next = (cursor + Duration::hours(1)).min(to);
        let before = zone.offset_minutes_at(cursor);
        if zone.offset_minutes_at(next) != before {
            let (mut low, mut high) = (cursor, next);
            while high - low > Duration::minutes(1) {
                let mid = low + (high - low) / 2;
                if zone.offset_minutes_at(mid) == before {
                    low = mid;
                } else {
                    high = mid;
                }
            }
            let start = floor_minute(high);
            let start = if zone.offset_minutes_at(start) == before { high } else { start };
            changes.push((start, zone.offset_minutes_at(start)));
        }
        cursor = next;
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, mo, d, h, mi, 0).unwrap()
    }

    #[test]
    fn a_name_from_the_database_is_known_and_anything_else_is_said_plainly() {
        assert_eq!(HomeZone::named("Europe/Amsterdam").unwrap().name(), Some("Europe/Amsterdam"));
        assert_eq!(HomeZone::named(" UTC ").unwrap().name(), Some("UTC"));
        let refused = HomeZone::named("Mars/Olympus").unwrap_err();
        assert!(refused.contains("Mars/Olympus") && refused.contains("Europe/Amsterdam"), "{refused}");
    }

    #[test]
    fn spring_forward_moves_a_time_in_the_gap_to_the_end_of_the_jump() {
        let amsterdam = HomeZone::named("Europe/Amsterdam").unwrap();
        // 29 March 2026: 02:00 CET becomes 03:00 CEST at 01:00 UTC.
        let date = NaiveDate::from_ymd_opt(2026, 3, 29).unwrap();
        let due = amsterdam.exact_time_on(date, 2, 30).unwrap();
        assert_eq!(due.at, utc(2026, 3, 29, 1, 0));
        assert!(due.moved_by_clock_change);
        // Only the tick in that minute matches, once.
        let matches: Vec<_> = (0..24 * 60)
            .map(|m| utc(2026, 3, 28, 22, 0) + Duration::minutes(m))
            .filter(|t| amsterdam.exact_minute_matches(*t, 2, 30))
            .collect();
        assert_eq!(matches, vec![utc(2026, 3, 29, 1, 0)]);
        // 03:00 itself still runs then too: two routines, one minute.
        assert!(amsterdam.exact_minute_matches(utc(2026, 3, 29, 1, 0), 3, 0));
    }

    #[test]
    fn fall_back_runs_a_time_that_happens_twice_only_the_first_time() {
        let amsterdam = HomeZone::named("Europe/Amsterdam").unwrap();
        // 25 October 2026: 03:00 CEST becomes 02:00 CET at 01:00 UTC; 02:30 happens at 00:30
        // UTC and again at 01:30 UTC.
        let matches: Vec<_> = (0..24 * 60)
            .map(|m| utc(2026, 10, 24, 20, 0) + Duration::minutes(m))
            .filter(|t| amsterdam.exact_minute_matches(*t, 2, 30))
            .collect();
        assert_eq!(matches, vec![utc(2026, 10, 25, 0, 30)]);
        let due = amsterdam.exact_time_on(NaiveDate::from_ymd_opt(2026, 10, 25).unwrap(), 2, 30).unwrap();
        assert!(!due.moved_by_clock_change);
    }

    #[test]
    fn a_half_hour_zone_and_one_far_east_read_their_own_wall_clock() {
        let kolkata = HomeZone::named("Asia/Kolkata").unwrap();
        assert!(kolkata.exact_minute_matches(utc(2026, 12, 5, 16, 38), 22, 8));
        let kiritimati = HomeZone::named("Pacific/Kiritimati").unwrap();
        assert!(kiritimati.exact_minute_matches(utc(2026, 12, 5, 17, 0), 7, 0));
        assert_eq!(kiritimati.weekday(utc(2026, 12, 5, 17, 0)), chrono::Weekday::Sun);
        assert_eq!(kiritimati.offset_minutes_at(utc(2026, 12, 5, 17, 0)), 14 * 60);
    }

    #[test]
    fn the_offset_changes_of_a_year_are_the_two_clock_changes() {
        let amsterdam = HomeZone::named("Europe/Amsterdam").unwrap();
        let changes = offset_changes(&amsterdam, utc(2026, 1, 1, 0, 0), utc(2027, 1, 1, 0, 0));
        assert_eq!(
            changes,
            vec![(utc(2026, 1, 1, 0, 0), 60), (utc(2026, 3, 29, 1, 0), 120), (utc(2026, 10, 25, 1, 0), 60)]
        );
        let utc_zone = HomeZone::named("UTC").unwrap();
        assert_eq!(offset_changes(&utc_zone, utc(2026, 1, 1, 0, 0), utc(2027, 1, 1, 0, 0)).len(), 1);
    }
}
