//! Activity list helpers: which local day an event happened on, the day header people read
//! ("Today", "Yesterday", "Tue 1 Dec"), and which events are the hub's own housekeeping rather
//! than something that happened at home.
//!
//! Pure: the caller passes the clock and the local UTC offset.

/// A calendar day: year, month (1 to 12), day (1 to 31).
pub type Day = (i32, u32, u32);

/// Days since 1970-01-01 for a calendar day (proleptic Gregorian).
fn days_from_civil((year, month, day): Day) -> i64 {
    // Count from March so the leap day is the last day of the counting year.
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let year_of_era = y - era * 400;
    let m = i64::from(month);
    let day_of_year = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The calendar day `days` after 1970-01-01.
fn civil_from_days(days: i64) -> Day {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = (year_of_era + era * 400 + i64::from(month <= 2)) as i32;
    (year, month, day)
}

/// The local day of an RFC 3339 timestamp, shifted by `offset_min` from UTC when the stamp is
/// in UTC (`Z`), or by its own offset otherwise. `None` for anything unreadable.
pub fn local_day(ts: &str, offset_min: i32) -> Option<Day> {
    let date = ts.get(..10)?;
    let mut parts = date.split('-');
    let year: i32 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let time = ts.get(11..16)?;
    let hour: i64 = time.get(..2)?.parse().ok()?;
    let minute: i64 = time.get(3..5)?.parse().ok()?;
    let utc = ts.ends_with('Z') || ts.ends_with('z');
    if !utc {
        // A stamp with its own offset is already local to wherever it was written.
        return Some((year, month, day));
    }
    let minutes = days_from_civil((year, month, day)) * 1_440 + hour * 60 + minute
        + i64::from(offset_min);
    Some(civil_from_days(minutes.div_euclid(1_440)))
}

/// The day `delta` days after `day` (before, when negative).
pub fn add_days(day: Day, delta: i64) -> Day {
    civil_from_days(days_from_civil(day) + delta)
}

/// Today, for a clock reading in milliseconds since 1970 and a local UTC offset.
pub fn today(now_ms: u64, offset_min: i32) -> Day {
    let minutes = i64::try_from(now_ms / 60_000).unwrap_or(0) + i64::from(offset_min);
    civil_from_days(minutes.div_euclid(1_440))
}

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// The header over a day's events: `Today`, `Yesterday`, `Tue 1 Dec`, or with the year when it
/// is not this year.
pub fn day_label(day: Day, today: Day) -> String {
    let diff = days_from_civil(today) - days_from_civil(day);
    match diff {
        0 => "Today".to_owned(),
        1 => "Yesterday".to_owned(),
        _ => {
            let weekday = WEEKDAYS[(days_from_civil(day) + 4).rem_euclid(7) as usize];
            let (year, month, date) = day;
            let month = MONTHS[(month.clamp(1, 12) - 1) as usize];
            if year == today.0 {
                format!("{weekday} {date} {month}")
            } else {
                format!("{weekday} {date} {month} {year}")
            }
        }
    }
}

/// `true` for the hub's own bookkeeping: integration status, health and other system reports.
/// They belong in Settings, not in what happened at home.
pub fn is_hub_housekeeping(path: &str, schema: &str) -> bool {
    path == "/system"
        || path.starts_with("/system/")
        || matches!(
            schema,
            "integration.status@1" | "adapter.health@1" | "adapter.error@1" | "heartbeat@1"
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_round_trip_across_eras_and_leap_years() {
        for day in [(1970, 1, 1), (2000, 2, 29), (2024, 12, 31), (2026, 12, 3), (1969, 12, 31)] {
            assert_eq!(civil_from_days(days_from_civil(day)), day);
        }
        assert_eq!(days_from_civil((1970, 1, 1)), 0);
    }

    #[test]
    fn a_utc_stamp_lands_on_the_local_day() {
        // 01:30 UTC is still the evening before five hours west of UTC.
        assert_eq!(local_day("2026-12-02T01:30:00Z", -300), Some((2026, 12, 1)));
        assert_eq!(local_day("2026-12-02T01:30:00Z", 0), Some((2026, 12, 2)));
        assert_eq!(local_day("2026-12-31T23:30:00.250Z", 60), Some((2027, 1, 1)));
        assert_eq!(local_day("2026-12-02T01:30:00-05:00", 0), Some((2026, 12, 2)));
        assert_eq!(local_day("yesterday", 0), None);
    }

    #[test]
    fn headers_read_today_yesterday_then_dates() {
        let today = (2026, 12, 3);
        assert_eq!(day_label((2026, 12, 3), today), "Today");
        assert_eq!(day_label((2026, 12, 2), today), "Yesterday");
        assert_eq!(day_label((2026, 12, 1), today), "Tue 1 Dec");
        assert_eq!(day_label((2025, 12, 1), today), "Mon 1 Dec 2025");
        assert_eq!(day_label((2027, 1, 1), (2027, 1, 2)), "Yesterday");
    }

    #[test]
    fn today_follows_the_clock_and_offset() {
        // 2026-12-03T02:00:00Z
        let now = 1_796_263_200_000;
        assert_eq!(today(now, 0), (2026, 12, 3));
        assert_eq!(today(now, -300), (2026, 12, 2));
    }

    #[test]
    fn hub_housekeeping_is_told_apart_from_home_activity() {
        assert!(is_hub_housekeeping("/system/integrations/hue", "integration.status@1"));
        assert!(is_hub_housekeeping("/adapters/hue", "adapter.health@1"));
        assert!(!is_hub_housekeeping("/home/entry/front-door", "contact@1"));
    }
}
