//! Pure civil-calendar and wall-clock arithmetic for the scheduler and waste engines.
//!
//! Nothing in this module reads a clock, allocates a timer, consults a timezone database or
//! depends on the host's idea of "now". A caller supplies a UTC instant (seconds since the Unix
//! epoch) and an explicit [`UtcOffset`]; every conversion is a total function of those two
//! values. A fixed offset is deliberate: a local timezone with daylight-saving transitions would
//! need a rule database and would make a schedule fire twice or not at all on the transition day,
//! so the adapter makes the offset the operator's explicit choice.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::SchedulerError;

/// First year a [`CivilDate`] may represent (inclusive).
pub const MIN_YEAR: i32 = 1970;

/// Last year a [`CivilDate`] may represent (inclusive).
pub const MAX_YEAR: i32 = 2200;

/// Seconds in one civil day.
pub const SECONDS_PER_DAY: i64 = 86_400;

/// Minutes in one civil day.
pub const MINUTES_PER_DAY: u16 = 1_440;

/// A validated Gregorian calendar date with no time zone and no time of day.
///
/// The year is bounded to [`MIN_YEAR`]`..=`[`MAX_YEAR`] so every conversion to an epoch day fits
/// comfortably in `i64` and a malicious configuration cannot ask the engine to scan millions of
/// years.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CivilDate {
    year: i32,
    month: u8,
    day: u8,
}

impl CivilDate {
    /// Builds a date, returning `None` when the year, month or day is out of range.
    pub fn new(year: i32, month: u8, day: u8) -> Option<Self> {
        if !(MIN_YEAR..=MAX_YEAR).contains(&year) || !(1..=12).contains(&month) {
            return None;
        }
        if day == 0 || day > days_in_month(year, month) {
            return None;
        }
        Some(Self { year, month, day })
    }

    /// Returns the year.
    pub fn year(self) -> i32 {
        self.year
    }

    /// Returns the month, `1..=12`.
    pub fn month(self) -> u8 {
        self.month
    }

    /// Returns the day of the month, `1..=31`.
    pub fn day(self) -> u8 {
        self.day
    }

    /// Parses an ISO-8601 `YYYY-MM-DD` date.
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            return None;
        }
        if !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| matches!(index, 4 | 7) || byte.is_ascii_digit())
        {
            return None;
        }
        let year = text.get(0..4)?.parse::<i32>().ok()?;
        let month = text.get(5..7)?.parse::<u8>().ok()?;
        let day = text.get(8..10)?.parse::<u8>().ok()?;
        Self::new(year, month, day)
    }

    /// Formats the date as `YYYY-MM-DD`.
    pub fn format(self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    /// Returns the number of days since `1970-01-01`.
    pub fn epoch_day(self) -> i64 {
        days_from_civil(self.year, self.month, self.day)
    }

    /// Builds a date from a day count relative to `1970-01-01`, returning `None` outside the
    /// supported year range.
    pub fn from_epoch_day(days: i64) -> Option<Self> {
        if days < 0 || days > max_epoch_day() {
            return None;
        }
        let (year, month, day) = civil_from_days(days);
        Self::new(year, month, day)
    }

    /// Returns the weekday this date falls on.
    pub fn weekday(self) -> Weekday {
        let index = (self.epoch_day() + 3).rem_euclid(7);
        Weekday::from_index(index as u8).unwrap_or(Weekday::Thursday)
    }

    /// Returns the date `delta` days later (or earlier, when `delta` is negative).
    pub fn add_days(self, delta: i32) -> Option<Self> {
        Self::from_epoch_day(self.epoch_day().checked_add(i64::from(delta))?)
    }

    /// Returns the number of days in this date's month.
    pub fn days_in_month(self) -> u8 {
        days_in_month(self.year, self.month)
    }
}

impl fmt::Display for CivilDate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.format())
    }
}

impl FromStr for CivilDate {
    type Err = SchedulerError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text).ok_or_else(|| SchedulerError::OutOfRange {
            field: "date",
            reason: format!("{text:?} is not a YYYY-MM-DD date in {MIN_YEAR}..={MAX_YEAR}"),
        })
    }
}

impl Serialize for CivilDate {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.format())
    }
}

impl<'de> Deserialize<'de> for CivilDate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).ok_or_else(|| {
            serde::de::Error::custom(format!("{text:?} is not a valid YYYY-MM-DD date"))
        })
    }
}

/// A day of the week, ordered Monday through Sunday.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Weekday {
    /// Monday.
    Monday,
    /// Tuesday.
    Tuesday,
    /// Wednesday.
    Wednesday,
    /// Thursday.
    Thursday,
    /// Friday.
    Friday,
    /// Saturday.
    Saturday,
    /// Sunday.
    Sunday,
}

impl Weekday {
    /// Every weekday in Monday-to-Sunday order.
    pub const ALL: [Self; 7] = [
        Self::Monday,
        Self::Tuesday,
        Self::Wednesday,
        Self::Thursday,
        Self::Friday,
        Self::Saturday,
        Self::Sunday,
    ];

    /// Returns the zero-based index, Monday is `0` and Sunday is `6`.
    pub const fn index(self) -> u8 {
        match self {
            Self::Monday => 0,
            Self::Tuesday => 1,
            Self::Wednesday => 2,
            Self::Thursday => 3,
            Self::Friday => 4,
            Self::Saturday => 5,
            Self::Sunday => 6,
        }
    }

    /// Builds a weekday from its zero-based index.
    pub const fn from_index(index: u8) -> Option<Self> {
        match index {
            0 => Some(Self::Monday),
            1 => Some(Self::Tuesday),
            2 => Some(Self::Wednesday),
            3 => Some(Self::Thursday),
            4 => Some(Self::Friday),
            5 => Some(Self::Saturday),
            6 => Some(Self::Sunday),
            _ => None,
        }
    }

    /// Returns the conventional three-letter abbreviation.
    pub const fn short_name(self) -> &'static str {
        match self {
            Self::Monday => "mon",
            Self::Tuesday => "tue",
            Self::Wednesday => "wed",
            Self::Thursday => "thu",
            Self::Friday => "fri",
            Self::Saturday => "sat",
            Self::Sunday => "sun",
        }
    }

    /// Parses a full or three-letter English weekday name, case-insensitively.
    pub fn from_short_name(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "mon" | "monday" => Some(Self::Monday),
            "tue" | "tues" | "tuesday" => Some(Self::Tuesday),
            "wed" | "wednesday" => Some(Self::Wednesday),
            "thu" | "thur" | "thurs" | "thursday" => Some(Self::Thursday),
            "fri" | "friday" => Some(Self::Friday),
            "sat" | "saturday" => Some(Self::Saturday),
            "sun" | "sunday" => Some(Self::Sunday),
            _ => None,
        }
    }
}

/// A set of weekdays, stored as a seven-bit mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct WeekdayMask(u8);

impl WeekdayMask {
    /// Returns an empty mask.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Returns a mask containing every weekday.
    pub const fn all() -> Self {
        Self(0b0111_1111)
    }

    /// Builds a mask from raw bits, rejecting bits outside the seven weekdays.
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if bits & !Self::all().0 == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Builds a mask from an iterator of weekdays.
    pub fn from_days(days: impl IntoIterator<Item = Weekday>) -> Self {
        let mut mask = Self::empty();
        for day in days {
            mask.insert(day);
        }
        mask
    }

    /// Adds one weekday.
    pub fn insert(&mut self, day: Weekday) {
        self.0 |= 1 << day.index();
    }

    /// Removes one weekday.
    pub fn remove(&mut self, day: Weekday) {
        self.0 &= !(1 << day.index());
    }

    /// Returns whether the mask contains `day`.
    pub const fn contains(self, day: Weekday) -> bool {
        self.0 & (1 << day.index()) != 0
    }

    /// Returns whether the mask contains no weekday.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns the number of selected weekdays.
    pub const fn count(self) -> u32 {
        self.0.count_ones()
    }

    /// Returns the raw seven-bit mask.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns every selected weekday in Monday-to-Sunday order.
    pub fn days(self) -> impl Iterator<Item = Weekday> {
        Weekday::ALL
            .into_iter()
            .filter(move |day| self.contains(*day))
    }

    /// Parses a comma-separated list of names and inclusive ranges, for example
    /// `"mon-fri,sun"`.
    pub fn parse(text: &str) -> Option<Self> {
        let mut mask = Self::empty();
        for part in text.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((start, end)) = part.split_once('-') {
                let start = Weekday::from_short_name(start)?;
                let end = Weekday::from_short_name(end)?;
                let mut index = start.index();
                loop {
                    mask.insert(Weekday::from_index(index)?);
                    if index == end.index() {
                        break;
                    }
                    index = (index + 1) % 7;
                }
            } else {
                mask.insert(Weekday::from_short_name(part)?);
            }
        }
        Some(mask)
    }

    /// Formats the mask as a comma-separated list of three-letter abbreviations.
    pub fn format(self) -> String {
        self.days()
            .map(Weekday::short_name)
            .collect::<Vec<_>>()
            .join(",")
    }
}

impl Serialize for WeekdayMask {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.format())
    }
}

impl<'de> Deserialize<'de> for WeekdayMask {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text)
            .ok_or_else(|| serde::de::Error::custom(format!("{text:?} is not a weekday list")))
    }
}

/// A validated time of day, measured in minutes from local midnight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MinuteOfDay(u16);

impl MinuteOfDay {
    /// Builds a time of day from minutes, returning `None` outside `0..1440`.
    pub fn new(minutes: u16) -> Option<Self> {
        if minutes < MINUTES_PER_DAY {
            Some(Self(minutes))
        } else {
            None
        }
    }

    /// Builds a time of day from an hour and minute, returning `None` when either is invalid.
    pub const fn from_hour_minute(hour: u8, minute: u8) -> Option<Self> {
        if hour < 24 && minute < 60 {
            Some(Self((hour as u16) * 60 + minute as u16))
        } else {
            None
        }
    }

    /// Parses an `HH:MM` time of day.
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != 5 || bytes[2] != b':' {
            return None;
        }
        if !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 2 || byte.is_ascii_digit())
        {
            return None;
        }
        let hour = text.get(0..2)?.parse::<u8>().ok()?;
        let minute = text.get(3..5)?.parse::<u8>().ok()?;
        Self::from_hour_minute(hour, minute)
    }

    /// Returns the minute count from midnight.
    pub const fn minutes(self) -> u16 {
        self.0
    }

    /// Returns the hour, `0..=23`.
    pub const fn hour(self) -> u8 {
        (self.0 / 60) as u8
    }

    /// Returns the minute within the hour, `0..=59`.
    pub const fn minute(self) -> u8 {
        (self.0 % 60) as u8
    }

    /// Formats the time as `HH:MM`.
    pub fn format(self) -> String {
        format!("{:02}:{:02}", self.hour(), self.minute())
    }
}

impl fmt::Display for MinuteOfDay {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.format())
    }
}

impl FromStr for MinuteOfDay {
    type Err = SchedulerError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text).ok_or_else(|| SchedulerError::OutOfRange {
            field: "time",
            reason: format!("{text:?} is not an HH:MM time of day"),
        })
    }
}

impl Serialize for MinuteOfDay {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.format())
    }
}

impl<'de> Deserialize<'de> for MinuteOfDay {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text)
            .ok_or_else(|| serde::de::Error::custom(format!("{text:?} is not an HH:MM time")))
    }
}

/// A fixed offset from UTC, measured in minutes east of Greenwich.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UtcOffset(i32);

impl UtcOffset {
    /// The smallest supported offset, `-12:00`.
    pub const MIN_MINUTES: i32 = -12 * 60;

    /// The largest supported offset, `+14:00`.
    pub const MAX_MINUTES: i32 = 14 * 60;

    /// Builds an offset from minutes, returning `None` outside `-12:00..=+14:00`.
    pub fn from_minutes(minutes: i32) -> Option<Self> {
        if (Self::MIN_MINUTES..=Self::MAX_MINUTES).contains(&minutes) {
            Some(Self(minutes))
        } else {
            None
        }
    }

    /// Returns UTC.
    pub const fn utc() -> Self {
        Self(0)
    }

    /// Returns the offset in minutes east of Greenwich.
    pub const fn minutes(self) -> i32 {
        self.0
    }

    /// Formats the offset as `+HH:MM`, `-HH:MM` or `Z`.
    pub fn format(self) -> String {
        if self.0 == 0 {
            return "Z".to_owned();
        }
        let sign = if self.0 < 0 { '-' } else { '+' };
        let absolute = self.0.abs();
        format!("{sign}{:02}:{:02}", absolute / 60, absolute % 60)
    }

    /// Parses `Z`, `+HH:MM`, `-HH:MM`, `+HHMM` or `+HH`.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.eq_ignore_ascii_case("z") || text.eq_ignore_ascii_case("utc") {
            return Some(Self::utc());
        }
        let sign = match text.as_bytes().first()? {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        let rest = text.get(1..)?;
        let (hour, minute) = if let Some((hour, minute)) = rest.split_once(':') {
            (hour, minute)
        } else if rest.len() == 4 {
            (rest.get(0..2)?, rest.get(2..4)?)
        } else if rest.len() <= 2 {
            (rest, "0")
        } else {
            return None;
        };
        let hour = hour.parse::<i32>().ok()?;
        let minute = minute.parse::<i32>().ok()?;
        if hour > 14 || minute > 59 {
            return None;
        }
        Self::from_minutes(sign * (hour * 60 + minute))
    }
}

impl fmt::Display for UtcOffset {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.format())
    }
}

impl FromStr for UtcOffset {
    type Err = SchedulerError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text).ok_or_else(|| SchedulerError::OutOfRange {
            field: "utc_offset",
            reason: format!("{text:?} is not a supported UTC offset"),
        })
    }
}

impl Serialize for UtcOffset {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.format())
    }
}

impl<'de> Deserialize<'de> for UtcOffset {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).ok_or_else(|| {
            serde::de::Error::custom(format!("{text:?} is not a supported UTC offset"))
        })
    }
}

/// Which occurrence of a weekday within a month a monthly rule names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NthWeekday {
    /// The first matching weekday of the month.
    First,
    /// The second matching weekday of the month.
    Second,
    /// The third matching weekday of the month.
    Third,
    /// The fourth matching weekday of the month.
    Fourth,
    /// The last matching weekday of the month.
    Last,
}

impl NthWeekday {
    /// Returns `1..=4` for a counted occurrence, or `None` for [`NthWeekday::Last`].
    pub const fn number(self) -> Option<u8> {
        match self {
            Self::First => Some(1),
            Self::Second => Some(2),
            Self::Third => Some(3),
            Self::Fourth => Some(4),
            Self::Last => None,
        }
    }
}

/// A local civil date, time of day and second, derived from an instant and an offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LocalDateTime {
    /// The local calendar date.
    pub date: CivilDate,
    /// The local minute of day.
    pub minute: MinuteOfDay,
    /// The local second within the minute.
    pub second: u8,
}

/// Converts a UTC instant to a local civil date and time using a fixed offset.
pub fn local_datetime(epoch_secs: i64, offset: UtcOffset) -> Option<LocalDateTime> {
    let shifted = epoch_secs.checked_add(i64::from(offset.minutes()) * 60)?;
    let day = shifted.div_euclid(SECONDS_PER_DAY);
    let seconds = shifted.rem_euclid(SECONDS_PER_DAY);
    let date = CivilDate::from_epoch_day(day)?;
    let minute = MinuteOfDay::new((seconds / 60) as u16)?;
    Some(LocalDateTime {
        date,
        minute,
        second: (seconds % 60) as u8,
    })
}

/// Converts a local civil date and minute of day to a UTC instant using a fixed offset.
pub fn local_epoch_secs(date: CivilDate, minute: MinuteOfDay, offset: UtcOffset) -> Option<i64> {
    date.epoch_day()
        .checked_mul(SECONDS_PER_DAY)?
        .checked_add(i64::from(minute.minutes()) * 60)?
        .checked_sub(i64::from(offset.minutes()) * 60)
}

/// Formats a UTC instant as an RFC 3339 timestamp in the supplied offset.
pub fn format_rfc3339(epoch_secs: i64, offset: UtcOffset) -> Option<String> {
    let local = local_datetime(epoch_secs, offset)?;
    let hour = local.minute.hour();
    let minute = local.minute.minute();
    let suffix = if offset.minutes() == 0 {
        "Z".to_owned()
    } else {
        offset.format()
    };
    Some(format!(
        "{}T{:02}:{:02}:{:02}{}",
        local.date.format(),
        hour,
        minute,
        local.second,
        suffix
    ))
}

/// Returns the `nth` matching weekday of the given month, or `None` when the month has no such
/// occurrence (there is never a fifth weekday by definition).
pub fn nth_weekday_of_month(
    year: i32,
    month: u8,
    weekday: Weekday,
    nth: NthWeekday,
) -> Option<CivilDate> {
    let first = CivilDate::new(year, month, 1)?;
    let days = first.days_in_month();
    match nth {
        NthWeekday::Last => {
            let last = CivilDate::new(year, month, days)?;
            let back = (last.weekday().index() + 7 - weekday.index()) % 7;
            CivilDate::new(year, month, days - back)
        }
        _ => {
            let offset = (weekday.index() + 7 - first.weekday().index()) % 7;
            let day = 1 + offset + 7 * (nth.number()? - 1);
            if day > days {
                None
            } else {
                CivilDate::new(year, month, day)
            }
        }
    }
}

/// Returns the first day of the month after `(year, month)`, or `None` at the end of the
/// supported calendar.
pub fn next_month(year: i32, month: u8) -> Option<(i32, u8)> {
    if month == 12 {
        let year = year.checked_add(1)?;
        if year > MAX_YEAR {
            None
        } else {
            Some((year, 1))
        }
    } else {
        Some((year, month + 1))
    }
}

/// Returns whether `year` is a Gregorian leap year.
pub const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Returns the number of days in a month.
pub const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Returns the largest epoch day the supported calendar allows.
fn max_epoch_day() -> i64 {
    days_from_civil(MAX_YEAR, 12, 31)
}

/// Converts a civil date to days since `1970-01-01` using the proleptic Gregorian calendar.
///
/// This is the era-based civil-date algorithm described in the public domain by Howard Hinnant;
/// it is reimplemented here from the arithmetic definition, with every argument already bounded
/// by [`CivilDate`].
fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let year = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month = i64::from(month);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Converts days since `1970-01-01` to a civil date.
fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let days = days + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    (year as i32, month as u8, day as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates_round_trip_through_epoch_days() {
        for (year, month, day) in [
            (1970, 1, 1),
            (2000, 2, 29),
            (2026, 12, 7),
            (2100, 3, 1),
            (2200, 12, 31),
        ] {
            let date = CivilDate::new(year, month, day).expect("valid date");
            assert_eq!(CivilDate::from_epoch_day(date.epoch_day()), Some(date));
        }
    }

    #[test]
    fn known_weekdays_are_correct() {
        let date = CivilDate::new(2026, 12, 7).expect("valid date");
        assert_eq!(date.weekday(), Weekday::Monday);
        let date = CivilDate::new(2026, 12, 13).expect("valid date");
        assert_eq!(date.weekday(), Weekday::Sunday);
        let date = CivilDate::new(1970, 1, 1).expect("valid date");
        assert_eq!(date.weekday(), Weekday::Thursday);
    }

    #[test]
    fn leap_years_and_month_lengths_are_greggorian() {
        assert!(is_leap_year(2000));
        assert!(!is_leap_year(1900));
        assert!(!is_leap_year(2026));
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(2026, 2), 28);
        assert_eq!(days_in_month(2026, 4), 30);
    }

    #[test]
    fn nth_weekdays_are_computed_without_a_calendar_database() {
        assert_eq!(
            nth_weekday_of_month(2026, 12, Weekday::Monday, NthWeekday::First),
            CivilDate::new(2026, 12, 7)
        );
        assert_eq!(
            nth_weekday_of_month(2026, 12, Weekday::Friday, NthWeekday::Last),
            CivilDate::new(2026, 12, 25)
        );
        assert_eq!(
            nth_weekday_of_month(2026, 2, Weekday::Monday, NthWeekday::Fourth),
            CivilDate::new(2026, 2, 23)
        );
    }

    #[test]
    fn weekday_masks_parse_and_format_ranges() {
        let mask = WeekdayMask::parse("mon-fri").expect("valid mask");
        assert_eq!(mask.count(), 5);
        assert!(mask.contains(Weekday::Monday));
        assert!(!mask.contains(Weekday::Saturday));
        assert_eq!(mask.format(), "mon,tue,wed,thu,fri");

        let mask = WeekdayMask::parse("sat,sun").expect("valid mask");
        assert_eq!(mask.count(), 2);
        assert_eq!(
            WeekdayMask::from_days([Weekday::Saturday, Weekday::Sunday]),
            mask
        );
    }

    #[test]
    fn times_and_offsets_round_trip() {
        let time = MinuteOfDay::parse("07:05").expect("valid time");
        assert_eq!(time.minutes(), 425);
        assert_eq!(time.format(), "07:05");
        assert_eq!(MinuteOfDay::parse("24:00"), None);

        let offset = UtcOffset::parse("-05:30").expect("valid offset");
        assert_eq!(offset.minutes(), -330);
        assert_eq!(offset.format(), "-05:30");
        assert_eq!(
            UtcOffset::parse("+14:00"),
            Some(UtcOffset::from_minutes(840).unwrap())
        );
        assert_eq!(UtcOffset::parse("+14:30"), None);
    }

    #[test]
    fn local_conversions_are_inverse() {
        let offset = UtcOffset::from_minutes(60).expect("valid offset");
        let date = CivilDate::new(2026, 12, 7).expect("valid date");
        let minute = MinuteOfDay::parse("07:30").expect("valid time");
        let epoch = local_epoch_secs(date, minute, offset).expect("valid instant");
        let local = local_datetime(epoch, offset).expect("valid local time");
        assert_eq!(local.date, date);
        assert_eq!(local.minute, minute);
        assert_eq!(
            format_rfc3339(epoch, offset).as_deref(),
            Some("2026-12-07T07:30:00+01:00")
        );
        assert_eq!(
            format_rfc3339(epoch, UtcOffset::utc()).as_deref(),
            Some("2026-12-07T06:30:00Z")
        );
    }
}
