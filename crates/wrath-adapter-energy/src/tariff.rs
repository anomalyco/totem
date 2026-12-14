//! Time-of-use tariff model with exact boundary splitting.
//!
//! A [`TariffSchedule`] maps an instant to the [`TariffTier`] in force at that instant
//! and, more importantly, splits a closed interval at *every* tier boundary so energy
//! integrated across a transition is priced at each sub-segment's own rate. All times
//! are evaluated against a fixed UTC offset, so a schedule behaves identically in
//! replay and in production.

use chrono::{DateTime, Datelike, Duration, NaiveDateTime, Timelike, Utc, Weekday};
use wrath_adapter_sdk::{SdkError, SdkResult};

/// Smallest and largest accepted fixed UTC offsets, in minutes.
const MIN_UTC_OFFSET_MINUTES: i32 = -720;
const MAX_UTC_OFFSET_MINUTES: i32 = 840;

/// Hard cap on sub-segments produced by [`TariffSchedule::split_interval`].
pub const MAX_TARIFF_SPLITS: usize = 64;

/// One priced tier: a name plus the import and export rates that apply while it is active.
#[derive(Debug, Clone, PartialEq)]
pub struct TariffTier {
    pub name: String,
    pub import_rate_per_kwh: f64,
    pub export_rate_per_kwh: f64,
}

impl TariffTier {
    /// Builds and validates a tier with a non-empty name and finite, non-negative rates.
    pub fn new(
        name: impl Into<String>,
        import_rate_per_kwh: f64,
        export_rate_per_kwh: f64,
    ) -> SdkResult<Self> {
        let tier = Self {
            name: name.into(),
            import_rate_per_kwh,
            export_rate_per_kwh,
        };
        tier.validate()?;
        Ok(tier)
    }

    /// Validates the tier in place without constructing a new one.
    pub fn validate(&self) -> SdkResult<()> {
        if self.name.trim().is_empty() {
            return Err(invalid_tariff("tariff tier name must not be empty"));
        }
        if !self.import_rate_per_kwh.is_finite() || self.import_rate_per_kwh < 0.0 {
            return Err(invalid_tariff(
                "tariff tier import rate must be finite and non-negative",
            ));
        }
        if !self.export_rate_per_kwh.is_finite() || self.export_rate_per_kwh < 0.0 {
            return Err(invalid_tariff(
                "tariff tier export rate must be finite and non-negative",
            ));
        }
        Ok(())
    }
}

/// Weekday selector for a [`TariffRule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DayFilter {
    /// Every day of the week.
    All,
    /// Monday to Friday.
    Weekdays,
    /// Saturday and Sunday.
    Weekends,
    /// An explicit set of weekdays.
    Days(Vec<Weekday>),
}

impl DayFilter {
    /// Returns `true` when `weekday` is covered by this filter.
    pub fn matches(&self, weekday: Weekday) -> bool {
        match self {
            Self::All => true,
            Self::Weekdays => weekday.num_days_from_monday() < 5,
            Self::Weekends => weekday.num_days_from_monday() >= 5,
            Self::Days(days) => days.contains(&weekday),
        }
    }
}

/// A tier that applies during a local-time window, optionally restricted to certain days.
///
/// Windows are half-open `[start_minute, end_minute)` in minutes from local midnight,
/// with `end_minute == 1440` meaning midnight at the end of the day. A window whose
/// `start_minute` is greater than its `end_minute` wraps overnight.
#[derive(Debug, Clone, PartialEq)]
pub struct TariffRule {
    pub tier: TariffTier,
    pub days: DayFilter,
    pub start_minute: u16,
    pub end_minute: u16,
}

impl TariffRule {
    /// Builds and validates a rule.
    pub fn new(
        tier: TariffTier,
        days: DayFilter,
        start_minute: u16,
        end_minute: u16,
    ) -> SdkResult<Self> {
        let rule = Self {
            tier,
            days,
            start_minute,
            end_minute,
        };
        rule.validate()?;
        Ok(rule)
    }

    /// Validates the tier, the day filter and the minute window.
    pub fn validate(&self) -> SdkResult<()> {
        self.tier.validate()?;
        if let DayFilter::Days(days) = &self.days {
            if days.is_empty() {
                return Err(invalid_tariff(
                    "tariff rule day filter must list at least one weekday",
                ));
            }
        }
        if self.start_minute >= 1440 {
            return Err(invalid_tariff(
                "tariff rule start_minute must be below 1440",
            ));
        }
        if self.end_minute > 1440 {
            return Err(invalid_tariff(
                "tariff rule end_minute must be at most 1440",
            ));
        }
        if self.start_minute == self.end_minute {
            return Err(invalid_tariff(
                "tariff rule start_minute and end_minute must differ",
            ));
        }
        Ok(())
    }

    /// Returns `true` when the local wall clock is inside this rule's window.
    fn contains(&self, local: NaiveDateTime) -> bool {
        let minute = (local.time().num_seconds_from_midnight() / 60) as u16;
        let date = local.date();
        if self.start_minute < self.end_minute {
            return minute >= self.start_minute
                && minute < self.end_minute
                && self.days.matches(date.weekday());
        }
        // Overnight window: the part after `start_minute` belongs to this local day,
        // the part before `end_minute` belongs to the previous day's window.
        if minute >= self.start_minute {
            self.days.matches(date.weekday())
        } else if minute < self.end_minute {
            date.pred_opt()
                .is_some_and(|previous| self.days.matches(previous.weekday()))
        } else {
            false
        }
    }
}

/// A sub-interval priced at exactly one tier, produced by [`TariffSchedule::split_interval`].
pub type TariffSegment = (DateTime<Utc>, DateTime<Utc>, TariffTier);

/// Complete time-of-use tariff: currency, fixed UTC offset, default tier and rules.
#[derive(Debug, Clone, PartialEq)]
pub struct TariffSchedule {
    pub currency: String,
    pub utc_offset_minutes: i32,
    pub default_tier: TariffTier,
    pub rules: Vec<TariffRule>,
}

impl TariffSchedule {
    /// Builds and validates a schedule.
    pub fn new(
        currency: impl Into<String>,
        utc_offset_minutes: i32,
        default_tier: TariffTier,
        rules: Vec<TariffRule>,
    ) -> SdkResult<Self> {
        let schedule = Self {
            currency: currency.into(),
            utc_offset_minutes,
            default_tier,
            rules,
        };
        schedule.validate()?;
        Ok(schedule)
    }

    /// Builds a schedule with one flat tier active at every instant.
    pub fn flat(
        currency: impl Into<String>,
        import_rate_per_kwh: f64,
        export_rate_per_kwh: f64,
    ) -> SdkResult<Self> {
        Self::new(
            currency,
            0,
            TariffTier::new("flat", import_rate_per_kwh, export_rate_per_kwh)?,
            Vec::new(),
        )
    }

    /// Validates the currency, offset, default tier and every rule.
    pub fn validate(&self) -> SdkResult<()> {
        if self.currency.trim().is_empty() {
            return Err(invalid_tariff("tariff currency must not be empty"));
        }
        if !(MIN_UTC_OFFSET_MINUTES..=MAX_UTC_OFFSET_MINUTES).contains(&self.utc_offset_minutes) {
            return Err(invalid_tariff(
                "tariff utc_offset_minutes must be within -720..=840",
            ));
        }
        self.default_tier.validate()?;
        for rule in &self.rules {
            rule.validate()?;
        }
        Ok(())
    }

    /// Maps `ts` to the local wall clock for this schedule's fixed offset.
    ///
    /// The shift is **saturating**: a timestamp so close to the representable range
    /// that shifting it would overflow (for example `DateTime::<Utc>::MAX_UTC` with a
    /// positive offset) is used unshifted instead of panicking. Callers that need to
    /// tell the two apart use [`Self::try_local_datetime`].
    pub fn local_datetime(&self, ts: DateTime<Utc>) -> NaiveDateTime {
        self.try_local_datetime(ts)
            .unwrap_or_else(|| ts.naive_utc())
    }

    /// Maps `ts` to the local wall clock, or `None` when the offset shift overflows.
    pub fn try_local_datetime(&self, ts: DateTime<Utc>) -> Option<NaiveDateTime> {
        ts.checked_add_signed(self.offset())
            .map(|shifted| shifted.naive_utc())
    }

    /// Maps a local wall clock back to UTC for this schedule's fixed offset.
    ///
    /// Like [`Self::local_datetime`] this is saturating: a local time whose UTC
    /// inverse would overflow is returned unshifted rather than panicking.
    pub fn to_utc(&self, local: NaiveDateTime) -> DateTime<Utc> {
        self.try_to_utc(local).unwrap_or_else(|| as_utc(local))
    }

    /// Maps a local wall clock back to UTC, or `None` when the shift overflows.
    pub fn try_to_utc(&self, local: NaiveDateTime) -> Option<DateTime<Utc>> {
        as_utc(local).checked_sub_signed(self.offset())
    }

    /// Fixed offset of this schedule as a `chrono` duration.
    fn offset(&self) -> Duration {
        Duration::minutes(i64::from(self.utc_offset_minutes))
    }

    /// Returns the tier in force at `ts`, falling back to the default tier.
    ///
    /// A timestamp whose local conversion overflows falls back to the default tier
    /// instead of panicking, so extreme (or hostile) instants are priced safely.
    pub fn tier_at(&self, ts: DateTime<Utc>) -> &TariffTier {
        let Some(local) = self.try_local_datetime(ts) else {
            return &self.default_tier;
        };
        self.tier_at_local(local)
    }

    pub(crate) fn tier_at_local(&self, local: NaiveDateTime) -> &TariffTier {
        for rule in &self.rules {
            if rule.contains(local) {
                return &rule.tier;
            }
        }
        &self.default_tier
    }

    /// Splits `[start, end)` at every tariff and midnight boundary.
    ///
    /// Each returned sub-interval is priced at exactly one tier, so a trapezoidal
    /// accumulation that walks the segments never has to guess which side of a
    /// peak/off-peak transition a sample fell on. At most [`MAX_TARIFF_SPLITS`]
    /// segments are produced; the final segment is closed at `end`.
    pub fn split_interval(&self, start: DateTime<Utc>, end: DateTime<Utc>) -> Vec<TariffSegment> {
        let mut segments = Vec::new();
        if end <= start {
            return segments;
        }

        let mut cursor = start;
        while cursor < end {
            if segments.len() + 1 >= MAX_TARIFF_SPLITS {
                segments.push((cursor, end, self.tier_at(cursor).clone()));
                break;
            }
            let Some(boundary) = self.next_boundary_after(cursor) else {
                segments.push((cursor, end, self.tier_at(cursor).clone()));
                break;
            };
            let boundary = boundary.min(end);
            if boundary <= cursor {
                segments.push((cursor, end, self.tier_at(cursor).clone()));
                break;
            }
            segments.push((cursor, boundary, self.tier_at(cursor).clone()));
            if boundary == end {
                break;
            }
            cursor = boundary;
        }
        segments
    }

    /// Returns the first local tariff or midnight boundary strictly after `cursor`.
    ///
    /// Returns `None` when no boundary can be represented, which makes
    /// [`Self::split_interval`] emit a single unsplit segment.
    fn next_boundary_after(&self, cursor: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let local = self.try_local_datetime(cursor)?;
        let date = local.date();
        let mut best: Option<NaiveDateTime> = None;

        let midnight = date.and_hms_opt(0, 0, 0)?;
        if let Some(next_midnight) = midnight.checked_add_signed(Duration::days(1)) {
            keep_earliest(&mut best, next_midnight, local);
        }

        for rule in &self.rules {
            for minute in [rule.start_minute, rule.end_minute] {
                if minute >= 1440 {
                    // 1440 is the next local midnight, already considered above.
                    continue;
                }
                let Some(candidate) =
                    midnight.checked_add_signed(Duration::minutes(i64::from(minute)))
                else {
                    continue;
                };
                let candidate = if candidate > local {
                    candidate
                } else {
                    match candidate.checked_add_signed(Duration::days(1)) {
                        Some(next) => next,
                        None => continue,
                    }
                };
                keep_earliest(&mut best, candidate, local);
            }
        }

        best.and_then(|boundary| self.try_to_utc(boundary))
    }
}

/// Wraps a local wall clock as UTC without applying any offset.
fn as_utc(local: NaiveDateTime) -> DateTime<Utc> {
    DateTime::<Utc>::from_naive_utc_and_offset(local, Utc)
}

fn keep_earliest(best: &mut Option<NaiveDateTime>, candidate: NaiveDateTime, after: NaiveDateTime) {
    if candidate <= after {
        return;
    }
    let replace = match *best {
        None => true,
        Some(current) => candidate < current,
    };
    if replace {
        *best = Some(candidate);
    }
}

fn invalid_tariff(message: impl Into<String>) -> SdkError {
    SdkError::handler("invalid_tariff", message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(hour: u32, minute: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 15, hour, minute, 0).unwrap()
    }

    fn peak_off_peak() -> TariffSchedule {
        TariffSchedule::new(
            "USD",
            0,
            TariffTier::new("off_peak", 0.10, 0.05).unwrap(),
            vec![TariffRule::new(
                TariffTier::new("peak", 0.40, 0.05).unwrap(),
                DayFilter::All,
                960,
                1200,
            )
            .unwrap()],
        )
        .unwrap()
    }

    #[test]
    fn tier_at_distinguishes_windows_and_default() {
        let schedule = peak_off_peak();
        assert_eq!(schedule.tier_at(at(15, 30)).name, "off_peak");
        assert_eq!(schedule.tier_at(at(16, 0)).name, "peak");
        assert_eq!(schedule.tier_at(at(19, 59)).name, "peak");
        assert_eq!(schedule.tier_at(at(20, 0)).name, "off_peak");
    }

    #[test]
    fn overnight_rules_wrap_across_midnight() {
        let schedule = TariffSchedule::new(
            "EUR",
            0,
            TariffTier::new("day", 0.30, 0.02).unwrap(),
            vec![TariffRule::new(
                TariffTier::new("night", 0.05, 0.01).unwrap(),
                DayFilter::All,
                1320,
                360,
            )
            .unwrap()],
        )
        .unwrap();
        assert_eq!(schedule.tier_at(at(22, 30)).name, "night");
        assert_eq!(schedule.tier_at(at(23, 59)).name, "night");
        assert_eq!(schedule.tier_at(at(0, 30)).name, "night");
        assert_eq!(schedule.tier_at(at(5, 59)).name, "night");
        assert_eq!(schedule.tier_at(at(6, 0)).name, "day");
        assert_eq!(schedule.tier_at(at(12, 0)).name, "day");
    }

    #[test]
    fn weekday_and_weekend_filters_apply() {
        // 2026-01-15 is a Thursday; 2026-01-17 is a Saturday.
        let schedule = TariffSchedule::new(
            "USD",
            0,
            TariffTier::new("off_peak", 0.10, 0.05).unwrap(),
            vec![TariffRule::new(
                TariffTier::new("peak", 0.40, 0.05).unwrap(),
                DayFilter::Weekdays,
                960,
                1200,
            )
            .unwrap()],
        )
        .unwrap();
        assert_eq!(schedule.tier_at(at(17, 0)).name, "peak");
        let saturday = Utc.with_ymd_and_hms(2026, 1, 17, 17, 0, 0).unwrap();
        assert_eq!(schedule.tier_at(saturday).name, "off_peak");
    }

    #[test]
    fn split_interval_breaks_at_the_peak_boundary() {
        let schedule = peak_off_peak();
        let segments = schedule.split_interval(at(15, 30), at(16, 30));
        assert_eq!(segments.len(), 2);
        assert_eq!(segments[0].2.name, "off_peak");
        assert_eq!(segments[0].0, at(15, 30));
        assert_eq!(segments[0].1, at(16, 0));
        assert_eq!(segments[1].2.name, "peak");
        assert_eq!(segments[1].1, at(16, 30));
    }

    #[test]
    fn split_interval_crosses_midnight_and_offset_zones() {
        let schedule = peak_off_peak();
        let segments = schedule.split_interval(at(23, 30), at(23, 30) + Duration::hours(1));
        assert_eq!(segments.len(), 2);
        assert_eq!(segments[1].0, at(0, 0) + Duration::days(1));

        // A +120 minute offset moves the 16:00 boundary to 14:00 UTC.
        let shifted = TariffSchedule::new(
            "USD",
            120,
            TariffTier::new("off_peak", 0.10, 0.05).unwrap(),
            vec![TariffRule::new(
                TariffTier::new("peak", 0.40, 0.05).unwrap(),
                DayFilter::All,
                960,
                1200,
            )
            .unwrap()],
        )
        .unwrap();
        assert_eq!(shifted.tier_at(at(13, 59)).name, "off_peak");
        assert_eq!(shifted.tier_at(at(14, 0)).name, "peak");
    }

    #[test]
    fn split_interval_is_bounded_and_handles_degenerate_input() {
        let schedule = peak_off_peak();
        assert!(schedule.split_interval(at(10, 0), at(10, 0)).is_empty());
        assert!(schedule.split_interval(at(10, 0), at(9, 0)).is_empty());
        let long = schedule.split_interval(at(0, 0), at(0, 0) + Duration::days(30));
        assert_eq!(long.len(), MAX_TARIFF_SPLITS);
        assert_eq!(
            long.last().map(|segment| segment.1),
            Some(at(0, 0) + Duration::days(30))
        );
    }

    #[test]
    fn invalid_tariffs_are_rejected() {
        assert!(TariffTier::new("", 0.1, 0.1).is_err());
        assert!(TariffTier::new("peak", f64::NAN, 0.1).is_err());
        assert!(TariffTier::new("peak", -0.1, 0.1).is_err());
        assert!(TariffTier::new("peak", 0.1, f64::INFINITY).is_err());
        let tier = TariffTier::new("peak", 0.1, 0.1).unwrap();
        assert!(TariffRule::new(tier.clone(), DayFilter::All, 1440, 0).is_err());
        assert!(TariffRule::new(tier.clone(), DayFilter::All, 60, 60).is_err());
        assert!(TariffRule::new(tier.clone(), DayFilter::All, 0, 1441).is_err());
        assert!(TariffRule::new(tier.clone(), DayFilter::Days(Vec::new()), 0, 60).is_err());
        assert!(TariffSchedule::new("", 0, tier.clone(), Vec::new()).is_err());
        assert!(TariffSchedule::new("USD", -900, tier.clone(), Vec::new()).is_err());
        assert!(TariffSchedule::new("USD", 900, tier, Vec::new()).is_err());
    }

    /// Schedules covering the whole accepted offset range, each with a real rule set.
    fn offset_schedules() -> Vec<TariffSchedule> {
        [-720, -300, 0, 330, 840]
            .into_iter()
            .map(|offset| {
                TariffSchedule::new(
                    "USD",
                    offset,
                    TariffTier::new("off_peak", 0.10, 0.05).unwrap(),
                    vec![
                        TariffRule::new(
                            TariffTier::new("peak", 0.40, 0.05).unwrap(),
                            DayFilter::Weekdays,
                            960,
                            1200,
                        )
                        .unwrap(),
                        TariffRule::new(
                            TariffTier::new("night", 0.05, 0.01).unwrap(),
                            DayFilter::All,
                            1320,
                            360,
                        )
                        .unwrap(),
                    ],
                )
                .unwrap()
            })
            .collect()
    }

    #[test]
    fn extreme_timestamps_never_panic_in_tariff_evaluation() {
        for schedule in offset_schedules() {
            for extreme in [DateTime::<Utc>::MAX_UTC, DateTime::<Utc>::MIN_UTC] {
                // Every public time mapping must survive an unrepresentable instant.
                let local = schedule.local_datetime(extreme);
                let _ = schedule.to_utc(local);
                let _ = schedule.try_local_datetime(extreme);
                let _ = schedule.try_to_utc(local);
                let tier = schedule.tier_at(extreme);
                assert!(!tier.name.is_empty());
                let _ = schedule.split_interval(extreme, extreme);

                // A degenerate one-hour window at the edge of the range must also hold.
                let (near, far) = if extreme == DateTime::<Utc>::MAX_UTC {
                    (extreme - Duration::hours(1), extreme)
                } else {
                    (extreme, extreme + Duration::hours(1))
                };
                let segments = schedule.split_interval(near, far);
                assert!(!segments.is_empty());
                assert!(segments.len() <= MAX_TARIFF_SPLITS);
                assert_eq!(segments.last().map(|segment| segment.1), Some(far));
                for (start, end, tier) in segments {
                    assert!(start <= end);
                    assert!(!tier.name.is_empty());
                }
            }
        }
    }

    #[test]
    fn overflow_falls_back_to_the_default_tier() {
        // +330 minutes cannot be added to MAX_UTC, so the local shift overflows and
        // the tier lookup must fall back to the default tier instead of panicking.
        let schedule = &offset_schedules()[3];
        assert!(schedule
            .try_local_datetime(DateTime::<Utc>::MAX_UTC)
            .is_none());
        assert_eq!(
            schedule.tier_at(DateTime::<Utc>::MAX_UTC).name,
            schedule.default_tier.name
        );
        // The same instant with a zero offset converts fine and stays inside a rule.
        assert!(schedule.try_local_datetime(at(16, 0)).is_some());
    }

    #[test]
    fn split_interval_is_unsplit_when_a_boundary_cannot_be_represented() {
        let schedule = &offset_schedules()[0];
        let start = DateTime::<Utc>::MAX_UTC - Duration::hours(1);
        let end = DateTime::<Utc>::MAX_UTC;
        let segments = schedule.split_interval(start, end);
        assert_eq!(segments.len(), 1);
        assert_eq!(segments[0].0, start);
        assert_eq!(segments[0].1, end);
        assert_eq!(segments[0].2.name, schedule.default_tier.name);
    }
}
