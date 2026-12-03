//! Recurring waste, trash, recycling and compost collection schedules.
//!
//! A waste schedule is a named base path; each [`WasteCollectionConfig`] mounts its own Thing
//! beneath it. The engine turns one recurrence plus an explicit local instant into the next
//! collection date, applies holiday shifts, and reports `days_until`, `is_today` and
//! `is_tomorrow`. It also decides whether the configured reminder window is open, so the host
//! shell can publish a one-shot `waste.reminder@1` and dispatch the configured reminder actions.
//!
//! The recurrence vocabulary is deliberately small and closed:
//!
//! | Rule | Example |
//! | --- | --- |
//! | weekly | every Monday |
//! | biweekly | every other Monday, anchored on a known collection date |
//! | monthly-nth-weekday | the first Monday, or the last Friday, of each month |
//! | monthly-day | the 15th of each month |
//!
//! A holiday shift moves a collection that lands on a listed date forward by a bounded number of
//! days; the shifted date is shifted again if it also lands on a listed date, up to
//! [`MAX_SHIFT_STEPS`]. Nothing is ever shifted backwards, so a next collection can never appear
//! in the past.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::actions::{is_valid_path_segment, validate_name, ActionConfig};
use crate::error::SchedulerError;
use crate::time::{
    format_rfc3339, local_datetime, local_epoch_secs, next_month, nth_weekday_of_month, CivilDate,
    MinuteOfDay, NthWeekday, UtcOffset, Weekday,
};

/// Maximum number of collections one waste schedule may declare.
pub const MAX_COLLECTIONS_PER_SCHEDULE: usize = 32;

/// Maximum length of a collection key.
pub const MAX_COLLECTION_KEY_LEN: usize = 64;

/// Maximum number of holiday dates one waste schedule may list.
pub const MAX_HOLIDAYS: usize = 512;

/// Maximum number of reminder actions one collection may declare.
pub const MAX_REMINDER_ACTIONS: usize = 8;

/// Maximum number of days a holiday may shift a collection.
pub const MAX_SHIFT_DAYS: u8 = 7;

/// Maximum number of consecutive shifted dates followed before the shift search stops.
pub const MAX_SHIFT_STEPS: usize = 8;

/// Maximum number of recurrence candidates examined while looking for the next future
/// collection. Four hundred candidates covers more than a decade of weekly collections.
pub const MAX_COLLECTION_SCAN: usize = 400;

/// Maximum number of days before a collection a reminder may fire.
pub const MAX_REMINDER_DAYS_BEFORE: u8 = 7;

/// A material a collection day collects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasteKind {
    /// General household trash.
    Trash,
    /// Recycling.
    Recycling,
    /// Compost / food waste.
    Compost,
    /// Yard waste.
    Yard,
    /// Glass.
    Glass,
    /// Paper.
    Paper,
    /// Anything else the operator labels themselves.
    Other,
}

impl WasteKind {
    /// Returns the stable lowercase name used in payloads.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trash => "trash",
            Self::Recycling => "recycling",
            Self::Compost => "compost",
            Self::Yard => "yard",
            Self::Glass => "glass",
            Self::Paper => "paper",
            Self::Other => "other",
        }
    }
}

/// How often a collection recurs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Recurrence {
    /// Every week on `weekday`.
    Weekly {
        /// Collection weekday.
        weekday: Weekday,
    },
    /// Every other week on `weekday`, phased from `anchor`.
    Biweekly {
        /// Collection weekday.
        weekday: Weekday,
        /// A known collection date that fixes the phase. Must fall on `weekday`.
        anchor: CivilDate,
    },
    /// The `nth` `weekday` of every month.
    MonthlyNthWeekday {
        /// Target weekday.
        weekday: Weekday,
        /// Which occurrence of that weekday.
        nth: NthWeekday,
    },
    /// A fixed day of every month, `1..=28`.
    MonthlyDay {
        /// Day of the month. Bounded to 28 so every month has it.
        day: u8,
    },
}

impl Recurrence {
    /// Validates the recurrence's own internal consistency.
    pub fn validate(&self) -> Result<(), SchedulerError> {
        match self {
            Self::Weekly { .. } | Self::MonthlyNthWeekday { .. } => Ok(()),
            Self::Biweekly { weekday, anchor } => {
                if anchor.weekday() == *weekday {
                    Ok(())
                } else {
                    Err(SchedulerError::InvalidConfig(format!(
                        "biweekly anchor {} is a {}, not the configured {}",
                        anchor,
                        anchor.weekday().short_name(),
                        weekday.short_name()
                    )))
                }
            }
            Self::MonthlyDay { day } => {
                if (1..=28).contains(day) {
                    Ok(())
                } else {
                    Err(SchedulerError::OutOfRange {
                        field: "monthly collection day",
                        reason: format!("{day} must be in 1..=28"),
                    })
                }
            }
        }
    }
}

/// One material's collection schedule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasteCollectionConfig {
    /// Single path segment identifying this collection under the schedule's path.
    pub key: String,
    /// The material collected.
    pub kind: WasteKind,
    /// Human-readable label.
    pub label: String,
    /// How often the collection recurs.
    pub recurrence: Recurrence,
    /// Local time the truck is expected.
    pub collection_time: MinuteOfDay,
    /// Overrides the schedule-wide holiday shift for this collection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holiday_shift_days: Option<u8>,
    /// Number of days before the collection a reminder fires (`0` means the same day).
    #[serde(default = "default_reminder_days_before")]
    pub reminder_days_before: u8,
    /// Local time the reminder fires.
    #[serde(default = "default_reminder_time")]
    pub reminder_time: MinuteOfDay,
    /// Commands dispatched once when the reminder window opens.
    #[serde(default)]
    pub reminder_actions: Vec<ActionConfig>,
}

impl WasteCollectionConfig {
    /// Builds a collection with a 12:00 collection time, a reminder the evening before at 18:00
    /// and no actions.
    pub fn new(
        key: impl Into<String>,
        kind: WasteKind,
        label: impl Into<String>,
        recurrence: Recurrence,
    ) -> Self {
        Self {
            key: key.into(),
            kind,
            label: label.into(),
            recurrence,
            collection_time: MinuteOfDay::from_hour_minute(12, 0).expect("static time is valid"),
            holiday_shift_days: None,
            reminder_days_before: 1,
            reminder_time: MinuteOfDay::from_hour_minute(18, 0).expect("static time is valid"),
            reminder_actions: Vec::new(),
        }
    }

    /// Overrides the collection time.
    pub fn with_collection_time(mut self, time: MinuteOfDay) -> Self {
        self.collection_time = time;
        self
    }

    /// Overrides the reminder lead and time.
    pub fn with_reminder(mut self, days_before: u8, time: MinuteOfDay) -> Self {
        self.reminder_days_before = days_before;
        self.reminder_time = time;
        self
    }

    /// Adds a reminder action.
    pub fn with_reminder_action(mut self, action: ActionConfig) -> Self {
        self.reminder_actions.push(action);
        self
    }

    /// Validates the key, label, recurrence, reminder window and actions.
    pub fn validate(&self) -> Result<(), SchedulerError> {
        if self.key.is_empty()
            || self.key.len() > MAX_COLLECTION_KEY_LEN
            || !is_valid_path_segment(&self.key)
        {
            return Err(SchedulerError::InvalidName {
                field: "collection",
                reason: format!(
                    "{:?} must be 1..={MAX_COLLECTION_KEY_LEN} characters of [A-Za-z0-9._-]",
                    self.key
                ),
            });
        }
        validate_name("collection", &self.label)?;
        self.recurrence.validate()?;
        if let Some(shift) = self.holiday_shift_days {
            if shift > MAX_SHIFT_DAYS {
                return Err(SchedulerError::OutOfRange {
                    field: "holiday shift",
                    reason: format!("{shift} must be 0..={MAX_SHIFT_DAYS}"),
                });
            }
        }
        if self.reminder_days_before > MAX_REMINDER_DAYS_BEFORE {
            return Err(SchedulerError::OutOfRange {
                field: "reminder days before",
                reason: format!(
                    "{} must be 0..={MAX_REMINDER_DAYS_BEFORE}",
                    self.reminder_days_before
                ),
            });
        }
        if self.reminder_days_before == 0 && self.reminder_time > self.collection_time {
            return Err(SchedulerError::OutOfRange {
                field: "reminder time",
                reason: "a same-day reminder must not fire after the collection time".to_owned(),
            });
        }
        if self.reminder_actions.len() > MAX_REMINDER_ACTIONS {
            return Err(SchedulerError::TooMany {
                field: "reminder actions",
                count: self.reminder_actions.len(),
                max: MAX_REMINDER_ACTIONS,
            });
        }
        for action in &self.reminder_actions {
            action.validate()?;
        }
        Ok(())
    }

    /// Returns the effective holiday shift for this collection.
    pub fn shift_days(&self, owner: &WasteScheduleConfig) -> u8 {
        self.holiday_shift_days.unwrap_or(owner.holiday_shift_days)
    }
}

/// A named waste schedule with one or more collections.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasteScheduleConfig {
    /// Absolute base path; each collection mounts at `<path>/<key>`.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Fixed offset from UTC used to interpret collection and reminder times.
    pub utc_offset: UtcOffset,
    /// Whether the schedule publishes and reminds at all.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Default forward shift applied when a collection lands on a listed holiday.
    #[serde(default = "default_shift_days")]
    pub holiday_shift_days: u8,
    /// Dates that shift a collection forward, as `YYYY-MM-DD` strings.
    #[serde(default)]
    pub holidays: Vec<CivilDate>,
    /// The collections mounted under this schedule.
    pub collections: Vec<WasteCollectionConfig>,
}

impl WasteScheduleConfig {
    /// Builds an enabled schedule with no holidays and no collections.
    pub fn new(path: impl Into<String>, name: impl Into<String>, utc_offset: UtcOffset) -> Self {
        Self {
            path: path.into(),
            name: name.into(),
            utc_offset,
            enabled: true,
            holiday_shift_days: 1,
            holidays: Vec::new(),
            collections: Vec::new(),
        }
    }

    /// Adds a collection.
    pub fn with_collection(mut self, collection: WasteCollectionConfig) -> Self {
        self.collections.push(collection);
        self
    }

    /// Adds a holiday date.
    pub fn with_holiday(mut self, date: CivilDate) -> Self {
        self.holidays.push(date);
        self
    }

    /// Returns the absolute Thing path of one collection.
    pub fn collection_path(&self, key: &str) -> String {
        if self.path == "/" {
            format!("/{key}")
        } else {
            format!("{}/{}", self.path.trim_end_matches('/'), key)
        }
    }

    /// Validates the base path, the holiday list and every collection.
    pub fn validate(&self) -> Result<(), SchedulerError> {
        crate::actions::validate_totem_path(&self.path)?;
        validate_name("waste schedule", &self.name)?;
        if self.holiday_shift_days > MAX_SHIFT_DAYS {
            return Err(SchedulerError::OutOfRange {
                field: "holiday shift",
                reason: format!("{} must be 0..={MAX_SHIFT_DAYS}", self.holiday_shift_days),
            });
        }
        if self.holidays.len() > MAX_HOLIDAYS {
            return Err(SchedulerError::TooMany {
                field: "holiday dates",
                count: self.holidays.len(),
                max: MAX_HOLIDAYS,
            });
        }
        let mut seen_holidays = BTreeSet::new();
        for holiday in &self.holidays {
            if !seen_holidays.insert(*holiday) {
                return Err(SchedulerError::Duplicate {
                    field: "holiday date",
                    value: holiday.format(),
                });
            }
        }
        if self.collections.is_empty() {
            return Err(SchedulerError::InvalidConfig(format!(
                "waste schedule {:?} must contain at least one collection",
                self.name
            )));
        }
        if self.collections.len() > MAX_COLLECTIONS_PER_SCHEDULE {
            return Err(SchedulerError::TooMany {
                field: "waste collections",
                count: self.collections.len(),
                max: MAX_COLLECTIONS_PER_SCHEDULE,
            });
        }
        let mut keys = BTreeSet::new();
        for collection in &self.collections {
            collection.validate()?;
            if !keys.insert(collection.key.clone()) {
                return Err(SchedulerError::Duplicate {
                    field: "collection key",
                    value: collection.key.clone(),
                });
            }
            crate::actions::validate_totem_path(&self.collection_path(&collection.key))?;
        }
        Ok(())
    }
}

/// The next collection instant after a reference time, plus the raw and shifted dates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WasteDates {
    /// The recurrence's unshifted date.
    pub raw_date: CivilDate,
    /// The date after holiday shifts.
    pub next_date: CivilDate,
    /// Whether a holiday shift moved the date.
    pub shifted: bool,
    /// UTC instant of the collection.
    pub collection_epoch: i64,
    /// UTC instant the reminder window opens.
    pub reminder_epoch: i64,
}

/// A compact fingerprint of everything the published collection view says, excluding the
/// evaluation instant, used to avoid emitting an identical Fact on every tick.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasteSnapshot {
    /// The unshifted recurrence date.
    pub raw_date: CivilDate,
    /// The shifted next collection date.
    pub next_date: CivilDate,
    /// UTC instant of the collection.
    pub collection_epoch: i64,
    /// Whole days from today to `next_date`.
    pub days_until: u32,
    /// Whether the collection is today.
    pub is_today: bool,
    /// Whether the collection is tomorrow.
    pub is_tomorrow: bool,
    /// Whether the collection is within the next seven days.
    pub is_this_week: bool,
    /// Whether the reminder window is open.
    pub reminder_due: bool,
    /// Whether a holiday shift moved the date.
    pub shifted: bool,
}

/// Mutable state of one collection stream.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WasteState {
    /// Last instant the engine evaluated, in UTC seconds.
    pub last_evaluated_epoch: Option<i64>,
    /// The last published fingerprint.
    pub last_snapshot: Option<WasteSnapshot>,
    /// The collection occurrence a reminder was last emitted for.
    pub last_reminder_key: Option<String>,
    /// Monotonic revision incremented whenever the published state changes.
    pub revision: u64,
}

/// The published `waste.collection@1` payload for one collection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WasteCollectionState {
    /// Display name of the waste schedule.
    pub schedule: String,
    /// Collection key.
    pub collection: String,
    /// Absolute Thing path of this collection.
    pub path: String,
    /// Material collected.
    pub kind: WasteKind,
    /// Human-readable label.
    pub label: String,
    /// Next collection date, `YYYY-MM-DD`.
    pub next_date: String,
    /// Unshifted recurrence date, `YYYY-MM-DD`.
    pub raw_date: String,
    /// Whether a holiday shift moved the date.
    pub shifted: bool,
    /// Local collection time, `HH:MM`.
    pub collection_time: String,
    /// Next collection instant, as RFC 3339.
    pub collection_at: Option<String>,
    /// Next collection instant, in seconds since the Unix epoch.
    pub collection_epoch_secs: i64,
    /// Whole days from today to the next collection.
    pub days_until: u32,
    /// Whether the collection is today.
    pub is_today: bool,
    /// Whether the collection is tomorrow.
    pub is_tomorrow: bool,
    /// Whether the collection is within the next seven days.
    pub is_this_week: bool,
    /// Whether the reminder window is open.
    pub reminder_due: bool,
    /// Local reminder time, `HH:MM`.
    pub reminder_time: String,
    /// Instant the current reminder window opened, as RFC 3339.
    pub reminder_at: Option<String>,
    /// Effective holiday shift in days.
    pub holiday_shift_days: u8,
    /// Revision of the published state.
    pub revision: u64,
    /// Instant this payload was evaluated at, as RFC 3339.
    pub evaluated_at: Option<String>,
    /// Instant this payload was evaluated at, in seconds since the Unix epoch.
    pub evaluated_at_epoch_secs: Option<i64>,
}

/// The published `waste.reminder@1` payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WasteReminder {
    /// Display name of the waste schedule.
    pub schedule: String,
    /// Collection key.
    pub collection: String,
    /// Material collected.
    pub kind: WasteKind,
    /// Human-readable label.
    pub label: String,
    /// Collection date, `YYYY-MM-DD`.
    pub collection_date: String,
    /// Collection instant, as RFC 3339.
    pub collection_at: String,
    /// Instant the reminder fired, as RFC 3339.
    pub reminder_at: String,
    /// Whole days from today to the collection.
    pub days_until: u32,
    /// Instant the reminder was emitted, as RFC 3339.
    pub triggered_at: String,
}

/// The result of folding one instant into a collection stream.
#[derive(Debug, Clone, PartialEq)]
pub struct WasteOutcome {
    /// The state after the fold.
    pub state: WasteState,
    /// The published collection view.
    pub view: WasteCollectionState,
    /// A one-shot reminder, when the window just opened.
    pub reminder: Option<WasteReminder>,
    /// Reminder actions to dispatch.
    pub effects: Vec<ActionConfig>,
    /// Whether any published field changed.
    pub changed: bool,
}

/// Computes the next collection at or after `now_epoch` for one collection.
pub fn next_collection(
    owner: &WasteScheduleConfig,
    collection: &WasteCollectionConfig,
    now_epoch: i64,
) -> Option<WasteDates> {
    let local = local_datetime(now_epoch, owner.utc_offset)?;
    // Start far enough back that a collection shifted forward across midnight is still a
    // candidate: without this, a Monday holiday shifted to Tuesday would disappear as soon as
    // the clock passed Tuesday's collection time.
    let mut cursor = local.date.add_days(-i32::from(MAX_SHIFT_DAYS))?;
    let shift_days = collection.shift_days(owner);

    for _ in 0..=MAX_COLLECTION_SCAN {
        let raw_date = candidate_on_or_after(&collection.recurrence, cursor)?;
        let (next_date, shifted) = apply_holiday_shift(raw_date, &owner.holidays, shift_days)?;
        let collection_epoch =
            local_epoch_secs(next_date, collection.collection_time, owner.utc_offset)?;
        if collection_epoch > now_epoch {
            let reminder_date = next_date.add_days(-i32::from(collection.reminder_days_before))?;
            let reminder_epoch =
                local_epoch_secs(reminder_date, collection.reminder_time, owner.utc_offset)?;
            return Some(WasteDates {
                raw_date,
                next_date,
                shifted,
                collection_epoch,
                reminder_epoch,
            });
        }
        cursor = raw_date.add_days(1)?;
    }
    None
}

/// Folds `now_epoch` into one collection stream and decides whether a reminder just became due.
///
/// A reminder is emitted once per collection occurrence: the occurrence key is the collection
/// date, so a tick storm inside the same window produces at most one `waste.reminder@1`.
pub fn reconcile(
    owner: &WasteScheduleConfig,
    collection: &WasteCollectionConfig,
    state: &WasteState,
    now_epoch: i64,
) -> Result<WasteOutcome, SchedulerError> {
    let in_order = state
        .last_evaluated_epoch
        .is_none_or(|last| now_epoch >= last);
    let effective_now = if in_order {
        now_epoch
    } else {
        state.last_evaluated_epoch.unwrap_or(now_epoch)
    };

    let dates = next_collection(owner, collection, effective_now).ok_or_else(|| {
        SchedulerError::InvalidConfig(format!(
            "collection {:?} has no occurrence within the supported calendar",
            collection.key
        ))
    })?;
    let local = local_datetime(effective_now, owner.utc_offset).ok_or_else(|| {
        SchedulerError::OutOfRange {
            field: "clock tick",
            reason: "instant is outside the supported calendar".to_owned(),
        }
    })?;
    let days_until = u32::try_from((dates.next_date.epoch_day() - local.date.epoch_day()).max(0))
        .unwrap_or(u32::MAX);
    let reminder_due =
        effective_now >= dates.reminder_epoch && effective_now < dates.collection_epoch;
    let occurrence_key = format!("{}:{}", collection.key, dates.next_date.format());
    let emit_reminder = in_order
        && reminder_due
        && state.last_reminder_key.as_deref() != Some(occurrence_key.as_str());
    let snapshot = WasteSnapshot {
        raw_date: dates.raw_date,
        next_date: dates.next_date,
        collection_epoch: dates.collection_epoch,
        days_until,
        is_today: days_until == 0,
        is_tomorrow: days_until == 1,
        is_this_week: days_until <= 6,
        reminder_due,
        shifted: dates.shifted,
    };
    let changed = in_order && (state.last_snapshot.as_ref() != Some(&snapshot) || emit_reminder);

    let mut next_state = state.clone();
    if in_order {
        next_state.last_evaluated_epoch = Some(now_epoch);
        next_state.last_snapshot = Some(snapshot.clone());
        if emit_reminder {
            next_state.last_reminder_key = Some(occurrence_key);
        }
        if changed {
            next_state.revision = state.revision.saturating_add(1);
        }
    }

    let view = WasteCollectionState {
        schedule: owner.name.clone(),
        collection: collection.key.clone(),
        path: owner.collection_path(&collection.key),
        kind: collection.kind,
        label: collection.label.clone(),
        next_date: dates.next_date.format(),
        raw_date: dates.raw_date.format(),
        shifted: dates.shifted,
        collection_time: collection.collection_time.format(),
        collection_at: format_rfc3339(dates.collection_epoch, owner.utc_offset),
        collection_epoch_secs: dates.collection_epoch,
        days_until,
        is_today: snapshot.is_today,
        is_tomorrow: snapshot.is_tomorrow,
        is_this_week: snapshot.is_this_week,
        reminder_due,
        reminder_time: collection.reminder_time.format(),
        reminder_at: format_rfc3339(dates.reminder_epoch, owner.utc_offset),
        holiday_shift_days: collection.shift_days(owner),
        revision: next_state.revision,
        evaluated_at: format_rfc3339(effective_now, owner.utc_offset),
        evaluated_at_epoch_secs: Some(effective_now),
    };

    let reminder = if emit_reminder {
        Some(WasteReminder {
            schedule: owner.name.clone(),
            collection: collection.key.clone(),
            kind: collection.kind,
            label: collection.label.clone(),
            collection_date: dates.next_date.format(),
            collection_at: format_rfc3339(dates.collection_epoch, owner.utc_offset)
                .unwrap_or_default(),
            reminder_at: format_rfc3339(dates.reminder_epoch, owner.utc_offset).unwrap_or_default(),
            days_until,
            triggered_at: format_rfc3339(effective_now, owner.utc_offset).unwrap_or_default(),
        })
    } else {
        None
    };
    let effects = if emit_reminder {
        collection.reminder_actions.clone()
    } else {
        Vec::new()
    };

    Ok(WasteOutcome {
        state: next_state,
        view,
        reminder,
        effects,
        changed,
    })
}

fn default_true() -> bool {
    true
}

fn default_shift_days() -> u8 {
    1
}

fn default_reminder_days_before() -> u8 {
    1
}

fn default_reminder_time() -> MinuteOfDay {
    MinuteOfDay::from_hour_minute(18, 0).expect("static reminder time is valid")
}

fn candidate_on_or_after(recurrence: &Recurrence, date: CivilDate) -> Option<CivilDate> {
    match recurrence {
        Recurrence::Weekly { weekday } => {
            let offset = (weekday.index() + 7 - date.weekday().index()) % 7;
            date.add_days(i32::from(offset))
        }
        Recurrence::Biweekly { anchor, .. } => {
            let difference = date.epoch_day() - anchor.epoch_day();
            if difference <= 0 {
                Some(*anchor)
            } else {
                let periods = (difference + 13) / 14;
                let days = i32::try_from(periods.checked_mul(14)?).ok()?;
                anchor.add_days(days)
            }
        }
        Recurrence::MonthlyNthWeekday { weekday, nth } => {
            let mut year = date.year();
            let mut month = date.month();
            for _ in 0..=36 {
                if let Some(candidate) = nth_weekday_of_month(year, month, *weekday, *nth) {
                    if candidate >= date {
                        return Some(candidate);
                    }
                }
                (year, month) = next_month(year, month)?;
            }
            None
        }
        Recurrence::MonthlyDay { day } => {
            let mut year = date.year();
            let mut month = date.month();
            for _ in 0..=36 {
                if let Some(candidate) = CivilDate::new(year, month, *day) {
                    if candidate >= date {
                        return Some(candidate);
                    }
                }
                (year, month) = next_month(year, month)?;
            }
            None
        }
    }
}

fn apply_holiday_shift(
    date: CivilDate,
    holidays: &[CivilDate],
    shift_days: u8,
) -> Option<(CivilDate, bool)> {
    if shift_days == 0 || holidays.is_empty() {
        return Some((date, false));
    }
    let mut current = date;
    let mut shifted = false;
    for _ in 0..=MAX_SHIFT_STEPS {
        if holidays.contains(&current) {
            current = current.add_days(i32::from(shift_days))?;
            shifted = true;
        } else {
            return Some((current, shifted));
        }
    }
    Some((current, shifted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn utc() -> UtcOffset {
        UtcOffset::utc()
    }

    fn date(year: i32, month: u8, day: u8) -> CivilDate {
        CivilDate::new(year, month, day).expect("valid date")
    }

    fn at(year: i32, month: u8, day: u8, hour: u8, minute: u8) -> i64 {
        local_epoch_secs(
            date(year, month, day),
            MinuteOfDay::from_hour_minute(hour, minute).expect("valid time"),
            utc(),
        )
        .expect("valid instant")
    }

    fn owner_of(collection: WasteCollectionConfig) -> WasteScheduleConfig {
        WasteScheduleConfig::new("/waste", "Waste", utc()).with_collection(collection)
    }

    fn weekly() -> WasteCollectionConfig {
        WasteCollectionConfig::new(
            "recycling",
            WasteKind::Recycling,
            "Recycling",
            Recurrence::Weekly {
                weekday: Weekday::Monday,
            },
        )
        .with_collection_time(MinuteOfDay::parse("07:00").expect("valid time"))
    }

    #[test]
    fn weekly_collection_reports_today_and_tomorrow() {
        let owner = owner_of(weekly());
        let collection = &owner.collections[0];

        let sunday =
            next_collection(&owner, collection, at(2026, 12, 6, 12, 0)).expect("a next collection");
        assert_eq!(sunday.next_date, date(2026, 12, 7));
        assert!(!sunday.shifted);

        let monday_before =
            next_collection(&owner, collection, at(2026, 12, 7, 6, 0)).expect("a next collection");
        assert_eq!(monday_before.next_date, date(2026, 12, 7));

        let monday_after =
            next_collection(&owner, collection, at(2026, 12, 7, 8, 0)).expect("a next collection");
        assert_eq!(monday_after.next_date, date(2026, 12, 14));
    }

    #[test]
    fn biweekly_keeps_its_anchor_phase() {
        let mut collection = weekly();
        collection.recurrence = Recurrence::Biweekly {
            weekday: Weekday::Monday,
            anchor: date(2026, 11, 30),
        };
        let owner = owner_of(collection);
        let collection = &owner.collections[0];

        let next =
            next_collection(&owner, collection, at(2026, 12, 1, 12, 0)).expect("a next collection");
        assert_eq!(next.next_date, date(2026, 12, 14));
    }

    #[test]
    fn monthly_nth_weekday_and_monthly_day_are_supported() {
        let mut collection = weekly();
        collection.recurrence = Recurrence::MonthlyNthWeekday {
            weekday: Weekday::Friday,
            nth: NthWeekday::Last,
        };
        let owner = owner_of(collection);
        let collection = &owner.collections[0];
        let next =
            next_collection(&owner, collection, at(2026, 12, 1, 12, 0)).expect("a next collection");
        assert_eq!(next.next_date, date(2026, 12, 25));

        let mut collection = weekly();
        collection.recurrence = Recurrence::MonthlyDay { day: 15 };
        let owner = owner_of(collection);
        let collection = &owner.collections[0];
        let next = next_collection(&owner, collection, at(2026, 12, 16, 12, 0))
            .expect("a next collection");
        assert_eq!(next.next_date, date(2027, 1, 15));
    }

    #[test]
    fn holiday_shift_moves_forward_and_cascades() {
        let mut owner = owner_of(weekly());
        owner.holidays = vec![date(2026, 12, 7), date(2026, 12, 8)];
        let collection = &owner.collections[0];
        let dates =
            next_collection(&owner, collection, at(2026, 12, 6, 12, 0)).expect("a next collection");
        assert_eq!(dates.raw_date, date(2026, 12, 7));
        assert_eq!(dates.next_date, date(2026, 12, 9));
        assert!(dates.shifted);
    }

    #[test]
    fn a_reminder_fires_once_per_occurrence() {
        let owner = owner_of(weekly());
        let collection = &owner.collections[0];
        let state = WasteState::default();

        let before =
            reconcile(&owner, collection, &state, at(2026, 12, 6, 17, 0)).expect("a collection");
        assert!(!before.view.reminder_due);
        assert!(before.reminder.is_none());

        let due = reconcile(&owner, collection, &before.state, at(2026, 12, 6, 18, 0))
            .expect("a collection");
        assert!(due.view.reminder_due);
        assert!(due.reminder.is_some());
        assert!(due.changed);

        let again = reconcile(&owner, collection, &due.state, at(2026, 12, 6, 18, 30))
            .expect("a collection");
        assert!(again.reminder.is_none());
        assert!(!again.changed);
    }

    #[test]
    fn validation_rejects_a_bad_anchor_and_duplicate_keys() {
        let mut collection = weekly();
        collection.recurrence = Recurrence::Biweekly {
            weekday: Weekday::Monday,
            anchor: date(2026, 12, 1),
        };
        assert!(collection.validate().is_err());

        let mut owner = owner_of(weekly());
        owner.collections.push(weekly());
        assert!(owner.validate().is_err());
    }

    #[test]
    fn reminder_actions_are_returned_only_when_the_window_opens() {
        let mut collection = weekly();
        collection.reminder_actions = vec![ActionConfig::new(
            "/devices/reminder",
            "switch@1",
            json!({"on": true}),
        )];
        let owner = owner_of(collection);
        let collection = &owner.collections[0];
        let state = WasteState::default();
        let due =
            reconcile(&owner, collection, &state, at(2026, 12, 6, 18, 0)).expect("a collection");
        assert_eq!(due.effects.len(), 1);
    }
}
