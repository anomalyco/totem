//! `totem-adapter-scheduler`: a clean-room weekly time-block scheduler and waste collection
//! schedule adapter for Totem.
//!
//! The adapter is a pair of pure calendar engines plus one thin bus shell. [`schedule`] decides
//! which weekly time block is active, which boundary comes next and which commands a transition
//! should dispatch. [`waste`] decides the next trash, recycling or compost collection, applies
//! holiday shifts and opens a reminder window. Neither engine reads a clock, opens a socket,
//! spawns a task or takes a lock; every decision is a function of configuration, prior state and
//! an explicit UTC instant plus the configured offset.
//!
//! # Totem surfaces
//!
//! | Thing | Emits | Accepts | Safety |
//! | --- | --- | --- | --- |
//! | one weekly schedule | `schedule.state@1` | `schedule.command@1` | command is Critical |
//! | one waste collection | `waste.collection@1`, `waste.reminder@1` | — | Standard |
//!
//! # The clock contract
//!
//! Time arrives as a `clock.tick@1` Fact. The adapter never calls a wall clock, so a recorded
//! tick stream replays to exactly the same transitions, reminders and Requests. The configured
//! [`time::UtcOffset`] is fixed and explicit: daylight-saving transitions are the operator's
//! choice of offset, not a hidden database lookup.
//!
//! # Weekly schedules
//!
//! A schedule is a list of slots. Each slot has a Monday-to-Sunday mask, a local `HH:MM` start
//! and end, optional exception dates, and action lists for entering and leaving the slot. The
//! engine expands every slot across a week and refuses a configuration in which two slots could
//! ever be active at once, including overnight slots that spill into the next day. A tick that
//! jumps over a whole slot still replays that slot's start and end actions in order.
//!
//! `schedule.command@1` supports:
//!
//! - `enable` — resume dispatching; the next tick adopts the active slot without replaying it;
//! - `disable` — freeze immediately; no end actions are dispatched while disabled;
//! - `skip_next` — suppress the next start of a named slot, or of whichever slot starts next;
//! - `clear_skip` — forget a pending skip.
//!
//! # Waste schedules
//!
//! Every collection is its own Thing under the waste schedule's path and supports weekly,
//! biweekly (anchored), monthly-nth-weekday and monthly-day recurrences. A collection that lands
//! on a listed holiday is shifted forward by a bounded number of days, cascading through
//! consecutive holidays. The published state reports `days_until`, `is_today`, `is_tomorrow`,
//! `is_this_week` and a `reminder_due` flag. A one-shot `waste.reminder@1` is emitted once per
//! occurrence when the reminder window opens, and the collection's reminder actions are
//! dispatched at the same moment.
//!
//! # Safety
//!
//! `schedule.command@1` is [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical)
//! because a schedule can be pointed at a thermostat setpoint, an irrigation valve or a lock.
//! The adapter never actuates directly: it submits a Request derived from the tick, so
//! `totem-core` still applies the target Thing's own grant, `SafetyClass`, hop budget and
//! provenance rules. A host that wants unattended commands pins an `Allow` grant to the
//! schedule Thing's immutable `ThingId`; a host that does not still gets an approval step.
//!
//! # Prior art
//!
//! Behaviour was studied from Home Assistant's Scheduler integration documentation and from the
//! public documentation of the Waste Collection Schedule integration
//! (<https://www.home-assistant.io/integrations/scheduler/> and
//! <https://github.com/mampfes/hacs_waste_collection_schedule>). No code was copied: every type,
//! schema, recurrence rule and algorithm here is original and expressed in Totem's own
//! primitives.
//!
//! # Example
//!
//! ```
//! use totem_adapter_scheduler::schedule::{
//!     reconcile, view_at, ScheduleConfig, SchedulerState, SlotConfig,
//! };
//! use totem_adapter_scheduler::time::{
//!     local_epoch_secs, CivilDate, MinuteOfDay, UtcOffset, Weekday, WeekdayMask,
//! };
//!
//! let utc = UtcOffset::utc();
//! let slot = SlotConfig::new(
//!     "wake",
//!     WeekdayMask::from_days([Weekday::Monday]),
//!     MinuteOfDay::parse("07:00").unwrap(),
//!     MinuteOfDay::parse("09:00").unwrap(),
//! );
//! let config = ScheduleConfig::new("/automation/morning", "Morning", utc).with_slot(slot);
//!
//! let monday_7am = local_epoch_secs(
//!     CivilDate::new(2026, 12, 7).unwrap(),
//!     MinuteOfDay::parse("07:00").unwrap(),
//!     utc,
//! )
//! .unwrap();
//!
//! let state = reconcile(&config, &SchedulerState::initial(&config), monday_7am).state;
//! assert_eq!(state.current_slot.as_deref(), Some("wake"));
//! let view = view_at(&config, &state, Some(monday_7am));
//! assert_eq!(view.next_transition_kind.as_deref(), Some("end"));
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod actions;
pub mod config;
pub mod error;
pub mod schedule;
#[cfg(feature = "host")]
pub mod schemas;
pub mod time;
pub mod waste;

#[cfg(feature = "host")]
pub mod adapter;

pub use actions::{
    is_valid_path_segment, validate_adapter_name, validate_name, validate_schema_tag,
    validate_totem_path, ActionConfig, DEFAULT_ACTION_DEADLINE_MS, MAX_ACTION_DEADLINE_MS,
    MAX_ACTION_PAYLOAD_BYTES, MAX_ADAPTER_NAME_LEN, MAX_NAME_LEN, MAX_SCHEMA_LEN,
    MAX_TARGET_PATH_LEN,
};
pub use config::{
    SchedulerConfig, DEFAULT_ADAPTER_NAME, DEFAULT_OWNED_PREFIX, MAX_SCHEDULES,
    MAX_TOTAL_COLLECTIONS, MAX_WASTE_SCHEDULES,
};
pub use error::SchedulerError;
pub use schedule::{
    apply_command, reconcile, view_at, NextTransition, ScheduleAction, ScheduleCommand,
    ScheduleConfig, ScheduleView, SchedulerOutcome, SchedulerState, SkipNext, SlotConfig,
    TransitionKind, MAX_SCHEDULE_EXCEPTIONS, MAX_SLOTS_PER_SCHEDULE, MAX_SLOT_ACTIONS,
    MAX_SLOT_END_ACTIONS, MAX_SLOT_EXCEPTIONS, MAX_SLOT_ID_LEN, MAX_TRANSITIONS_PER_TICK,
    SCAN_HORIZON_DAYS,
};
#[cfg(feature = "host")]
pub use schemas::{
    all_schemas, schedule_command, schedule_command_schema, schedule_state, schedule_state_schema,
    waste_collection, waste_collection_schema, waste_reminder, waste_reminder_schema,
    SCHEDULE_COMMAND_SCHEMA, SCHEDULE_STATE_SCHEMA, WASTE_COLLECTION_SCHEMA, WASTE_REMINDER_SCHEMA,
};
pub use time::{
    days_in_month, format_rfc3339, is_leap_year, local_datetime, local_epoch_secs, next_month,
    nth_weekday_of_month, CivilDate, LocalDateTime, MinuteOfDay, NthWeekday, UtcOffset, Weekday,
    WeekdayMask, MAX_YEAR, MINUTES_PER_DAY, MIN_YEAR, SECONDS_PER_DAY,
};
pub use waste::{
    next_collection, reconcile as reconcile_waste, Recurrence, WasteCollectionConfig,
    WasteCollectionState, WasteDates, WasteKind, WasteOutcome, WasteReminder, WasteScheduleConfig,
    WasteSnapshot, WasteState, MAX_COLLECTIONS_PER_SCHEDULE, MAX_COLLECTION_KEY_LEN,
    MAX_COLLECTION_SCAN, MAX_HOLIDAYS, MAX_REMINDER_ACTIONS, MAX_REMINDER_DAYS_BEFORE,
    MAX_SHIFT_DAYS, MAX_SHIFT_STEPS,
};

#[cfg(feature = "host")]
pub use adapter::build_scheduler_adapter;
