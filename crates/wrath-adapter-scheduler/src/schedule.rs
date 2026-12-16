//! The weekly time-block schedule engine.
//!
//! A schedule is a named Thing with a list of weekly [`SlotConfig`]s. Each slot names a weekday
//! mask, a local start and end time, optional exception dates and two action lists: the commands
//! to dispatch when the slot is entered and the commands to dispatch when it is left. The state
//! machine is a pure function of `(config, state, now)`; it never reads a clock, never spawns a
//! task and never performs I/O.
//!
//! # Transitions are derived, not remembered
//!
//! The engine does not rely on a timer per slot. On every `clock.tick@1` it enumerates the
//! occurrences between the last evaluated instant and the new one, sorts their start and end
//! boundaries, and folds them in order. A missed tick therefore does not lose a transition: a
//! tick that jumps over a whole slot emits that slot's start actions followed by its end actions.
//! A [`MAX_TRANSITIONS_PER_TICK`] cap bounds the work one absurd tick can cause.
//!
//! # Restart safety
//!
//! The first evaluated tick adopts whatever slot is active without dispatching its start
//! actions. Restarting the daemon in the middle of an irrigation window must not open the valve a
//! second time. The adopted slot still dispatches its end actions when it ends, which is the safe
//! direction (closing a valve, turning a light off).
//!
//! # Overlaps are rejected, not resolved by luck
//!
//! Two slots that would ever be active at the same instant are a configuration error, including
//! overnight slots that spill into the next weekday. [`ScheduleConfig::validate`] expands every
//! slot across a full week and rejects any intersection, so "which slot is current" is never a
//! tie-break question.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::actions::{is_valid_path_segment, validate_name, ActionConfig};
use crate::error::SchedulerError;
use crate::time::{
    format_rfc3339, local_datetime, local_epoch_secs, CivilDate, MinuteOfDay, UtcOffset,
    WeekdayMask, SECONDS_PER_DAY,
};

/// Maximum number of slots one schedule may declare.
pub const MAX_SLOTS_PER_SCHEDULE: usize = 32;

/// Maximum length of a slot identifier.
pub const MAX_SLOT_ID_LEN: usize = 64;

/// Maximum number of exception dates one slot may declare.
pub const MAX_SLOT_EXCEPTIONS: usize = 256;

/// Maximum number of exception dates one schedule may declare.
pub const MAX_SCHEDULE_EXCEPTIONS: usize = 256;

/// Maximum number of start actions one slot may declare.
pub const MAX_SLOT_ACTIONS: usize = 16;

/// Maximum number of end actions one slot may declare.
pub const MAX_SLOT_END_ACTIONS: usize = 16;

/// Maximum number of boundary events folded into one tick.
pub const MAX_TRANSITIONS_PER_TICK: usize = 128;

/// Days scanned in one occurrence query. Forty days covers more than five weekly cycles, so even
/// several consecutive exception dates leave the next ordinary occurrence visible.
pub const SCAN_HORIZON_DAYS: i32 = 40;

/// One weekly time block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotConfig {
    /// Stable identifier used by `skip_next` and reported as `current_slot`.
    pub id: String,
    /// Optional human-readable name reported alongside the identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Weekdays on which this slot starts.
    pub days: WeekdayMask,
    /// Local start time (inclusive).
    pub start: MinuteOfDay,
    /// Local end time (exclusive). A value earlier than `start` makes the slot run overnight.
    pub end: MinuteOfDay,
    /// Commands dispatched when the slot starts.
    #[serde(default)]
    pub actions: Vec<ActionConfig>,
    /// Commands dispatched when the slot ends.
    #[serde(default)]
    pub end_actions: Vec<ActionConfig>,
    /// Dates on which this slot must not run. Each date is a `YYYY-MM-DD` string.
    #[serde(default)]
    pub exceptions: Vec<CivilDate>,
}

impl SlotConfig {
    /// Builds a slot with no actions and no exceptions.
    pub fn new(
        id: impl Into<String>,
        days: WeekdayMask,
        start: MinuteOfDay,
        end: MinuteOfDay,
    ) -> Self {
        Self {
            id: id.into(),
            name: None,
            days,
            start,
            end,
            actions: Vec::new(),
            end_actions: Vec::new(),
            exceptions: Vec::new(),
        }
    }

    /// Adds a display name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Adds a start action.
    pub fn with_action(mut self, action: ActionConfig) -> Self {
        self.actions.push(action);
        self
    }

    /// Adds an end action.
    pub fn with_end_action(mut self, action: ActionConfig) -> Self {
        self.end_actions.push(action);
        self
    }

    /// Adds an exception date.
    pub fn with_exception(mut self, date: CivilDate) -> Self {
        self.exceptions.push(date);
        self
    }

    /// Validates the slot's identifier, times, action lists and exception dates.
    pub fn validate(&self) -> Result<(), SchedulerError> {
        if self.id.is_empty() || self.id.len() > MAX_SLOT_ID_LEN || !is_valid_path_segment(&self.id)
        {
            return Err(SchedulerError::InvalidName {
                field: "slot",
                reason: format!(
                    "{:?} must be 1..={MAX_SLOT_ID_LEN} characters of [A-Za-z0-9._-]",
                    self.id
                ),
            });
        }
        if let Some(name) = &self.name {
            validate_name("slot", name)?;
        }
        if self.days.is_empty() {
            return Err(SchedulerError::OutOfRange {
                field: "slot days",
                reason: "at least one weekday must be selected".to_owned(),
            });
        }
        if self.start == self.end {
            return Err(SchedulerError::OutOfRange {
                field: "slot start/end",
                reason: "a slot must have a non-zero length".to_owned(),
            });
        }
        if self.actions.len() > MAX_SLOT_ACTIONS {
            return Err(SchedulerError::TooMany {
                field: "slot start actions",
                count: self.actions.len(),
                max: MAX_SLOT_ACTIONS,
            });
        }
        if self.end_actions.len() > MAX_SLOT_END_ACTIONS {
            return Err(SchedulerError::TooMany {
                field: "slot end actions",
                count: self.end_actions.len(),
                max: MAX_SLOT_END_ACTIONS,
            });
        }
        for action in self.actions.iter().chain(self.end_actions.iter()) {
            action.validate()?;
        }
        validate_exception_dates(
            "slot exception dates",
            &self.exceptions,
            MAX_SLOT_EXCEPTIONS,
        )
    }
}

/// A complete named weekly schedule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleConfig {
    /// Absolute Thing path of this schedule.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Fixed offset from UTC used to interpret `start`, `end` and exception dates.
    pub utc_offset: UtcOffset,
    /// Whether the schedule starts enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// The weekly time blocks.
    pub slots: Vec<SlotConfig>,
    /// Dates on which the whole schedule must not run.
    #[serde(default)]
    pub exceptions: Vec<CivilDate>,
}

impl ScheduleConfig {
    /// Builds an enabled schedule with an empty slot list.
    pub fn new(path: impl Into<String>, name: impl Into<String>, utc_offset: UtcOffset) -> Self {
        Self {
            path: path.into(),
            name: name.into(),
            utc_offset,
            enabled: true,
            slots: Vec::new(),
            exceptions: Vec::new(),
        }
    }

    /// Adds a slot.
    pub fn with_slot(mut self, slot: SlotConfig) -> Self {
        self.slots.push(slot);
        self
    }

    /// Adds a schedule-wide exception date.
    pub fn with_exception(mut self, date: CivilDate) -> Self {
        self.exceptions.push(date);
        self
    }

    /// Validates the schedule and proves that no two slots can ever overlap.
    pub fn validate(&self) -> Result<(), SchedulerError> {
        crate::actions::validate_wrath_path(&self.path)?;
        validate_name("schedule", &self.name)?;
        if self.slots.is_empty() {
            return Err(SchedulerError::InvalidConfig(format!(
                "schedule {:?} must contain at least one slot",
                self.name
            )));
        }
        if self.slots.len() > MAX_SLOTS_PER_SCHEDULE {
            return Err(SchedulerError::TooMany {
                field: "schedule slots",
                count: self.slots.len(),
                max: MAX_SLOTS_PER_SCHEDULE,
            });
        }
        let mut ids = BTreeSet::new();
        for slot in &self.slots {
            slot.validate()?;
            if !ids.insert(slot.id.clone()) {
                return Err(SchedulerError::Duplicate {
                    field: "slot id",
                    value: slot.id.clone(),
                });
            }
        }
        validate_exception_dates(
            "schedule exception dates",
            &self.exceptions,
            MAX_SCHEDULE_EXCEPTIONS,
        )?;
        reject_overlaps(self)
    }
}

/// One boundary of one slot occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionKind {
    /// The slot starts.
    Start,
    /// The slot ends.
    End,
}

impl TransitionKind {
    /// Returns the stable lowercase name used in payloads.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::End => "end",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::End => 0,
            Self::Start => 1,
        }
    }
}

/// The next boundary the schedule will cross.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextTransition {
    /// UTC instant of the boundary, in seconds since the Unix epoch.
    pub at_epoch: i64,
    /// Identifier of the slot that starts or ends.
    pub slot_id: String,
    /// Whether the slot starts or ends.
    pub kind: TransitionKind,
}

/// A pending "skip the next occurrence" command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkipNext {
    /// The slot to skip, or `None` to skip whichever slot starts next.
    pub slot_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SlotWire", into = "SlotWire")]
enum CurrentSlot {
    None,
    Active {
        slot_id: String,
        started_at_epoch: i64,
        skipped: bool,
    },
}

#[derive(Serialize, Deserialize)]
struct SlotWire {
    current_slot: Option<String>,
    current_started_at_epoch: Option<i64>,
    current_skipped: bool,
}

impl TryFrom<SlotWire> for CurrentSlot {
    type Error = &'static str;
    fn try_from(w: SlotWire) -> Result<Self, Self::Error> {
        match (
            w.current_slot,
            w.current_started_at_epoch,
            w.current_skipped,
        ) {
            (None, None, false) => Ok(Self::None),
            (Some(slot_id), Some(started_at_epoch), skipped) => Ok(Self::Active {
                slot_id,
                started_at_epoch,
                skipped,
            }),
            _ => Err("inconsistent current schedule occurrence"),
        }
    }
}

impl From<CurrentSlot> for SlotWire {
    fn from(slot: CurrentSlot) -> Self {
        let (current_slot, current_started_at_epoch, current_skipped) = match slot {
            CurrentSlot::None => (None, None, false),
            CurrentSlot::Active {
                slot_id,
                started_at_epoch,
                skipped,
            } => (Some(slot_id), Some(started_at_epoch), skipped),
        };
        Self {
            current_slot,
            current_started_at_epoch,
            current_skipped,
        }
    }
}

impl CurrentSlot {
    fn matches(&self, id: &str, start: i64) -> bool {
        matches!(self, Self::Active { slot_id, started_at_epoch, .. } if slot_id == id && *started_at_epoch == start)
    }

    fn adopt(&mut self, config: &ScheduleConfig, now: i64) {
        let Some(active) = occurrence_at(config, now) else {
            *self = Self::None;
            return;
        };
        let id = &config.slots[active.slot_index].id;
        if !self.matches(id, active.start) {
            *self = Self::Active {
                slot_id: id.clone(),
                started_at_epoch: active.start,
                skipped: false,
            };
        }
    }
}

/// Mutable state of one schedule, advanced only by [`reconcile`] and [`apply_command`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerState {
    /// Whether transitions are currently dispatched.
    pub enabled: bool,
    /// Monotonic revision incremented whenever the published state changes.
    pub revision: u64,
    #[serde(flatten)]
    current: CurrentSlot,
    /// The next boundary, if one has been computed.
    pub next: Option<NextTransition>,
    /// A pending skip command.
    pub skip_next: Option<SkipNext>,
    /// Last instant the engine evaluated, in UTC seconds.
    pub last_evaluated_epoch: Option<i64>,
    /// Number of occurrences skipped since the adapter started.
    pub skipped_occurrences: u64,
}

impl SchedulerState {
    /// Identifier of the active occurrence.
    pub fn current_slot(&self) -> Option<&str> {
        match &self.current {
            CurrentSlot::None => None,
            CurrentSlot::Active { slot_id, .. } => Some(slot_id),
        }
    }
    /// Whether actions for this occurrence were skipped.
    pub fn current_skipped(&self) -> bool {
        matches!(self.current, CurrentSlot::Active { skipped: true, .. })
    }

    /// Builds the state for a freshly mounted schedule.
    pub fn initial(config: &ScheduleConfig) -> Self {
        Self {
            enabled: config.enabled,
            revision: 0,
            current: CurrentSlot::None,
            next: None,
            skip_next: None,
            last_evaluated_epoch: None,
            skipped_occurrences: 0,
        }
    }
}

/// A validated command accepted by `schedule.command@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleCommand {
    /// The operation to perform.
    pub action: ScheduleAction,
    /// Slot named by `skip_next`, or omitted to skip whichever slot starts next.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
}

impl ScheduleCommand {
    /// Builds a command.
    pub const fn new(action: ScheduleAction, slot: Option<String>) -> Self {
        Self { action, slot }
    }
}

/// The operations `schedule.command@1` accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleAction {
    /// Allow transitions to dispatch.
    Enable,
    /// Stop transitions from dispatching.
    Disable,
    /// Suppress the next start of `slot` (or of any slot).
    SkipNext,
    /// Forget a pending skip.
    ClearSkip,
}

/// The published `schedule.state@1` payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScheduleView {
    /// Display name of the schedule.
    pub schedule: String,
    /// Absolute Thing path of the schedule.
    pub path: String,
    /// Whether transitions are dispatched.
    pub enabled: bool,
    /// Fixed UTC offset used by the engine, formatted as `+HH:MM` or `Z`.
    pub utc_offset: String,
    /// Number of configured slots.
    pub slot_count: u32,
    /// Configured slot identifiers, in declaration order.
    pub slot_ids: Vec<String>,
    /// Identifier of the currently active slot.
    pub current_slot: Option<String>,
    /// Display name of the currently active slot.
    pub current_slot_name: Option<String>,
    /// Start instant of the current occurrence, as RFC 3339.
    pub current_slot_started_at: Option<String>,
    /// Whether the current occurrence was skipped.
    pub current_slot_skipped: bool,
    /// Identifier of the slot that owns the next boundary.
    pub next_slot: Option<String>,
    /// Display name of the slot that owns the next boundary.
    pub next_slot_name: Option<String>,
    /// Next boundary instant, as RFC 3339.
    pub next_transition_at: Option<String>,
    /// Whether the next boundary starts or ends a slot.
    pub next_transition_kind: Option<String>,
    /// Next boundary instant, in seconds since the Unix epoch.
    pub next_transition_epoch_secs: Option<i64>,
    /// Slot named by a pending directed skip.
    pub skip_next: Option<String>,
    /// Whether a pending skip applies to whichever slot starts next.
    pub skip_next_any: bool,
    /// Number of occurrences skipped since the adapter started.
    pub skipped_occurrences: u64,
    /// Revision of the published state.
    pub revision: u64,
    /// Instant this payload was evaluated at, as RFC 3339.
    pub evaluated_at: Option<String>,
    /// Instant this payload was evaluated at, in seconds since the Unix epoch.
    pub evaluated_at_epoch_secs: Option<i64>,
}

/// The result of folding one instant into a schedule.
#[derive(Debug, Clone, PartialEq)]
pub struct SchedulerOutcome {
    /// The state after the fold.
    pub state: SchedulerState,
    /// Actions to dispatch, in chronological order.
    pub effects: Vec<ActionConfig>,
    /// Whether any published field changed.
    pub changed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Occurrence {
    start: i64,
    end: i64,
    slot_index: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BoundaryEvent {
    at: i64,
    kind: TransitionKind,
    slot_index: usize,
    start: i64,
    end: i64,
}

impl BoundaryEvent {
    fn key(self) -> (i64, u8, usize, i64) {
        (self.at, self.kind.rank(), self.slot_index, self.start)
    }
}

/// Folds `now_epoch` into `state` and returns the actions that crossed a boundary.
///
/// The first evaluated tick adopts the active slot **without** dispatching its start actions.
/// A tick older than the last evaluated instant is ignored. While the schedule is disabled the
/// engine does nothing at all, so re-enabling adopts the current slot rather than replaying a
/// day of missed actions.
pub fn reconcile(
    config: &ScheduleConfig,
    state: &SchedulerState,
    now_epoch: i64,
) -> SchedulerOutcome {
    if !state.enabled {
        return SchedulerOutcome {
            state: state.clone(),
            effects: Vec::new(),
            changed: false,
        };
    }

    let Some(last_evaluated) = state.last_evaluated_epoch else {
        let mut next_state = state.clone();
        next_state.current.adopt(config, now_epoch);
        next_state.next = next_transition(config, now_epoch);
        next_state.last_evaluated_epoch = Some(now_epoch);
        next_state.revision = state.revision.saturating_add(1);
        return SchedulerOutcome {
            state: next_state,
            effects: Vec::new(),
            changed: true,
        };
    };

    if now_epoch <= last_evaluated {
        return SchedulerOutcome {
            state: state.clone(),
            effects: Vec::new(),
            changed: false,
        };
    }

    let mut next_state = state.clone();
    let mut effects = Vec::new();
    let mut events = Vec::new();
    for occurrence in occurrences_overlapping(config, last_evaluated, now_epoch) {
        if occurrence.start > last_evaluated && occurrence.start <= now_epoch {
            events.push(BoundaryEvent {
                at: occurrence.start,
                kind: TransitionKind::Start,
                slot_index: occurrence.slot_index,
                start: occurrence.start,
                end: occurrence.end,
            });
        }
        if occurrence.end > last_evaluated && occurrence.end <= now_epoch {
            events.push(BoundaryEvent {
                at: occurrence.end,
                kind: TransitionKind::End,
                slot_index: occurrence.slot_index,
                start: occurrence.start,
                end: occurrence.end,
            });
        }
    }
    events.sort_by_key(|event| event.key());

    for event in events.into_iter().take(MAX_TRANSITIONS_PER_TICK) {
        let slot = &config.slots[event.slot_index];
        match event.kind {
            TransitionKind::Start => {
                let skip = next_state
                    .skip_next
                    .as_ref()
                    .is_some_and(|skip| match &skip.slot_id {
                        Some(id) => id == &slot.id,
                        None => true,
                    });
                if skip {
                    next_state.skip_next = None;
                    next_state.skipped_occurrences =
                        next_state.skipped_occurrences.saturating_add(1);
                } else {
                    effects.extend(slot.actions.iter().cloned());
                }
                next_state.current = CurrentSlot::Active {
                    slot_id: slot.id.clone(),
                    started_at_epoch: event.start,
                    skipped: skip,
                };
            }
            TransitionKind::End => {
                if next_state.current.matches(&slot.id, event.start) {
                    if !next_state.current_skipped() {
                        effects.extend(slot.end_actions.iter().cloned());
                    }
                    next_state.current = CurrentSlot::None;
                }
            }
        }
    }

    // A tick that jumped further than the scan horizon (or past the transition cap) adopts the
    // slot active now without replaying anything else; the important safety property is that the
    // published slot never disagrees with the instant it was evaluated at.
    next_state.current.adopt(config, now_epoch);

    next_state.last_evaluated_epoch = Some(now_epoch);
    next_state.next = next_transition(config, now_epoch);
    let changed = published_fields_changed(state, &next_state);
    if changed {
        next_state.revision = state.revision.saturating_add(1);
    }
    SchedulerOutcome {
        state: next_state,
        effects,
        changed,
    }
}

/// Applies a validated command without dispatching any action.
///
/// Disabling freezes the schedule immediately: the current slot is forgotten, a pending skip is
/// dropped and no end action is dispatched. Enabling forgets the last evaluated instant, so the
/// next tick adopts whatever is active instead of replaying the disabled interval.
pub fn apply_command(
    config: &ScheduleConfig,
    state: &SchedulerState,
    command: &ScheduleCommand,
) -> Result<SchedulerState, SchedulerError> {
    let mut next = state.clone();
    match command.action {
        ScheduleAction::Enable => {
            if next.enabled {
                return Ok(next);
            }
            next.enabled = true;
            next.current = CurrentSlot::None;
            next.next = None;
            next.last_evaluated_epoch = None;
        }
        ScheduleAction::Disable => {
            if !next.enabled {
                return Ok(next);
            }
            next.enabled = false;
            next.current = CurrentSlot::None;
            next.next = None;
            next.skip_next = None;
        }
        ScheduleAction::SkipNext => {
            if let Some(slot) = &command.slot {
                if !config.slots.iter().any(|configured| &configured.id == slot) {
                    return Err(SchedulerError::InvalidCommand(format!(
                        "schedule {:?} has no slot {slot:?}",
                        config.name
                    )));
                }
            }
            next.skip_next = Some(SkipNext {
                slot_id: command.slot.clone(),
            });
        }
        ScheduleAction::ClearSkip => {
            next.skip_next = None;
        }
    }
    if next != *state {
        next.revision = state.revision.saturating_add(1);
    }
    Ok(next)
}

/// Builds the published view for `state`, using `now_epoch` as the evaluation instant.
pub fn view_at(
    config: &ScheduleConfig,
    state: &SchedulerState,
    now_epoch: Option<i64>,
) -> ScheduleView {
    let current_name = state.current_slot().and_then(|id| slot_name(config, id));
    let current: SlotWire = state.current.clone().into();
    let next_name = state
        .next
        .as_ref()
        .and_then(|next| slot_name(config, &next.slot_id));
    let skip_next_any = state
        .skip_next
        .as_ref()
        .is_some_and(|skip| skip.slot_id.is_none());
    let skip_next = state
        .skip_next
        .as_ref()
        .and_then(|skip| skip.slot_id.clone());
    ScheduleView {
        schedule: config.name.clone(),
        path: config.path.clone(),
        enabled: state.enabled,
        utc_offset: config.utc_offset.format(),
        slot_count: config.slots.len() as u32,
        slot_ids: config.slots.iter().map(|slot| slot.id.clone()).collect(),
        current_slot: current.current_slot,
        current_slot_name: current_name,
        current_slot_started_at: current
            .current_started_at_epoch
            .and_then(|epoch| format_rfc3339(epoch, config.utc_offset)),
        current_slot_skipped: current.current_skipped,
        next_slot: state.next.as_ref().map(|next| next.slot_id.clone()),
        next_slot_name: next_name,
        next_transition_at: state
            .next
            .as_ref()
            .and_then(|next| format_rfc3339(next.at_epoch, config.utc_offset)),
        next_transition_kind: state
            .next
            .as_ref()
            .map(|next| next.kind.as_str().to_owned()),
        next_transition_epoch_secs: state.next.as_ref().map(|next| next.at_epoch),
        skip_next,
        skip_next_any,
        skipped_occurrences: state.skipped_occurrences,
        revision: state.revision,
        evaluated_at: now_epoch.and_then(|epoch| format_rfc3339(epoch, config.utc_offset)),
        evaluated_at_epoch_secs: now_epoch,
    }
}

fn default_true() -> bool {
    true
}

fn slot_id(config: &ScheduleConfig, occurrence: Occurrence) -> String {
    config
        .slots
        .get(occurrence.slot_index)
        .map(|slot| slot.id.clone())
        .unwrap_or_default()
}

fn slot_name(config: &ScheduleConfig, id: &str) -> Option<String> {
    config
        .slots
        .iter()
        .find(|slot| slot.id == id)
        .map(|slot| slot.name.clone().unwrap_or_else(|| slot.id.clone()))
}

fn validate_exception_dates(
    field: &'static str,
    dates: &[CivilDate],
    max: usize,
) -> Result<(), SchedulerError> {
    if dates.len() > max {
        return Err(SchedulerError::TooMany {
            field,
            count: dates.len(),
            max,
        });
    }
    let mut seen = BTreeSet::new();
    for date in dates {
        if !seen.insert(*date) {
            return Err(SchedulerError::Duplicate {
                field: "exception date",
                value: date.format(),
            });
        }
    }
    Ok(())
}

/// Rejects any pair of slots that could be active at the same instant, including an overnight
/// slot spilling into the next weekday and the wrap from Sunday back to Monday.
fn reject_overlaps(config: &ScheduleConfig) -> Result<(), SchedulerError> {
    let mut intervals = Vec::new();
    for (slot_index, slot) in config.slots.iter().enumerate() {
        for day in slot.days.days() {
            let day_offset = i32::from(day.index()) * 1440;
            let start = day_offset + i32::from(slot.start.minutes());
            let end_minute = i32::from(slot.end.minutes());
            let end = if slot.end > slot.start {
                day_offset + end_minute
            } else {
                day_offset + end_minute + 1440
            };
            intervals.push((slot_index, start, end));
        }
    }

    for (index, left) in intervals.iter().enumerate() {
        for right in intervals.iter().skip(index + 1) {
            if left.0 == right.0 {
                continue;
            }
            for shift in [-10_080, 0, 10_080] {
                let right_start = right.1 + shift;
                let right_end = right.2 + shift;
                if left.1 < right_end && right_start < left.2 {
                    return Err(SchedulerError::InvalidConfig(format!(
                        "slots {:?} and {:?} overlap",
                        config.slots[left.0].id, config.slots[right.0].id
                    )));
                }
            }
        }
    }
    Ok(())
}

fn is_exception(config: &ScheduleConfig, slot: &SlotConfig, date: CivilDate) -> bool {
    config.exceptions.contains(&date) || slot.exceptions.contains(&date)
}

fn occurrence_for(
    config: &ScheduleConfig,
    slot_index: usize,
    date: CivilDate,
) -> Option<Occurrence> {
    let slot = config.slots.get(slot_index)?;
    if !slot.days.contains(date.weekday()) || is_exception(config, slot, date) {
        return None;
    }
    let start = local_epoch_secs(date, slot.start, config.utc_offset)?;
    let end_date = if slot.end > slot.start {
        date
    } else {
        date.add_days(1)?
    };
    let end = local_epoch_secs(end_date, slot.end, config.utc_offset)?;
    if end <= start {
        return None;
    }
    Some(Occurrence {
        start,
        end,
        slot_index,
    })
}

fn occurrences_overlapping(
    config: &ScheduleConfig,
    from_epoch: i64,
    to_epoch: i64,
) -> Vec<Occurrence> {
    if to_epoch < from_epoch {
        return Vec::new();
    }
    let Some(from_local) = local_datetime(from_epoch, config.utc_offset) else {
        return Vec::new();
    };
    let Some(to_local) = local_datetime(to_epoch, config.utc_offset) else {
        return Vec::new();
    };
    let Some(range_start) = from_local.date.add_days(-1) else {
        return Vec::new();
    };
    let Some(range_end) = to_local.date.add_days(1) else {
        return Vec::new();
    };

    let mut occurrences = Vec::new();
    let mut date = range_start;
    let mut scanned = 0;
    while date <= range_end && scanned < SCAN_HORIZON_DAYS {
        for slot_index in 0..config.slots.len() {
            if let Some(occurrence) = occurrence_for(config, slot_index, date) {
                if occurrence.end > from_epoch && occurrence.start <= to_epoch {
                    occurrences.push(occurrence);
                }
            }
        }
        let Some(next_date) = date.add_days(1) else {
            break;
        };
        date = next_date;
        scanned += 1;
    }
    occurrences.sort_by_key(|occurrence| (occurrence.start, occurrence.end, occurrence.slot_index));
    occurrences
}

fn occurrence_at(config: &ScheduleConfig, now_epoch: i64) -> Option<Occurrence> {
    occurrences_overlapping(config, now_epoch, now_epoch)
        .into_iter()
        .filter(|occurrence| occurrence.start <= now_epoch && now_epoch < occurrence.end)
        .max_by_key(|occurrence| (occurrence.start, occurrence.end))
}

fn next_transition(config: &ScheduleConfig, now_epoch: i64) -> Option<NextTransition> {
    let horizon = i64::from(SCAN_HORIZON_DAYS) * SECONDS_PER_DAY;
    let to_epoch = now_epoch.checked_add(horizon)?;
    let mut candidates = Vec::new();
    for occurrence in occurrences_overlapping(config, now_epoch, to_epoch) {
        if occurrence.start > now_epoch {
            candidates.push(BoundaryEvent {
                at: occurrence.start,
                kind: TransitionKind::Start,
                slot_index: occurrence.slot_index,
                start: occurrence.start,
                end: occurrence.end,
            });
        }
        if occurrence.end > now_epoch {
            candidates.push(BoundaryEvent {
                at: occurrence.end,
                kind: TransitionKind::End,
                slot_index: occurrence.slot_index,
                start: occurrence.start,
                end: occurrence.end,
            });
        }
    }
    candidates.sort_by_key(|candidate| candidate.key());
    candidates
        .into_iter()
        .next()
        .map(|candidate| NextTransition {
            at_epoch: candidate.at,
            slot_id: slot_id(
                config,
                Occurrence {
                    start: candidate.start,
                    end: candidate.end,
                    slot_index: candidate.slot_index,
                },
            ),
            kind: candidate.kind,
        })
}

fn published_fields_changed(before: &SchedulerState, after: &SchedulerState) -> bool {
    before.enabled != after.enabled
        || before.current != after.current
        || before.next != after.next
        || before.skip_next != after.skip_next
        || before.skipped_occurrences != after.skipped_occurrences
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

    fn at(day: u8, hour: u8, minute: u8) -> i64 {
        let time = MinuteOfDay::from_hour_minute(hour, minute).expect("valid time");
        local_epoch_secs(date(2026, 12, day), time, utc()).expect("valid instant")
    }

    fn slot(id: &str, days: &str, start: &str, end: &str) -> SlotConfig {
        SlotConfig::new(
            id,
            WeekdayMask::parse(days).expect("valid days"),
            MinuteOfDay::parse(start).expect("valid start"),
            MinuteOfDay::parse(end).expect("valid end"),
        )
    }

    fn action() -> ActionConfig {
        ActionConfig::new("/devices/lamp", "switch@1", json!({"on": true}))
    }

    fn config() -> ScheduleConfig {
        ScheduleConfig::new("/schedules/morning", "Morning", utc()).with_slot(
            slot("wake", "mon-fri", "07:00", "09:00")
                .with_action(action())
                .with_end_action(ActionConfig::new(
                    "/devices/lamp",
                    "switch@1",
                    json!({"on": false}),
                )),
        )
    }

    #[test]
    fn checkpoint_skip_belongs_to_exactly_one_occurrence() {
        let mut wire = json!({
            "enabled":true,"revision":2,"current_slot":"wake",
            "current_started_at_epoch":at(7,7,0),"current_skipped":true,
            "next":null,"skip_next":null,"last_evaluated_epoch":null,"skipped_occurrences":1
        });
        let restored: SchedulerState = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(&restored).unwrap(), wire);
        assert!(reconcile(&config(), &restored, at(7, 7, 30))
            .state
            .current_skipped());
        assert!(!reconcile(&config(), &restored, at(8, 7, 30))
            .state
            .current_skipped());
        wire["current_started_at_epoch"] = json!(null);
        assert!(serde_json::from_value::<SchedulerState>(wire.clone()).is_err());
        wire["current_slot"] = json!(null);
        assert!(serde_json::from_value::<SchedulerState>(wire).is_err());
    }

    #[test]
    fn validation_rejects_zero_length_and_overlapping_slots() {
        let mut config = ScheduleConfig::new("/schedules/a", "A", utc())
            .with_slot(slot("zero", "mon", "07:00", "07:00"));
        assert!(config.validate().is_err());

        config = ScheduleConfig::new("/schedules/a", "A", utc())
            .with_slot(slot("one", "mon", "07:00", "09:00"))
            .with_slot(slot("two", "mon", "08:00", "10:00"));
        assert!(config.validate().is_err());

        config = ScheduleConfig::new("/schedules/a", "A", utc())
            .with_slot(slot("overnight", "mon", "22:00", "02:00"))
            .with_slot(slot("morning", "tue", "01:00", "03:00"));
        assert!(config.validate().is_err());
    }

    #[test]
    fn a_normal_weekday_slot_starts_and_ends() {
        let config = config();
        let mut state = SchedulerState::initial(&config);

        let adopted = reconcile(&config, &state, at(6, 20, 0));
        assert!(adopted.changed);
        assert_eq!(adopted.state.current_slot(), None);
        assert!(adopted.effects.is_empty());
        state = adopted.state;

        let before = reconcile(&config, &state, at(7, 6, 59));
        assert_eq!(before.state.current_slot(), None);
        assert!(before.effects.is_empty());
        state = before.state;

        let started = reconcile(&config, &state, at(7, 7, 0));
        assert_eq!(started.state.current_slot(), Some("wake"));
        assert_eq!(started.effects, vec![action()]);
        state = started.state;

        let ended = reconcile(&config, &state, at(7, 9, 0));
        assert_eq!(ended.state.current_slot(), None);
        assert_eq!(ended.effects.len(), 1);
        assert_eq!(ended.effects[0].payload, json!({"on": false}));
    }

    #[test]
    fn an_overnight_slot_spills_into_the_next_day() {
        let config = ScheduleConfig::new("/schedules/night", "Night", utc())
            .with_slot(slot("night", "mon", "22:00", "02:00").with_action(action()));
        let state = SchedulerState::initial(&config);
        let adopted = reconcile(&config, &state, at(6, 23, 0));
        let state = adopted.state;
        let jumped = reconcile(&config, &state, at(8, 1, 0));
        assert_eq!(jumped.state.current_slot(), Some("night"));
        assert_eq!(jumped.effects.len(), 1);
    }

    #[test]
    fn a_tick_that_jumps_over_a_whole_slot_emits_both_actions() {
        let config = config();
        let state = reconcile(&config, &SchedulerState::initial(&config), at(6, 20, 0)).state;
        let jumped = reconcile(&config, &state, at(7, 12, 0));
        assert_eq!(jumped.effects.len(), 2);
        assert_eq!(jumped.state.current_slot(), None);
    }

    #[test]
    fn an_exception_date_suppresses_the_whole_occurrence() {
        let config = config().with_exception(date(2026, 12, 7));
        let state = reconcile(&config, &SchedulerState::initial(&config), at(6, 20, 0)).state;
        let skipped_day = reconcile(&config, &state, at(7, 8, 0));
        assert!(skipped_day.effects.is_empty());
        assert_eq!(skipped_day.state.current_slot(), None);
    }

    #[test]
    fn skip_next_suppresses_the_start_but_reports_the_slot() {
        let config = ScheduleConfig::new("/schedules/morning", "Morning", utc()).with_slot(
            slot("wake", "mon", "07:00", "09:00")
                .with_action(action())
                .with_end_action(ActionConfig::new(
                    "/devices/lamp",
                    "switch@1",
                    json!({"on": false}),
                )),
        );
        let state = reconcile(&config, &SchedulerState::initial(&config), at(6, 20, 0)).state;
        let state = apply_command(
            &config,
            &state,
            &ScheduleCommand::new(ScheduleAction::SkipNext, Some("wake".to_owned())),
        )
        .expect("valid command");
        let skipped = reconcile(&config, &state, at(7, 7, 0));
        assert!(skipped.effects.is_empty());
        assert_eq!(skipped.state.current_slot(), Some("wake"));
        assert!(skipped.state.current_skipped());
        assert_eq!(skipped.state.skipped_occurrences, 1);

        let next_week = reconcile(&config, &skipped.state, at(14, 7, 0));
        assert_eq!(next_week.effects, vec![action()]);
    }

    #[test]
    fn disabling_freezes_and_enabling_adopts() {
        let config = config();
        let mut state = reconcile(&config, &SchedulerState::initial(&config), at(6, 20, 0)).state;
        state = reconcile(&config, &state, at(7, 7, 30)).state;
        assert_eq!(state.current_slot(), Some("wake"));

        state = apply_command(
            &config,
            &state,
            &ScheduleCommand::new(ScheduleAction::Disable, None),
        )
        .expect("valid command");
        let frozen = reconcile(&config, &state, at(7, 9, 0));
        assert!(!frozen.changed);
        assert!(frozen.effects.is_empty());

        state = apply_command(
            &config,
            &frozen.state,
            &ScheduleCommand::new(ScheduleAction::Enable, None),
        )
        .expect("valid command");
        let adopted = reconcile(&config, &state, at(7, 9, 1));
        assert_eq!(adopted.state.current_slot(), None);
        assert!(adopted.effects.is_empty());
    }

    #[test]
    fn an_older_tick_is_ignored() {
        let config = config();
        let state = reconcile(&config, &SchedulerState::initial(&config), at(7, 7, 30)).state;
        let older = reconcile(&config, &state, at(7, 7, 0));
        assert!(!older.changed);
        assert_eq!(older.state, state);
    }

    #[test]
    fn skip_next_naming_an_unknown_slot_is_rejected() {
        let config = config();
        let state = SchedulerState::initial(&config);
        let command = ScheduleCommand::new(ScheduleAction::SkipNext, Some("missing".to_owned()));
        assert!(apply_command(&config, &state, &command).is_err());
    }
}
