//! Utility meter: accumulates a source into a per-cycle energy total.
//!
//! A utility meter is a *derived sensor*: it owns one Thing that emits a retained
//! `utility.meter@1` Fact and accepts a single validated `utility.meter.request@1` action
//! (`reset`). It never writes the source's state — it only observes the source's Facts and
//! emits its own.
//!
//! # Accumulation rule (no negative spikes)
//!
//! An energy source (`energy.kwh@1`, `energy@1`) is a monotonic counter. A power source
//! (`power.watts@1`, `power@1`) is not: it is how much is drawn right now, so the meter counts
//! the energy it adds up to over time (each reading held until the next one) and reports
//! kWh, like an energy source. For a counter the meter keeps the last accepted reading as a baseline and adds only the
//! *positive* delta to the cycle total. When a reading drops to at most
//! [`METER_RESET_FRACTION`] of the baseline the source counter was reset, so the meter counts
//! a reset and adds the reading's new **absolute** value — it never subtracts, so the total can
//! never go negative or produce a spike. A *small* backwards step (rounding, a corrected
//! reading) is not a reset: it only re-baselines, so a wobble of a fraction of a unit can
//! never inject a whole meter reading into the cycle total.
//!
//! # Cycle rollover
//!
//! Cycles are UTC calendar boundaries ([`cycle_bounds`]). Rollover zeroes the total, the
//! sample count and the reset count, but deliberately **keeps** the source baseline: dropping
//! it would make the first reading of the new cycle contribute its whole absolute value as a
//! delta.
//!
//! ```
//! use chrono::{TimeZone, Utc};
//! use totem_adapter_helpers::schemas::MeterCycle;
//! use totem_adapter_helpers::utility_meter::MeterAccumulator;
//!
//! let at = |day, hour| Utc.with_ymd_and_hms(2026, 3, day, hour, 0, 0).unwrap();
//! let mut meter = MeterAccumulator::new(MeterCycle::Daily, at(18, 9));
//! meter.observe(100.0, at(18, 9));
//! meter.observe(103.5, at(18, 20));
//! assert_eq!(meter.state("kWh").total, 3.5);
//!
//! assert!(meter.advance(at(19, 0)), "the cycle ends at midnight UTC");
//! let state = meter.state("kWh");
//! assert_eq!((state.total, state.samples, state.resets), (0.0, 0, 0));
//! assert_eq!(state.last_source_value, Some(103.5), "the baseline survives the rollover");
//! assert_eq!((state.cycle_start, state.cycle_end), (at(19, 0), at(20, 0)));
//! ```
//!
//! # Time is never taken from an untrusted peer
//!
//! Both inputs that move the cycle forward are attacker-controllable: a `clock.tick@1` Fact's
//! `emitted_at` comes from whatever adapter published it, and a source Fact's timestamp comes
//! from the metered source itself. A single implausible value (a tick stamped in the year 2999)
//! would otherwise zero the current total and pin the meter in a cycle that never rolls over
//! again. So the tick observer only accepts a tick that
//! [`trusted_tick_now`](crate::config::trusted_tick_now) deems plausible against wall-clock
//! time, within the adapter's configured skew window (default
//! [`DEFAULT_MAX_CLOCK_SKEW_SECS`](crate::config::DEFAULT_MAX_CLOCK_SKEW_SECS)) — an implausible
//! tick is logged and ignored, never clamped — and the source observer advances the accumulator
//! with the adapter's own wall-clock time, never with the delivery's timestamp.
//!
//! The window is a bound, not a guarantee, so [`MeterAccumulator::advance`] also *recovers*: a
//! `now` that lies before the current cycle start (a cycle pushed into the future by something
//! earlier, or a clock that moved back) recomputes the bounds from `now` and zeroes the cycle.
//! A pinned meter therefore heals itself on the next plausible tick or source reading instead of
//! skipping every future rollover forever.
//!
//! # Causality and provenance
//!
//! Every state Fact published in reaction to an observed event is emitted with
//! [`ThingHandle::emit_typed_caused_by`], so it inherits that event's `trace_id`, `caused_by`,
//! remaining hop budget, `visited_buses` and (monotonically) its provenance. A derived meter
//! Fact is therefore never a fresh root: `totem-core`'s loop detection still sees the whole
//! chain, and a downstream `deny_tainted_llm` grant still matches state derived from an
//! LLM-agent principal. The fail-closed consequence is deliberate: a derived emit made from an
//! exhausted hop budget is *refused* by the bus, and because the meter must never treat a
//! refused emit as published, the snapshot stays unpublished and is retried on the next
//! reading. The only root Fact is the initial one published by `on_init`, which has no
//! triggering event to inherit from; the `reset` Request answers with
//! [`RequestContext::emit_typed_fact_caused_by`], which is already causal.
//!
//! # Concurrency
//!
//! An update and its emit happen inside **one** `parking_lot` guard: read, apply, build the
//! state, emit, and only then release (see `apply_and_publish`). `emit` is synchronous and
//! non-blocking and the bus never calls back into adapter code, so holding the guard across it
//! is safe; no `.await` ever happens under the guard. Doing it in one critical section is what
//! keeps the retained Fact consistent: the source observer, the tick observer and the reset
//! handler can no longer publish snapshots out of order, which used to leave a stale retained
//! Fact that deduplication then suppressed.
//!
//! [`ThingHandle::emit_typed_caused_by`]: totem_adapter_sdk::ThingHandle::emit_typed_caused_by
//! [`RequestContext::emit_typed_fact_caused_by`]: totem_adapter_sdk::RequestContext::emit_typed_fact_caused_by

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use chrono::{DateTime, Datelike, Duration, NaiveDate, Utc};
use parking_lot::Mutex;
use serde_json::Value;
use totem_adapter_sdk::schemas as sdk_schemas;
use totem_adapter_sdk::{
    AdapterAppBuilder, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult,
};
use totem_adapter_sdk::totem_core::{DeliveryClass, EventId, EventKind, SchemaName, SchemaPattern};

use crate::config::{parse_path, trusted_tick_now, validate_name, METER_RESET_FRACTION};
use crate::error::{HelpersError, HelpersResult};
use crate::schemas::{self, MeterCycle};

/// The source a utility meter totals: an energy counter, or a power reading it counts over
/// time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeterSource {
    /// `energy.kwh@1`, field `kwh`: a counter, totalled in kWh.
    EnergyKwh,
    /// `power.watts@1`, field `watts`: power right now, counted over time into kWh.
    PowerWatts,
    /// `energy@1`, field `kwh`: a counter, totalled in kWh.
    Energy,
    /// `power@1`, field `watts`: power right now, counted over time into kWh.
    Power,
}

impl MeterSource {
    /// Schema this source reports under.
    pub fn schema(&self) -> SchemaName {
        match self {
            Self::EnergyKwh => schemas::energy_kwh(),
            Self::PowerWatts => schemas::power_watts(),
            Self::Energy => static_schema_name("energy@1"),
            Self::Power => static_schema_name("power@1"),
        }
    }

    /// Payload field holding the reading.
    pub fn field(&self) -> &'static str {
        match self {
            Self::EnergyKwh | Self::Energy => "kwh",
            Self::PowerWatts | Self::Power => "watts",
        }
    }

    /// Unit label carried into `utility.meter@1`: always energy, `kWh`.
    pub fn unit(&self) -> &'static str {
        "kWh"
    }

    /// Whether a reading is power right now (watts) rather than an energy counter.
    pub fn is_power(&self) -> bool {
        matches!(self, Self::PowerWatts | Self::Power)
    }
}

/// Parses a compile-time-constant schema name without ever panicking.
///
/// Every `raw` passed here is a `&'static str` literal in this module that satisfies
/// `SchemaName`'s grammar, so the error branch is unreachable in practice. It is still
/// handled without a panic: the failure is logged and a reserved-but-valid name is returned
/// so a bad literal degrades into a meter that observes nothing rather than a crashed
/// adapter.
fn static_schema_name(raw: &'static str) -> SchemaName {
    match SchemaName::parse(raw) {
        Ok(name) => name,
        Err(err) => {
            tracing::error!(
                schema = raw,
                error = %err,
                "A utility meter could not read what its source reports"
            );
            SchemaName::adapter_health()
        }
    }
}

/// Configuration for one utility meter.
#[derive(Debug, Clone)]
pub struct UtilityMeterConfig {
    /// Absolute Thing path of the meter.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Absolute path of the source Thing.
    pub source_path: String,
    /// Which counter schema and field to read.
    pub source: MeterSource,
    /// Reset cycle.
    pub cycle: MeterCycle,
}

impl UtilityMeterConfig {
    /// Creates a utility meter config.
    pub fn new(
        path: impl Into<String>,
        name: impl Into<String>,
        source_path: impl Into<String>,
        source: MeterSource,
        cycle: MeterCycle,
    ) -> Self {
        Self {
            path: path.into(),
            name: name.into(),
            source_path: source_path.into(),
            source,
            cycle,
        }
    }

    /// Validates this meter's own configuration.
    ///
    /// # Errors
    ///
    /// Returns [`HelpersError::InvalidName`] for an unusable display name,
    /// [`HelpersError::InvalidPath`] / [`HelpersError::TooMany`] for an unusable path, and
    /// [`HelpersError::Config`] when the meter would read its own state.
    pub fn validate(&self) -> HelpersResult<()> {
        validate_name(&self.name)?;
        parse_path(&self.path)?;
        parse_path(&self.source_path)?;
        if self.source_path == self.path {
            // A meter observing itself would see its own total as a counter reading and
            // feed it back into the accumulator forever.
            return Err(HelpersError::Config(
                "a utility meter cannot read itself".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Returns `date` at 00:00:00 UTC, or `None` when chrono's range cannot represent it.
fn midnight_utc(date: NaiveDate) -> Option<DateTime<Utc>> {
    date.and_hms_opt(0, 0, 0).map(|dt| dt.and_utc())
}

/// Returns `date - days`, or `None` when the result would leave chrono's range.
///
/// `Duration::try_days` and `checked_sub_signed` are both used so no overflow can panic.
fn sub_days(date: NaiveDate, days: i64) -> Option<NaiveDate> {
    let delta = Duration::try_days(days)?;
    date.checked_sub_signed(delta)
}

/// Returns `date + days`, or `None` when the result would leave chrono's range.
fn add_days(date: NaiveDate, days: i64) -> Option<NaiveDate> {
    let delta = Duration::try_days(days)?;
    date.checked_add_signed(delta)
}

/// Returns the `[start, end)` UTC bounds of the cycle containing `now`.
///
/// * [`MeterCycle::Daily`] — 00:00:00 UTC of `now`'s date to the next midnight.
/// * [`MeterCycle::Weekly`] — 00:00:00 UTC on the Monday of `now`'s ISO week to the next
///   Monday.
/// * [`MeterCycle::Monthly`] — 00:00:00 UTC on the 1st of `now`'s month to the 1st of the
///   next month (December rolls into January of the following year).
///
/// ```
/// use chrono::{TimeZone, Utc};
/// use totem_adapter_helpers::schemas::MeterCycle;
/// use totem_adapter_helpers::utility_meter::cycle_bounds;
///
/// let midnight = |year, month, day| Utc.with_ymd_and_hms(year, month, day, 0, 0, 0).unwrap();
/// // Wednesday 30 December 2026, 23:30 UTC.
/// let now = Utc.with_ymd_and_hms(2026, 12, 30, 23, 30, 0).unwrap();
/// assert_eq!(
///     cycle_bounds(MeterCycle::Daily, now),
///     (midnight(2026, 12, 30), midnight(2026, 12, 31))
/// );
/// assert_eq!(
///     cycle_bounds(MeterCycle::Weekly, now),
///     (midnight(2026, 12, 28), midnight(2027, 1, 4))
/// );
/// assert_eq!(
///     cycle_bounds(MeterCycle::Monthly, now),
///     (midnight(2026, 12, 1), midnight(2027, 1, 1))
/// );
/// ```
///
/// # Fallback
///
/// Every date is built with `NaiveDate::from_ymd_opt` / `and_hms_opt` and every shift with
/// `checked_*`, so this function never panics. If any construction fails (only reachable for
/// timestamps at the very edge of chrono's representable range) it returns the degenerate
/// `(now, now)` pair: a zero-length cycle that cannot accumulate, which the accumulator
/// treats as "no usable cycle" rather than as an error.
pub fn cycle_bounds(cycle: MeterCycle, now: DateTime<Utc>) -> (DateTime<Utc>, DateTime<Utc>) {
    let today = now.date_naive();

    let start_date = match cycle {
        MeterCycle::Daily => Some(today),
        MeterCycle::Weekly => {
            // `num_days_from_monday()` is 0..=6, so this shift is at most six days.
            let offset = i64::from(today.weekday().num_days_from_monday());
            sub_days(today, offset)
        }
        MeterCycle::Monthly => NaiveDate::from_ymd_opt(today.year(), today.month(), 1),
    };

    let end_date = match cycle {
        MeterCycle::Daily => start_date.and_then(|date| add_days(date, 1)),
        MeterCycle::Weekly => start_date.and_then(|date| add_days(date, 7)),
        MeterCycle::Monthly => {
            let (year, month) = match today.month() {
                12 => match today.year().checked_add(1) {
                    Some(next_year) => (next_year, 1),
                    None => return (now, now),
                },
                // `month` is 1..=11 here, so `+ 1` cannot overflow.
                month => (today.year(), month + 1),
            };
            NaiveDate::from_ymd_opt(year, month, 1)
        }
    };

    match (start_date, end_date) {
        (Some(start), Some(end)) => match (midnight_utc(start), midnight_utc(end)) {
            // A non-empty, forward-ordered interval is the only usable cycle.
            (Some(start), Some(end)) if end > start => (start, end),
            _ => (now, now),
        },
        _ => (now, now),
    }
}

/// How a meter reads its source.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Reading {
    /// A monotonic energy counter: the meter adds what it grew by.
    Counter,
    /// Power right now: the last reading, taken at `since`, is counted as drawn until the
    /// next one.
    Power {
        /// When the last accepted reading was taken, once there is one.
        since: Option<DateTime<Utc>>,
    },
}

/// Pure per-cycle accumulator behind one utility meter.
///
/// All state lives here so it can be unit tested without a bus: the adapter only feeds it
/// source readings and clock ticks and serialises [`MeterAccumulator::state`].
///
/// # Invariants
///
/// * `total` is finite and never negative.
/// * `total` never decreases within a cycle: a backwards source reading is either a *reset*
///   that contributes the reading's new absolute value (never a negative delta) or a small
///   regression that contributes nothing at all.
/// * `last_source` survives both [`MeterAccumulator::advance`] and
///   [`MeterAccumulator::reset`], so a rollover or a manual reset can never turn the next
///   reading into a huge delta.
/// * `cycle_start <= cycle_end`; `samples` and `resets` saturate instead of overflowing.
/// * `needs_publish` is set by every state change and cleared only once the bus has accepted
///   the corresponding Fact, so a refused emit is never mistaken for published state.
#[derive(Debug, Clone, PartialEq)]
pub struct MeterAccumulator {
    cycle: MeterCycle,
    cycle_start: DateTime<Utc>,
    cycle_end: DateTime<Utc>,
    total: f64,
    last_source: Option<f64>,
    resets: u64,
    samples: u64,
    /// Whether the source is an energy counter or power counted over time.
    reading: Reading,
    /// Whether the current snapshot still has to reach the bus.
    ///
    /// Set by every method that changes state, cleared only after an emit returned `Ok`. A
    /// refused emit (exhausted hop budget, rate limit) therefore leaves the snapshot pending
    /// and the next source reading or tick retries it.
    needs_publish: bool,
}

impl MeterAccumulator {
    /// Creates an accumulator for the cycle containing `now`, with an empty total and no
    /// source baseline yet.
    ///
    /// The initial snapshot is marked as needing publication; `on_init` publishes it and
    /// clears the flag, and a refused initial emit is retried by the first reading.
    pub fn new(cycle: MeterCycle, now: DateTime<Utc>) -> Self {
        let (cycle_start, cycle_end) = cycle_bounds(cycle, now);
        Self {
            cycle,
            cycle_start,
            cycle_end,
            total: 0.0,
            last_source: None,
            resets: 0,
            samples: 0,
            reading: Reading::Counter,
            needs_publish: true,
        }
    }

    /// Creates an accumulator for `source`: an energy counter as [`MeterAccumulator::new`],
    /// or, for a power source, one that counts each reading's watts over the time until the
    /// next reading, in kWh.
    pub fn for_source(cycle: MeterCycle, source: MeterSource, now: DateTime<Utc>) -> Self {
        let mut accumulator = Self::new(cycle, now);
        if source.is_power() {
            accumulator.reading = Reading::Power { since: None };
        }
        accumulator
    }

    /// Applies one source reading observed at `now`.
    ///
    /// Returns `true` when a new state Fact must be emitted. The cycle is advanced first, so a
    /// reading that arrives just after a boundary is attributed to the new cycle.
    ///
    /// `now` must be a time the adapter trusts (wall-clock); it must never be the reading's
    /// own emitter-supplied timestamp, or a metered source could move the meter into another
    /// cycle by stamping its Fact.
    ///
    /// A reading is **ignored** (returns `false`, state untouched) when it is not finite, when
    /// it is negative — a monotonic counter never reads below zero — or when adding it would
    /// overflow the running total to infinity. In every other case it is accepted:
    ///
    /// * first reading: becomes the baseline only, the total stays `0.0`;
    /// * reading at or above the baseline: its non-negative delta is added;
    /// * reading below the baseline that drops to **at most** [`METER_RESET_FRACTION`] of it
    ///   (with the default fraction: at most half of the baseline): the source counter was
    ///   genuinely reset, so `resets` grows and the reading's absolute value is added;
    /// * any smaller backwards step (still above that fraction of the baseline): a
    ///   **re-baseline only**. `last_source` moves to the new value, nothing is added to the
    ///   total and neither `resets` nor `samples` moves, so a rounding wobble or a corrected
    ///   reading (1500.00 then 1499.99) can never inject a whole meter reading into the cycle
    ///   total. Returns `false`, so no state Fact is emitted.
    pub fn observe(&mut self, value: f64, now: DateTime<Utc>) -> bool {
        let changed = self.apply_reading(value, now);
        if changed {
            self.needs_publish = true;
        }
        changed
    }

    /// Body of [`MeterAccumulator::observe`], without the publish bookkeeping.
    fn apply_reading(&mut self, value: f64, now: DateTime<Utc>) -> bool {
        // A rollover may happen before this reading is applied.
        self.advance(now);

        if !value.is_finite() || value < 0.0 {
            return false;
        }

        if let Reading::Power { since } = self.reading {
            return self.apply_power(value, since, now);
        }

        let Some(last) = self.last_source else {
            // Baseline only: without a previous reading there is no delta to add.
            self.last_source = Some(value);
            self.samples = self.samples.saturating_add(1);
            return true;
        };

        // `last` was itself accepted, so it is finite and `>= 0.0`; the comparison threshold is
        // therefore finite too and no `NaN` can sneak in through the multiplication.
        let is_reset = value < last && value <= last * METER_RESET_FRACTION;
        if value < last && !is_reset {
            // A small regression is not a counter reset: re-baseline and add nothing. Treating
            // it as a reset would add the whole absolute reading, turning a one-cent wobble
            // into a spike worth an entire meter reading.
            self.last_source = Some(value);
            return false;
        }

        // `value >= last` makes `delta` non-negative; a genuine source reset contributes its
        // new absolute value instead, so the total can never shrink.
        let delta = if value < last { value } else { value - last };

        let candidate = self.total + delta;
        if !candidate.is_finite() {
            // Keep the previous total rather than publishing an infinite one.
            return false;
        }

        self.total = if candidate < 0.0 { 0.0 } else { candidate };
        self.last_source = Some(value);
        self.samples = self.samples.saturating_add(1);
        if is_reset {
            self.resets = self.resets.saturating_add(1);
        }
        true
    }

    /// Counts the power held since the last reading (`since`) up to `now`, then holds `watts`.
    ///
    /// Only the time inside the current cycle counts: power drawn before a rollover belonged
    /// to the cycle that ended. A reading never subtracts, so a drop in power is never a
    /// reset.
    fn apply_power(&mut self, watts: f64, since: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
        if let (Some(since), Some(held)) = (since, self.last_source) {
            let from = since.max(self.cycle_start);
            if now > from {
                let hours = now.signed_duration_since(from).num_milliseconds() as f64 / 3_600_000.0;
                let candidate = self.total + held * hours / 1000.0;
                if !candidate.is_finite() {
                    return false;
                }
                self.total = candidate.max(0.0);
            }
        }
        // A reading stamped before the last one (a clock that moved back) restarts the hold
        // from the later time, so no stretch is counted twice.
        let start = since.map_or(now, |since| since.max(now));
        self.reading = Reading::Power { since: Some(start) };
        self.last_source = Some(watts);
        self.samples = self.samples.saturating_add(1);
        true
    }

    /// Moves to the cycle containing `now` when the current one has ended, and recovers from a
    /// cycle that lies entirely in the future.
    ///
    /// Returns `true` whenever the cycle bounds or the accumulated state changed.
    ///
    /// * **`now` inside the current cycle** — a no-op, returns `false`.
    /// * **`now` at or after `cycle_end`** — the cycle rolls forward: `total`, `samples` and
    ///   `resets` are zeroed, but `last_source` is deliberately **kept**, because dropping the
    ///   baseline would make the first reading of the new cycle contribute its whole absolute
    ///   value as a delta.
    /// * **`now` before `cycle_start`** — *recovery*. The cycle was pinned in the future (by an
    ///   implausible tick accepted under an older, wider skew window, by a source that once
    ///   moved the meter forward, or by a clock that has since moved back). Leaving it pinned
    ///   would make the meter skip every future rollover forever and keep reporting a cycle
    ///   that has already ended, so the bounds are recomputed from `now` and the cycle is
    ///   zeroed exactly like a rollover, again keeping `last_source`. This makes a pinned meter
    ///   self-heal on the next plausible tick or source reading.
    ///
    /// ```
    /// use chrono::{TimeZone, Utc};
    /// use totem_adapter_helpers::schemas::MeterCycle;
    /// use totem_adapter_helpers::utility_meter::MeterAccumulator;
    ///
    /// let at = |day, hour| Utc.with_ymd_and_hms(2026, 3, day, hour, 0, 0).unwrap();
    /// let mut meter = MeterAccumulator::new(MeterCycle::Daily, at(18, 9));
    /// assert!(!meter.advance(at(18, 23)), "inside the cycle nothing changes");
    /// assert!(meter.advance(at(19, 0)), "at the cycle end it rolls forward");
    ///
    /// // A cycle pinned in the future is re-anchored once `now` is a whole cycle behind it.
    /// let mut pinned = MeterAccumulator::new(MeterCycle::Daily, at(25, 12));
    /// assert!(pinned.advance(at(19, 12)));
    /// assert_eq!(pinned.state("kWh").cycle_start, at(19, 0));
    /// ```
    pub fn advance(&mut self, now: DateTime<Utc>) -> bool {
        if now < self.cycle_start {
            // Only re-anchor when `now` is at least a whole cycle behind the current cycle. A
            // smaller step backwards is clock skew (a tick and a source reading use different
            // clocks), and re-anchoring on it would rewind the cycle and wipe a total that was
            // already accumulated. A cycle pinned far in the future still recovers.
            let span = self.cycle_end.signed_duration_since(self.cycle_start);
            let behind = self.cycle_start.signed_duration_since(now);
            if behind < span {
                return false;
            }
            self.restart_cycle(now);
            return true;
        }
        if now < self.cycle_end {
            return false;
        }
        self.restart_cycle(now);
        true
    }

    /// Re-anchors the cycle on `now`, zeroing the accumulated state but keeping the baseline.
    fn restart_cycle(&mut self, now: DateTime<Utc>) {
        let (start, end) = cycle_bounds(self.cycle, now);
        self.cycle_start = start;
        self.cycle_end = end;
        self.total = 0.0;
        self.samples = 0;
        self.resets = 0;
        self.needs_publish = true;
    }

    /// Zeroes the current cycle total but keeps the source baseline and the cycle bounds.
    ///
    /// Always returns `true`: the emitted state always changes.
    pub fn reset(&mut self) -> bool {
        self.total = 0.0;
        self.samples = 0;
        self.resets = 0;
        self.needs_publish = true;
        true
    }

    /// Snapshots the current state as the `utility.meter@1` payload.
    pub fn state(&self, unit: &str) -> schemas::UtilityMeterState {
        schemas::UtilityMeterState {
            total: self.total,
            unit: unit.to_owned(),
            cycle: self.cycle,
            cycle_start: self.cycle_start,
            cycle_end: self.cycle_end,
            last_source_value: self.last_source,
            resets: self.resets,
            samples: self.samples,
        }
    }
}

/// What one locked update-and-publish attempt did.
#[derive(Debug)]
enum PublishOutcome {
    /// The state changed and the bus accepted the Fact; the snapshot is now published.
    Published,
    /// Nothing changed and the previous snapshot is already published, so nothing was emitted.
    Unchanged,
    /// The bus refused the Fact. Nothing is recorded as published, so the next source reading
    /// or tick retries this snapshot.
    Rejected(SdkError),
}

/// Applies `change` to the accumulator and publishes the resulting state, all inside ONE
/// `parking_lot` guard.
///
/// The guard spans read → apply → build the state → emit → release. That is deliberate:
/// `ThingHandle::emit_*` is synchronous and non-blocking (the bus only validates the event and
/// enqueues it into route queues) and the bus never calls back into adapter code, so emitting
/// under the guard cannot deadlock and no `.await` ever happens under it. What it buys is that
/// the source observer, the tick observer and the reset handler can no longer publish snapshots
/// out of order, so the retained Fact can never be left stale by a reordered emit.
///
/// `needs_publish` is cleared only when `emit` returned `Ok`. A Fact the bus refuses (exhausted
/// hop budget on a derived emit, rate limit, revoked grant) therefore leaves the snapshot
/// pending, and the next trigger publishes it instead of treating the refused emit as
/// published.
fn apply_and_publish<F>(
    accumulator: &Mutex<MeterAccumulator>,
    unit: &str,
    change: impl FnOnce(&mut MeterAccumulator) -> bool,
    emit: F,
) -> PublishOutcome
where
    F: FnOnce(&schemas::UtilityMeterState) -> SdkResult<EventId>,
{
    let mut guard = accumulator.lock();
    let changed = change(&mut guard);
    if !changed && !guard.needs_publish {
        return PublishOutcome::Unchanged;
    }
    let state = guard.state(unit);
    match emit(&state) {
        Ok(_) => {
            guard.needs_publish = false;
            PublishOutcome::Published
        }
        Err(err) => {
            guard.needs_publish = true;
            PublishOutcome::Rejected(err)
        }
    }
}

/// Wall-clock time the source observer advances the accumulator with.
///
/// A metered source must never be able to move the meter into another cycle by stamping its
/// own Fact, so the delivery's emitter-supplied `event.timestamp` is deliberately *not* used
/// here: only this adapter's own trusted clock decides which cycle a reading belongs to.
fn source_observed_at() -> DateTime<Utc> {
    totem_adapter_sdk::totem_core::monotonic_utc_now()
}

/// Derives the tick's wall-clock time from its payload, falling back to the event timestamp.
///
/// The `emitted_at` field of `clock.tick@1` is RFC3339; an absent or unparsable value falls
/// back to the delivery's own monotonic timestamp so a malformed tick can never stall the
/// rollover check.
///
/// The result is still **untrusted** — it comes from whichever adapter published the tick —
/// and must be passed through [`trusted_tick_now`] before it may advance a cycle.
fn tick_time(payload: &Value, fallback: DateTime<Utc>) -> DateTime<Utc> {
    match payload.get("emitted_at") {
        Some(Value::String(raw)) => match DateTime::parse_from_rfc3339(raw) {
            Ok(parsed) => parsed.with_timezone(&Utc),
            Err(err) => {
                tracing::debug!(emitted_at = %raw, error = %err, "unparsable clock tick time");
                fallback
            }
        },
        _ => fallback,
    }
}

/// Registers one utility meter on `builder`.
///
/// Mounts the meter Thing, grants `Receive` on the source path for exactly the source schema,
/// publishes the initial retained `utility.meter@1` Fact, answers `utility.meter.request@1`
/// and runs two background observers: one on the source counter and one on `clock.tick@1`
/// for cycle rollover.
///
/// Schemas are registered centrally by [`crate::adapter::build_adapter`], so this function
/// registers none.
///
/// # Time trust
///
/// Neither observer lets a peer choose the cycle: the tick observer refuses a `clock.tick@1`
/// whose time [`trusted_tick_now`] judges implausible against wall-clock time within
/// `max_clock_skew_secs` (it is logged and ignored, never clamped), and the source observer
/// advances the accumulator with this adapter's own wall clock rather than the source Fact's
/// timestamp. A cycle that was nevertheless pinned in the future recovers on the next
/// plausible tick or source reading (see [`MeterAccumulator::advance`]).
///
/// # Causality
///
/// Both observers emit with [`ThingHandle::emit_typed_caused_by`], so a derived meter Fact
/// inherits the triggering Fact's trace, hop budget, visited buses and provenance instead of
/// becoming a fresh root. A derived emit made from an exhausted hop budget is refused by the
/// bus; the snapshot is then left unpublished and retried on the next reading rather than
/// being treated as published.
///
/// # Errors
///
/// Returns [`SdkError`](totem_adapter_sdk::SdkError) when the configuration is invalid, the
/// Thing cannot be mounted or the source grant cannot be declared.
pub fn install(
    builder: AdapterAppBuilder,
    cfg: &UtilityMeterConfig,
    max_clock_skew_secs: i64,
) -> SdkResult<AdapterAppBuilder> {
    // Mirror `timer::install`: a direct caller must not be able to re-open the window (i64::MAX
    // trusts every tick) or close it entirely (0 or negative refuses every tick).
    if !(1..=crate::config::MAX_CLOCK_SKEW_SECS_CEILING).contains(&max_clock_skew_secs) {
        return Err(HelpersError::Config(format!(
            "max_clock_skew_secs {max_clock_skew_secs} must be between 1 and {}",
            crate::config::MAX_CLOCK_SKEW_SECS_CEILING
        ))
        .into());
    }
    // Defensive: `build_adapter` validates the whole configuration first, but installing a
    // self-reading meter directly would make the observer feed the meter its own state.
    cfg.validate()?;

    let unit = cfg.source.unit();
    let source_schema = cfg.source.schema();
    let source_field = cfg.source.field();
    let meter_path = cfg.path.clone();
    let source_path = cfg.source_path.clone();

    let accumulator = Arc::new(Mutex::new(MeterAccumulator::for_source(
        cfg.cycle,
        cfg.source,
        totem_adapter_sdk::totem_core::monotonic_utc_now(),
    )));

    let builder = builder
        .mount_thing(
            &cfg.path,
            vec![schemas::utility_meter()],
            vec![schemas::utility_meter_request()],
        )?
        .allow_receive(
            &cfg.source_path,
            SchemaPattern::Exact(source_schema.clone()),
        )?;

    // Publish the initial retained state before readiness so a late subscriber sees it. This
    // Fact has no triggering event, so it stays a root Fact via `emit_typed`.
    let init_accumulator = Arc::clone(&accumulator);
    let init_path = meter_path.clone();
    let builder = builder.on_init(move |rt: AdapterRuntime<()>| {
        let accumulator = Arc::clone(&init_accumulator);
        let meter_path = init_path.clone();
        async move {
            let Some(thing) = rt.thing(&meter_path) else {
                tracing::error!(
                    path = %meter_path,
                    "A utility meter is not set up in the hub; skipping its first reading"
                );
                return Ok(());
            };
            // Emitted while the guard is held, and recorded as published only when the bus
            // accepted it: a refused initial Fact must be retried by the first reading rather
            // than mistaken for published state. `emit_typed` is synchronous and the bus never
            // re-enters adapter code, so holding the guard is safe.
            let mut guard = accumulator.lock();
            let state = guard.state(unit);
            match thing.emit_typed(&state) {
                Ok(_) => guard.needs_publish = false,
                Err(err) => {
                    guard.needs_publish = true;
                    tracing::warn!(path = %meter_path, error = %err, "Could not publish a utility meter's first reading");
                }
            }
            drop(guard);
            Ok(())
        }
    });

    // `utility.meter.request@1` carries a single action, so the payload is already fully
    // validated by the time this handler runs: `deny_unknown_fields` plus the `MeterAction`
    // enum mean an unknown field or action never reaches us (the SDK answers those with a
    // correlated `adapter.error@1` before the handler is called).
    let request_accumulator = Arc::clone(&accumulator);
    let builder = builder.on_request::<schemas::UtilityMeterRequest, _, _>(
        &cfg.path,
        schemas::utility_meter_request(),
        move |req: RequestContext<()>, payload: schemas::UtilityMeterRequest| {
            let accumulator = Arc::clone(&request_accumulator);
            async move {
                match payload.action {
                    schemas::MeterAction::Reset => {
                        // Reset and its emit share one guard, so the reset state cannot be
                        // overtaken by a concurrent source or tick update. The emit is
                        // synchronous and never re-enters adapter code.
                        let mut guard = accumulator.lock();
                        guard.reset();
                        let state = guard.state(unit);
                        match req.emit_typed_fact_caused_by(&state) {
                            Ok(_) => {
                                guard.needs_publish = false;
                                drop(guard);
                                HandlerResponse::typed(&state)
                            }
                            Err(err) => {
                                // The bus refused the Fact, so the reset is not published; the
                                // snapshot stays pending and the next reading retries it.
                                drop(guard);
                                Err(err)
                            }
                        }
                    }
                }
            }
        },
    )?;

    // Background task (a): observe the source counter.
    let observe_accumulator = Arc::clone(&accumulator);
    let observe_meter_path = meter_path.clone();
    let observe_source_path = source_path.clone();
    let observe_source_schema = source_schema.clone();
    let builder = builder.on_run(move |rt: AdapterRuntime<()>| {
        let accumulator = Arc::clone(&observe_accumulator);
        let meter_path = observe_meter_path.clone();
        let source_path = observe_source_path.clone();
        let source_schema = observe_source_schema.clone();
        async move {
            let Some(thing) = rt.thing(&meter_path) else {
                tracing::error!(
                    path = %meter_path,
                    "A utility meter is not set up in the hub, so it does not follow its source"
                );
                return Ok(());
            };
            let sub = rt.subscribe_observer(
                &source_path,
                SchemaPattern::Exact(source_schema),
                DeliveryClass::Latest { capacity: 256 },
            )?;
            let mut shutdown = rt.shutdown();
            loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    delivery = sub.recv() => {
                        let Some(delivery) = delivery else {
                            // The route was closed: nothing more will arrive.
                            break;
                        };
                        if let Some(ack) = delivery.ack {
                            ack.ack();
                        }
                        // Only Facts carry observations; Requests, Responses and Rejections
                        // (including anything this adapter itself emitted) are not readings.
                        if !matches!(delivery.event.kind, EventKind::Fact) {
                            continue;
                        }
                        let reading = delivery
                            .event
                            .payload
                            .get(source_field)
                            .and_then(Value::as_f64);
                        let Some(value) = reading else {
                            tracing::debug!(
                                path = %delivery.event.path,
                                field = source_field,
                                "source fact carries no numeric counter field"
                            );
                            continue;
                        };
                        if !value.is_finite() || value < 0.0 {
                            tracing::debug!(
                                path = %delivery.event.path,
                                field = source_field,
                                "ignoring non-finite or negative source reading"
                            );
                            continue;
                        }
                        // Advance with this adapter's own wall clock, never with the delivery's
                        // timestamp: a source must not be able to roll the meter into another
                        // cycle by stamping its own Fact.
                        let at = source_observed_at();
                        // Update and emit inside ONE guard, and emit as a child of the source
                        // Fact so trace, hop budget and provenance survive instead of the meter
                        // Fact becoming a fresh root. A refused emit leaves the snapshot
                        // unpublished, so the next reading retries it.
                        let outcome = apply_and_publish(
                            &accumulator,
                            unit,
                            |acc| acc.observe(value, at),
                            |state| thing.emit_typed_caused_by(&delivery.event, state),
                        );
                        if let PublishOutcome::Rejected(err) = outcome {
                            tracing::warn!(
                                path = %meter_path,
                                error = %err,
                                "Could not publish a utility meter's reading"
                            );
                        }
                    }
                }
            }
            Ok(())
        }
    });

    // Background task (b): advance the cycle on `clock.tick@1`, so push and pull behave
    // identically.
    let tick_accumulator = Arc::clone(&accumulator);
    let tick_meter_path = meter_path;
    // One flag per meter instance: the first implausible tick is worth a warning, the rest are
    // noise and go to `debug` (every one is still refused either way).
    let implausible_warned = Arc::new(AtomicBool::new(false));
    let tick_implausible_warned = Arc::clone(&implausible_warned);
    let builder = builder.on_run(move |rt: AdapterRuntime<()>| {
        let accumulator = Arc::clone(&tick_accumulator);
        let meter_path = tick_meter_path.clone();
        let implausible_warned = Arc::clone(&tick_implausible_warned);
        async move {
            let Some(thing) = rt.thing(&meter_path) else {
                tracing::error!(
                    path = %meter_path,
                    "A utility meter is not set up in the hub, so it does not start new periods"
                );
                return Ok(());
            };
            let sub = rt.subscribe_observer(
                "/**",
                SchemaPattern::Exact(sdk_schemas::clock_tick()),
                DeliveryClass::Latest { capacity: 256 },
            )?;
            let mut shutdown = rt.shutdown();
            loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    delivery = sub.recv() => {
                        let Some(delivery) = delivery else {
                            break;
                        };
                        if let Some(ack) = delivery.ack {
                            ack.ack();
                        }
                        if !matches!(delivery.event.kind, EventKind::Fact) {
                            continue;
                        }
                        // `clock.tick@1` is published by another adapter, so its `emitted_at` is
                        // untrusted input. An implausible tick is logged and ignored outright —
                        // never clamped — because clamping would still let one bad tick move the
                        // meter into a far-future cycle that never rolls over again.
                        let candidate = tick_time(&delivery.event.payload, delivery.event.timestamp);
                        let wall = totem_adapter_sdk::totem_core::monotonic_utc_now();
                        let Some(now) =
                            trusted_tick_now(candidate, wall, max_clock_skew_secs)
                        else {
                            if !implausible_warned.swap(true, Ordering::Relaxed) {
                                tracing::warn!(
                                    path = %delivery.event.path,
                                    tick = %candidate,
                                    wall = %wall,
                                    max_skew_secs = max_clock_skew_secs,
                                    "ignoring clock tick whose time is implausible against wall-clock time (further ones for this meter are logged at debug)"
                                );
                            } else {
                                tracing::debug!(
                                    path = %delivery.event.path,
                                    tick = %candidate,
                                    wall = %wall,
                                    max_skew_secs = max_clock_skew_secs,
                                    "ignoring clock tick whose time is implausible against wall-clock time"
                                );
                            }
                            continue;
                        };
                        // Update and emit inside ONE guard, and emit as a child of the tick Fact
                        // so trace, hop budget and provenance survive. A refused emit leaves the
                        // snapshot unpublished, so the next tick or reading retries it.
                        let outcome = apply_and_publish(
                            &accumulator,
                            unit,
                            |acc| acc.advance(now),
                            |state| thing.emit_typed_caused_by(&delivery.event, state),
                        );
                        if let PublishOutcome::Rejected(err) = outcome {
                            tracing::warn!(
                                path = %meter_path,
                                error = %err,
                                "Could not publish a utility meter's new period"
                            );
                        }
                    }
                }
            }
            Ok(())
        }
    });

    Ok(builder)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Weekday;

    fn at(year: i32, month: u32, day: u32, hour: u32) -> DateTime<Utc> {
        NaiveDate::from_ymd_opt(year, month, day)
            .and_then(|date| date.and_hms_opt(hour, 0, 0))
            .map(|dt| dt.and_utc())
            .expect("valid test timestamp")
    }

    #[test]
    fn a_power_source_counts_energy_over_time_not_watts() {
        // A 1 kW heater from 09:00, 500 W from 10:00, off from 12:00.
        let mut acc = MeterAccumulator::for_source(
            MeterCycle::Daily,
            MeterSource::PowerWatts,
            at(2026, 3, 15, 9),
        );
        assert!(acc.observe(1000.0, at(2026, 3, 15, 9)));
        assert_eq!(acc.state("kWh").total, 0.0, "no time has passed yet");
        assert!(acc.observe(500.0, at(2026, 3, 15, 10)));
        // One hour at 1000 W is 1 kWh, and dropping to 500 W is not a counter reset.
        let state = acc.state("kWh");
        assert!((state.total - 1.0).abs() < 1e-9, "{}", state.total);
        assert_eq!(state.resets, 0);
        assert!(acc.observe(0.0, at(2026, 3, 15, 12)));
        // Two more hours at 500 W.
        let state = acc.state("kWh");
        assert!((state.total - 2.0).abs() < 1e-9, "{}", state.total);
        assert_eq!(state.resets, 0);
        assert_eq!(state.last_source_value, Some(0.0));

        // Power counts toward the cycle it was drawn in: 23:00 to 01:00 at 1 kW leaves one
        // hour in the new day.
        let mut acc = MeterAccumulator::for_source(
            MeterCycle::Daily,
            MeterSource::Power,
            at(2026, 3, 15, 23),
        );
        acc.observe(1000.0, at(2026, 3, 15, 23));
        acc.observe(1000.0, at(2026, 3, 16, 1));
        let state = acc.state("kWh");
        assert_eq!(state.cycle_start, at(2026, 3, 16, 0));
        assert!((state.total - 1.0).abs() < 1e-9, "{}", state.total);

        // What the meter reports for a power source is energy.
        assert_eq!(MeterSource::PowerWatts.unit(), "kWh");
        assert_eq!(MeterSource::Power.unit(), "kWh");
    }

    #[test]
    fn source_mappings_are_stable() {
        assert_eq!(MeterSource::EnergyKwh.schema().as_str(), "energy.kwh@1");
        assert_eq!(MeterSource::PowerWatts.schema().as_str(), "power.watts@1");
        assert_eq!(MeterSource::Energy.schema().as_str(), "energy@1");
        assert_eq!(MeterSource::Power.schema().as_str(), "power@1");

        assert_eq!(MeterSource::EnergyKwh.field(), "kwh");
        assert_eq!(MeterSource::Energy.field(), "kwh");
        assert_eq!(MeterSource::PowerWatts.field(), "watts");
        assert_eq!(MeterSource::Power.field(), "watts");

        assert_eq!(MeterSource::EnergyKwh.unit(), "kWh");
        assert_eq!(MeterSource::Energy.unit(), "kWh");
        assert_eq!(MeterSource::PowerWatts.unit(), "kWh");
        assert_eq!(MeterSource::Power.unit(), "kWh");
    }

    #[test]
    fn daily_bounds_cover_the_utc_day() {
        let (start, end) = cycle_bounds(MeterCycle::Daily, at(2026, 3, 15, 13));
        assert_eq!(start, at(2026, 3, 15, 0));
        assert_eq!(end, at(2026, 3, 16, 0));

        // Exactly midnight belongs to the day that starts there.
        let (start, end) = cycle_bounds(MeterCycle::Daily, at(2026, 3, 15, 0));
        assert_eq!(start, at(2026, 3, 15, 0));
        assert_eq!(end, at(2026, 3, 16, 0));
    }

    #[test]
    fn weekly_bounds_start_on_monday() {
        let sunday = at(2026, 3, 15, 12);
        assert_eq!(sunday.weekday(), Weekday::Sun, "fixture must be a Sunday");
        let (start, end) = cycle_bounds(MeterCycle::Weekly, sunday);
        assert_eq!(start, at(2026, 3, 9, 0));
        assert_eq!(end, at(2026, 3, 16, 0));

        let monday = at(2026, 3, 16, 0);
        assert_eq!(monday.weekday(), Weekday::Mon, "fixture must be a Monday");
        let (start, end) = cycle_bounds(MeterCycle::Weekly, monday);
        assert_eq!(start, at(2026, 3, 16, 0));
        assert_eq!(end, at(2026, 3, 23, 0));
    }

    #[test]
    fn monthly_bounds_roll_over_the_year_and_handle_leap_years() {
        let (start, end) = cycle_bounds(MeterCycle::Monthly, at(2026, 3, 15, 12));
        assert_eq!(start, at(2026, 3, 1, 0));
        assert_eq!(end, at(2026, 4, 1, 0));

        let (start, end) = cycle_bounds(MeterCycle::Monthly, at(2026, 12, 31, 23));
        assert_eq!(start, at(2026, 12, 1, 0));
        assert_eq!(end, at(2027, 1, 1, 0));

        let (start, end) = cycle_bounds(MeterCycle::Monthly, at(2024, 2, 29, 6));
        assert_eq!(start, at(2024, 2, 1, 0));
        assert_eq!(end, at(2024, 3, 1, 0));
    }

    #[test]
    fn first_reading_is_a_baseline_only() {
        let now = at(2026, 3, 15, 12);
        let mut acc = MeterAccumulator::new(MeterCycle::Daily, now);
        assert!(acc.observe(42.0, now));
        let state = acc.state("kWh");
        assert_eq!(state.total, 0.0);
        assert_eq!(state.last_source_value, Some(42.0));
        assert_eq!(state.samples, 1);
        assert_eq!(state.resets, 0);
    }

    #[test]
    fn monotonic_increases_accumulate_and_equal_readings_add_nothing() {
        let now = at(2026, 3, 15, 12);
        let mut acc = MeterAccumulator::new(MeterCycle::Daily, now);
        assert!(acc.observe(10.0, now));
        assert!(acc.observe(12.5, now));
        assert_eq!(acc.state("kWh").total, 2.5);

        // An unchanged counter still counts as a sample but adds no energy.
        assert!(acc.observe(12.5, now));
        let state = acc.state("kWh");
        assert_eq!(state.total, 2.5);
        assert_eq!(state.samples, 3);
        assert_eq!(state.resets, 0);
    }

    #[test]
    fn a_large_backwards_reading_is_a_reset_and_never_negative() {
        let now = at(2026, 3, 15, 12);
        let mut acc = MeterAccumulator::new(MeterCycle::Daily, now);
        assert!(acc.observe(100.0, now));
        assert!(acc.observe(110.0, now));
        assert_eq!(acc.state("kWh").total, 10.0);

        // 3.0 is at most half of 110.0, so the source counter was genuinely replaced.
        assert!(acc.observe(3.0, now));

        let state = acc.state("kWh");
        // The new absolute reading is added, never subtracted.
        assert_eq!(state.total, 13.0);
        assert!(state.total >= 0.0);
        assert_eq!(state.last_source_value, Some(3.0));
        assert_eq!(state.resets, 1);
        assert_eq!(state.samples, 3);

        // Accumulation continues from the new baseline.
        assert!(acc.observe(8.0, now));
        assert_eq!(acc.state("kWh").total, 18.0);
        assert_eq!(acc.state("kWh").resets, 1);
    }

    #[test]
    fn a_backwards_reading_to_half_the_baseline_is_still_a_reset() {
        let now = at(2026, 3, 15, 12);
        let mut acc = MeterAccumulator::new(MeterCycle::Daily, now);
        assert!(acc.observe(10.0, now));
        // 4.0 <= 10.0 * METER_RESET_FRACTION, so this is a genuine reset.
        assert!(acc.observe(4.0, now));

        let state = acc.state("kWh");
        assert_eq!(state.total, 4.0);
        assert!(state.total >= 0.0);
        assert_eq!(state.last_source_value, Some(4.0));
        assert_eq!(state.resets, 1);
        assert_eq!(state.samples, 2);

        // Accumulation continues from the new baseline.
        assert!(acc.observe(6.0, now));
        assert_eq!(acc.state("kWh").total, 6.0);
    }

    #[test]
    fn a_small_regression_only_rebaselines() {
        let now = at(2026, 3, 15, 12);
        let mut acc = MeterAccumulator::new(MeterCycle::Daily, now);
        assert!(acc.observe(1500.0, now));
        assert!(acc.observe(1500.0, now));
        let before = acc.state("kWh");

        // 1499.99 is far above half of 1500.00: a rounding wobble, not a counter reset.
        assert!(
            !acc.observe(1499.99, now),
            "a small regression emits no Fact"
        );
        let after = acc.state("kWh");
        assert_eq!(after.total, before.total, "a wobble must add nothing");
        assert_eq!(after.resets, before.resets, "a wobble is not a reset");
        assert_eq!(after.samples, before.samples, "a wobble is not a sample");
        assert_eq!(
            after.last_source_value,
            Some(1499.99),
            "the baseline still moves to the newest reading"
        );

        // The re-baseline means only the true delta from 1499.99 lands, not the whole reading.
        assert!(acc.observe(1500.0, now));
        let next = acc.state("kWh");
        assert!((next.total - (before.total + 0.01)).abs() < 1e-9);
        assert_eq!(next.resets, 0);
    }

    #[test]
    fn a_regression_just_above_the_fraction_does_not_count_as_a_reset() {
        let now = at(2026, 3, 15, 12);
        let mut acc = MeterAccumulator::new(MeterCycle::Daily, now);
        assert!(acc.observe(100.0, now));
        assert!(
            !acc.observe(50.001, now),
            "a small regression emits no Fact"
        );

        let state = acc.state("kWh");
        assert_eq!(state.total, 0.0);
        assert_eq!(state.resets, 0);
        assert_eq!(state.samples, 1);
        assert_eq!(state.last_source_value, Some(50.001));

        // Exactly half of the baseline is the boundary: it *is* a reset.
        assert!(acc.observe(25.0, now));
        let boundary = acc.state("kWh");
        assert_eq!(boundary.resets, 1);
        assert_eq!(boundary.total, 25.0);
    }

    #[test]
    fn non_finite_and_negative_readings_are_ignored() {
        let now = at(2026, 3, 15, 12);
        let mut acc = MeterAccumulator::new(MeterCycle::Daily, now);
        assert!(acc.observe(10.0, now));
        let before = acc.state("kWh");

        assert!(!acc.observe(f64::NAN, now));
        assert!(!acc.observe(f64::INFINITY, now));
        assert!(!acc.observe(f64::NEG_INFINITY, now));
        assert!(!acc.observe(-0.5, now));

        assert_eq!(acc.state("kWh"), before);
    }

    #[test]
    fn an_overflowing_total_is_rejected_and_the_previous_total_kept() {
        let now = at(2026, 3, 15, 12);
        let mut acc = MeterAccumulator::new(MeterCycle::Daily, now);
        assert!(acc.observe(0.0, now));
        assert!(acc.observe(1.5e308, now));
        let before = acc.state("kWh");
        assert_eq!(before.total, 1.5e308);

        // A genuine reset (0.7e308 is at most half of 1.5e308) contributes its absolute value:
        // 1.5e308 + 0.7e308 overflows to infinity, so the reading is dropped entirely and no
        // state at all changes.
        assert!(!acc.observe(0.7e308, now));
        let after = acc.state("kWh");
        assert_eq!(after, before);
        assert!(after.total.is_finite());
        assert_eq!(after.resets, 0);

        // A smaller backwards step is a re-baseline, which adds nothing and so cannot overflow
        // the total either; only the baseline moves.
        assert!(!acc.observe(1.0e308, now));
        let rebaselined = acc.state("kWh");
        assert_eq!(rebaselined.total, before.total);
        assert!(rebaselined.total.is_finite());
        assert_eq!(rebaselined.resets, 0);
        assert_eq!(rebaselined.samples, before.samples);
        assert_eq!(rebaselined.last_source_value, Some(1.0e308));
    }

    #[test]
    fn rollover_zeroes_the_cycle_but_keeps_the_baseline() {
        let start = at(2026, 3, 15, 12);
        let mut acc = MeterAccumulator::new(MeterCycle::Daily, start);
        assert!(acc.observe(100.0, start));
        assert!(acc.observe(110.0, start));
        assert_eq!(acc.state("kWh").total, 10.0);

        let next_day = at(2026, 3, 16, 0);
        assert!(acc.advance(next_day));
        let state = acc.state("kWh");
        assert_eq!(state.total, 0.0);
        assert_eq!(state.samples, 0);
        assert_eq!(state.resets, 0);
        assert_eq!(state.last_source_value, Some(110.0));
        assert_eq!(state.cycle_start, at(2026, 3, 16, 0));
        assert_eq!(state.cycle_end, at(2026, 3, 17, 0));

        // The kept baseline means only the delta lands in the new cycle.
        assert!(acc.observe(112.0, next_day));
        assert_eq!(acc.state("kWh").total, 2.0);
    }

    #[test]
    fn advance_is_a_no_op_inside_the_cycle_and_for_a_backwards_clock() {
        let start = at(2026, 3, 15, 12);
        let mut acc = MeterAccumulator::new(MeterCycle::Daily, start);
        assert!(acc.observe(10.0, start));
        assert!(acc.observe(11.0, start));
        let before = acc.state("kWh");

        assert!(!acc.advance(at(2026, 3, 15, 23)));
        assert!(!acc.advance(at(2026, 3, 15, 0)));
        assert_eq!(acc.state("kWh"), before);
    }

    #[test]
    fn reset_zeroes_the_total_but_keeps_baseline_and_bounds() {
        let now = at(2026, 3, 15, 12);
        let mut acc = MeterAccumulator::new(MeterCycle::Daily, now);
        assert!(acc.observe(10.0, now));
        assert!(acc.observe(4.0, now));
        let before = acc.state("kWh");
        assert_eq!(before.total, 4.0);
        assert_eq!(before.resets, 1);

        assert!(acc.reset());
        let state = acc.state("kWh");
        assert_eq!(state.total, 0.0);
        assert_eq!(state.samples, 0);
        assert_eq!(state.resets, 0);
        assert_eq!(state.last_source_value, Some(4.0));
        assert_eq!(state.cycle_start, before.cycle_start);
        assert_eq!(state.cycle_end, before.cycle_end);
        assert_eq!(state.cycle, MeterCycle::Daily);
    }

    #[test]
    fn state_maps_every_accumulator_field() {
        let now = at(2026, 3, 15, 12);
        let mut acc = MeterAccumulator::new(MeterCycle::Weekly, now);
        assert!(acc.observe(5.0, now));
        assert!(acc.observe(7.5, now));
        let state = acc.state("W");
        assert_eq!(state.total, 2.5);
        assert_eq!(state.unit, "W");
        assert_eq!(state.cycle, MeterCycle::Weekly);
        assert_eq!(state.cycle_start, at(2026, 3, 9, 0));
        assert_eq!(state.cycle_end, at(2026, 3, 16, 0));
        assert_eq!(state.last_source_value, Some(7.5));
        assert_eq!(state.resets, 0);
        assert_eq!(state.samples, 2);
    }

    #[test]
    fn validate_rejects_a_self_reading_meter_and_bad_inputs() {
        let ok = UtilityMeterConfig::new(
            "/helpers/meter",
            "Daily Energy",
            "/home/outside/energy",
            MeterSource::EnergyKwh,
            MeterCycle::Daily,
        );
        assert!(ok.validate().is_ok());

        let itself = UtilityMeterConfig::new(
            "/helpers/meter",
            "Daily Energy",
            "/helpers/meter",
            MeterSource::EnergyKwh,
            MeterCycle::Daily,
        );
        assert!(matches!(
            itself.validate().unwrap_err(),
            HelpersError::Config(_)
        ));

        let bad_name = UtilityMeterConfig::new(
            "/helpers/meter",
            "  ",
            "/home/outside/energy",
            MeterSource::EnergyKwh,
            MeterCycle::Daily,
        );
        assert!(matches!(
            bad_name.validate().unwrap_err(),
            HelpersError::InvalidName(_)
        ));

        let bad_path = UtilityMeterConfig::new(
            "helpers/meter",
            "Daily Energy",
            "/home/outside/energy",
            MeterSource::EnergyKwh,
            MeterCycle::Daily,
        );
        assert!(matches!(
            bad_path.validate().unwrap_err(),
            HelpersError::InvalidPath { .. }
        ));
    }

    #[test]
    fn tick_time_falls_back_to_the_event_timestamp() {
        let fallback = at(2026, 3, 15, 12);
        let good = serde_json::json!({ "emitted_at": "2026-03-16T00:00:00Z" });
        assert_eq!(tick_time(&good, fallback), at(2026, 3, 16, 0));

        let bad = serde_json::json!({ "emitted_at": "not-a-time" });
        assert_eq!(tick_time(&bad, fallback), fallback);

        let missing = serde_json::json!({ "sequence": 3 });
        assert_eq!(tick_time(&missing, fallback), fallback);
    }

    #[test]
    fn an_implausible_tick_is_refused_and_never_advances_the_cycle() {
        let wall = at(2026, 3, 15, 12);
        let mut acc = MeterAccumulator::new(MeterCycle::Daily, wall);
        assert!(acc.observe(100.0, wall));
        assert!(acc.observe(110.0, wall));
        let before = acc.state("kWh");

        // The observer refuses the tick before it ever reaches `advance`, so an absurd tick
        // cannot zero the total or pin the meter in a far-future cycle.
        let skew = crate::config::DEFAULT_MAX_CLOCK_SKEW_SECS;
        let bogus = at(2999, 1, 1, 0);
        assert!(
            trusted_tick_now(bogus, wall, skew).is_none(),
            "a tick stamped in the year 2999 must be refused"
        );
        assert!(
            trusted_tick_now(at(1970, 1, 1, 0), wall, skew).is_none(),
            "a tick stamped far in the past must be refused"
        );
        // The default window is tight: even a tick two days ahead — longer than any cycle — is
        // refused, so no single tick can roll every meter into a far-future cycle.
        assert!(
            trusted_tick_now(at(2026, 3, 17, 12), wall, skew).is_none(),
            "the default window must refuse a tick two days ahead"
        );
        assert_eq!(acc.state("kWh"), before, "a refused tick changes nothing");

        // A plausible tick is accepted: either inside the default window, or under an
        // explicitly widened window used to replay recorded time.
        let next_day = at(2026, 3, 16, 0);
        assert!(
            trusted_tick_now(wall, wall, skew).is_some(),
            "a tick at wall-clock time is plausible"
        );
        assert_eq!(
            trusted_tick_now(next_day, wall, crate::config::MAX_CLOCK_SKEW_SECS_CEILING),
            Some(next_day)
        );
        assert!(acc.advance(next_day));
        assert_eq!(acc.state("kWh").total, 0.0);
        assert_eq!(acc.state("kWh").last_source_value, Some(110.0));
    }

    #[test]
    fn a_cycle_pinned_in_the_future_recovers_on_the_next_plausible_tick() {
        let wall = at(2026, 3, 15, 12);
        let mut acc = MeterAccumulator::new(MeterCycle::Daily, wall);
        assert!(acc.observe(100.0, wall));
        assert!(acc.observe(110.0, wall));
        assert_eq!(acc.state("kWh").total, 10.0);

        // Something earlier — a wide skew window, a source clock that once moved the meter —
        // pushed the cycle far into the future.
        let pinned = at(2999, 1, 1, 0);
        assert!(acc.advance(pinned));
        let pinned_state = acc.state("kWh");
        assert_eq!(pinned_state.cycle_start, at(2999, 1, 1, 0));
        assert_eq!(
            pinned_state.last_source_value,
            Some(110.0),
            "pinning keeps the baseline"
        );

        // Without recovery this meter would be wedged: `advance` at a real time would stay a
        // no-op for the next ~970 years and no rollover could ever happen again.
        let real = at(2026, 3, 15, 13);
        assert!(
            acc.advance(real),
            "a cycle pinned in the future must recover"
        );
        let healed = acc.state("kWh");
        assert_eq!(healed.cycle_start, at(2026, 3, 15, 0));
        assert_eq!(healed.cycle_end, at(2026, 3, 16, 0));
        assert_eq!(healed.total, 0.0);
        assert_eq!(healed.samples, 0);
        assert_eq!(healed.resets, 0);
        assert_eq!(
            healed.last_source_value,
            Some(110.0),
            "recovery keeps the baseline, so the next reading is a delta"
        );

        // Recovery is idempotent inside the recovered cycle and rollover works again.
        assert!(!acc.advance(at(2026, 3, 15, 23)));
        assert!(acc.advance(at(2026, 3, 16, 0)));
        assert_eq!(acc.state("kWh").cycle_start, at(2026, 3, 16, 0));
    }

    #[test]
    fn a_pinned_cycle_recovers_on_the_next_source_reading_too() {
        let wall = at(2026, 3, 15, 12);
        let mut acc = MeterAccumulator::new(MeterCycle::Daily, wall);
        assert!(acc.observe(100.0, wall));
        assert!(acc.advance(at(2999, 1, 1, 0)));

        // A source reading arrives with a plausible wall-clock time: `observe` advances first,
        // so it heals the pinned cycle before the reading is applied.
        let real = at(2026, 3, 15, 13);
        assert!(acc.observe(112.0, real));
        let state = acc.state("kWh");
        assert_eq!(state.cycle_start, at(2026, 3, 15, 0));
        assert_eq!(
            state.total, 12.0,
            "only the delta from the kept baseline lands"
        );
        assert_eq!(state.last_source_value, Some(112.0));
    }

    #[test]
    fn a_refused_emit_is_retried_by_the_next_trigger() {
        let now = at(2026, 3, 15, 12);
        let acc = Mutex::new(MeterAccumulator::new(MeterCycle::Daily, now));
        let published = Arc::new(Mutex::new(Vec::new()));

        // The first emit is refused by the bus (exhausted hop budget on a derived emit).
        let refused = apply_and_publish(
            &acc,
            "kWh",
            |a| a.observe(100.0, now),
            |_state| Err(SdkError::handler("emit_refused", "bus refused the Fact")),
        );
        assert!(matches!(refused, PublishOutcome::Rejected(_)));

        // A trigger that changes nothing still republishes, because the snapshot was never
        // recorded as published.
        let retried = {
            let sink = Arc::clone(&published);
            apply_and_publish(
                &acc,
                "kWh",
                |_a| false,
                move |state| {
                    sink.lock().push(state.total);
                    Ok(EventId::mint())
                },
            )
        };
        assert!(matches!(retried, PublishOutcome::Published));
        assert_eq!(*published.lock(), vec![0.0]);

        // Once published, a trigger that changes nothing emits nothing at all.
        let unchanged = apply_and_publish(&acc, "kWh", |_a| false, |_state| Ok(EventId::mint()));
        assert!(matches!(unchanged, PublishOutcome::Unchanged));
        assert_eq!(*published.lock(), vec![0.0]);
    }

    #[test]
    fn a_successful_publish_clears_the_pending_snapshot() {
        let now = at(2026, 3, 15, 12);
        let acc = Mutex::new(MeterAccumulator::new(MeterCycle::Daily, now));
        let published = Arc::new(Mutex::new(Vec::new()));

        let outcome = {
            let sink = Arc::clone(&published);
            apply_and_publish(
                &acc,
                "kWh",
                |a| a.observe(10.0, now),
                move |state| {
                    sink.lock().push(state.last_source_value);
                    Ok(EventId::mint())
                },
            )
        };
        assert!(matches!(outcome, PublishOutcome::Published));
        assert_eq!(*published.lock(), vec![Some(10.0)]);

        // A small regression reports no change, and nothing is pending, so nothing is emitted.
        let outcome = apply_and_publish(
            &acc,
            "kWh",
            |a| a.observe(9.99, now),
            |_state| Ok(EventId::mint()),
        );
        assert!(matches!(outcome, PublishOutcome::Unchanged));
        assert_eq!(*published.lock(), vec![Some(10.0)]);
    }

    #[test]
    fn the_source_observer_advances_on_wall_clock_time() {
        // `source_observed_at` must be this adapter's own clock, never a delivery timestamp:
        // a metered source cannot be allowed to choose which cycle its reading lands in.
        let before = Utc::now();
        let observed = source_observed_at();
        let after = Utc::now();
        // `monotonic_utc_now` may sit a hair ahead of `Utc::now` under concurrency, so allow a
        // second of slack while still proving it is wall-clock time.
        assert!(
            observed >= before - Duration::seconds(1) && observed <= after + Duration::seconds(1),
            "source_observed_at must track wall-clock time, got {observed}"
        );

        // The accumulator only ever sees the instant it is handed, so a source Fact stamped
        // days ahead cannot move the cycle: the observer hands it wall-clock time.
        let now = at(2026, 3, 15, 12);
        let mut acc = MeterAccumulator::new(MeterCycle::Daily, now);
        assert!(acc.observe(100.0, now));
        assert!(acc.observe(110.0, now));
        let state = acc.state("kWh");
        assert_eq!(state.total, 10.0);
        assert_eq!(state.cycle_start, at(2026, 3, 15, 0));
        assert_eq!(state.cycle_end, at(2026, 3, 16, 0));
    }

    #[test]
    fn a_small_backwards_step_does_not_rewind_the_cycle() {
        let now = chrono::Utc::now();
        let mut acc = MeterAccumulator::new(MeterCycle::Daily, now);
        assert!(acc.observe(100.0, now));
        assert!(acc.observe(110.0, now));
        let before = acc.state("kWh");

        // A source reading a few seconds "before" the cycle start (clock skew between the tick
        // clock and the reading clock) must not rewind the cycle or wipe the total.
        let slightly_before = acc.cycle_start - chrono::Duration::seconds(30);
        assert!(
            !acc.advance(slightly_before),
            "in-window skew must be ignored"
        );
        assert_eq!(acc.state("kWh"), before, "state must be unchanged");
    }

    #[test]
    fn a_cycle_pinned_far_in_the_future_still_recovers() {
        let now = chrono::Utc::now();
        let mut acc = MeterAccumulator::new(MeterCycle::Daily, now);
        assert!(acc.observe(100.0, now));
        let pinned = now + chrono::Duration::days(30);
        assert!(acc.advance(pinned), "rolls into the far-future cycle");

        // Now a whole cycle behind the pinned start: recovery must re-anchor.
        let (start, end) = cycle_bounds(MeterCycle::Daily, now);
        assert!(acc.advance(now), "a pinned cycle recovers");
        let state = acc.state("kWh");
        assert_eq!(state.cycle_start, start);
        assert_eq!(state.cycle_end, end);
        assert_eq!(state.total, 0.0);
        assert_eq!(state.last_source_value, Some(100.0), "baseline is kept");
    }
}
