//! Timer helper: a retained `helper.timer@1` state Thing plus a one-shot `timer.finished@1`
//! Fact, driven by validated `helper.timer.request@1` Requests and `clock.tick@1` Facts.
//!
//! The module is split in two halves on purpose:
//!
//! - [`TimerMachine`] is a private, pure, total state machine. It performs no I/O, never
//!   panics, never propagates `NaN` or infinity into a payload, and never lets a clock that
//!   steps backwards rewind a running timer. Every rule about phases, banking and deadlines
//!   lives there and is unit tested without a bus or an async runtime.
//! - [`install`] is a thin bus wrapper: it mounts the Thing, seeds the retained state Fact,
//!   applies one validated transition per Request, and ends a running timer when it is due:
//!   it waits for the deadline the machine holds (waiting again whenever a Request moves it),
//!   so a one second timer ends a second later, not on the next minute's clock tick. Clock
//!   ticks still advance it too.
//!
//! Invariants the wrapper enforces:
//!
//! - A Request is validated completely before any state changes; a rejected Request leaves the
//!   machine exactly as it was and emits nothing.
//! - The `parking_lot` mutex is never held across an `.await`, but it *is* deliberately held
//!   across every emit. Each locked section is a small synchronous helper that covers
//!   read → validate → compute → store → build the payload → emit as one atomic critical
//!   section and returns owned values. Emitting under the guard is safe: `emit` is synchronous
//!   and non-blocking, the bus only validates the event and enqueues it into route queues, and
//!   it never calls back into adapter code, so there is no deadlock and no lock-ordering
//!   hazard. What it buys is ordering: two concurrent handlers — a tick-driven finish and a
//!   `start`, say — can no longer emit their retained `helper.timer@1` Facts in the opposite
//!   order to the state those Facts describe, which would otherwise leave the retained Fact
//!   reporting `idle` for a whole active run.
//! - Only `EventKind::Fact` deliveries advance the machine, so a Request or Response that
//!   happens to match the observer route can never move a timer.
//! - State Facts are emitted only when something changed: always after a Request (a lifecycle
//!   change always changes the state), and on a tick only when the phase changed or the timer
//!   finished, which keeps the bus quiet on every idle tick.
//! - A `clock.tick@1` payload's `emitted_at` is *untrusted input* pushed by another adapter. A
//!   tick further than the adapter's configured skew window
//!   ([`crate::config::DEFAULT_MAX_CLOCK_SKEW_SECS`] unless `max_clock_skew_secs` widens it)
//!   from wall-clock time is refused outright — not clamped — because clamping would still let
//!   one absurd tick finish every active timer at once and pin the machine far in the future.
//!   A refused tick changes nothing and emits nothing, and only the first refusal per timer
//!   instance is logged at `warn` so a source that keeps sending bad ticks cannot drown the log.
//! - Request-driven transitions (`start` / `pause` / `resume` / `finish` / `cancel`) run on
//!   wall-clock time and are never clamped by a tick timestamp; only [`TimerMachine::tick`]
//!   keeps the tick-to-tick monotonic guard.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use totem_adapter_sdk::schemas as sdk_schemas;
use totem_adapter_sdk::{
    AdapterAppBuilder, AdapterRuntime, HandlerResponse, RequestContext, SdkResult,
};
use totem_adapter_sdk::totem_core::{DeliveryClass, Event, EventKind, SchemaPattern};

use crate::config::{
    parse_path, trusted_tick_now, validate_name, MAX_CLOCK_SKEW_SECS_CEILING,
    MAX_TIMER_DURATION_SECS,
};
use crate::error::{HelpersError, HelpersResult};
use crate::schemas::{self, TimerAction, TimerFinished, TimerPhase, TimerRequest, TimerState};
use crate::names;
use crate::store::{HelperStore, KeptHelper};

/// Configuration for one timer helper.
#[derive(Debug, Clone)]
pub struct TimerConfig {
    /// Absolute Thing path of this helper.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Default run duration in seconds.
    pub duration_secs: f64,
}

impl TimerConfig {
    /// Creates a timer config.
    pub fn new(path: impl Into<String>, name: impl Into<String>, duration_secs: f64) -> Self {
        Self {
            path: path.into(),
            name: name.into(),
            duration_secs,
        }
    }

    /// Validates this helper's own configuration.
    ///
    /// # Errors
    ///
    /// Returns [`HelpersError::InvalidName`] or [`HelpersError::TooMany`] for a bad display
    /// name, [`HelpersError::InvalidPath`] for a path that is not a valid absolute Totem path,
    /// [`HelpersError::NotFinite`] for a `NaN` or infinite duration, and
    /// [`HelpersError::OutOfRange`] for a duration that is not in `0.0..=MAX_TIMER_DURATION_SECS`
    /// (strictly greater than zero).
    pub fn validate(&self) -> HelpersResult<()> {
        validate_name(&self.name)?;
        parse_path(&self.path)?;
        validate_duration(self.duration_secs)
    }
}

/// Validates one duration in seconds: finite, strictly positive, and within the hard cap.
///
/// This is the single rule used by both [`TimerConfig::validate`] and
/// [`TimerMachine::start`], so a `duration_secs` override on a Request can never accept a value
/// the configuration itself would have rejected.
fn validate_duration(duration_secs: f64) -> HelpersResult<()> {
    if !duration_secs.is_finite() {
        return Err(HelpersError::NotFinite {
            field: "duration_secs",
        });
    }
    if duration_secs <= 0.0 || duration_secs > MAX_TIMER_DURATION_SECS {
        return Err(HelpersError::OutOfRange {
            field: "duration_secs",
            value: duration_secs,
            min: 0.0,
            max: MAX_TIMER_DURATION_SECS,
        });
    }
    Ok(())
}

/// Coerces a duration into a value that is always safe to emit.
///
/// `TimerMachine::new` cannot fail, so a duration that could never have passed
/// [`validate_duration`] (because it was built directly rather than from validated config)
/// collapses to `0.0`, which makes the timer finish on its first tick instead of producing a
/// payload that JSON cannot represent.
fn sanitize_duration(duration_secs: f64) -> f64 {
    if !duration_secs.is_finite() || duration_secs <= 0.0 {
        0.0
    } else {
        duration_secs.min(MAX_TIMER_DURATION_SECS)
    }
}

/// Pure, total timer lifecycle state machine.
///
/// All time arithmetic goes through [`chrono::DateTime::signed_duration_since`], whose
/// millisecond difference between two `DateTime<Utc>` values always fits in an `i64`, and every
/// result is clamped before it is stored or emitted. No method can panic, and no method can
/// produce a non-finite number: a non-finite intermediate is treated as "the run is over".
#[derive(Clone)]
struct TimerMachine {
    /// Current lifecycle phase.
    phase: TimerPhase,
    /// Duration of the current (or most recent) run, in seconds.
    duration_secs: f64,
    /// Configured default duration a `start` without an override applies.
    configured_secs: f64,
    /// Seconds banked before the current active run.
    elapsed_secs: f64,
    /// Start of the current active run; `Some` only while [`TimerPhase::Active`].
    started_at: Option<DateTime<Utc>>,
    /// Monotonic guard against tick timestamps: the newest "now" a *tick* has been given.
    ///
    /// Only [`TimerMachine::tick`] clamps against it. A Request transition re-pins it to the
    /// wall-clock instant the transition applied at, so a stale tick can never drag a
    /// Request-driven transition backwards or forwards in time.
    last_now: Option<DateTime<Utc>>,
}

impl TimerMachine {
    /// Creates an idle machine whose default duration is `duration_secs`.
    fn new(duration_secs: f64) -> Self {
        let duration_secs = sanitize_duration(duration_secs);
        Self {
            phase: TimerPhase::Idle,
            duration_secs,
            configured_secs: duration_secs,
            elapsed_secs: 0.0,
            started_at: None,
            last_now: None,
        }
    }

    /// Returns the current phase.
    fn phase(&self) -> TimerPhase {
        self.phase
    }

    /// Returns the duration of the current run, guaranteed finite and non-negative.
    fn duration(&self) -> f64 {
        if self.duration_secs.is_finite() && self.duration_secs > 0.0 {
            self.duration_secs
        } else {
            0.0
        }
    }

    /// Returns the seconds banked before the current active run, guaranteed finite and
    /// non-negative.
    fn banked(&self) -> f64 {
        if self.elapsed_secs.is_finite() && self.elapsed_secs > 0.0 {
            self.elapsed_secs
        } else {
            0.0
        }
    }

    /// Returns the monotonic-guarded "now" without advancing the guard.
    ///
    /// A timestamp older than one already seen is replaced by the newest seen value, so a clock
    /// that steps backwards can never rewind elapsed time. This is the *tick* rule only: it is
    /// deliberately not applied to Request transitions, whose "now" is wall-clock time.
    fn effective_now(&self, now: DateTime<Utc>) -> DateTime<Utc> {
        match self.last_now {
            Some(previous) if previous > now => previous,
            _ => now,
        }
    }

    /// Advances the tick guard to `now`, clamped so it can only move forwards, and returns the
    /// effective "now".
    fn observe_now(&mut self, now: DateTime<Utc>) -> DateTime<Utc> {
        let effective = self.effective_now(now);
        self.last_now = Some(effective);
        effective
    }

    /// Re-pins the tick guard to `now` *without* clamping.
    ///
    /// Used by Request transitions: their "now" is wall-clock time, so a tick timestamp that
    /// happens to sit in the future must not be able to push a `start` or a `pause` forward.
    /// Pinning (rather than leaving the guard alone) keeps the tick-to-tick rule meaningful
    /// afterwards: a tick older than this transition cannot rewind the run.
    fn pin_now(&mut self, now: DateTime<Utc>) {
        self.last_now = Some(now);
    }

    /// Returns elapsed seconds at `now`: banked time plus the current active run, clamped to
    /// `0.0..=duration_secs`.
    fn elapsed_at(&self, now: DateTime<Utc>) -> f64 {
        let duration = self.duration();
        let running = match (self.phase, self.started_at) {
            (TimerPhase::Active, Some(started)) => {
                // `signed_duration_since` between two `DateTime<Utc>` values cannot overflow an
                // i64 millisecond count; a backwards clock yields a negative delta, which is
                // clamped away rather than subtracted.
                let delta_ms = now.signed_duration_since(started).num_milliseconds();
                let seconds = (delta_ms as f64) / 1_000.0;
                if seconds.is_finite() && seconds > 0.0 {
                    seconds
                } else {
                    0.0
                }
            }
            _ => 0.0,
        };
        let total = self.banked() + running;
        if !total.is_finite() {
            // Only a corrupt duration can get here; report the run as complete instead of
            // propagating NaN into an emitted Fact.
            return duration;
        }
        total.clamp(0.0, duration)
    }

    /// Returns the retained state payload for `now`.
    fn state_at(&self, now: DateTime<Utc>) -> TimerState {
        let duration = self.duration();
        let elapsed = self.elapsed_at(now);
        let remaining = duration - elapsed;
        let remaining = if remaining.is_finite() {
            remaining.clamp(0.0, duration)
        } else {
            0.0
        };
        TimerState {
            state: self.phase,
            duration_secs: duration,
            remaining_secs: remaining,
            elapsed_secs: elapsed,
        }
    }

    /// Starts (or restarts) a run, optionally overriding the configured duration.
    ///
    /// Allowed from every phase: a `start` on an active or paused timer is a restart. The
    /// override is validated first, so an invalid duration returns an error and leaves the
    /// machine untouched — including the tick guard, which is only re-pinned once validation
    /// has passed.
    fn start(
        &mut self,
        now: DateTime<Utc>,
        duration_override: Option<f64>,
    ) -> Result<(), HelpersError> {
        if let Some(override_secs) = duration_override {
            validate_duration(override_secs)?;
        }
        // Wall-clock time, deliberately unclamped: a tick timestamp must never be able to move
        // a Request-driven transition.
        self.pin_now(now);
        self.duration_secs = duration_override.unwrap_or(self.configured_secs);
        self.elapsed_secs = 0.0;
        self.started_at = Some(now);
        self.phase = TimerPhase::Active;
        Ok(())
    }

    /// Freezes the run, banking the elapsed time.
    ///
    /// Rejected unless the run is active; a rejected transition re-pins nothing.
    fn pause(&mut self, now: DateTime<Utc>) -> Result<(), HelpersError> {
        if self.phase != TimerPhase::Active {
            return Err(HelpersError::InvalidTransition(
                "timer is not active".to_owned(),
            ));
        }
        self.pin_now(now);
        // Banked time must be read while `started_at` is still set.
        self.elapsed_secs = self.elapsed_at(now);
        self.started_at = None;
        self.phase = TimerPhase::Paused;
        Ok(())
    }

    /// Continues a paused run from its banked elapsed time.
    fn resume(&mut self, now: DateTime<Utc>) -> Result<(), HelpersError> {
        if self.phase != TimerPhase::Paused {
            return Err(HelpersError::InvalidTransition(
                "timer is not paused".to_owned(),
            ));
        }
        self.pin_now(now);
        self.started_at = Some(now);
        self.phase = TimerPhase::Active;
        Ok(())
    }

    /// Abandons the run and returns to idle.
    ///
    /// A cancelled timer produces no `timer.finished@1`: only an elapsed deadline or an
    /// explicit `finish` means "the timer completed". Takes no timestamp of its own, so the
    /// tick guard is re-pinned by [`apply_request`] once the cancel has succeeded.
    fn cancel(&mut self) -> Result<(), HelpersError> {
        if !matches!(self.phase, TimerPhase::Active | TimerPhase::Paused) {
            return Err(HelpersError::InvalidTransition(
                "timer is not running".to_owned(),
            ));
        }
        self.phase = TimerPhase::Idle;
        self.elapsed_secs = 0.0;
        self.started_at = None;
        Ok(())
    }

    /// Ends the run now and returns the `timer.finished@1` payload.
    ///
    /// `now` is used as given (wall-clock time for a Request, the already-clamped effective
    /// instant for a tick), so the guard is re-pinned rather than clamped.
    fn finish(&mut self, now: DateTime<Utc>) -> Result<TimerFinished, HelpersError> {
        if !matches!(self.phase, TimerPhase::Active | TimerPhase::Paused) {
            return Err(HelpersError::InvalidTransition(
                "timer is not running".to_owned(),
            ));
        }
        self.pin_now(now);
        let duration = self.duration();
        let elapsed = self.elapsed_at(now).clamp(0.0, duration);
        self.phase = TimerPhase::Idle;
        self.elapsed_secs = 0.0;
        self.started_at = None;
        Ok(TimerFinished {
            duration_secs: duration,
            elapsed_secs: elapsed,
            finished_at: now,
        })
    }

    /// How long until a running timer is due, from `now`; `None` unless it is running.
    fn due_in(&self, now: DateTime<Utc>) -> Option<std::time::Duration> {
        if self.phase != TimerPhase::Active {
            return None;
        }
        let remaining = self.state_at(now).remaining_secs;
        Some(std::time::Duration::from_secs_f64(if remaining.is_finite() {
            remaining.max(0.0)
        } else {
            0.0
        }))
    }

    /// Advances the machine to `now`, finishing the run when its deadline has passed.
    ///
    /// Returns the `timer.finished@1` payload when the deadline is reached, otherwise `None`.
    /// The monotonic guard is applied first, so a tick that goes backwards can never rewind or
    /// prematurely finish a timer. The caller is responsible for refusing an implausible tick
    /// before calling this: clamping an absurd timestamp would still move the run forward.
    fn tick(&mut self, now: DateTime<Utc>) -> Option<TimerFinished> {
        let effective_now = self.observe_now(now);
        if self.phase != TimerPhase::Active {
            return None;
        }
        let started = self.started_at?;
        let remaining_secs = self.duration() - self.banked();
        if !remaining_secs.is_finite() {
            return self.finish(effective_now).ok();
        }
        let needed_ms = remaining_secs * 1_000.0;
        let elapsed_ms = effective_now
            .signed_duration_since(started)
            .num_milliseconds();
        if needed_ms <= 0.0 || (elapsed_ms as f64) >= needed_ms {
            self.finish(effective_now).ok()
        } else {
            None
        }
    }
}

/// What a timer keeps across a restart, from the state it published at `at`.
///
/// The published state is enough to rebuild the machine exactly: a paused run keeps its banked
/// time, and an active run is kept as "this much had elapsed at `at`, and it was still running",
/// which [`TimerMachine::restored`] turns back into the same deadline.
fn kept_timer(state: &TimerState, at: DateTime<Utc>) -> serde_json::Value {
    serde_json::json!({
        "state": state.state,
        "duration_secs": state.duration_secs,
        "elapsed_secs": state.elapsed_secs,
        "at": at.to_rfc3339(),
    })
}

impl TimerMachine {
    /// Rebuilds a timer whose default duration is `configured_secs` from what [`kept_timer`]
    /// kept, or `None` when the kept value is not one this build wrote or is out of bounds.
    ///
    /// An active run keeps counting from the instant it was kept, so the time the hub was off
    /// counts: a run whose deadline passed while the hub was off finishes on the first tick.
    fn restored(configured_secs: f64, kept: &serde_json::Value) -> Option<Self> {
        let phase: TimerPhase = serde_json::from_value(kept.get("state")?.clone()).ok()?;
        let mut machine = Self::new(configured_secs);
        if phase == TimerPhase::Idle {
            return Some(machine);
        }
        let duration = kept.get("duration_secs")?.as_f64()?;
        validate_duration(duration).ok()?;
        let elapsed = kept.get("elapsed_secs")?.as_f64()?;
        if !elapsed.is_finite() || elapsed < 0.0 || elapsed > duration {
            return None;
        }
        let at = DateTime::parse_from_rfc3339(kept.get("at")?.as_str()?)
            .ok()?
            .with_timezone(&Utc);
        machine.phase = phase;
        machine.duration_secs = duration;
        machine.elapsed_secs = elapsed;
        machine.started_at = (phase == TimerPhase::Active).then_some(at);
        Some(machine)
    }
}

/// Applies one validated Request transition and returns the new state plus an optional
/// `timer.finished@1` payload.
///
/// Nothing is mutated before the transition itself validates its input, so an error leaves the
/// observable state (phase, duration, elapsed) exactly as it was. Only `finish` can produce a
/// finished payload.
///
/// `now` is the caller's wall-clock instant and is used as given: a Request transition is never
/// clamped by a tick timestamp, which is what stops one implausible `clock.tick@1` from
/// wedging the timer. After a transition succeeds the tick guard is re-pinned to `now` (this is
/// the only place `cancel`, which takes no timestamp of its own, re-pins it), so a later tick
/// older than this transition cannot rewind the run.
fn apply_request(
    machine: &mut TimerMachine,
    request: &TimerRequest,
    now: DateTime<Utc>,
) -> HelpersResult<(TimerState, Option<TimerFinished>)> {
    let finished = match request.action {
        TimerAction::Start => {
            machine.start(now, request.duration_secs)?;
            None
        }
        TimerAction::Pause => {
            machine.pause(now)?;
            None
        }
        TimerAction::Resume => {
            machine.resume(now)?;
            None
        }
        TimerAction::Cancel => {
            machine.cancel()?;
            None
        }
        TimerAction::Finish => Some(machine.finish(now)?),
    };
    machine.pin_now(now);
    let state = machine.state_at(now);
    Ok((state, finished))
}

/// Locks the machine, applies one Request transition and emits its Facts inside the same
/// critical section.
///
/// The guard is taken once and held across read → validate → compute → store → emit, so a
/// tick-driven finish and a concurrent `start` can never emit their retained
/// `helper.timer@1` Facts in the opposite order to the state they describe. Emitting while
/// the guard is held is safe: `emit` is synchronous and non-blocking (the bus only validates
/// the event and enqueues it into route queues) and it never re-enters adapter code, so there
/// is no deadlock and no lock-ordering hazard. No `.await` happens while the guard is held.
///
/// A rejected transition returns before anything is stored or emitted, so the machine is
/// exactly as it was.
///
/// # Errors
///
/// Returns the transition failure as an [`SdkError`](totem_adapter_sdk::SdkError) carrying the
/// stable [`HelpersError::code`], or the error `emit` reported.
fn apply_request_locked<F>(
    machine: &Mutex<TimerMachine>,
    request: &TimerRequest,
    now: DateTime<Utc>,
    emit: F,
) -> SdkResult<TimerState>
where
    F: FnOnce(&TimerState, Option<&TimerFinished>) -> SdkResult<()>,
{
    let mut guard = machine.lock();
    let (state, finished) = apply_request(&mut guard, request, now)?;
    emit(&state, finished.as_ref())?;
    Ok(state)
}

/// Locks the machine and emits its state at `now` from inside the same critical section.
///
/// Used to seed the retained Fact at startup: a Request can already be in flight while the
/// adapter initialises, and the seeded Fact must never overtake one. `emit` is synchronous and
/// never re-enters adapter code, so holding the guard across it is safe.
///
/// # Errors
///
/// Returns the error `emit` reported.
fn seed_locked<F>(machine: &Mutex<TimerMachine>, now: DateTime<Utc>, emit: F) -> SdkResult<()>
where
    F: FnOnce(&TimerState) -> SdkResult<()>,
{
    let guard = machine.lock();
    emit(&guard.state_at(now))
}

/// What one clock tick did to the machine.
struct TickOutcome {
    /// Whether the lifecycle phase changed (including a finish back to idle).
    phase_changed: bool,
    /// State at the guarded "now", after the tick.
    state: TimerState,
    /// The `timer.finished@1` payload when the deadline was reached.
    finished: Option<TimerFinished>,
}

/// Locks the machine, applies one clock tick and emits inside the same critical section.
///
/// `emit` is called while the guard is still held, and only when the phase changed or the timer
/// finished, which is what keeps the bus quiet on every idle tick. Holding the guard across the
/// emit is what stops a tick-driven finish and a concurrent `start` from publishing their
/// retained Facts out of order; it is safe because `emit` is synchronous, non-blocking and
/// never re-enters adapter code, and because no `.await` happens while the guard is held.
///
/// `emit` is infallible on purpose: an observer loop cannot answer a tick, so a failed emit is
/// reported by the caller's closure and the tick is simply not reflected on the bus.
fn tick_locked<F>(machine: &Mutex<TimerMachine>, now: DateTime<Utc>, emit: F) -> TickOutcome
where
    F: FnOnce(&TimerState, Option<&TimerFinished>),
{
    let mut guard = machine.lock();
    let before = guard.phase();
    let finished = guard.tick(now);
    let effective_now = guard.effective_now(now);
    let state = guard.state_at(effective_now);
    let outcome = TickOutcome {
        phase_changed: guard.phase() != before,
        state,
        finished,
    };
    // Stay quiet on an ordinary tick: the retained state only changes when the phase changed or
    // the timer finished.
    if outcome.phase_changed || outcome.finished.is_some() {
        emit(&outcome.state, outcome.finished.as_ref());
    }
    outcome
}

/// Extracts the candidate "now" from a clock-tick delivery.
///
/// The tick payload's `emitted_at` (RFC 3339) is preferred so a timer follows the clock's own
/// notion of time; anything missing or malformed falls back to the event's own timestamp. This
/// never panics and never rejects a delivery — trust is decided separately by
/// [`tick_now_if_trusted`].
fn tick_now(event: &Event) -> DateTime<Utc> {
    event
        .payload
        .get("emitted_at")
        .and_then(|value| value.as_str())
        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
        .map_or(event.timestamp, |parsed| parsed.with_timezone(&Utc))
}

/// Returns the tick's "now" only when it is plausible relative to `wall`, otherwise `None`.
///
/// `emitted_at` comes from another adapter, so it is untrusted input. A tick further than
/// `max_skew_secs` from wall-clock time is refused rather than clamped: clamping would still
/// let one bad tick advance (and finish) every active timer and pin the machine where no later
/// `start` could ever escape. `None` means the caller must change nothing, emit nothing, and
/// leave the machine's guard untouched.
fn tick_now_if_trusted(
    event: &Event,
    wall: DateTime<Utc>,
    max_skew_secs: i64,
) -> Option<DateTime<Utc>> {
    trusted_tick_now(tick_now(event), wall, max_skew_secs)
}

/// Reports whether this is the FIRST implausible tick this timer instance has refused.
///
/// Every implausible tick is refused; only the log level degrades. A source that keeps pushing
/// bad ticks would otherwise produce one `warn` per helper per tick — helpers times tick rate —
/// and drown everything else in the log, so only the first refusal is loud and the rest are
/// `debug`.
fn first_implausible_tick(latch: &AtomicBool) -> bool {
    !latch.swap(true, Ordering::Relaxed)
}

/// Registers one timer helper on `builder`.
///
/// Mounts the Thing, seeds its retained `helper.timer@1` Fact before readiness, answers
/// `helper.timer.request@1` with a validated transition, and advances the timer on
/// `clock.tick@1` Facts. Schemas are registered centrally by `crate::adapter`, so none are
/// registered here.
///
/// `max_clock_skew_secs` is the tolerated distance between a tick's untrusted `emitted_at` and
/// wall-clock time. `crate::adapter` passes the adapter-wide configured value; a wider window
/// lets a single tick fire every active timer, so it is only ever widened to replay recorded
/// time in a test.
///
/// # Errors
///
/// Returns [`SdkError`](totem_adapter_sdk::SdkError) when the configuration is invalid, the
/// skew window is outside `1..=`[`crate::config::MAX_CLOCK_SKEW_SECS_CEILING`], or the Thing
/// cannot be mounted or routed.
pub fn install(
    builder: AdapterAppBuilder,
    cfg: &TimerConfig,
    max_clock_skew_secs: i64,
) -> SdkResult<AdapterAppBuilder> {
    install_with_store(
        builder,
        cfg,
        max_clock_skew_secs,
        Arc::new(HelperStore::in_memory()),
    )
}

/// [`install`], starting from the run `store` kept and keeping every change of phase there.
///
/// # Errors
///
/// See [`install`].
pub fn install_with_store(
    builder: AdapterAppBuilder,
    cfg: &TimerConfig,
    max_clock_skew_secs: i64,
    store: Arc<HelperStore>,
) -> SdkResult<AdapterAppBuilder> {
    // Defensive: `crate::adapter` validates the whole configuration first, but a direct caller
    // must not be able to mount a timer whose duration could never be emitted as JSON.
    cfg.validate()?;
    // Defensive for the same reason: an unchecked window is exactly the hole this bound closes,
    // so a direct caller cannot widen it past the hard ceiling (or to zero, which would refuse
    // every tick) without being told.
    if !(1..=MAX_CLOCK_SKEW_SECS_CEILING).contains(&max_clock_skew_secs) {
        return Err(HelpersError::Config(format!(
            "max_clock_skew_secs {max_clock_skew_secs} must be between 1 and \
             {MAX_CLOCK_SKEW_SECS_CEILING}"
        ))
        .into());
    }

    let machine = Arc::new(Mutex::new(
        store
            .saved(&cfg.path)
            .and_then(|kept| TimerMachine::restored(cfg.duration_secs, &kept))
            .unwrap_or_else(|| TimerMachine::new(cfg.duration_secs)),
    ));
    // Latches the first refused tick per timer instance; see `first_implausible_tick`.
    let warned = Arc::new(AtomicBool::new(false));
    let path = cfg.path.clone();

    let builder = builder.mount_thing(
        &cfg.path,
        vec![schemas::helper_timer(), schemas::timer_finished(), names::name()],
        vec![schemas::helper_timer_request()],
    )?;

    let init_machine = Arc::clone(&machine);
    let init_path = path.clone();
    let init_name = cfg.name.clone();
    let builder = builder.on_init(move |rt: AdapterRuntime<()>| {
        let machine = Arc::clone(&init_machine);
        let path = init_path.clone();
        let name = init_name.clone();
        async move {
            let Some(thing) = rt.thing(&path) else {
                tracing::error!(
                    path = %path,
                    "A timer is not set up in the hub; skipping its first state"
                );
                return Ok(());
            };
            names::publish(&thing, &name)?;
            let now = totem_adapter_sdk::totem_core::monotonic_utc_now();
            // Seeded while the guard is held, so a Request that is already in flight during
            // startup can never be overtaken by the initial Fact.
            seed_locked(&machine, now, |state| thing.emit_typed(state).map(|_id| ()))?;
            Ok(())
        }
    });

    // Told whenever a Request changes the run, so the countdown waits for the new deadline.
    let changed = Arc::new(tokio::sync::Notify::new());
    let request_changed = Arc::clone(&changed);
    let kept_helper = KeptHelper::new(store, path.clone());
    let request_machine = Arc::clone(&machine);
    let request_kept = kept_helper.clone();
    let builder = builder.on_request::<TimerRequest, _, _>(
        &cfg.path,
        schemas::helper_timer_request(),
        move |req: RequestContext<()>, payload: TimerRequest| {
            let machine = Arc::clone(&request_machine);
            let kept_helper = request_kept.clone();
            let changed = Arc::clone(&request_changed);
            async move {
                let now = totem_adapter_sdk::totem_core::monotonic_utc_now();
                // Kept on disk first, worked out on a copy of the run: a change that could not
                // be kept is refused and the timer carries on as it was. Then one critical
                // section covers validate → compute → store → emit; see `apply_request_locked`.
                // A rejected transition returns before anything is emitted, and a lifecycle
                // change always changes the retained state Fact.
                let state = kept_helper
                    .change(
                        || {
                            let mut trial = machine.lock().clone();
                            let (state, _finished) = apply_request(&mut trial, &payload, now)?;
                            Ok(Some(kept_timer(&state, now)))
                        },
                        || {
                            apply_request_locked(
                                &machine,
                                &payload,
                                now,
                                |state: &TimerState, finished: Option<&TimerFinished>| -> SdkResult<()> {
                                    req.emit_typed_fact_caused_by(state)?;
                                    if let Some(finished) = finished {
                                        req.emit_typed_fact_caused_by(finished)?;
                                    }
                                    Ok(())
                                },
                            )
                        },
                    )
                    .await?;
                // A start, pause, resume, cancel or finish moves the deadline.
                changed.notify_one();
                HandlerResponse::typed(&state)
            }
        },
    )?;

    let run_changed = Arc::clone(&changed);
    let run_machine = Arc::clone(&machine);
    let run_path = path.clone();
    let run_warned = Arc::clone(&warned);
    let builder = builder.on_run(move |rt: AdapterRuntime<()>| {
        let machine = Arc::clone(&run_machine);
        let path = run_path.clone();
        let warned = Arc::clone(&run_warned);
        let kept_helper = kept_helper.clone();
        let changed = Arc::clone(&run_changed);
        async move {
            let Some(thing) = rt.thing(&path) else {
                tracing::error!(
                    path = %path,
                    "A timer is not set up in the hub, so it cannot count down"
                );
                return Ok(());
            };
            let sub = rt.subscribe_observer(
                "/**",
                SchemaPattern::Exact(sdk_schemas::clock_tick()),
                DeliveryClass::Latest { capacity: 256 },
            )?;
            let mut shutdown = rt.shutdown();
            // Publishes a change of phase the countdown or a tick made, in order: see
            // `tick_locked`.
            let publish = |state: &TimerState, finished: Option<&TimerFinished>, now: DateTime<Utc>| {
                kept_helper.save(kept_timer(state, now));
                if let Err(err) = thing.emit_typed(state) {
                    tracing::error!(error = %err, "Could not publish a timer's state");
                }
                if let Some(finished) = finished {
                    if let Err(err) = thing.emit_typed(finished) {
                        tracing::error!(error = %err, "Could not say that a timer finished");
                    }
                }
            };
            loop {
                // A running timer ends when it is due, not on the next clock tick: the
                // countdown waits for the deadline the machine holds now, and starts again
                // whenever a Request moves it.
                let due = machine.lock().due_in(totem_adapter_sdk::totem_core::monotonic_utc_now());
                let countdown = async {
                    match due {
                        Some(wait) => tokio::time::sleep(wait).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::select! {
                    stopping = shutdown.changed() => {
                        if stopping.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    () = changed.notified() => {}
                    () = countdown => {
                        // A change asked for meanwhile is kept and made first.
                        let _turn = kept_helper.turn().await;
                        let now = totem_adapter_sdk::totem_core::monotonic_utc_now();
                        tick_locked(&machine, now, |state: &TimerState, finished: Option<&TimerFinished>| {
                            publish(state, finished, now);
                        });
                    }
                    maybe = sub.recv() => {
                        let Some(delivery) = maybe else { break };
                        if let Some(ack) = delivery.ack {
                            ack.ack();
                        }
                        // Only Facts advance a timer; a Request or Response that happens to
                        // match this observer route is ignored.
                        if !matches!(delivery.event.kind, EventKind::Fact) {
                            continue;
                        }
                        // A tick's `emitted_at` is untrusted input from another adapter. An
                        // implausible one is dropped whole — no state change, no Fact, no
                        // `timer.finished@1`, and the machine's guard is left untouched.
                        let wall = totem_adapter_sdk::totem_core::monotonic_utc_now();
                        let Some(now) = tick_now_if_trusted(&delivery.event, wall, max_clock_skew_secs) else {
                            // Loud once per timer instance, quiet afterwards: see
                            // `first_implausible_tick`.
                            if first_implausible_tick(&warned) {
                                tracing::warn!(
                                    path = %delivery.event.path,
                                    tick = %tick_now(&delivery.event),
                                    wall = %wall,
                                    max_clock_skew_secs,
                                    "Ignored a clock tick whose time is far from the hub's clock"
                                );
                            } else {
                                tracing::debug!(
                                    path = %delivery.event.path,
                                    tick = %tick_now(&delivery.event),
                                    wall = %wall,
                                    max_clock_skew_secs,
                                    "ignoring another implausible clock.tick@1"
                                );
                            }
                            continue;
                        };
                        // Applied and emitted inside one critical section; see `tick_locked`.
                        let _turn = kept_helper.turn().await;
                        tick_locked(&machine, now, |state: &TimerState, finished: Option<&TimerFinished>| {
                            // Only a change of phase reaches here; keep it, still in order.
                            publish(state, finished, now);
                        });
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
    use chrono::{Duration, TimeZone};
    use totem_adapter_sdk::SdkError;

    fn base() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
            .single()
            .expect("fixed test timestamp is valid")
    }

    fn at(offset_secs: i64) -> DateTime<Utc> {
        base() + Duration::seconds(offset_secs)
    }

    fn assert_close(actual: f64, expected: f64) {
        assert!(
            (actual - expected).abs() < 1e-6,
            "expected {expected}, got {actual}"
        );
    }

    fn machine(duration_secs: f64) -> TimerMachine {
        TimerMachine::new(duration_secs)
    }

    #[test]
    fn config_validates_name_path_and_duration() {
        assert!(TimerConfig::new("/helpers/tea", "Tea Timer", 60.0)
            .validate()
            .is_ok());
        assert!(matches!(
            TimerConfig::new("/helpers/tea", "  ", 60.0)
                .validate()
                .unwrap_err(),
            HelpersError::InvalidName(_)
        ));
        assert!(matches!(
            TimerConfig::new("helpers/tea", "Tea Timer", 60.0)
                .validate()
                .unwrap_err(),
            HelpersError::InvalidPath { .. }
        ));
        assert!(matches!(
            TimerConfig::new("/helpers/tea", "Tea Timer", f64::NAN)
                .validate()
                .unwrap_err(),
            HelpersError::NotFinite { .. }
        ));
        assert!(matches!(
            TimerConfig::new("/helpers/tea", "Tea Timer", f64::INFINITY)
                .validate()
                .unwrap_err(),
            HelpersError::NotFinite { .. }
        ));
        for bad in [0.0, -1.0, MAX_TIMER_DURATION_SECS + 1.0] {
            assert!(matches!(
                TimerConfig::new("/helpers/tea", "Tea Timer", bad)
                    .validate()
                    .unwrap_err(),
                HelpersError::OutOfRange { .. }
            ));
        }
        assert!(
            TimerConfig::new("/helpers/tea", "Tea Timer", MAX_TIMER_DURATION_SECS)
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn new_machine_is_idle_with_nothing_elapsed() {
        let m = machine(60.0);
        assert_eq!(m.phase(), TimerPhase::Idle);
        assert_eq!(
            m.state_at(at(0)),
            TimerState {
                state: TimerPhase::Idle,
                duration_secs: 60.0,
                remaining_secs: 60.0,
                elapsed_secs: 0.0,
            }
        );
    }

    #[test]
    fn state_at_on_an_idle_timer_ignores_the_clock() {
        let m = machine(30.0);
        let state = m.state_at(at(10_000));
        assert_eq!(state.state, TimerPhase::Idle);
        assert_close(state.elapsed_secs, 0.0);
        assert_close(state.remaining_secs, 30.0);
    }

    #[test]
    fn start_from_idle_runs_towards_zero() {
        let mut m = machine(60.0);
        m.start(at(0), None).expect("start from idle is allowed");
        assert_eq!(m.phase(), TimerPhase::Active);
        let state = m.state_at(at(10));
        assert_eq!(state.state, TimerPhase::Active);
        assert_close(state.elapsed_secs, 10.0);
        assert_close(state.remaining_secs, 50.0);
    }

    #[test]
    fn start_restarts_and_applies_a_duration_override() {
        let mut m = machine(60.0);
        m.start(at(0), None).expect("start");
        m.start(at(5), Some(120.0)).expect("restart with override");
        let state = m.state_at(at(15));
        assert_eq!(state.state, TimerPhase::Active);
        assert_close(state.duration_secs, 120.0);
        // The restart banked nothing: elapsed counts from the restart instant.
        assert_close(state.elapsed_secs, 10.0);
        assert_close(state.remaining_secs, 110.0);

        // A later start without an override returns to the configured default.
        m.start(at(20), None).expect("restart without override");
        assert_close(m.state_at(at(20)).duration_secs, 60.0);
    }

    #[test]
    fn invalid_duration_override_leaves_state_untouched() {
        let mut m = machine(60.0);
        m.start(at(0), None).expect("start");
        let before = m.state_at(at(10));

        for bad in [
            0.0,
            -5.0,
            f64::NAN,
            f64::INFINITY,
            MAX_TIMER_DURATION_SECS + 1.0,
        ] {
            let err = m.start(at(10), Some(bad)).unwrap_err();
            assert!(
                matches!(
                    err,
                    HelpersError::OutOfRange { .. } | HelpersError::NotFinite { .. }
                ),
                "{err:?}"
            );
            assert_eq!(m.state_at(at(10)), before, "state changed for {bad}");
        }
    }

    #[test]
    fn a_kept_paused_run_comes_back_paused_with_its_banked_time() {
        let mut m = machine(60.0);
        m.start(at(0), Some(90.0)).expect("start");
        m.pause(at(20)).expect("pause");
        let kept = kept_timer(&m.state_at(at(20)), at(20));
        let back = TimerMachine::restored(60.0, &kept).expect("restored");
        let state = back.state_at(at(5_000));
        assert_eq!(state.state, TimerPhase::Paused);
        assert_close(state.duration_secs, 90.0);
        assert_close(state.elapsed_secs, 20.0);
        // `start` without an override still uses the configured duration.
        assert_close(back.configured_secs, 60.0);
    }

    #[test]
    fn a_kept_active_run_keeps_its_deadline_and_finishes_on_the_first_tick_after_it() {
        let mut m = machine(60.0);
        m.start(at(0), None).expect("start");
        let kept = kept_timer(&m.state_at(at(10)), at(10));
        let mut back = TimerMachine::restored(60.0, &kept).expect("restored");
        let state = back.state_at(at(40));
        assert_eq!(state.state, TimerPhase::Active);
        assert_close(state.elapsed_secs, 40.0);
        assert!(back.tick(at(59)).is_none());
        let finished = back.tick(at(3_600)).expect("the deadline passed while the hub was off");
        assert_close(finished.elapsed_secs, 60.0);
        assert_eq!(back.phase(), TimerPhase::Idle);
    }

    #[test]
    fn a_kept_run_that_is_not_one_this_build_wrote_is_not_used() {
        assert_eq!(
            TimerMachine::restored(60.0, &serde_json::json!({ "state": "idle" }))
                .map(|m| m.phase()),
            Some(TimerPhase::Idle)
        );
        for bad in [
            serde_json::json!({ "state": "running" }),
            serde_json::json!({ "state": "paused", "duration_secs": 60.0, "elapsed_secs": 61.0, "at": "2026-01-01T00:00:00Z" }),
            serde_json::json!({ "state": "paused", "duration_secs": -1.0, "elapsed_secs": 0.0, "at": "2026-01-01T00:00:00Z" }),
            serde_json::json!({ "state": "active", "duration_secs": 60.0, "elapsed_secs": 1.0, "at": "yesterday" }),
        ] {
            assert!(TimerMachine::restored(60.0, &bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn pause_banks_elapsed_time() {
        let mut m = machine(60.0);
        m.start(at(0), None).expect("start");
        m.pause(at(20)).expect("pause from active");
        assert_eq!(m.phase(), TimerPhase::Paused);
        // Time passing while paused must not advance the timer.
        let state = m.state_at(at(1_000));
        assert_eq!(state.state, TimerPhase::Paused);
        assert_close(state.elapsed_secs, 20.0);
        assert_close(state.remaining_secs, 40.0);
    }

    #[test]
    fn resume_continues_from_the_banked_time() {
        let mut m = machine(60.0);
        m.start(at(0), None).expect("start");
        m.pause(at(20)).expect("pause");
        m.resume(at(100)).expect("resume from paused");
        assert_eq!(m.phase(), TimerPhase::Active);
        let state = m.state_at(at(110));
        assert_close(state.elapsed_secs, 30.0);
        assert_close(state.remaining_secs, 30.0);
    }

    #[test]
    fn pause_and_resume_from_the_wrong_phase_are_rejected() {
        let mut m = machine(60.0);
        let err = m.pause(at(0)).unwrap_err();
        assert!(matches!(err, HelpersError::InvalidTransition(_)), "{err:?}");
        let err = m.resume(at(0)).unwrap_err();
        assert!(matches!(err, HelpersError::InvalidTransition(_)), "{err:?}");
        assert_eq!(m.phase(), TimerPhase::Idle);

        m.start(at(0), None).expect("start");
        let err = m.resume(at(1)).unwrap_err();
        assert!(matches!(err, HelpersError::InvalidTransition(_)), "{err:?}");
        assert_eq!(m.phase(), TimerPhase::Active);

        m.pause(at(2)).expect("pause");
        let err = m.pause(at(3)).unwrap_err();
        assert!(matches!(err, HelpersError::InvalidTransition(_)), "{err:?}");
        assert_eq!(m.phase(), TimerPhase::Paused);
    }

    #[test]
    fn cancel_returns_to_idle_without_finishing() {
        let mut m = machine(60.0);
        m.start(at(0), None).expect("start");
        m.cancel().expect("cancel from active");
        assert_eq!(m.phase(), TimerPhase::Idle);
        let state = m.state_at(at(30));
        assert_close(state.elapsed_secs, 0.0);
        assert_close(state.remaining_secs, 60.0);

        // Cancelling an idle timer is a rejected transition, not a silent no-op.
        assert!(matches!(
            m.cancel().unwrap_err(),
            HelpersError::InvalidTransition(_)
        ));
        // A cancelled run never reports completion.
        assert!(m.tick(at(1_000)).is_none());
    }

    #[test]
    fn finish_from_active_and_from_paused_reports_clamped_elapsed() {
        let mut m = machine(60.0);
        m.start(at(0), None).expect("start");
        let finished = m.finish(at(25)).expect("finish from active");
        assert_close(finished.duration_secs, 60.0);
        assert_close(finished.elapsed_secs, 25.0);
        assert_eq!(finished.finished_at, at(25));
        assert_eq!(m.phase(), TimerPhase::Idle);

        m.start(at(100), None).expect("start");
        m.pause(at(110)).expect("pause");
        let finished = m.finish(at(500)).expect("finish from paused");
        // Elapsed never exceeds the duration, even long after the deadline.
        assert_close(finished.elapsed_secs, 10.0);
        assert_eq!(finished.finished_at, at(500));

        // Finishing an idle timer is rejected.
        assert!(matches!(
            m.finish(at(600)).unwrap_err(),
            HelpersError::InvalidTransition(_)
        ));
    }

    #[test]
    fn finish_clamps_elapsed_to_the_duration() {
        let mut m = machine(10.0);
        m.start(at(0), None).expect("start");
        let finished = m.finish(at(10_000)).expect("finish");
        assert_close(finished.elapsed_secs, 10.0);
        assert!(finished.elapsed_secs <= finished.duration_secs);
    }

    #[test]
    fn tick_before_the_deadline_keeps_running() {
        let mut m = machine(60.0);
        m.start(at(0), None).expect("start");
        assert!(m.tick(at(59)).is_none());
        assert_eq!(m.phase(), TimerPhase::Active);
        assert_close(m.state_at(at(59)).remaining_secs, 1.0);
    }

    #[test]
    fn tick_exactly_at_the_deadline_finishes() {
        let mut m = machine(60.0);
        m.start(at(0), None).expect("start");
        let finished = m.tick(at(60)).expect("deadline reached");
        assert_close(finished.elapsed_secs, 60.0);
        assert_close(finished.duration_secs, 60.0);
        assert_eq!(finished.finished_at, at(60));
        assert_eq!(m.phase(), TimerPhase::Idle);
    }

    #[test]
    fn tick_after_the_deadline_finishes_with_clamped_elapsed() {
        let mut m = machine(60.0);
        m.start(at(0), None).expect("start");
        let finished = m.tick(at(600)).expect("deadline passed");
        assert_close(finished.elapsed_secs, 60.0);
        assert_eq!(finished.finished_at, at(600));
        // A finished timer is idle and never finishes twice.
        assert_eq!(m.phase(), TimerPhase::Idle);
        assert!(m.tick(at(700)).is_none());
    }

    #[test]
    fn tick_respects_banked_time_from_a_pause() {
        let mut m = machine(60.0);
        m.start(at(0), None).expect("start");
        m.pause(at(30)).expect("pause");
        m.resume(at(100)).expect("resume");
        // 30s banked + 30s of the resumed run reaches the deadline.
        assert!(m.tick(at(129)).is_none());
        let finished = m.tick(at(130)).expect("deadline reached");
        assert_close(finished.elapsed_secs, 60.0);
    }

    #[test]
    fn a_backwards_tick_never_rewinds() {
        let mut m = machine(60.0);
        m.start(at(0), None).expect("start");
        assert!(m.tick(at(30)).is_none());
        // A tick stamped before the previous one is clamped to the newest seen time, so it can
        // neither rewind elapsed time nor reach the deadline early.
        assert!(m.tick(at(5)).is_none());
        assert_eq!(m.effective_now(at(5)), at(30));
        let state = m.state_at(m.effective_now(at(5)));
        assert_close(state.elapsed_secs, 30.0);
        assert_close(state.remaining_secs, 30.0);
        assert!(m.tick(at(31)).is_none());
        assert!(m.tick(at(60)).is_some());
    }

    #[test]
    fn remaining_is_never_negative() {
        let mut m = machine(30.0);
        m.start(at(0), None).expect("start");
        for offset in [0_i64, 15, 30, 31, 10_000] {
            let state = m.state_at(at(offset));
            assert!(state.remaining_secs >= 0.0, "negative at {offset}");
            assert!(state.remaining_secs <= state.duration_secs);
            assert!(state.elapsed_secs >= 0.0);
            assert!(state.elapsed_secs <= state.duration_secs);
            assert!(state.remaining_secs.is_finite() && state.elapsed_secs.is_finite());
        }
    }

    #[test]
    fn a_non_finite_configured_duration_cannot_produce_a_non_finite_payload() {
        for bad in [f64::NAN, f64::INFINITY, -1.0, 0.0] {
            let mut m = machine(bad);
            m.start(at(0), None).expect("start");
            let state = m.state_at(at(1));
            assert!(state.duration_secs.is_finite(), "{bad}");
            assert!(state.remaining_secs.is_finite(), "{bad}");
            assert!(state.elapsed_secs.is_finite(), "{bad}");
        }
    }

    #[test]
    fn requests_validate_before_mutating_and_only_finish_completes() {
        let mut m = machine(60.0);

        // Rejected transition: nothing changes and nothing is reported.
        let err = apply_request(
            &mut m,
            &TimerRequest {
                action: TimerAction::Pause,
                duration_secs: None,
            },
            at(0),
        )
        .unwrap_err();
        assert!(matches!(err, HelpersError::InvalidTransition(_)), "{err:?}");
        assert_eq!(m.phase(), TimerPhase::Idle);

        // A rejected duration override on start leaves the machine idle.
        assert!(apply_request(
            &mut m,
            &TimerRequest {
                action: TimerAction::Start,
                duration_secs: Some(-1.0),
            },
            at(0),
        )
        .is_err());
        assert_eq!(m.phase(), TimerPhase::Idle);

        let (state, finished) = apply_request(
            &mut m,
            &TimerRequest {
                action: TimerAction::Start,
                duration_secs: Some(30.0),
            },
            at(0),
        )
        .expect("start");
        assert_eq!(state.state, TimerPhase::Active);
        assert_close(state.duration_secs, 30.0);
        assert!(finished.is_none());

        let (state, finished) = apply_request(
            &mut m,
            &TimerRequest {
                action: TimerAction::Pause,
                duration_secs: None,
            },
            at(10),
        )
        .expect("pause");
        assert_eq!(state.state, TimerPhase::Paused);
        assert!(finished.is_none());

        let (state, finished) = apply_request(
            &mut m,
            &TimerRequest {
                action: TimerAction::Finish,
                duration_secs: None,
            },
            at(20),
        )
        .expect("finish");
        assert_eq!(state.state, TimerPhase::Idle);
        let finished = finished.expect("finish produces a timer.finished payload");
        assert_close(finished.elapsed_secs, 10.0);
    }

    #[test]
    fn tick_now_falls_back_to_the_event_timestamp() {
        let mut m = machine(60.0);
        m.start(at(0), None).expect("start");
        let outcome = tick_locked(&Mutex::new(m), at(10), |_state, _finished| {});
        assert!(!outcome.phase_changed);
        assert!(outcome.finished.is_none());
        assert_eq!(outcome.state.state, TimerPhase::Active);

        // A malformed payload must never panic; the event timestamp is used instead.
        let event = Event::fact(
            totem_adapter_sdk::totem_core::ThingId::mint(),
            totem_adapter_sdk::totem_core::Path::new("/system/clock").expect("static path"),
            sdk_schemas::clock_tick(),
            serde_json::json!({ "emitted_at": "not-a-timestamp" }),
            totem_adapter_sdk::totem_core::PrincipalId::root(),
            totem_adapter_sdk::totem_core::Origin::Adapter,
        );
        assert_eq!(tick_now(&event), event.timestamp);
    }

    #[test]
    fn tick_now_prefers_the_payload_emitted_at() {
        let event = Event::fact(
            totem_adapter_sdk::totem_core::ThingId::mint(),
            totem_adapter_sdk::totem_core::Path::new("/system/clock").expect("static path"),
            sdk_schemas::clock_tick(),
            serde_json::json!({ "emitted_at": "2026-01-01T00:00:30Z" }),
            totem_adapter_sdk::totem_core::PrincipalId::root(),
            totem_adapter_sdk::totem_core::Origin::Adapter,
        );
        assert_eq!(tick_now(&event), at(30));
    }

    /// Builds a `clock.tick@1` Fact carrying `emitted_at`.
    fn tick_event(emitted_at: DateTime<Utc>) -> Event {
        Event::fact(
            totem_adapter_sdk::totem_core::ThingId::mint(),
            totem_adapter_sdk::totem_core::Path::new("/system/clock").expect("static path"),
            sdk_schemas::clock_tick(),
            serde_json::json!({ "emitted_at": emitted_at.to_rfc3339() }),
            totem_adapter_sdk::totem_core::PrincipalId::root(),
            totem_adapter_sdk::totem_core::Origin::Adapter,
        )
    }

    /// Skew window the observer loop uses unless a test widens it explicitly.
    const SKEW: i64 = crate::config::DEFAULT_MAX_CLOCK_SKEW_SECS;

    /// Mirrors the observer loop for one delivery: an untrusted tick is refused whole (no
    /// `TickOutcome` at all, because the machine was never touched), a trusted one is applied.
    fn apply_tick(
        machine: &Mutex<TimerMachine>,
        event: &Event,
        wall: DateTime<Utc>,
    ) -> Option<TickOutcome> {
        let now = tick_now_if_trusted(event, wall, SKEW)?;
        Some(tick_locked(machine, now, |_state, _finished| {}))
    }

    #[test]
    fn a_tick_inside_the_skew_window_still_finishes_the_timer() {
        let wall = base();
        let m = Mutex::new(machine(60.0));
        m.lock().start(at(0), None).expect("start");

        let outcome = apply_tick(&m, &tick_event(at(120)), wall)
            .expect("a tick 120s ahead of the wall clock is trusted");
        assert!(outcome.phase_changed);
        let finished = outcome.finished.expect("deadline passed");
        assert_close(finished.elapsed_secs, 60.0);
        assert_eq!(finished.finished_at, at(120));
        assert_eq!(m.lock().phase(), TimerPhase::Idle);
    }

    #[test]
    fn the_skew_window_boundary_is_inclusive() {
        let wall = base();
        let inside = wall + Duration::seconds(SKEW);
        assert!(tick_now_if_trusted(&tick_event(inside), wall, SKEW).is_some());
        let outside = wall + Duration::seconds(SKEW + 1);
        assert!(tick_now_if_trusted(&tick_event(outside), wall, SKEW).is_none());
        // The same window applies to the past: a clock stopped for months is refused too.
        let far_past = wall - Duration::seconds(SKEW + 1);
        assert!(tick_now_if_trusted(&tick_event(far_past), wall, SKEW).is_none());
    }

    #[test]
    fn the_configured_window_decides_whether_a_tick_is_trusted() {
        let wall = base();
        let event = tick_event(at(120));
        // The adapter-wide window is what decides, not a hard-coded constant: a narrow window
        // refuses a tick the default would accept, and a widened one (only ever used to replay
        // recorded time) accepts a tick the default refuses.
        assert!(tick_now_if_trusted(&event, wall, SKEW).is_some());
        assert!(tick_now_if_trusted(&event, wall, 60).is_none());
        let week = tick_event(at(7 * 24 * 60 * 60));
        assert!(tick_now_if_trusted(&week, wall, SKEW).is_none());
        assert!(tick_now_if_trusted(&week, wall, MAX_CLOCK_SKEW_SECS_CEILING).is_some());
    }

    #[test]
    fn an_implausible_tick_is_ignored_and_leaves_the_machine_untouched() {
        let wall = base();
        let m = Mutex::new(machine(60.0));
        m.lock().start(at(0), None).expect("start");

        // One tick stamped ~970 years ahead must not finish anything, emit anything, or move
        // the guard: refusing it whole is what keeps the timer usable.
        let far_future = Event::fact(
            totem_adapter_sdk::totem_core::ThingId::mint(),
            totem_adapter_sdk::totem_core::Path::new("/system/clock").expect("static path"),
            sdk_schemas::clock_tick(),
            serde_json::json!({ "emitted_at": "2999-01-01T00:00:00Z" }),
            totem_adapter_sdk::totem_core::PrincipalId::root(),
            totem_adapter_sdk::totem_core::Origin::Adapter,
        );
        assert!(
            apply_tick(&m, &far_future, wall).is_none(),
            "a tick far outside the skew window must be refused, not clamped"
        );

        let guard = m.lock();
        assert_eq!(guard.phase(), TimerPhase::Active);
        assert_eq!(
            guard.last_now,
            Some(at(0)),
            "a refused tick must not move the monotonic guard"
        );
        assert_close(guard.state_at(at(0)).elapsed_secs, 0.0);
    }

    #[test]
    fn only_the_first_implausible_tick_is_logged_loudly() {
        let latch = AtomicBool::new(false);
        assert!(first_implausible_tick(&latch), "the first refusal warns");
        assert!(
            !first_implausible_tick(&latch),
            "a repeated refusal must be quiet"
        );
        assert!(!first_implausible_tick(&latch));
        // A second timer instance has its own latch, so its first refusal still warns.
        let other = AtomicBool::new(false);
        assert!(first_implausible_tick(&other));
    }

    #[test]
    fn a_fresh_start_after_an_ignored_tick_still_finishes() {
        let wall = base();
        let m = Mutex::new(machine(60.0));
        m.lock().start(at(0), None).expect("start");

        let far_future = Event::fact(
            totem_adapter_sdk::totem_core::ThingId::mint(),
            totem_adapter_sdk::totem_core::Path::new("/system/clock").expect("static path"),
            sdk_schemas::clock_tick(),
            serde_json::json!({ "emitted_at": "2999-01-01T00:00:00Z" }),
            totem_adapter_sdk::totem_core::PrincipalId::root(),
            totem_adapter_sdk::totem_core::Origin::Adapter,
        );
        assert!(apply_tick(&m, &far_future, wall).is_none());

        // The wedge is gone: a Request re-pins the guard to wall-clock time, so a normal tick
        // afterwards still completes the run.
        let state = apply_request_locked(
            &m,
            &TimerRequest {
                action: TimerAction::Start,
                duration_secs: None,
            },
            at(1),
            |_state, _finished| Ok(()),
        )
        .expect("restart");
        assert_eq!(state.state, TimerPhase::Active);
        assert_eq!(m.lock().last_now, Some(at(1)));

        let outcome = apply_tick(&m, &tick_event(at(61)), wall).expect("trusted tick");
        let finished = outcome.finished.expect("deadline passed");
        assert_close(finished.elapsed_secs, 60.0);
        assert_eq!(finished.finished_at, at(61));
        assert_eq!(m.lock().phase(), TimerPhase::Idle);
    }

    #[test]
    fn a_tick_older_than_the_previous_tick_does_not_rewind_elapsed_time() {
        let wall = base();
        let m = Mutex::new(machine(60.0));
        m.lock().start(at(0), None).expect("start");

        let first = apply_tick(&m, &tick_event(at(30)), wall).expect("trusted tick");
        assert!(first.finished.is_none());
        assert_close(first.state.elapsed_secs, 30.0);

        // Both ticks are inside the skew window, so both are applied; the tick-to-tick guard is
        // what stops the older one from rewinding the run.
        let second = apply_tick(&m, &tick_event(at(5)), wall).expect("trusted tick");
        assert!(second.finished.is_none());
        assert_close(second.state.elapsed_secs, 30.0);
        assert_close(second.state.remaining_secs, 30.0);
        assert_eq!(m.lock().last_now, Some(at(30)));
    }

    #[test]
    fn request_transitions_use_wall_clock_and_are_not_clamped_by_a_tick() {
        let mut m = machine(600.0);
        m.start(at(0), None).expect("start");
        // A trusted tick drags the guard far ahead of the wall clock.
        assert!(m.tick(at(500)).is_none());
        assert_eq!(m.last_now, Some(at(500)));

        // A Request is driven by wall-clock time, so it must start from `at(10)`, not at(500).
        let (state, _) = apply_request(
            &mut m,
            &TimerRequest {
                action: TimerAction::Start,
                duration_secs: None,
            },
            at(10),
        )
        .expect("restart");
        assert_eq!(state.state, TimerPhase::Active);
        assert_close(state.elapsed_secs, 0.0);
        assert_eq!(m.last_now, Some(at(10)));
        assert_close(m.state_at(at(20)).elapsed_secs, 10.0);
    }

    #[test]
    fn a_rejected_transition_leaves_the_tick_guard_untouched() {
        let mut m = machine(60.0);
        m.start(at(0), None).expect("start");
        m.pause(at(10)).expect("pause");
        let guard_before = m.last_now;

        assert!(m.pause(at(500)).is_err());
        assert!(apply_request(
            &mut m,
            &TimerRequest {
                action: TimerAction::Pause,
                duration_secs: None,
            },
            at(900),
        )
        .is_err());
        assert_eq!(
            m.last_now, guard_before,
            "a rejected transition must change nothing, guard included"
        );
    }

    #[test]
    fn a_tick_without_emitted_at_is_trusted_via_the_event_timestamp() {
        let event = Event::fact(
            totem_adapter_sdk::totem_core::ThingId::mint(),
            totem_adapter_sdk::totem_core::Path::new("/system/clock").expect("static path"),
            sdk_schemas::clock_tick(),
            serde_json::json!({ "schedule": "test" }),
            totem_adapter_sdk::totem_core::PrincipalId::root(),
            totem_adapter_sdk::totem_core::Origin::Adapter,
        );
        // The bus stamps the event itself, so it is always inside the window.
        assert_eq!(
            tick_now_if_trusted(&event, event.timestamp, SKEW),
            Some(event.timestamp)
        );
    }

    // ----- emit inside the critical section -------------------------------

    /// Records every Fact a locked helper hands to its emit closure, in order.
    type Recorded = Arc<Mutex<Vec<(TimerPhase, Option<f64>)>>>;

    /// Returns a fresh sink plus an emit closure that appends to it and asserts the machine's
    /// guard is still held while it runs.
    fn recorder(
        machine: &Arc<Mutex<TimerMachine>>,
    ) -> (Recorded, impl Fn(&TimerState, Option<&TimerFinished>)) {
        let seen: Recorded = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let probe = Arc::clone(machine);
        (
            seen,
            move |state: &TimerState, finished: Option<&TimerFinished>| {
                assert!(
                    probe.try_lock().is_none(),
                    "the emit must happen while the machine guard is still held"
                );
                sink.lock()
                    .push((state.state, finished.map(|f| f.elapsed_secs)));
            },
        )
    }

    #[test]
    fn tick_locked_emits_inside_the_guard_and_only_on_a_phase_change() {
        let machine = Arc::new(Mutex::new(machine(60.0)));
        machine.lock().start(at(0), None).expect("start");

        // A tick inside the run changes no phase, so it must stay silent.
        let (seen, emit) = recorder(&machine);
        let outcome = tick_locked(&machine, at(30), emit);
        assert!(!outcome.phase_changed);
        assert!(seen.lock().is_empty(), "an idle tick must emit nothing");

        // A tick past the deadline finishes the run: one state Fact and one finished payload,
        // both handed over while the guard is still held.
        let (seen, emit) = recorder(&machine);
        let outcome = tick_locked(&machine, at(120), emit);
        assert!(outcome.phase_changed);
        assert!(outcome.finished.is_some());
        assert_eq!(
            *seen.lock(),
            vec![(TimerPhase::Idle, Some(60.0))],
            "the finish must emit its state and its timer.finished@1 payload exactly once"
        );
    }

    #[test]
    fn apply_request_locked_emits_inside_the_guard() {
        let machine = Arc::new(Mutex::new(machine(60.0)));
        let (seen, emit) = recorder(&machine);
        let state = apply_request_locked(
            &machine,
            &TimerRequest {
                action: TimerAction::Start,
                duration_secs: None,
            },
            at(0),
            |state: &TimerState, finished: Option<&TimerFinished>| -> SdkResult<()> {
                emit(state, finished);
                Ok(())
            },
        )
        .expect("start");
        assert_eq!(state.state, TimerPhase::Active);
        assert_eq!(*seen.lock(), vec![(TimerPhase::Active, None)]);
    }

    #[test]
    fn apply_request_locked_emits_nothing_and_stores_nothing_when_the_transition_is_rejected() {
        let machine = Arc::new(Mutex::new(machine(60.0)));
        let (seen, emit) = recorder(&machine);
        let err = apply_request_locked(
            &machine,
            &TimerRequest {
                action: TimerAction::Pause,
                duration_secs: None,
            },
            at(0),
            |state: &TimerState, finished: Option<&TimerFinished>| -> SdkResult<()> {
                emit(state, finished);
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "invalid_transition");
        assert!(seen.lock().is_empty());
        assert_eq!(machine.lock().phase(), TimerPhase::Idle);
    }

    #[test]
    fn a_refused_emit_answers_with_an_error_after_the_state_was_stored() {
        let machine = Arc::new(Mutex::new(machine(60.0)));
        let err = apply_request_locked(
            &machine,
            &TimerRequest {
                action: TimerAction::Start,
                duration_secs: None,
            },
            at(0),
            |_state: &TimerState, _finished: Option<&TimerFinished>| {
                Err(SdkError::handler("rate_limited", "bus refused the Fact"))
            },
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "rate_limited");
        // The tick path cannot answer anybody, so a failed emit is reported and nothing else;
        // the Request path propagates it so the caller learns the Fact never landed.
        assert_eq!(machine.lock().phase(), TimerPhase::Active);
    }

    #[test]
    fn seed_locked_emits_the_state_at_now_while_holding_the_guard() {
        let machine = Arc::new(Mutex::new(machine(45.0)));
        let seen: Arc<Mutex<Vec<f64>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let probe = Arc::clone(&machine);
        seed_locked(&machine, at(0), move |state: &TimerState| {
            assert!(probe.try_lock().is_none(), "seed must emit under the guard");
            sink.lock().push(state.duration_secs);
            Ok(())
        })
        .expect("seed");
        assert_eq!(*seen.lock(), vec![45.0]);
    }

    #[test]
    fn a_tick_and_a_start_cannot_publish_out_of_order() {
        // Both the tick path and the Request path emit inside their own critical section, so the
        // retained Fact a reader sees is always the state of the newest critical section — the
        // ordering a split "compute under the lock, emit after unlock" could not guarantee.
        let machine = Arc::new(Mutex::new(machine(60.0)));
        machine.lock().start(at(0), None).expect("start");
        let seen: Recorded = Arc::new(Mutex::new(Vec::new()));

        let mut workers = Vec::new();
        for worker in 0..8 {
            let machine = Arc::clone(&machine);
            let seen = Arc::clone(&seen);
            workers.push(std::thread::spawn(move || {
                for _ in 0..25 {
                    let sink = Arc::clone(&seen);
                    if worker % 2 == 0 {
                        tick_locked(&machine, at(1_000), move |state, finished| {
                            sink.lock()
                                .push((state.state, finished.map(|f| f.elapsed_secs)));
                        });
                    } else {
                        let sink = Arc::clone(&seen);
                        apply_request_locked(
                            &machine,
                            &TimerRequest {
                                action: TimerAction::Start,
                                duration_secs: None,
                            },
                            at(1_000),
                            move |state: &TimerState,
                                  finished: Option<&TimerFinished>|
                                  -> SdkResult<()> {
                                sink.lock()
                                    .push((state.state, finished.map(|f| f.elapsed_secs)));
                                Ok(())
                            },
                        )
                        .expect("restart");
                    }
                }
            }));
        }
        for worker in workers {
            worker.join().expect("worker");
        }

        // Every recorded Fact was produced while its own critical section held the guard, and
        // the last Fact recorded is the state the machine ended in.
        let recorded = seen.lock();
        let (last_phase, _) = recorded.last().copied().expect("at least one Fact");
        assert_eq!(
            last_phase,
            machine.lock().phase(),
            "the retained Fact must never trail the stored state"
        );
    }
}
