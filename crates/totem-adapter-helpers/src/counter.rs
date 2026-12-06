//! Counter helper: a retained integer a Flow or user can increment, decrement and reset with
//! `helper.counter.request@1`.
//!
//! The helper owns exactly one Thing at its configured path and emits a retained
//! `helper.counter@1` Fact carrying the value, the default step and the optional bounds.
//!
//! Invariants this module enforces:
//!
//! - The value never overflows and never leaves the configured bounds: arithmetic saturates at
//!   the `i64` limits and is then clamped (see [`apply_step`]).
//! - A Request may override the step for that one Request only; the retained state keeps
//!   reporting the configured default step, so observers always see the helper's real default.
//! - Every Request is validated before any state is mutated; a rejected Request leaves the
//!   helper exactly as it was.
//! - A retained state Fact is emitted on startup and on every actual change. A step that is
//!   fully absorbed by a bound changes nothing, so it emits nothing and answers with the
//!   unchanged state.
//! - Every Request is applied in ONE critical section: the current value is read, the Request is
//!   validated, the target is computed, the retained state Fact is emitted and only then stored,
//!   all while the same lock is still held (see `apply_locked`). Two concurrent Requests can
//!   therefore never both read `5` and both write `6`, and the retained Fact can never disagree
//!   with the stored value. Emitting before storing means a Fact the bus refuses leaves the
//!   counter untouched, so a caller that retries the Request applies the step exactly once.

use std::sync::Arc;

use parking_lot::Mutex;
use serde_json::{json, Value};
use totem_adapter_sdk::{
    AdapterAppBuilder, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult,
};

use crate::config::{parse_path, validate_name};
use crate::error::{HelpersError, HelpersResult};
use crate::schemas::{self, CounterAction, CounterRequest, CounterState};
use crate::names;
use crate::store::{HelperStore, KeptHelper};

/// Largest step a counter accepts, in configuration and in a Request.
///
/// Bounds how far one Request can move the value, and keeps the `usize` conversion in
/// [`CounterConfig::validate`] lossless.
const MAX_STEP: i64 = 1_000_000;

/// Configuration for one counter helper.
#[derive(Debug, Clone)]
pub struct CounterConfig {
    /// Absolute Thing path of this helper.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Value held at startup and restored by `reset`.
    pub initial: i64,
    /// Default step for increment/decrement.
    pub step: i64,
    /// Optional inclusive lower bound.
    pub min: Option<i64>,
    /// Optional inclusive upper bound.
    pub max: Option<i64>,
}

impl CounterConfig {
    /// Creates a counter config starting at zero with a step of one.
    pub fn new(path: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            name: name.into(),
            initial: 0,
            step: 1,
            min: None,
            max: None,
        }
    }

    /// Sets the inclusive bounds.
    pub fn with_bounds(mut self, min: Option<i64>, max: Option<i64>) -> Self {
        self.min = min;
        self.max = max;
        self
    }

    /// Sets the default step.
    pub fn with_step(mut self, step: i64) -> Self {
        self.step = step;
        self
    }

    /// Sets the initial value.
    pub fn with_initial(mut self, initial: i64) -> Self {
        self.initial = initial;
        self
    }

    /// Validates this helper's own configuration.
    ///
    /// # Errors
    ///
    /// Returns the first violation found: an invalid name or path, a step below one, a `min`
    /// above `max`, an `initial` outside the bounds, or a step above [`MAX_STEP`].
    pub fn validate(&self) -> HelpersResult<()> {
        validate_name(&self.name)?;
        parse_path(&self.path)?;

        if self.step < 1 {
            return Err(HelpersError::Invalid(format!(
                "step must be at least 1, got {}",
                self.step
            )));
        }

        if let (Some(min), Some(max)) = (self.min, self.max) {
            if min > max {
                return Err(HelpersError::Invalid(format!(
                    "min {min} must not exceed max {max}"
                )));
            }
        }

        let low = self.min.unwrap_or(i64::MIN);
        let high = self.max.unwrap_or(i64::MAX);
        if self.initial < low || self.initial > high {
            return Err(HelpersError::OutOfRange {
                field: "initial",
                value: self.initial as f64,
                min: low as f64,
                max: high as f64,
            });
        }

        if self.step > MAX_STEP {
            return Err(HelpersError::TooMany {
                what: "counter step",
                // `step` is at least 1 here, so the conversion cannot fail or wrap.
                actual: usize::try_from(self.step).unwrap_or(usize::MAX),
                max: MAX_STEP as usize,
            });
        }

        Ok(())
    }
}

/// Adds `delta` to `current` without overflow, then clamps into `[min, max]`.
///
/// Overflow saturates at [`i64::MAX`] or [`i64::MIN`] instead of wrapping or panicking, and the
/// result is clamped by `max` first and `min` second, so `min` wins if the two bounds are ever
/// inconsistent (which [`CounterConfig::validate`] forbids).
pub fn apply_step(current: i64, delta: i64, min: Option<i64>, max: Option<i64>) -> i64 {
    let sum = match current.checked_add(delta) {
        Some(value) => value,
        // `delta == 0` can never overflow, so the sign of `delta` identifies the direction.
        None if delta < 0 => i64::MIN,
        None => i64::MAX,
    };

    let mut clamped = sum;
    if let Some(high) = max {
        clamped = clamped.min(high);
    }
    if let Some(low) = min {
        clamped = clamped.max(low);
    }
    clamped
}

/// Validates the step a Request asked for, falling back to the configured default.
///
/// # Errors
///
/// Returns [`HelpersError::Invalid`] when the requested step is below one or above [`MAX_STEP`].
pub fn resolve_step(requested: Option<i64>, configured: i64) -> HelpersResult<i64> {
    match requested {
        Some(step) => {
            if !(1..=MAX_STEP).contains(&step) {
                return Err(HelpersError::Invalid(format!(
                    "step must be between 1 and {MAX_STEP}, got {step}"
                )));
            }
            Ok(step)
        }
        None => Ok(configured),
    }
}

/// Computes the value a validated Request produces, without touching any state.
///
/// `reset` returns `initial` unchanged: [`CounterConfig::validate`] guarantees it already lies
/// inside the bounds.
///
/// # Errors
///
/// Returns [`HelpersError::Invalid`] when `step` is outside `1..=MAX_STEP`.
pub fn next_value(
    current: i64,
    action: CounterAction,
    step: i64,
    initial: i64,
    min: Option<i64>,
    max: Option<i64>,
) -> HelpersResult<i64> {
    let step = resolve_step(Some(step), step)?;
    Ok(match action {
        CounterAction::Increment => apply_step(current, step, min, max),
        // `saturating_neg` keeps `i64::MIN` from panicking; `step` is at most `MAX_STEP`, so
        // this only matters defensively.
        CounterAction::Decrement => apply_step(current, step.saturating_neg(), min, max),
        CounterAction::Reset => initial,
    })
}

/// Applies one Request to `current` and reports the outcome, without touching any state.
///
/// Returns the target value together with whether it actually differs from `current`. A
/// rejected Request returns an error and no target at all, so a caller can never mutate or emit
/// on its behalf.
///
/// # Errors
///
/// Returns [`HelpersError::Invalid`] when the Request's own `step` override is outside
/// `1..=MAX_STEP`.
fn apply(
    current: i64,
    payload: &CounterRequest,
    cfg: &CounterConfig,
) -> HelpersResult<(i64, bool)> {
    // Validation happens before any mutation: an invalid Request must leave the counter
    // exactly as it was, and must not emit anything.
    let requested_step = resolve_step(payload.step, cfg.step)?;
    let target = next_value(
        current,
        payload.action,
        requested_step,
        cfg.initial,
        cfg.min,
        cfg.max,
    )?;
    Ok((target, target != current))
}

/// Applies one Request to the shared counter inside a single critical section and returns the
/// state to answer with.
///
/// The whole read-modify-publish is atomic: the guard is taken once and held across
/// read → validate → compute → emit → store. The SDK runs up to 64 Request handlers
/// concurrently, so a split critical section would let two concurrent `increment` Requests both
/// read `5` and both store `6`, silently losing one increment and telling both callers `6`.
///
/// Emitting while the guard is held is deliberate and safe: `emit` is synchronous and
/// non-blocking (the bus only validates the event and enqueues it into route queues) and it
/// never re-enters adapter code, so there is no deadlock and no lock-ordering hazard. What it
/// does buy is that the retained Fact and the stored value can never be reordered by two
/// concurrent handlers. No `.await` happens while the guard is held.
///
/// # Emit first, store only on success
///
/// The Fact is published **before** the new value is stored, and the store happens only when
/// `emit` returned `Ok`. The bus can refuse a Fact (exhausted hop budget, rate limit, revoked
/// grant); storing first would then leave a changed value behind a stale retained Fact, and a
/// caller that retried the Request would apply the step a second time. Emitting first keeps the
/// two in step: a refused emit leaves the counter exactly as it was, so the retained Fact and
/// the stored value still agree and a retry applies the step exactly once.
///
/// `emit` is called only when the value actually changed; a rejected Request returns an error
/// before anything is emitted or stored, so a rejected Request mutates nothing and emits
/// nothing.
///
/// # Errors
///
/// Returns the validation failure as an [`SdkError`] carrying the stable
/// [`HelpersError::code`], or the error `emit` reported. In both cases the stored value is
/// unchanged.
fn apply_locked<F>(
    value: &Mutex<i64>,
    payload: &CounterRequest,
    cfg: &CounterConfig,
    emit: F,
) -> SdkResult<CounterState>
where
    F: FnOnce(&CounterState) -> SdkResult<()>,
{
    let mut guard = value.lock();
    let (target, changed) = apply(*guard, payload, cfg)?;
    // The retained state always reports the CONFIGURED step, never a per-Request override.
    let state = CounterState {
        value: if changed { target } else { *guard },
        step: cfg.step,
        min: cfg.min,
        max: cfg.max,
    };
    if changed {
        // Publish first: only a Fact the bus accepted may become the stored value.
        emit(&state)?;
        *guard = target;
    }
    Ok(state)
}

/// Refuses a value a scene kept that is outside the counter's bounds as they are now.
fn within_bounds(target: i64, cfg: &CounterConfig) -> SdkResult<()> {
    if cfg.min.is_some_and(|min| target < min) || cfg.max.is_some_and(|max| target > max) {
        return Err(HelpersError::OutOfRange {
            field: "value",
            value: target as f64,
            min: cfg.min.map_or(f64::NEG_INFINITY, |min| min as f64),
            max: cfg.max.map_or(f64::INFINITY, |max| max as f64),
        }
        .into());
    }
    Ok(())
}

/// Puts the counter back to `target`, the value a scene kept, inside the same kind of critical
/// section as [`apply_locked`]: emit first, store only once the bus took the Fact.
///
/// # Errors
///
/// Returns [`HelpersError::OutOfRange`] when `target` is outside the counter's bounds (they may
/// have changed since the scene was kept), or the error `emit` reported; neither stores anything.
fn put_back_locked<F>(
    value: &Mutex<i64>,
    target: i64,
    cfg: &CounterConfig,
    emit: F,
) -> SdkResult<CounterState>
where
    F: FnOnce(&CounterState) -> SdkResult<()>,
{
    within_bounds(target, cfg)?;
    let mut guard = value.lock();
    let state = CounterState {
        value: target,
        step: cfg.step,
        min: cfg.min,
        max: cfg.max,
    };
    if target != *guard {
        emit(&state)?;
        *guard = target;
    }
    Ok(state)
}

/// Registers one counter helper on `builder`.
///
/// The configuration is validated again here so `install` can never install a helper whose
/// bounds or step are inconsistent; schemas are registered centrally by `crate::adapter`.
///
/// # Errors
///
/// Returns [`SdkError`] when the configuration is invalid, the Thing cannot be mounted, or the
/// Request route cannot be registered.
pub fn install(builder: AdapterAppBuilder, cfg: &CounterConfig) -> SdkResult<AdapterAppBuilder> {
    install_with_store(builder, cfg, Arc::new(HelperStore::in_memory()))
}

/// The value a counter starts with: what it held before the restart when that is still inside
/// its bounds, else its setting.
fn starting_value(cfg: &CounterConfig, store: &HelperStore) -> i64 {
    store
        .saved(&cfg.path)
        .and_then(|saved| saved.get("value").and_then(Value::as_i64))
        .filter(|value| {
            cfg.min.is_none_or(|min| *value >= min) && cfg.max.is_none_or(|max| *value <= max)
        })
        .unwrap_or(cfg.initial)
}

/// [`install`], starting from the value `store` kept and keeping every change there.
///
/// # Errors
///
/// See [`install`].
pub fn install_with_store(
    builder: AdapterAppBuilder,
    cfg: &CounterConfig,
    store: Arc<HelperStore>,
) -> SdkResult<AdapterAppBuilder> {
    cfg.validate()?;

    let value: Arc<Mutex<i64>> = Arc::new(Mutex::new(starting_value(cfg, &store)));
    let path = cfg.path.clone();
    // Immutable rules every Request is applied against; each closure gets its own clone.
    let init_rules = cfg.clone();
    let handler_rules = cfg.clone();

    let init_value = Arc::clone(&value);
    let init_path = path.clone();
    // Mount the Thing first: it declares `helper.counter@1` as emitted (which is what grants
    // this adapter the Emit right for its own state Fact) and `helper.counter.request@1` as
    // accepted. Without this the helper would have no Thing to publish state on.
    let builder = builder.mount_thing(
        &cfg.path,
        vec![schemas::helper_counter(), names::name()],
        // Its own state report too, so a scene that kept it can put it back.
        vec![schemas::helper_counter_request(), schemas::helper_counter()],
    )?;
    let builder = builder.on_init(move |rt: AdapterRuntime<()>| {
        let value = Arc::clone(&init_value);
        let path = init_path.clone();
        let rules = init_rules.clone();
        async move {
            let thing = rt.thing(&path).ok_or_else(|| {
                SdkError::handler(
                    "thing_not_mounted",
                    format!("counter '{path}' was not mounted before startup"),
                )
            })?;
            names::publish(&thing, &rules.name)?;
            // Emitted while the guard is held, for the same reason as in `apply_locked`: a
            // Request can already be in flight during startup, and the retained Fact must never
            // be overtaken by one. `emit` is synchronous and never re-enters adapter code.
            let guard = value.lock();
            let state = CounterState {
                value: *guard,
                step: rules.step,
                min: rules.min,
                max: rules.max,
            };
            thing.emit_typed(&state)?;
            Ok(())
        }
    });

    let kept_helper = KeptHelper::new(store, cfg.path.clone());
    let put_back_value = Arc::clone(&value);
    let put_back_rules = cfg.clone();
    let put_back_kept = kept_helper.clone();
    let builder = builder.on_request::<CounterState, _, _>(
        &cfg.path,
        schemas::helper_counter(),
        move |req: RequestContext<()>, kept: CounterState| {
            let value = Arc::clone(&put_back_value);
            let rules = put_back_rules.clone();
            let kept_helper = put_back_kept.clone();
            async move {
                // Kept on disk first: a change that could not be kept is refused.
                let state = kept_helper
                    .change(
                        || {
                            within_bounds(kept.value, &rules)?;
                            Ok((kept.value != *value.lock()).then(|| json!({ "value": kept.value })))
                        },
                        || put_back_locked(&value, kept.value, &rules, |state| req.emit_typed_fact_caused_by(state).map(|_id| ())),
                    )
                    .await?;
                HandlerResponse::typed(&state)
            }
        },
    )?;

    let handler_value = Arc::clone(&value);
    builder.on_request::<CounterRequest, _, _>(
        &cfg.path,
        schemas::helper_counter_request(),
        move |req: RequestContext<()>, payload: CounterRequest| {
            let value = Arc::clone(&handler_value);
            let rules = handler_rules.clone();
            let kept_helper = kept_helper.clone();
            async move {
                // Kept on disk first: a change that could not be kept is refused and the counter
                // keeps its value. Then one critical section covers read → validate → emit →
                // store; see `apply_locked`.
                let state = kept_helper
                    .change(
                        || {
                            let (target, changed) = apply(*value.lock(), &payload, &rules)?;
                            Ok(changed.then(|| json!({ "value": target })))
                        },
                        || apply_locked(&value, &payload, &rules, |state| req.emit_typed_fact_caused_by(state).map(|_id| ())),
                    )
                    .await?;
                HandlerResponse::typed(&state)
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_from_the_value_kept_before_a_restart_while_it_is_inside_the_bounds() {
        let store = HelperStore::in_memory();
        let visits = CounterConfig::new("/helpers/visits", "Visits").with_initial(1);
        assert_eq!(starting_value(&visits, &store), 1);
        store.save("/helpers/visits", json!({ "value": 7 }));
        assert_eq!(starting_value(&visits, &store), 7);
        let bounded = visits.clone().with_bounds(Some(0), Some(5));
        assert_eq!(starting_value(&bounded, &store), 1, "outside the bounds now: its setting");
    }

    #[test]
    fn apply_step_adds_and_subtracts_plainly() {
        assert_eq!(apply_step(4, 3, None, None), 7);
        assert_eq!(apply_step(4, -3, None, None), 1);
        assert_eq!(apply_step(4, 0, None, None), 4);
    }

    #[test]
    fn apply_step_clamps_at_both_bounds() {
        assert_eq!(apply_step(9, 5, None, Some(10)), 10);
        assert_eq!(apply_step(1, -5, Some(0), None), 0);
        assert_eq!(apply_step(5, 1, Some(0), Some(10)), 6);
        assert_eq!(apply_step(0, -1, Some(0), Some(10)), 0);
    }

    #[test]
    fn apply_step_saturates_instead_of_overflowing() {
        assert_eq!(apply_step(i64::MAX, 1, None, None), i64::MAX);
        assert_eq!(apply_step(i64::MIN, -1, None, None), i64::MIN);
        assert_eq!(apply_step(i64::MAX - 1, 5, None, None), i64::MAX);
        assert_eq!(apply_step(i64::MIN + 1, -5, None, None), i64::MIN);
        // Saturation then clamping still lands inside the bounds.
        assert_eq!(apply_step(i64::MAX, 10, Some(-5), Some(5)), 5);
        assert_eq!(apply_step(i64::MIN, -10, Some(-5), Some(5)), -5);
    }

    #[test]
    fn apply_step_lets_min_win_when_bounds_are_inconsistent() {
        assert_eq!(apply_step(0, 1, Some(8), Some(2)), 8);
    }

    #[test]
    fn resolve_step_validates_the_request_override() {
        assert_eq!(resolve_step(None, 4).unwrap(), 4);
        assert_eq!(resolve_step(Some(7), 4).unwrap(), 7);
        assert_eq!(resolve_step(Some(MAX_STEP), 4).unwrap(), MAX_STEP);
        assert!(matches!(
            resolve_step(Some(0), 4),
            Err(HelpersError::Invalid(_))
        ));
        assert!(matches!(
            resolve_step(Some(-1), 4),
            Err(HelpersError::Invalid(_))
        ));
        assert!(matches!(
            resolve_step(Some(MAX_STEP + 1), 4),
            Err(HelpersError::Invalid(_))
        ));
    }

    #[test]
    fn next_value_applies_each_action() {
        assert_eq!(
            next_value(3, CounterAction::Increment, 2, 0, None, None).unwrap(),
            5
        );
        assert_eq!(
            next_value(3, CounterAction::Decrement, 2, 0, None, None).unwrap(),
            1
        );
        assert_eq!(
            next_value(3, CounterAction::Reset, 2, 0, None, None).unwrap(),
            0
        );
        assert_eq!(
            next_value(9, CounterAction::Increment, 2, 0, None, Some(10)).unwrap(),
            10
        );
        assert!(matches!(
            next_value(3, CounterAction::Increment, 0, 0, None, None),
            Err(HelpersError::Invalid(_))
        ));
    }

    #[test]
    fn validate_accepts_a_well_formed_counter() {
        let cfg = CounterConfig::new("/helpers/visits", "Visits")
            .with_bounds(Some(0), Some(10))
            .with_step(2)
            .with_initial(5);
        assert!(cfg.validate().is_ok());
        assert!(CounterConfig::new("/helpers/visits", "Visits")
            .validate()
            .is_ok());
    }

    #[test]
    fn validate_rejects_a_step_below_one() {
        let cfg = CounterConfig::new("/helpers/visits", "Visits").with_step(0);
        assert!(matches!(cfg.validate(), Err(HelpersError::Invalid(_))));
        let cfg = CounterConfig::new("/helpers/visits", "Visits").with_step(-3);
        assert!(matches!(cfg.validate(), Err(HelpersError::Invalid(_))));
    }

    #[test]
    fn validate_rejects_an_oversized_step() {
        let cfg = CounterConfig::new("/helpers/visits", "Visits").with_step(MAX_STEP + 1);
        assert!(matches!(
            cfg.validate(),
            Err(HelpersError::TooMany {
                what: "counter step",
                ..
            })
        ));
        let cfg = CounterConfig::new("/helpers/visits", "Visits").with_step(MAX_STEP);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validate_rejects_inconsistent_bounds() {
        let cfg = CounterConfig::new("/helpers/visits", "Visits").with_bounds(Some(5), Some(1));
        assert!(matches!(cfg.validate(), Err(HelpersError::Invalid(_))));
    }

    #[test]
    fn validate_rejects_an_initial_outside_the_bounds() {
        let cfg = CounterConfig::new("/helpers/visits", "Visits")
            .with_bounds(Some(0), Some(10))
            .with_initial(11);
        assert!(matches!(
            cfg.validate(),
            Err(HelpersError::OutOfRange {
                field: "initial",
                ..
            })
        ));
        let cfg = CounterConfig::new("/helpers/visits", "Visits")
            .with_bounds(Some(0), None)
            .with_initial(-1);
        assert!(matches!(
            cfg.validate(),
            Err(HelpersError::OutOfRange {
                field: "initial",
                ..
            })
        ));
    }

    #[test]
    fn validate_accepts_the_extreme_initial_values_without_bounds() {
        let cfg = CounterConfig::new("/helpers/visits", "Visits").with_initial(i64::MIN);
        assert!(cfg.validate().is_ok());
        let cfg = CounterConfig::new("/helpers/visits", "Visits").with_initial(i64::MAX);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validate_rejects_a_bad_name_or_path() {
        let cfg = CounterConfig::new("/helpers/visits", "  ");
        assert!(matches!(cfg.validate(), Err(HelpersError::InvalidName(_))));
        let cfg = CounterConfig::new("helpers/visits", "Visits");
        assert!(matches!(
            cfg.validate(),
            Err(HelpersError::InvalidPath { .. })
        ));
    }

    /// Sink of every value handed to the emit closure, in the order it was emitted.
    type Recorded = Arc<Mutex<Vec<i64>>>;

    /// Returns a fresh sink together with an emit closure that appends to it.
    fn recorder() -> (Recorded, impl Fn(&CounterState) -> SdkResult<()>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        (seen, move |state: &CounterState| {
            sink.lock().push(state.value);
            Ok(())
        })
    }

    #[test]
    fn apply_reports_the_target_and_whether_it_changed() {
        let cfg = CounterConfig::new("/helpers/visits", "Visits").with_step(2);
        let increment = CounterRequest {
            action: CounterAction::Increment,
            step: None,
        };
        assert_eq!(
            apply(4, &increment, &cfg).unwrap(),
            (6, true),
            "an increment that moves the value must report a change"
        );

        // A step fully absorbed by the bound changes nothing.
        let bounded = CounterConfig::new("/helpers/visits", "Visits")
            .with_step(2)
            .with_bounds(Some(0), Some(5))
            .with_initial(5);
        assert_eq!(
            apply(5, &increment, &bounded).unwrap(),
            (5, false),
            "a clamped no-op must report no change"
        );
    }

    #[test]
    fn apply_rejects_a_bad_step_without_producing_a_target() {
        let cfg = CounterConfig::new("/helpers/visits", "Visits");
        let bad = CounterRequest {
            action: CounterAction::Increment,
            step: Some(0),
        };
        assert!(matches!(
            apply(4, &bad, &cfg),
            Err(HelpersError::Invalid(_))
        ));
    }

    #[test]
    fn apply_locked_emits_only_when_the_value_changes() {
        let cfg = CounterConfig::new("/helpers/visits", "Visits")
            .with_step(1)
            .with_bounds(Some(0), Some(3))
            .with_initial(3);
        let value = Mutex::new(cfg.initial);

        let (seen, emit) = recorder();
        // Fully absorbed by `max`: nothing stored, nothing emitted, unchanged state answered.
        let state = apply_locked(
            &value,
            &CounterRequest {
                action: CounterAction::Increment,
                step: None,
            },
            &cfg,
            emit,
        )
        .unwrap();
        assert_eq!(state.value, 3);
        assert_eq!(*value.lock(), 3);
        assert!(seen.lock().is_empty(), "a clamped no-op must emit nothing");

        let (seen, emit) = recorder();
        let state = apply_locked(
            &value,
            &CounterRequest {
                action: CounterAction::Reset,
                step: None,
            },
            &cfg,
            emit,
        )
        .unwrap();
        // `initial` is 3 and the value is already 3, so `reset` is a no-op too.
        assert_eq!(state.value, 3);
        assert!(seen.lock().is_empty());
    }

    #[test]
    fn apply_locked_stores_the_target_and_emits_it_once() {
        let cfg = CounterConfig::new("/helpers/visits", "Visits").with_step(1);
        let value = Mutex::new(cfg.initial);
        let (seen, emit) = recorder();

        let state = apply_locked(
            &value,
            &CounterRequest {
                action: CounterAction::Increment,
                step: None,
            },
            &cfg,
            emit,
        )
        .unwrap();

        assert_eq!(state.value, 1);
        assert_eq!(*value.lock(), 1, "the target must be stored");
        assert_eq!(
            *seen.lock(),
            vec![1],
            "exactly one Fact, carrying the new value"
        );
    }

    #[test]
    fn apply_locked_keeps_the_configured_step_when_a_request_overrides_it() {
        let cfg = CounterConfig::new("/helpers/visits", "Visits").with_step(1);
        let value = Mutex::new(cfg.initial);
        let (seen, emit) = recorder();

        let state = apply_locked(
            &value,
            &CounterRequest {
                action: CounterAction::Increment,
                step: Some(5),
            },
            &cfg,
            emit,
        )
        .unwrap();

        assert_eq!(state.value, 5, "the override applies to this Request only");
        assert_eq!(
            state.step, 1,
            "the retained state reports the configured step"
        );
        assert_eq!(*seen.lock(), vec![5]);
    }

    #[test]
    fn apply_locked_rejects_a_request_without_mutating_or_emitting() {
        let cfg = CounterConfig::new("/helpers/visits", "Visits").with_step(1);
        let value = Mutex::new(7);
        let (seen, emit) = recorder();

        let result = apply_locked(
            &value,
            &CounterRequest {
                action: CounterAction::Decrement,
                step: Some(-1),
            },
            &cfg,
            emit,
        );

        assert_eq!(result.unwrap_err().error_code(), "invalid_request");
        assert_eq!(*value.lock(), 7, "a rejected Request must not mutate");
        assert!(seen.lock().is_empty(), "a rejected Request must not emit");
    }

    #[test]
    fn apply_locked_leaves_the_value_untouched_when_the_emit_fails() {
        let cfg = CounterConfig::new("/helpers/visits", "Visits").with_step(1);
        let value = Mutex::new(cfg.initial);

        let result = apply_locked(
            &value,
            &CounterRequest {
                action: CounterAction::Increment,
                step: None,
            },
            &cfg,
            |_state| Err(SdkError::handler("emit_failed", "bus refused the Fact")),
        );

        assert!(result.is_err());
        assert_eq!(
            *value.lock(),
            0,
            "a refused emit must not store the target: the retained Fact and the value stay in step"
        );

        // The caller retries and the step is applied exactly once.
        let (seen, emit) = recorder();
        let state = apply_locked(
            &value,
            &CounterRequest {
                action: CounterAction::Increment,
                step: None,
            },
            &cfg,
            emit,
        )
        .unwrap();
        assert_eq!(state.value, 1, "a retry applies the step exactly once");
        assert_eq!(*value.lock(), 1);
        assert_eq!(*seen.lock(), vec![1]);
    }

    #[test]
    fn apply_locked_emits_a_fact_that_matches_the_stored_value() {
        let cfg = CounterConfig::new("/helpers/visits", "Visits").with_step(2);
        let value = Mutex::new(cfg.initial);
        let (seen, emit) = recorder();

        for _ in 0..3 {
            let state = apply_locked(
                &value,
                &CounterRequest {
                    action: CounterAction::Increment,
                    step: None,
                },
                &cfg,
                &emit,
            )
            .unwrap();
            assert_eq!(state.value, *value.lock());
        }

        assert_eq!(*value.lock(), 6);
        assert_eq!(
            *seen.lock(),
            vec![2, 4, 6],
            "every published Fact carries the value stored by its own critical section"
        );
    }

    #[test]
    fn apply_locked_is_atomic_so_concurrent_increments_never_lose_one() {
        // Against a split read-modify-write two concurrent increments both read the same value
        // and both store the same target: the total would come out below 400 and the recorded
        // Facts would repeat a value.
        let cfg = CounterConfig::new("/helpers/visits", "Visits").with_step(1);
        let value = Arc::new(Mutex::new(cfg.initial));
        let emitted = Arc::new(Mutex::new(Vec::new()));
        let payload = CounterRequest {
            action: CounterAction::Increment,
            step: None,
        };

        let mut workers = Vec::new();
        for _ in 0..8 {
            let value = Arc::clone(&value);
            let emitted = Arc::clone(&emitted);
            let cfg = cfg.clone();
            workers.push(std::thread::spawn(move || {
                for _ in 0..50 {
                    let sink = Arc::clone(&emitted);
                    apply_locked(&value, &payload, &cfg, move |state: &CounterState| {
                        sink.lock().push(state.value);
                        Ok(())
                    })
                    .unwrap();
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }

        assert_eq!(*value.lock(), 400, "no increment may be lost");
        let expected: Vec<i64> = (1..=400).collect();
        assert_eq!(
            *emitted.lock(),
            expected,
            "each Fact must carry the value stored in its own critical section"
        );
    }
}
