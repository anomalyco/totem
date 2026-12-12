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
//! - The engine applies Requests in order. Only a successful save and publication
//!   commit the new value, so a retry applies a refused step exactly once.

use std::sync::Arc;

use serde_json::{json, Value};
use totem_adapter_sdk::{
    AdapterAppBuilder, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult,
};

use crate::config::{parse_path, validate_name};
use crate::error::{HelpersError, HelpersResult};
use crate::schemas::{self, CounterAction, CounterRequest, CounterState};
use crate::names;
use crate::store::{Helper, HelperStore};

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

fn snapshot(value: i64, cfg: &CounterConfig) -> CounterState {
    CounterState { value, step: cfg.step, min: cfg.min, max: cfg.max }
}

enum Edit {
    Request(CounterRequest),
    Restore(i64),
}

async fn change(
    value: &Helper<i64>,
    cfg: CounterConfig,
    request: Edit,
    emit: impl FnOnce(&CounterState) -> SdkResult<()> + Send + 'static,
) -> SdkResult<CounterState> {
    value
        .change(
            move |current, kept| {
                let latest = restored(kept, &cfg).unwrap_or(*current);
                let (target, changed) = match request {
                    Edit::Request(payload) => apply(latest, &payload, &cfg)?,
                    Edit::Restore(target) => {
                        within_bounds(target, &cfg)?;
                        (target, target != latest)
                    }
                };
                let changed = changed || *current != target;
                *current = target;
                Ok((snapshot(target, &cfg), changed.then(|| json!({ "value": target }))))
            },
            emit,
        )
        .await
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

fn restored(kept: Option<&Value>, cfg: &CounterConfig) -> Option<i64> {
    kept.and_then(|saved| saved.get("value").and_then(Value::as_i64))
        .filter(|value| {
            cfg.min.is_none_or(|min| *value >= min) && cfg.max.is_none_or(|max| *value <= max)
        })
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

    let value =
        store.helper(&cfg.path, restored(store.saved(&cfg.path).as_ref(), cfg).unwrap_or(cfg.initial));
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
            value
                .update(move |value, _| {
                    thing.emit_typed(&snapshot(*value, &rules))?;
                    Ok(())
                })
                .await
        }
    });

    let put_back_value = Arc::clone(&value);
    let put_back_rules = cfg.clone();
    let builder = builder.on_request::<CounterState, _, _>(
        &cfg.path,
        schemas::helper_counter(),
        move |req: RequestContext<()>, kept: CounterState| {
            let value = Arc::clone(&put_back_value);
            let rules = put_back_rules.clone();
            async move {
                let state = change(&value, rules, Edit::Restore(kept.value), move |state| {
                    req.emit_typed_fact_caused_by(state).map(|_| ())
                })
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
            async move {
                let state = change(&value, rules, Edit::Request(payload), move |state| {
                    req.emit_typed_fact_caused_by(state).map(|_| ())
                })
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
        assert_eq!(restored(store.saved(&visits.path).as_ref(), &visits).unwrap_or(visits.initial), 1);
        store.save("/helpers/visits", json!({ "value": 7 }));
        assert_eq!(restored(store.saved(&visits.path).as_ref(), &visits).unwrap_or(visits.initial), 7);
        let bounded = visits.clone().with_bounds(Some(0), Some(5));
        assert_eq!(
            restored(store.saved(&bounded.path).as_ref(), &bounded).unwrap_or(bounded.initial),
            1,
            "outside the bounds now: its setting"
        );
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

    #[tokio::test]
    async fn overlapping_adapters_step_from_the_latest_durable_value() {
        let scratch = crate::store::tests::Scratch::new("steps");
        let cfg = CounterConfig::new("/helpers/visits", "Visits").with_step(1);
        let open = || Arc::new(HelperStore::open(scratch.file())).helper(&cfg.path, 0_i64);
        let (first, second) = (open(), open());
        let (a, b) = tokio::join!(
            change(&first, cfg.clone(), increment(None), |_| Ok(())),
            change(&second, cfg.clone(), increment(None), |_| Ok(())),
        );
        let mut answers = [a.unwrap().value, b.unwrap().value];
        answers.sort();
        assert_eq!(answers, [1, 2]);
        let err = change(&first, cfg.clone(), increment(None), |_| {
            Err(SdkError::handler("refused", "bus refused the Fact"))
        })
        .await
        .unwrap_err();
        assert_eq!(err.error_code(), "refused");
        drop((first, second));
        assert_eq!(restored(HelperStore::open(scratch.file()).saved(&cfg.path).as_ref(), &cfg).unwrap(), 2);
    }

    fn increment(step: Option<i64>) -> Edit {
        Edit::Request(CounterRequest { action: CounterAction::Increment, step })
    }

    #[tokio::test]
    async fn invalid_clamped_reset_and_refused_changes_do_not_publish_or_advance() {
        let value = Arc::new(HelperStore::in_memory()).helper("counter", 3_i64);
        let cfg =
            CounterConfig::new("/helpers/visits", "Visits").with_bounds(Some(0), Some(3)).with_initial(3);
        for edit in
            [increment(None), Edit::Request(CounterRequest { action: CounterAction::Reset, step: None })]
        {
            let state = change(&value, cfg.clone(), edit, |_| panic!("no-op emitted")).await.unwrap();
            assert_eq!(state.value, 3);
        }
        let err = change(&value, cfg.clone(), increment(Some(-1)), |_| panic!("invalid step emitted"))
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "invalid_request");
        assert!(change(&value, cfg, Edit::Restore(5), |_| panic!("invalid restore emitted")).await.is_err());
        let cfg = CounterConfig::new("/helpers/visits", "Visits").with_step(2);
        assert!(change(&value, cfg.clone(), increment(None), |_| {
            Err(SdkError::handler("emit_failed", "bus refused the Fact"))
        })
        .await
        .is_err());
        assert_eq!(value.current().await, 3);
        let (sent, seen) = std::sync::mpsc::sync_channel(3);
        for (step, expected) in [(None, 5), (Some(5), 10), (None, 12)] {
            let sent = sent.clone();
            let state = change(&value, cfg.clone(), increment(step), move |state| {
                sent.try_send(state.value).unwrap();
                Ok(())
            })
            .await
            .unwrap();
            assert_eq!(state.step, 2);
            assert_eq!(state.value, expected);
            assert_eq!(value.current().await, expected);
        }
        assert_eq!(seen.try_iter().collect::<Vec<_>>(), [5, 10, 12]);
    }

    #[tokio::test]
    async fn concurrent_increments_never_lose_or_reorder_one() {
        let value = Arc::new(HelperStore::in_memory()).helper("counter", 0_i64);
        let seen = crate::store::race(400, |_, sent| {
            let value = value.clone();
            async move {
                let cfg = CounterConfig::new("/helpers/visits", "Visits").with_step(1);
                change(&value, cfg, increment(None), move |state| {
                    sent.try_send(state.value).unwrap();
                    Ok(())
                })
                .await
                .unwrap();
            }
        })
        .await;
        assert_eq!(value.current().await, 400);
        assert_eq!(seen, (1..=400).collect::<Vec<_>>());
    }
}
