//! Input number helper: a user-held bounded numeric value with a step grid.
//!
//! The helper Thing emits its state as a retained `helper.number@1` Fact and accepts
//! `helper.number.request@1` Requests carrying a `set`, `increment` or `decrement` action.
//!
//! # Invariants
//!
//! - Every Request is validated in full before any state changes. A rejected Request leaves
//!   the stored value exactly as it was and answers with a correlated `adapter.error@1`.
//! - The stored value is always finite and always inside `[min, max]`, because every write
//!   goes through [`snap_to_step`], which snaps onto the grid anchored at `min` and then
//!   clamps.
//! - An out-of-range `set` is rejected rather than clamped, so a caller learns it asked for
//!   something impossible instead of silently getting a different number. `increment` and
//!   `decrement` clamp, because saturating at a bound is the expected behaviour of a stepper.
//! - One critical section covers the whole update: read → validate → compute → build the
//!   payload → emit → store, all while the per-helper `parking_lot` guard is held. Emitting
//!   under the guard is safe (`emit` is synchronous and non-blocking, the bus only enqueues
//!   into route queues and never calls back into adapter code, and no `.await` is involved) and
//!   it is what guarantees that two concurrent writes can never leave the retained Fact
//!   opposite to the stored value. The value is stored only after the emit succeeded, so a
//!   refused emit (rate limit, exhausted hop budget) leaves the stored value and the retained
//!   Fact in agreement and a caller retry of a step applies it once, not twice.
//! - A Request that leaves the value unchanged emits nothing; the retained Fact already
//!   carries it.

use std::sync::Arc;

use parking_lot::Mutex;
use serde_json::{json, Value};
use totem_adapter_sdk::{
    AdapterAppBuilder, AdapterRuntime, HandlerResponse, RequestContext, SdkResult,
};

use crate::error::{HelpersError, HelpersResult};
use crate::schemas::{InputNumberRequest, InputNumberState, NumberAction};
use crate::store::{HelperStore, KeptHelper};
use crate::{config, names, schemas};

/// Maximum length of a helper's unit label, in characters.
const MAX_UNIT_LEN: usize = 32;

/// Configuration for one input number helper.
#[derive(Debug, Clone)]
pub struct InputNumberConfig {
    /// Absolute Thing path of this helper.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Inclusive lower bound.
    pub min: f64,
    /// Inclusive upper bound.
    pub max: f64,
    /// Step granularity; must be finite and greater than zero.
    pub step: f64,
    /// Value held at startup.
    pub initial: f64,
    /// Optional unit label.
    pub unit: Option<String>,
}

impl InputNumberConfig {
    /// Creates an input number config.
    pub fn new(
        path: impl Into<String>,
        name: impl Into<String>,
        min: f64,
        max: f64,
        step: f64,
        initial: f64,
    ) -> Self {
        Self {
            path: path.into(),
            name: name.into(),
            min,
            max,
            step,
            initial,
            unit: None,
        }
    }

    /// Attaches a unit label.
    pub fn with_unit(mut self, unit: impl Into<String>) -> Self {
        self.unit = Some(unit.into());
        self
    }

    /// Validates this helper's own configuration.
    ///
    /// # Errors
    ///
    /// Returns, in order: an invalid-name or invalid-path error; [`HelpersError::NotFinite`]
    /// for a non-finite `min`, `max`, `step` or `initial`; [`HelpersError::Invalid`] for a
    /// `step` that is not greater than zero or a `min` above `max`;
    /// [`HelpersError::OutOfRange`] for an `initial` outside `[min, max]`; and
    /// [`HelpersError::Invalid`] for a unit that is blank, too long or unprintable.
    pub fn validate(&self) -> HelpersResult<()> {
        config::validate_name(&self.name)?;
        // Only the validation matters here; the parsed path is rebuilt by the SDK on mount.
        config::parse_path(&self.path)?;

        for (field, value) in [
            ("min", self.min),
            ("max", self.max),
            ("step", self.step),
            ("initial", self.initial),
        ] {
            if !value.is_finite() {
                return Err(HelpersError::NotFinite { field });
            }
        }

        if self.step <= 0.0 {
            return Err(HelpersError::Invalid(
                "step must be greater than zero".to_owned(),
            ));
        }
        if self.min > self.max {
            return Err(HelpersError::Invalid(format!(
                "min {} must not exceed max {}",
                self.min, self.max
            )));
        }
        if self.initial < self.min || self.initial > self.max {
            return Err(HelpersError::OutOfRange {
                field: "initial",
                value: self.initial,
                min: self.min,
                max: self.max,
            });
        }
        if let Some(unit) = self.unit.as_deref() {
            validate_unit(unit)?;
        }
        Ok(())
    }
}

/// Validates an optional unit label: not blank, at most [`MAX_UNIT_LEN`] characters and free
/// of control characters, so it can never corrupt a rendered state or a log line.
fn validate_unit(unit: &str) -> HelpersResult<()> {
    let trimmed = unit.trim();
    if trimmed.is_empty() {
        return Err(HelpersError::Invalid("unit must not be empty".to_owned()));
    }
    if trimmed.chars().count() > MAX_UNIT_LEN {
        return Err(HelpersError::Invalid(format!(
            "unit must be at most {MAX_UNIT_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(HelpersError::Invalid(
            "unit must not contain control characters".to_owned(),
        ));
    }
    Ok(())
}

/// Clamps `value` into `[min, max]` without ever panicking.
///
/// [`f64::clamp`] panics when `min > max` or a bound is `NaN`, which a public function must
/// never do, so the comparison is written by hand. Inverted or `NaN` bounds cannot describe a
/// real range, so `max` is returned as the only defensible answer.
fn clamp_or_max(value: f64, min: f64, max: f64) -> f64 {
    if min.is_nan() || max.is_nan() || min > max {
        return max;
    }
    let clamped = if value < min {
        min
    } else if value > max {
        max
    } else {
        value
    };
    if clamped.is_finite() {
        clamped
    } else {
        max
    }
}

/// Snaps `value` onto the step grid anchored at `min`, then clamps it into `[min, max]`.
///
/// The grid is `min + k * step` for whole `k`, so `min` itself is always on it and rounding is
/// half-away-from-zero on the step count. This function is total: for any `f64` inputs it
/// returns without panicking.
///
/// - A non-finite `value` cannot be placed, so `min` is returned.
/// - A non-finite or non-positive `step` describes no grid, so `value` is only clamped.
/// - An overflowing step count or grid point cannot be represented, so `max` is returned.
///
/// # Examples
///
/// ```
/// use totem_adapter_helpers::input_number::snap_to_step;
///
/// assert_eq!(snap_to_step(7.0, 0.0, 10.0, 5.0), 5.0);
/// assert_eq!(snap_to_step(8.0, 0.0, 10.0, 5.0), 10.0);
/// assert_eq!(snap_to_step(1.0, 0.0, 10.0, 0.0), 1.0);
/// ```
pub fn snap_to_step(value: f64, min: f64, max: f64, step: f64) -> f64 {
    if !value.is_finite() {
        return min;
    }
    if !step.is_finite() || step <= 0.0 {
        return clamp_or_max(value, min, max);
    }
    let steps = ((value - min) / step).round();
    if !steps.is_finite() {
        return max;
    }
    let snapped = min + steps * step;
    if !snapped.is_finite() {
        return max;
    }
    clamp_or_max(snapped, min, max)
}

/// Computes the value a validated Request asks for, without touching any shared state.
///
/// `current` is the value held right now; the returned value is what should be stored. Any
/// error means the Request is rejected and the caller must leave its state untouched.
fn next_value(
    current: f64,
    request: &InputNumberRequest,
    min: f64,
    max: f64,
    step: f64,
) -> HelpersResult<f64> {
    match request.action {
        NumberAction::Set => {
            let value = request
                .value
                .ok_or_else(|| HelpersError::MissingValue("set requires a value".to_owned()))?;
            if !value.is_finite() {
                return Err(HelpersError::NotFinite { field: "value" });
            }
            if value < min || value > max {
                return Err(HelpersError::OutOfRange {
                    field: "value",
                    value,
                    min,
                    max,
                });
            }
            Ok(snap_to_step(value, min, max, step))
        }
        // A number moves by its own step; an amount given with a step is refused rather than
        // silently ignored.
        NumberAction::Increment | NumberAction::Decrement if request.value.is_some() => {
            Err(HelpersError::Invalid(
                "a value is only taken with set: increment and decrement move by the number's own step"
                    .to_owned(),
            ))
        }
        NumberAction::Increment => {
            let candidate = current + step;
            // An overflowing sum cannot be snapped meaningfully; saturate at the top bound.
            Ok(if candidate.is_finite() {
                snap_to_step(candidate, min, max, step)
            } else {
                max
            })
        }
        NumberAction::Decrement => {
            let candidate = current - step;
            Ok(if candidate.is_finite() {
                snap_to_step(candidate, min, max, step)
            } else {
                min
            })
        }
    }
}

/// Builds the state Fact payload for `value` under this helper's fixed bounds.
fn state_payload(
    value: f64,
    min: f64,
    max: f64,
    step: f64,
    unit: Option<String>,
) -> InputNumberState {
    InputNumberState {
        value,
        min,
        max,
        step,
        unit,
    }
}

/// Applies one Request to the shared state inside a single critical section and returns the
/// state to answer with.
///
/// The guard is taken once and held across read → validate → compute → build the payload →
/// emit → store. Emitting while the guard is held is deliberate and safe: `emit` is synchronous
/// and non-blocking (the bus only validates the event and enqueues it into route queues), it
/// never re-enters adapter code, and no `.await` happens while the guard is held, so there is
/// no deadlock and no lock-ordering hazard. What it buys is ordering: with a split critical
/// section two concurrent writes could emit their retained Facts in the opposite order to the
/// values they stored, and a later identical write would then look "unchanged" and never
/// correct it.
///
/// The emit runs before the store and the value is stored only when the emit succeeded, so a
/// refused emit leaves the stored value and the retained Fact in agreement and a caller retry
/// applies its step exactly once instead of twice.
///
/// # Errors
///
/// Returns the validation failure as an [`SdkError`](totem_adapter_sdk::SdkError) carrying the
/// stable [`HelpersError::code`], or the error `emit` reported; neither stores anything.
fn commit_request<F>(
    state: &Mutex<f64>,
    request: &InputNumberRequest,
    min: f64,
    max: f64,
    step: f64,
    unit: Option<String>,
    emit: F,
) -> SdkResult<InputNumberState>
where
    F: FnOnce(&InputNumberState) -> SdkResult<()>,
{
    let mut guard = state.lock();
    // `next_value` returns before anything is stored or emitted on any rejection, so a failed
    // validation cannot leave a half-applied write behind.
    let next = next_value(*guard, request, min, max, step)?;
    let changed = next != *guard;
    let snapshot = state_payload(next, min, max, step, unit);
    if changed {
        emit(&snapshot)?;
    }
    // Stored only now that the retained Fact carries `next`; an unchanged write stores the value
    // it already holds.
    *guard = next;
    Ok(snapshot)
}

/// Applies one Request to the shared state, emits the new state Fact and answers.
///
/// The whole update happens inside [`commit_request`]'s critical section, so the guard is never
/// held across an `.await`.
#[allow(clippy::too_many_arguments)]
async fn handle_request(
    req: RequestContext<()>,
    state: Arc<Mutex<f64>>,
    request: InputNumberRequest,
    min: f64,
    max: f64,
    step: f64,
    unit: Option<String>,
    kept: KeptHelper,
) -> SdkResult<HandlerResponse> {
    // Kept on disk first: a change that could not be kept is refused and the number keeps its
    // value.
    let snapshot = kept
        .change(
            || {
                let current = *state.lock();
                let next = next_value(current, &request, min, max, step)?;
                Ok((next != current).then(|| json!({ "value": next })))
            },
            || {
                // Causal link back to the Request keeps the fact traceable in the provenance chain.
                commit_request(&state, &request, min, max, step, unit, |snapshot| {
                    req.emit_typed_fact_caused_by(snapshot).map(|_id| ())
                })
            },
        )
        .await?;
    HandlerResponse::typed(&snapshot)
}

/// The value an input number starts with: what it held before the restart, snapped onto the
/// configured range and step, else its setting.
fn starting_value(cfg: &InputNumberConfig, store: &HelperStore) -> f64 {
    let saved = store
        .saved(&cfg.path)
        .and_then(|saved| saved.get("value").and_then(Value::as_f64))
        .filter(|value| value.is_finite() && *value >= cfg.min && *value <= cfg.max);
    snap_to_step(saved.unwrap_or(cfg.initial), cfg.min, cfg.max, cfg.step)
}

/// Registers one input number helper on `builder`, keeping its value only while it runs.
///
/// # Errors
///
/// See [`install_with_store`].
pub fn install(
    builder: AdapterAppBuilder,
    cfg: &InputNumberConfig,
) -> SdkResult<AdapterAppBuilder> {
    install_with_store(builder, cfg, Arc::new(HelperStore::in_memory()))
}

/// Registers one input number helper on `builder`, starting from the value `store` kept and
/// keeping every change there.
///
/// Schemas are registered centrally by [`crate::adapter::build_adapter`], so this only mounts
/// the Thing, publishes the initial retained state and installs the Request handler.
///
/// # Errors
///
/// Returns [`totem_adapter_sdk::SdkError`] when the path cannot be mounted or a route cannot
/// be registered.
pub fn install_with_store(
    builder: AdapterAppBuilder,
    cfg: &InputNumberConfig,
    store: Arc<HelperStore>,
) -> SdkResult<AdapterAppBuilder> {
    let (min, max, step) = (cfg.min, cfg.max, cfg.step);
    let unit = cfg.unit.clone();
    let state: Arc<Mutex<f64>> = Arc::new(Mutex::new(starting_value(cfg, &store)));
    let path = cfg.path.clone();

    let init_state = Arc::clone(&state);
    let init_path = cfg.path.clone();
    let init_unit = unit.clone();
    let init_name = cfg.name.clone();
    let builder = builder
        .mount_thing(
            &cfg.path,
            vec![schemas::helper_number(), names::name()],
            // Its own state report too, so a scene that kept it can put it back.
            vec![schemas::helper_number_request(), schemas::helper_number()],
        )?
        .on_init(move |rt: AdapterRuntime<()>| {
            let state = Arc::clone(&init_state);
            let path = init_path.clone();
            let unit = init_unit.clone();
            let name = init_name.clone();
            async move {
                let Some(thing) = rt.thing(&path) else {
                    tracing::error!(
                        path = %path,
                        "A number in the hub is not set up; its first value was not published"
                    );
                    return Ok(());
                };
                names::publish(&thing, &name)?;
                // Seeded while the guard is held, so a Request that is already in flight during
                // startup can never be overtaken by the initial Fact. `emit` is synchronous and
                // never re-enters adapter code.
                let guard = state.lock();
                let value = *guard;
                thing.emit_typed(&state_payload(value, min, max, step, unit))?;
                drop(guard);
                Ok(())
            }
        });

    let put_back_state = Arc::clone(&state);
    let put_back_unit = unit.clone();
    let kept_helper = KeptHelper::new(store, path);
    let put_back_kept = kept_helper.clone();
    let builder = builder.on_request::<InputNumberState, _, _>(
        &cfg.path,
        schemas::helper_number(),
        move |req: RequestContext<()>, kept: InputNumberState| {
            let state = Arc::clone(&put_back_state);
            let unit = put_back_unit.clone();
            let kept_helper = put_back_kept.clone();
            // The kept value is set as it would be asked for: within this number's own range
            // and step, whatever range the scene saw.
            let request = InputNumberRequest {
                action: NumberAction::Set,
                value: Some(kept.value),
            };
            async move { handle_request(req, state, request, min, max, step, unit, kept_helper).await }
        },
    )?;

    builder.on_request::<InputNumberRequest, _, _>(
        &cfg.path,
        schemas::helper_number_request(),
        move |req: RequestContext<()>, payload: InputNumberRequest| {
            let state = Arc::clone(&state);
            let unit = unit.clone();
            let kept_helper = kept_helper.clone();
            async move { handle_request(req, state, payload, min, max, step, unit, kept_helper).await }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(min: f64, max: f64, step: f64, initial: f64) -> InputNumberConfig {
        InputNumberConfig::new("/helpers/target", "Target", min, max, step, initial)
    }

    #[test]
    fn starts_from_the_value_kept_before_a_restart_while_it_is_still_allowed() {
        let store = HelperStore::in_memory();
        let target = cfg(0.0, 100.0, 1.0, 20.0);
        assert_eq!(starting_value(&target, &store), 20.0);
        store.save("/helpers/target", json!({ "value": 42.0 }));
        assert_eq!(starting_value(&target, &store), 42.0);
        // Settings narrowed since: a kept value outside the bounds is not used.
        assert_eq!(starting_value(&cfg(0.0, 30.0, 1.0, 20.0), &store), 20.0);
        // A coarser step snaps the kept value onto it.
        assert_eq!(starting_value(&cfg(0.0, 100.0, 5.0, 20.0), &store), 40.0);
        store.save("/helpers/target", json!({ "value": "lots" }));
        assert_eq!(starting_value(&target, &store), 20.0);
    }

    fn set(value: f64) -> InputNumberRequest {
        InputNumberRequest {
            action: NumberAction::Set,
            value: Some(value),
        }
    }

    fn act(action: NumberAction) -> InputNumberRequest {
        InputNumberRequest {
            action,
            value: None,
        }
    }

    // ----- snap_to_step ---------------------------------------------------

    #[test]
    fn snaps_onto_the_grid_anchored_at_min() {
        assert_eq!(snap_to_step(7.0, 0.0, 100.0, 5.0), 5.0);
        assert_eq!(snap_to_step(8.0, 0.0, 100.0, 5.0), 10.0);
        // The anchor matters: with min 1 the grid is 1, 3, 5, ...
        assert_eq!(snap_to_step(4.0, 1.0, 100.0, 2.0), 5.0);
        assert_eq!(snap_to_step(1.0, 1.0, 100.0, 2.0), 1.0);
    }

    #[test]
    fn rounding_is_half_away_from_zero_on_the_step_count() {
        assert_eq!(snap_to_step(2.5, 0.0, 100.0, 1.0), 3.0);
        assert_eq!(snap_to_step(0.4, 0.0, 100.0, 1.0), 0.0);
        assert_eq!(snap_to_step(0.6, 0.0, 100.0, 1.0), 1.0);
        // The tie-break applies to the step count measured from `min`, not to the value
        // itself: -2.5 is 7.5 steps above -10, which rounds to 8 steps, landing on -2.
        assert_eq!(snap_to_step(-2.5, -10.0, 10.0, 1.0), -2.0);
    }

    #[test]
    fn clamps_into_the_configured_bounds() {
        assert_eq!(snap_to_step(1000.0, 0.0, 10.0, 1.0), 10.0);
        assert_eq!(snap_to_step(-1000.0, 0.0, 10.0, 1.0), 0.0);
        // Rounding past the top bound is clamped, not wrapped.
        assert_eq!(snap_to_step(9.6, 0.0, 9.5, 1.0), 9.5);
    }

    #[test]
    fn a_degenerate_range_is_still_total() {
        assert_eq!(snap_to_step(5.0, 3.0, 3.0, 1.0), 3.0);
        assert_eq!(snap_to_step(-5.0, 3.0, 3.0, 1.0), 3.0);
    }

    #[test]
    fn non_finite_values_return_min() {
        assert_eq!(snap_to_step(f64::NAN, 2.0, 10.0, 1.0), 2.0);
        assert_eq!(snap_to_step(f64::INFINITY, 2.0, 10.0, 1.0), 2.0);
        assert_eq!(snap_to_step(f64::NEG_INFINITY, 2.0, 10.0, 1.0), 2.0);
    }

    #[test]
    fn a_missing_grid_only_clamps() {
        assert_eq!(snap_to_step(4.7, 0.0, 10.0, 0.0), 4.7);
        assert_eq!(snap_to_step(4.7, 0.0, 10.0, -1.0), 4.7);
        assert_eq!(snap_to_step(4.7, 0.0, 10.0, f64::NAN), 4.7);
        assert_eq!(snap_to_step(4.7, 0.0, 10.0, f64::INFINITY), 4.7);
        assert_eq!(snap_to_step(99.0, 0.0, 10.0, 0.0), 10.0);
    }

    #[test]
    fn huge_values_and_tiny_steps_stay_finite_and_inside_bounds() {
        let snapped = snap_to_step(f64::MAX, 0.0, 10.0, 1.0);
        assert!(snapped.is_finite());
        assert_eq!(snapped, 10.0);

        let tiny = snap_to_step(5.0, 0.0, 10.0, f64::MIN_POSITIVE);
        assert!(tiny.is_finite(), "{tiny}");
        assert!((0.0..=10.0).contains(&tiny), "{tiny}");

        let wide = snap_to_step(0.0, f64::MIN, f64::MAX, 1.0);
        assert!(wide.is_finite(), "{wide}");
        assert_eq!(wide, 0.0);

        // Inverted bounds must not panic even with a valid grid.
        assert_eq!(snap_to_step(5.0, 10.0, 0.0, 1.0), 0.0);
    }

    // ----- validate -------------------------------------------------------

    #[test]
    fn accepts_a_plain_configuration() {
        assert!(cfg(0.0, 100.0, 1.0, 50.0).validate().is_ok());
        assert!(cfg(0.0, 100.0, 1.0, 50.0)
            .with_unit("percent")
            .validate()
            .is_ok());
        // Bounds are inclusive at both ends.
        assert!(cfg(0.0, 10.0, 0.5, 0.0).validate().is_ok());
        assert!(cfg(0.0, 10.0, 0.5, 10.0).validate().is_ok());
    }

    #[test]
    fn rejects_a_bad_name_or_path() {
        let mut bad_name = cfg(0.0, 1.0, 1.0, 0.0);
        bad_name.name = "  ".to_owned();
        assert!(matches!(
            bad_name.validate().unwrap_err(),
            HelpersError::InvalidName(_)
        ));
        let mut bad_path = cfg(0.0, 1.0, 1.0, 0.0);
        bad_path.path = "helpers/target".to_owned();
        assert!(matches!(
            bad_path.validate().unwrap_err(),
            HelpersError::InvalidPath { .. }
        ));
    }

    #[test]
    fn rejects_non_finite_bounds_and_initial() {
        for (field, bad) in [
            (
                "min",
                InputNumberConfig {
                    min: f64::NAN,
                    ..cfg(0.0, 1.0, 1.0, 0.0)
                },
            ),
            (
                "max",
                InputNumberConfig {
                    max: f64::INFINITY,
                    ..cfg(0.0, 1.0, 1.0, 0.0)
                },
            ),
            (
                "step",
                InputNumberConfig {
                    step: f64::NAN,
                    ..cfg(0.0, 1.0, 1.0, 0.0)
                },
            ),
            (
                "initial",
                InputNumberConfig {
                    initial: f64::NEG_INFINITY,
                    ..cfg(0.0, 1.0, 1.0, 0.0)
                },
            ),
        ] {
            assert!(
                matches!(bad.validate().unwrap_err(), HelpersError::NotFinite { field: f } if f == field),
                "expected {field} to be rejected as non-finite"
            );
        }
    }

    #[test]
    fn rejects_a_step_that_is_not_positive() {
        assert!(matches!(
            cfg(0.0, 10.0, 0.0, 0.0).validate().unwrap_err(),
            HelpersError::Invalid(_)
        ));
        assert!(matches!(
            cfg(0.0, 10.0, -1.0, 0.0).validate().unwrap_err(),
            HelpersError::Invalid(_)
        ));
    }

    #[test]
    fn rejects_min_above_max() {
        let err = cfg(10.0, 0.0, 1.0, 5.0).validate().unwrap_err();
        assert!(matches!(err, HelpersError::Invalid(_)), "{err:?}");
        assert!(err.to_string().contains("must not exceed max"), "{err}");
    }

    #[test]
    fn rejects_an_initial_outside_the_bounds() {
        assert!(matches!(
            cfg(0.0, 10.0, 1.0, 11.0).validate().unwrap_err(),
            HelpersError::OutOfRange {
                field: "initial",
                ..
            }
        ));
        assert!(matches!(
            cfg(0.0, 10.0, 1.0, -0.5).validate().unwrap_err(),
            HelpersError::OutOfRange {
                field: "initial",
                ..
            }
        ));
    }

    #[test]
    fn rejects_a_bad_unit() {
        assert!(matches!(
            cfg(0.0, 10.0, 1.0, 0.0)
                .with_unit("  ")
                .validate()
                .unwrap_err(),
            HelpersError::Invalid(_)
        ));
        assert!(matches!(
            cfg(0.0, 10.0, 1.0, 0.0)
                .with_unit("a".repeat(MAX_UNIT_LEN + 1))
                .validate()
                .unwrap_err(),
            HelpersError::Invalid(_)
        ));
        assert!(matches!(
            cfg(0.0, 10.0, 1.0, 0.0)
                .with_unit("per\ncent")
                .validate()
                .unwrap_err(),
            HelpersError::Invalid(_)
        ));
        // Exactly at the limit is fine.
        assert!(cfg(0.0, 10.0, 1.0, 0.0)
            .with_unit("a".repeat(MAX_UNIT_LEN))
            .validate()
            .is_ok());
    }

    // ----- next_value -----------------------------------------------------

    #[test]
    fn set_snaps_onto_the_grid() {
        let next = next_value(0.0, &set(7.4), 0.0, 100.0, 5.0).expect("valid set");
        assert_eq!(next, 5.0);
        let next = next_value(0.0, &set(7.6), 0.0, 100.0, 5.0).expect("valid set");
        assert_eq!(next, 10.0);
    }

    #[test]
    fn set_requires_a_finite_in_range_value() {
        assert!(matches!(
            next_value(0.0, &act(NumberAction::Set), 0.0, 10.0, 1.0).unwrap_err(),
            HelpersError::MissingValue(_)
        ));
        assert!(matches!(
            next_value(0.0, &set(f64::NAN), 0.0, 10.0, 1.0).unwrap_err(),
            HelpersError::NotFinite { field: "value" }
        ));
        assert!(matches!(
            next_value(0.0, &set(f64::INFINITY), 0.0, 10.0, 1.0).unwrap_err(),
            HelpersError::NotFinite { field: "value" }
        ));
        // Out of range is rejected, never clamped into place.
        assert!(matches!(
            next_value(5.0, &set(11.0), 0.0, 10.0, 1.0).unwrap_err(),
            HelpersError::OutOfRange { field: "value", .. }
        ));
        assert!(matches!(
            next_value(5.0, &set(-1.0), 0.0, 10.0, 1.0).unwrap_err(),
            HelpersError::OutOfRange { field: "value", .. }
        ));
    }

    #[test]
    fn increment_and_decrement_clamp_at_the_bounds() {
        assert_eq!(
            next_value(9.0, &act(NumberAction::Increment), 0.0, 10.0, 1.0).expect("increment"),
            10.0
        );
        assert_eq!(
            next_value(10.0, &act(NumberAction::Increment), 0.0, 10.0, 1.0).expect("increment"),
            10.0
        );
        assert_eq!(
            next_value(1.0, &act(NumberAction::Decrement), 0.0, 10.0, 1.0).expect("decrement"),
            0.0
        );
        assert_eq!(
            next_value(0.0, &act(NumberAction::Decrement), 0.0, 10.0, 1.0).expect("decrement"),
            0.0
        );
    }

    #[test]
    fn stepping_from_an_off_grid_value_realigns_to_the_grid() {
        // 4.2 is not on the 5-step grid; one increment lands on the grid, not on 9.2.
        assert_eq!(
            next_value(4.2, &act(NumberAction::Increment), 0.0, 100.0, 5.0).expect("increment"),
            10.0
        );
    }

    #[test]
    fn an_overflowing_step_saturates() {
        let next =
            next_value(f64::MAX, &act(NumberAction::Increment), 0.0, 10.0, 1.0).expect("increment");
        assert!(next.is_finite());
        assert_eq!(next, 10.0);
        let next =
            next_value(f64::MIN, &act(NumberAction::Decrement), 0.0, 10.0, 1.0).expect("decrement");
        assert!(next.is_finite());
        assert_eq!(next, 0.0);
    }

    #[test]
    fn an_unchanged_write_is_detected() {
        // 9.6 snapped onto the 5-step grid is 10.0, which is what is already held.
        let current = 10.0;
        let next = next_value(current, &set(9.6), 0.0, 10.0, 5.0).expect("valid set");
        assert_eq!(next, current);
    }

    #[test]
    fn state_payload_carries_the_bounds_and_unit() {
        let payload = state_payload(5.0, 0.0, 10.0, 1.0, Some("percent".to_owned()));
        let value = serde_json::to_value(&payload).expect("serializable");
        assert_eq!(value["value"], serde_json::json!(5.0));
        assert_eq!(value["min"], serde_json::json!(0.0));
        assert_eq!(value["max"], serde_json::json!(10.0));
        assert_eq!(value["step"], serde_json::json!(1.0));
        assert_eq!(value["unit"], serde_json::json!("percent"));

        let bare = state_payload(5.0, 0.0, 10.0, 1.0, None);
        let value = serde_json::to_value(&bare).expect("serializable");
        assert!(value.get("unit").is_none(), "an absent unit is omitted");
    }

    // ----- commit_request -------------------------------------------------

    /// Sink of every value handed to the emit closure, in the order it was emitted.
    type Recorded = Arc<Mutex<Vec<f64>>>;

    /// Returns a fresh sink plus an emit closure that appends to it and asserts the state guard
    /// is still held while it runs.
    fn recorder(
        state: &Arc<Mutex<f64>>,
    ) -> (Recorded, impl Fn(&InputNumberState) -> SdkResult<()>) {
        let seen: Recorded = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let probe = Arc::clone(state);
        (seen, move |snapshot: &InputNumberState| -> SdkResult<()> {
            assert!(
                probe.try_lock().is_none(),
                "the emit must happen while the state guard is still held"
            );
            sink.lock().push(snapshot.value);
            Ok(())
        })
    }

    #[test]
    fn commit_request_emits_inside_the_guard_and_stores_the_new_value() {
        let state = Arc::new(Mutex::new(0.0));
        let (seen, emit) = recorder(&state);

        let snapshot =
            commit_request(&state, &set(7.0), 0.0, 100.0, 5.0, None, emit).expect("valid set");

        assert_eq!(snapshot.value, 5.0, "7.0 snaps onto the 5-step grid");
        assert_eq!(*state.lock(), 5.0, "the target must be stored");
        assert_eq!(*seen.lock(), vec![5.0], "exactly one Fact");
    }

    #[test]
    fn commit_request_stays_silent_when_the_value_does_not_change() {
        let state = Arc::new(Mutex::new(10.0));
        let (seen, emit) = recorder(&state);

        // 9.6 snapped onto the 5-step grid is 10.0, which is what is already held.
        let snapshot =
            commit_request(&state, &set(9.6), 0.0, 10.0, 5.0, None, emit).expect("valid set");

        assert_eq!(snapshot.value, 10.0);
        assert!(
            seen.lock().is_empty(),
            "an unchanged write must emit nothing"
        );
    }

    #[test]
    fn commit_request_rejects_a_request_without_storing_or_emitting() {
        let state = Arc::new(Mutex::new(5.0));
        let (seen, emit) = recorder(&state);

        let err = commit_request(&state, &set(11.0), 0.0, 10.0, 1.0, None, emit).unwrap_err();

        assert_eq!(err.error_code(), "out_of_range");
        assert_eq!(*state.lock(), 5.0, "a rejected Request must not mutate");
        assert!(seen.lock().is_empty(), "a rejected Request must not emit");
    }

    #[test]
    fn commit_request_does_not_store_when_the_emit_is_refused() {
        let state = Arc::new(Mutex::new(0.0));

        let err = commit_request(
            &state,
            &act(NumberAction::Increment),
            0.0,
            10.0,
            1.0,
            None,
            |_snapshot| {
                Err(totem_adapter_sdk::SdkError::handler(
                    "rate_limited",
                    "bus refused the Fact",
                ))
            },
        )
        .unwrap_err();

        assert_eq!(err.error_code(), "rate_limited");
        assert_eq!(
            *state.lock(),
            0.0,
            "a refused emit must leave the stored value and the retained Fact in agreement"
        );
        // The step was never applied, so a caller retry applies it exactly once.
        let (seen, emit) = recorder(&state);
        commit_request(
            &state,
            &act(NumberAction::Increment),
            0.0,
            10.0,
            1.0,
            None,
            emit,
        )
        .expect("retry");
        assert_eq!(*state.lock(), 1.0);
        assert_eq!(*seen.lock(), vec![1.0]);
    }

    #[test]
    fn commit_request_is_atomic_so_concurrent_steps_never_lose_or_reorder_one() {
        let state = Arc::new(Mutex::new(0.0));
        let seen: Recorded = Arc::new(Mutex::new(Vec::new()));

        let mut workers = Vec::new();
        for _ in 0..8 {
            let state = Arc::clone(&state);
            let seen = Arc::clone(&seen);
            workers.push(std::thread::spawn(move || {
                for _ in 0..50 {
                    let sink = Arc::clone(&seen);
                    commit_request(
                        &state,
                        &act(NumberAction::Increment),
                        0.0,
                        1_000.0,
                        1.0,
                        None,
                        move |snapshot| {
                            sink.lock().push(snapshot.value);
                            Ok(())
                        },
                    )
                    .expect("increment");
                }
            }));
        }
        for worker in workers {
            worker.join().expect("worker");
        }

        assert_eq!(*state.lock(), 400.0, "no increment may be lost");
        let expected: Vec<f64> = (1..=400).map(f64::from).collect();
        assert_eq!(
            *seen.lock(),
            expected,
            "each Fact must carry the value stored in its own critical section"
        );
    }
}
