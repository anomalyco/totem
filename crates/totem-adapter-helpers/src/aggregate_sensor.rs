//! Aggregate sensor: a read-only min/max/mean/sum view over several numeric sources.
//!
//! An aggregate sensor is a *derived sensor*: it owns one Thing that emits a retained
//! `derived.aggregate@1` Fact and accepts **no** Requests. It only observes its sources'
//! Facts and emits its own state; it never writes another adapter's state.
//!
//! Each source is observed by its own background task. A source's retained state arrives
//! immediately on subscribe, so the aggregate converges to the full set without waiting for
//! the sources to report again.
//!
//! # Causality and provenance
//!
//! Every aggregate Fact published in reaction to a source Fact is emitted with
//! [`ThingHandle::emit_caused_by`], so it inherits that source Fact's `trace_id`, `caused_by`,
//! remaining hop budget, `visited_buses` and (monotonically) its provenance. A derived Fact is
//! therefore never a fresh root: `totem-core`'s loop detection still sees the whole chain
//! (source Fact -> aggregate Fact -> Flow -> source Request -> source Fact runs out of hops
//! instead of resetting to 16), and a downstream `deny_tainted_llm` grant still matches state
//! derived from an LLM-agent principal. The only root Fact is the initial one published by
//! `on_init`, which has no triggering event to inherit from.
//!
//! # Concurrency
//!
//! An update and its emit happen inside **one** `parking_lot` guard: read the source value,
//! recompute, compare with the last published payload, emit, and only then record what was
//! published. `emit` is synchronous and non-blocking and the bus never calls back into adapter
//! code, so holding the guard across it is safe; no `.await` ever happens under the guard.
//! Doing it in one critical section is what keeps the retained Fact consistent: two concurrent
//! source observers can no longer publish snapshots out of order (which used to leave a stale
//! retained Fact that deduplication then suppressed), and a failed emit is not recorded as
//! published, so it is retried on the next source Fact.
//!
//! [`ThingHandle::emit_caused_by`]: totem_adapter_sdk::ThingHandle::emit_caused_by

use std::collections::BTreeMap;
use std::sync::Arc;

use parking_lot::Mutex;
use serde_json::Value;
use totem_adapter_sdk::{AdapterAppBuilder, AdapterRuntime, SdkError, SdkResult};
use totem_adapter_sdk::totem_core::{DeliveryClass, EventId, EventKind, SchemaName, SchemaPattern};

use crate::config::{parse_path, validate_name, MAX_AGGREGATE_SOURCES};
use crate::error::{HelpersError, HelpersResult};
use crate::schemas;

/// Maximum length of a source payload field name.
const MAX_SOURCE_FIELD_LEN: usize = 64;

/// Maximum length of an aggregate unit label.
const MAX_UNIT_LEN: usize = 32;

/// One numeric source an aggregate sensor tracks.
#[derive(Debug, Clone)]
pub struct AggregateSource {
    /// Absolute path of the source Thing.
    pub path: String,
    /// Schema the source reports under.
    pub schema: SchemaName,
    /// Payload field holding the numeric value.
    pub field: String,
}

impl AggregateSource {
    /// Creates a source with an explicit schema and field.
    pub fn new(path: impl Into<String>, schema: SchemaName, field: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            schema,
            field: field.into(),
        }
    }

    /// Source reporting `temperature@1` / `celsius`.
    pub fn temperature(path: impl Into<String>) -> Self {
        Self::new(path, totem_adapter_sdk::schemas::temperature(), "celsius")
    }

    /// Source reporting `humidity@1` / `percent`.
    pub fn humidity(path: impl Into<String>) -> Self {
        Self::new(path, totem_adapter_sdk::schemas::humidity(), "percent")
    }

    /// Source reporting `power@1` / `watts`.
    pub fn power(path: impl Into<String>) -> Self {
        Self::new(path, static_schema_name("power@1"), "watts")
    }

    /// Source reporting `energy@1` / `kwh`.
    pub fn energy(path: impl Into<String>) -> Self {
        Self::new(path, static_schema_name("energy@1"), "kwh")
    }

    /// Source reporting `brightness@1` / `level`.
    pub fn brightness(path: impl Into<String>) -> Self {
        Self::new(path, totem_adapter_sdk::schemas::brightness(), "level")
    }

    /// Validates this source.
    ///
    /// # Errors
    ///
    /// Returns [`HelpersError::InvalidPath`] / [`HelpersError::TooMany`] for an unusable path
    /// and [`HelpersError::Invalid`] for a field name that is empty, over-long or contains
    /// anything other than ASCII alphanumerics, `_`, `.` and `-`.
    pub fn validate(&self) -> HelpersResult<()> {
        parse_path(&self.path)?;
        if self.field.is_empty()
            || self.field.len() > MAX_SOURCE_FIELD_LEN
            || !self
                .field
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        {
            return Err(HelpersError::Invalid(format!(
                "invalid source field '{}'",
                self.field
            )));
        }
        Ok(())
    }
}

/// Parses a compile-time-constant schema name without ever panicking.
///
/// Every `raw` passed here is a `&'static str` literal in this module that satisfies
/// `SchemaName`'s grammar, so the error branch is unreachable in practice. It is still
/// handled without a panic: the failure is logged and a reserved-but-valid name is returned
/// so a bad literal degrades into a source that observes nothing rather than a crashed
/// adapter.
fn static_schema_name(raw: &'static str) -> SchemaName {
    match SchemaName::parse(raw) {
        Ok(name) => name,
        Err(err) => {
            tracing::error!(
                schema = raw,
                error = %err,
                "A combined sensor could not read what its sources report"
            );
            SchemaName::adapter_health()
        }
    }
}

/// Configuration for one aggregate sensor.
#[derive(Debug, Clone)]
pub struct AggregateSensorConfig {
    /// Absolute Thing path of the aggregate sensor.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Numeric sources to aggregate.
    pub sources: Vec<AggregateSource>,
    /// Optional unit label.
    pub unit: Option<String>,
}

impl AggregateSensorConfig {
    /// Creates an aggregate sensor config.
    pub fn new(
        path: impl Into<String>,
        name: impl Into<String>,
        sources: Vec<AggregateSource>,
    ) -> Self {
        Self {
            path: path.into(),
            name: name.into(),
            sources,
            unit: None,
        }
    }

    /// Attaches a unit label.
    pub fn with_unit(mut self, unit: impl Into<String>) -> Self {
        self.unit = Some(unit.into());
        self
    }

    /// Validates this sensor's own configuration.
    ///
    /// # Errors
    ///
    /// Returns [`HelpersError::InvalidName`] / [`HelpersError::InvalidPath`] for an unusable
    /// name or path, [`HelpersError::Config`] when there are no sources, when two sources
    /// share a path or when a source is the sensor itself, [`HelpersError::TooMany`] when the
    /// source list exceeds [`MAX_AGGREGATE_SOURCES`], [`HelpersError::Invalid`] for an
    /// unusable source field or unit label, and whatever [`AggregateSource::validate`]
    /// rejects.
    pub fn validate(&self) -> HelpersResult<()> {
        validate_name(&self.name)?;
        parse_path(&self.path)?;

        if self.sources.is_empty() {
            return Err(HelpersError::Config(
                "an aggregate sensor needs at least one source".to_owned(),
            ));
        }
        if self.sources.len() > MAX_AGGREGATE_SOURCES {
            return Err(HelpersError::TooMany {
                what: "aggregate sources",
                actual: self.sources.len(),
                max: MAX_AGGREGATE_SOURCES,
            });
        }

        let mut seen: BTreeMap<&str, ()> = BTreeMap::new();
        for source in &self.sources {
            if source.path == self.path {
                // A sensor observing itself would aggregate its own min/max/mean forever.
                return Err(HelpersError::Config(
                    "an aggregate sensor cannot read itself".to_owned(),
                ));
            }
            if seen.insert(source.path.as_str(), ()).is_some() {
                return Err(HelpersError::Config(format!(
                    "duplicate aggregate source '{}'",
                    source.path
                )));
            }
            source.validate()?;
        }

        if let Some(unit) = &self.unit {
            if unit.trim().is_empty()
                || unit.len() > MAX_UNIT_LEN
                || unit.chars().any(|c| c.is_control())
            {
                return Err(HelpersError::Invalid(format!("invalid unit '{unit}'")));
            }
        }

        Ok(())
    }
}

/// Aggregates one value per source path into the `derived.aggregate@1` payload.
///
/// * `sources` and `count` cover the **finite** entries only: a `NaN` or infinite reading is
///   dropped rather than published, so the payload can never carry a value JSON cannot
///   represent.
/// * `min`, `max` and `mean` are `None` when nothing finite has been reported.
/// * `sum` is `0.0` for an empty set.
/// * If the sum of otherwise finite values still overflows to infinity, `sum` is reported as
///   `0.0` and `min`/`max`/`mean` as `None`: publishing an infinite sum (or a mean derived
///   from it) would be worse than publishing no aggregate at all. `count` and `sources` are
///   still reported so a consumer can see which sources contributed.
/// * `unit` is left `None`; the caller fills it in.
///
/// The `BTreeMap` key order makes `sources` deterministic regardless of arrival order.
pub fn aggregate_values(values: &BTreeMap<String, f64>) -> schemas::AggregateState {
    let mut sources: BTreeMap<String, f64> = BTreeMap::new();
    let mut min: Option<f64> = None;
    let mut max: Option<f64> = None;
    let mut sum = 0.0_f64;

    for (path, value) in values {
        if !value.is_finite() {
            continue;
        }
        sources.insert(path.clone(), *value);
        min = Some(match min {
            Some(current) if current <= *value => current,
            _ => *value,
        });
        max = Some(match max {
            Some(current) if current >= *value => current,
            _ => *value,
        });
        sum += *value;
    }

    let count = sources.len();

    if !sum.is_finite() {
        return schemas::AggregateState {
            min: None,
            max: None,
            mean: None,
            sum: 0.0,
            count,
            unit: None,
            sources,
        };
    }

    // `count >= 1` here, and a finite sum divided by a count of at least one stays finite.
    let mean = if count == 0 {
        None
    } else {
        Some(sum / count as f64)
    };

    schemas::AggregateState {
        min,
        max,
        mean,
        sum,
        count,
        unit: None,
        sources,
    }
}

/// State shared by every source observer of one aggregate sensor.
///
/// # Invariants
///
/// * `values` holds at most one entry per configured source path, and each observer only ever
///   writes its own path, so the map can never grow past [`MAX_AGGREGATE_SOURCES`].
/// * `last_emitted` is the exact JSON of the last Fact the bus **accepted**, so an unchanged
///   aggregate is not re-emitted and a Fact the bus refused is still pending.
#[derive(Debug, Default)]
struct AggregateShared {
    values: BTreeMap<String, f64>,
    last_emitted: Option<Value>,
}

/// Recomputes the `derived.aggregate@1` payload for `values` with `unit` attached.
///
/// Returns the exact JSON that would go on the bus, or `None` when it cannot be serialised so
/// a caller can never publish a half-built aggregate. Pure: it reads `values` only.
fn aggregate_payload(values: &BTreeMap<String, f64>, unit: Option<&str>) -> Option<Value> {
    let mut state = aggregate_values(values);
    state.unit = unit.map(str::to_owned);
    serde_json::to_value(&state).ok()
}

/// Records one source reading in `values` and returns the payload to publish.
///
/// Pure apart from the one insert: each observer only ever writes its own `source_path`, so the
/// map cannot grow past the configured source set. Returns `None` when the recomputed payload
/// cannot be serialised.
fn apply_source_value(
    values: &mut BTreeMap<String, f64>,
    source_path: &str,
    value: f64,
    unit: Option<&str>,
) -> Option<Value> {
    values.insert(source_path.to_owned(), value);
    aggregate_payload(values, unit)
}

/// What one locked update-and-publish attempt did.
#[derive(Debug)]
enum PublishOutcome {
    /// The aggregate changed and the bus accepted the Fact; it is now recorded as published.
    Published,
    /// The aggregate was identical to the last published payload; nothing was emitted.
    Unchanged,
    /// The recomputed payload could not be serialised, so nothing was emitted.
    Unserialisable,
    /// The bus refused the Fact (rate limit, revoked grant, exhausted hop budget, loop
    /// detected). Nothing was recorded, so the next source Fact retries this payload.
    Rejected(SdkError),
}

/// Applies one source reading to `shared` and publishes the result through `emit`.
///
/// The whole read-compute-compare-emit-record sequence runs on the caller's `&mut` borrow of
/// the shared state, i.e. inside a single `parking_lot` guard. That is what enforces two
/// invariants:
///
/// * **No stale retained Fact.** Two observers can no longer interleave "compute, release,
///   emit": the payload that reaches the bus is always the one the shared state was left in,
///   so a later snapshot can never overwrite an earlier one after the fact.
/// * **No lost retry.** `last_emitted` is set only when `emit` returns `Ok`, so a Fact the bus
///   refused is retried on the next source Fact instead of being silently treated as published.
///
/// `emit` is synchronous and non-blocking and the bus never re-enters adapter code, so calling
/// it here — under the caller's guard — cannot deadlock and never spans an `.await`.
fn update_and_publish<F>(
    shared: &mut AggregateShared,
    source_path: &str,
    value: f64,
    unit: Option<&str>,
    emit: F,
) -> PublishOutcome
where
    F: FnOnce(&Value) -> SdkResult<EventId>,
{
    let Some(payload) = apply_source_value(&mut shared.values, source_path, value, unit) else {
        return PublishOutcome::Unserialisable;
    };

    if shared.last_emitted.as_ref() == Some(&payload) {
        return PublishOutcome::Unchanged;
    }

    match emit(&payload) {
        Ok(_) => {
            shared.last_emitted = Some(payload);
            PublishOutcome::Published
        }
        Err(err) => PublishOutcome::Rejected(err),
    }
}

/// Registers one aggregate sensor on `builder`.
///
/// Mounts a read-only Thing (it emits `derived.aggregate@1` and accepts nothing), grants
/// `Receive` on every source path for exactly that source's schema, publishes the initial
/// retained Fact and starts one observer per source.
///
/// Schemas are registered centrally by [`crate::adapter::build_adapter`], so this function
/// registers none.
///
/// # Errors
///
/// Returns [`SdkError`](totem_adapter_sdk::SdkError) when the configuration is invalid, the
/// Thing cannot be mounted or a source grant cannot be declared.
pub fn install(
    builder: AdapterAppBuilder,
    cfg: &AggregateSensorConfig,
) -> SdkResult<AdapterAppBuilder> {
    // Defensive: `build_adapter` validates the whole configuration first, but installing a
    // self-reading sensor directly would make it aggregate its own output.
    cfg.validate()?;

    let shared = Arc::new(Mutex::new(AggregateShared::default()));
    let unit = cfg.unit.clone();
    let sensor_path = cfg.path.clone();

    let mut builder =
        builder.mount_thing(&cfg.path, vec![schemas::derived_aggregate()], Vec::new())?;
    for source in &cfg.sources {
        builder =
            builder.allow_receive(&source.path, SchemaPattern::Exact(source.schema.clone()))?;
    }

    // Publish the initial retained state (count 0, sum 0.0, no sources) before readiness.
    //
    // This Fact has no triggering event, so it stays a root Fact via `emit_typed`; every later
    // Fact is derived from the source Fact that caused it.
    let init_shared = Arc::clone(&shared);
    let init_path = sensor_path.clone();
    let init_unit = unit.clone();
    builder = builder.on_init(move |rt: AdapterRuntime<()>| {
        let shared = Arc::clone(&init_shared);
        let sensor_path = init_path.clone();
        let unit = init_unit.clone();
        async move {
            let Some(thing) = rt.thing(&sensor_path) else {
                tracing::error!(
                    path = %sensor_path,
                    "A combined sensor is not set up in the hub; skipping its first reading"
                );
                return Ok(());
            };
            // Emit under the guard and record the payload only if the bus accepted it, so a
            // refused initial Fact is not mistaken for published state. `emit_typed` is
            // synchronous and never re-enters adapter code, so holding the guard is safe.
            let mut guard = shared.lock();
            let mut state = aggregate_values(&guard.values);
            state.unit = unit;
            let json = match serde_json::to_value(&state) {
                Ok(json) => json,
                Err(err) => {
                    tracing::warn!(path = %sensor_path, error = %err, "failed to serialise initial aggregate state");
                    return Ok(());
                }
            };
            match thing.emit_typed(&state) {
                Ok(_) => guard.last_emitted = Some(json),
                Err(err) => {
                    tracing::warn!(
                        path = %sensor_path,
                        error = %err,
                        "Could not publish a combined sensor's first reading"
                    );
                }
            }
            drop(guard);
            Ok(())
        }
    });

    // One observer per source, so a slow or noisy source can never delay another.
    for source in &cfg.sources {
        let observer_shared = Arc::clone(&shared);
        let observer_sensor_path = sensor_path.clone();
        let observer_unit = unit.clone();
        let source_path = source.path.clone();
        let source_schema = source.schema.clone();
        let source_field = source.field.clone();
        builder = builder.on_run(move |rt: AdapterRuntime<()>| {
            let shared = Arc::clone(&observer_shared);
            let sensor_path = observer_sensor_path.clone();
            let unit = observer_unit.clone();
            let source_path = source_path.clone();
            let source_schema = source_schema.clone();
            let source_field = source_field.clone();
            async move {
                let Some(thing) = rt.thing(&sensor_path) else {
                    tracing::error!(
                        path = %sensor_path,
                        source = %source_path,
                        "A combined sensor is not set up in the hub, so it does not follow its sources"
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
                            // Only Facts carry observations; Requests, Responses and
                            // Rejections are not readings.
                            if !matches!(delivery.event.kind, EventKind::Fact) {
                                continue;
                            }
                            let reading = delivery
                                .event
                                .payload
                                .get(&source_field)
                                .and_then(Value::as_f64);
                            let Some(value) = reading else {
                                tracing::debug!(
                                    path = %delivery.event.path,
                                    field = %source_field,
                                    "source fact carries no numeric field"
                                );
                                continue;
                            };
                            if !value.is_finite() {
                                tracing::debug!(
                                    path = %delivery.event.path,
                                    field = %source_field,
                                    "ignoring non-finite source reading"
                                );
                                continue;
                            }

                            // Update and emit inside ONE guard: recompute, compare with the last
                            // published payload, emit while still holding the guard, and record
                            // the payload only if the bus accepted it. `emit_caused_by` is
                            // synchronous, non-blocking and never re-enters adapter code, so no
                            // `.await` happens under the guard and no deadlock is possible.
                            let outcome = {
                                let mut guard = shared.lock();
                                let outcome = update_and_publish(
                                    &mut guard,
                                    &source_path,
                                    value,
                                    unit.as_deref(),
                                    |payload| {
                                        // Derived, not a fresh root: the aggregate Fact inherits
                                        // this source Fact's trace, causal parent, remaining hop
                                        // budget, visited buses and provenance, so loop detection
                                        // and `deny_tainted_llm` grants still apply to it.
                                        thing.emit_caused_by(
                                            &delivery.event,
                                            schemas::derived_aggregate(),
                                            payload.clone(),
                                        )
                                    },
                                );
                                drop(guard);
                                outcome
                            };
                            match outcome {
                                PublishOutcome::Published | PublishOutcome::Unchanged => {}
                                PublishOutcome::Unserialisable => {
                                    tracing::warn!(
                                        path = %sensor_path,
                                        source = %source_path,
                                        "failed to serialise aggregate state"
                                    );
                                }
                                PublishOutcome::Rejected(err) => {
                                    // Nothing was recorded, so the next source Fact retries.
                                    tracing::warn!(
                                        path = %sensor_path,
                                        source = %source_path,
                                        error = %err,
                                        "Could not publish a combined sensor's reading; it tries again on the next change"
                                    );
                                }
                            }
                        }
                    }
                }
                Ok(())
            }
        });
    }

    Ok(builder)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn values(pairs: &[(&str, f64)]) -> BTreeMap<String, f64> {
        pairs
            .iter()
            .map(|(path, value)| ((*path).to_owned(), *value))
            .collect()
    }

    #[test]
    fn empty_input_aggregates_to_nothing() {
        let state = aggregate_values(&BTreeMap::new());
        assert_eq!(state.count, 0);
        assert_eq!(state.sum, 0.0);
        assert_eq!(state.min, None);
        assert_eq!(state.max, None);
        assert_eq!(state.mean, None);
        assert_eq!(state.unit, None);
        assert!(state.sources.is_empty());
    }

    #[test]
    fn a_single_value_is_its_own_min_max_and_mean() {
        let state = aggregate_values(&values(&[("/home/downstairs/temp", 21.5)]));
        assert_eq!(state.count, 1);
        assert_eq!(state.min, Some(21.5));
        assert_eq!(state.max, Some(21.5));
        assert_eq!(state.mean, Some(21.5));
        assert_eq!(state.sum, 21.5);
    }

    #[test]
    fn several_values_including_negatives_aggregate_correctly() {
        let state = aggregate_values(&values(&[
            ("/home/a", -4.0),
            ("/home/b", 2.0),
            ("/home/c", 8.0),
        ]));
        assert_eq!(state.count, 3);
        assert_eq!(state.min, Some(-4.0));
        assert_eq!(state.max, Some(8.0));
        assert_eq!(state.sum, 6.0);
        assert_eq!(state.mean, Some(2.0));
    }

    #[test]
    fn non_finite_entries_are_skipped() {
        let state = aggregate_values(&values(&[
            ("/home/a", f64::NAN),
            ("/home/b", f64::INFINITY),
            ("/home/c", f64::NEG_INFINITY),
            ("/home/d", 3.0),
        ]));
        assert_eq!(state.count, 1);
        assert_eq!(state.sum, 3.0);
        assert_eq!(state.min, Some(3.0));
        assert_eq!(state.max, Some(3.0));
        assert_eq!(state.mean, Some(3.0));
        assert_eq!(state.sources.len(), 1);
        assert!(state.sources.contains_key("/home/d"));
        assert!(state.sources.values().all(|v| v.is_finite()));
    }

    #[test]
    fn an_overflowing_sum_degrades_to_no_aggregate() {
        let state = aggregate_values(&values(&[("/home/a", f64::MAX), ("/home/b", f64::MAX)]));
        assert_eq!(state.sum, 0.0);
        assert_eq!(state.min, None);
        assert_eq!(state.max, None);
        assert_eq!(state.mean, None);
        // The contributing sources stay visible.
        assert_eq!(state.count, 2);
        assert_eq!(state.sources.len(), 2);
    }

    #[test]
    fn sources_are_ordered_deterministically() {
        let state = aggregate_values(&values(&[
            ("/home/c", 3.0),
            ("/home/a", 1.0),
            ("/home/b", 2.0),
        ]));
        let keys: Vec<&str> = state.sources.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["/home/a", "/home/b", "/home/c"]);
    }

    #[test]
    fn source_constructors_use_the_expected_schema_and_field() {
        let temp = AggregateSource::temperature("/home/downstairs/temp");
        assert_eq!(temp.schema.as_str(), "temperature@1");
        assert_eq!(temp.field, "celsius");

        let humidity = AggregateSource::humidity("/home/downstairs/humidity");
        assert_eq!(humidity.schema.as_str(), "humidity@1");
        assert_eq!(humidity.field, "percent");

        let power = AggregateSource::power("/home/outside/solar");
        assert_eq!(power.schema.as_str(), "power@1");
        assert_eq!(power.field, "watts");

        let energy = AggregateSource::energy("/home/outside/energy");
        assert_eq!(energy.schema.as_str(), "energy@1");
        assert_eq!(energy.field, "kwh");

        let brightness = AggregateSource::brightness("/home/outside/lamp");
        assert_eq!(brightness.schema.as_str(), "brightness@1");
        assert_eq!(brightness.field, "level");

        for source in [temp, humidity, power, energy, brightness] {
            assert!(source.validate().is_ok());
        }
    }

    #[test]
    fn validate_rejects_empty_and_oversized_source_lists() {
        let empty = AggregateSensorConfig::new("/helpers/avg", "Average", Vec::new());
        assert!(matches!(
            empty.validate().unwrap_err(),
            HelpersError::Config(_)
        ));

        let too_many: Vec<AggregateSource> = (0..=MAX_AGGREGATE_SOURCES)
            .map(|i| AggregateSource::temperature(format!("/home/sensor/{i}")))
            .collect();
        let cfg = AggregateSensorConfig::new("/helpers/avg", "Average", too_many);
        assert!(matches!(
            cfg.validate().unwrap_err(),
            HelpersError::TooMany { .. }
        ));
    }

    #[test]
    fn validate_rejects_duplicate_and_self_sources() {
        let duplicate = AggregateSensorConfig::new(
            "/helpers/avg",
            "Average",
            vec![
                AggregateSource::temperature("/home/downstairs/temp"),
                AggregateSource::temperature("/home/downstairs/temp"),
            ],
        );
        assert!(matches!(
            duplicate.validate().unwrap_err(),
            HelpersError::Config(_)
        ));

        let itself = AggregateSensorConfig::new(
            "/helpers/avg",
            "Average",
            vec![AggregateSource::temperature("/helpers/avg")],
        );
        assert!(matches!(
            itself.validate().unwrap_err(),
            HelpersError::Config(_)
        ));
    }

    #[test]
    fn validate_rejects_bad_fields_names_paths_and_units() {
        let bad_field = AggregateSource::new(
            "/home/downstairs/temp",
            totem_adapter_sdk::schemas::temperature(),
            "cel sius",
        );
        assert!(matches!(
            bad_field.validate().unwrap_err(),
            HelpersError::Invalid(_)
        ));

        let empty_field = AggregateSource::new(
            "/home/downstairs/temp",
            totem_adapter_sdk::schemas::temperature(),
            "",
        );
        assert!(matches!(
            empty_field.validate().unwrap_err(),
            HelpersError::Invalid(_)
        ));

        let long_field = AggregateSource::new(
            "/home/downstairs/temp",
            totem_adapter_sdk::schemas::temperature(),
            "a".repeat(MAX_SOURCE_FIELD_LEN + 1),
        );
        assert!(matches!(
            long_field.validate().unwrap_err(),
            HelpersError::Invalid(_)
        ));

        let bad_path = AggregateSource::temperature("home/downstairs/temp");
        assert!(matches!(
            bad_path.validate().unwrap_err(),
            HelpersError::InvalidPath { .. }
        ));

        let bad_name = AggregateSensorConfig::new(
            "/helpers/avg",
            "",
            vec![AggregateSource::temperature("/home/downstairs/temp")],
        );
        assert!(matches!(
            bad_name.validate().unwrap_err(),
            HelpersError::InvalidName(_)
        ));

        let bad_sensor_path = AggregateSensorConfig::new(
            "helpers/avg",
            "Average",
            vec![AggregateSource::temperature("/home/downstairs/temp")],
        );
        assert!(matches!(
            bad_sensor_path.validate().unwrap_err(),
            HelpersError::InvalidPath { .. }
        ));

        let blank_unit = AggregateSensorConfig::new(
            "/helpers/avg",
            "Average",
            vec![AggregateSource::temperature("/home/downstairs/temp")],
        )
        .with_unit("   ");
        assert!(matches!(
            blank_unit.validate().unwrap_err(),
            HelpersError::Invalid(_)
        ));

        let long_unit = AggregateSensorConfig::new(
            "/helpers/avg",
            "Average",
            vec![AggregateSource::temperature("/home/downstairs/temp")],
        )
        .with_unit("u".repeat(MAX_UNIT_LEN + 1));
        assert!(matches!(
            long_unit.validate().unwrap_err(),
            HelpersError::Invalid(_)
        ));

        let control_unit = AggregateSensorConfig::new(
            "/helpers/avg",
            "Average",
            vec![AggregateSource::temperature("/home/downstairs/temp")],
        )
        .with_unit("de\u{7}gC");
        assert!(matches!(
            control_unit.validate().unwrap_err(),
            HelpersError::Invalid(_)
        ));
    }

    #[test]
    fn a_valid_configuration_passes() {
        let cfg = AggregateSensorConfig::new(
            "/helpers/avg",
            "Average Temperature",
            vec![
                AggregateSource::temperature("/home/downstairs/temp"),
                AggregateSource::temperature("/home/upstairs/temp"),
            ],
        )
        .with_unit("°C");
        assert!(cfg.validate().is_ok());
    }

    // -----------------------------------------------------------------------
    // Locked update-and-publish
    // -----------------------------------------------------------------------

    #[test]
    fn aggregate_payload_attaches_the_unit_and_mirrors_aggregate_values() {
        let payload = aggregate_payload(&values(&[("/home/a", 1.0), ("/home/b", 3.0)]), Some("°C"))
            .expect("a finite aggregate must serialise");

        assert_eq!(payload["unit"], json!("°C"));
        assert_eq!(payload["count"], json!(2));
        assert_eq!(payload["sum"], json!(4.0));
        assert_eq!(payload["min"], json!(1.0));
        assert_eq!(payload["max"], json!(3.0));
        assert_eq!(payload["mean"], json!(2.0));
        assert_eq!(payload["sources"]["/home/a"], json!(1.0));
        assert_eq!(payload["sources"]["/home/b"], json!(3.0));
    }

    #[test]
    fn aggregate_payload_of_an_empty_set_is_the_initial_state() {
        let payload =
            aggregate_payload(&BTreeMap::new(), None).expect("an empty aggregate must serialise");

        assert_eq!(payload["count"], json!(0));
        assert_eq!(payload["sum"], json!(0.0));
        assert_eq!(payload["sources"], json!({}));
        // `unit`, `min`, `max` and `mean` are omitted, never null.
        assert!(payload.get("unit").is_none());
        assert!(payload.get("min").is_none());
        assert!(payload.get("max").is_none());
        assert!(payload.get("mean").is_none());
    }

    #[test]
    fn apply_source_value_writes_only_its_own_path() {
        let mut map = values(&[("/home/a", 1.0)]);
        let payload = apply_source_value(&mut map, "/home/b", 3.0, None)
            .expect("a finite aggregate must serialise");

        assert_eq!(map.len(), 2);
        assert_eq!(map["/home/a"], 1.0);
        assert_eq!(map["/home/b"], 3.0);
        assert_eq!(payload["count"], json!(2));

        // Re-reporting the same source replaces its entry instead of growing the map.
        let payload = apply_source_value(&mut map, "/home/b", 5.0, None)
            .expect("a finite aggregate must serialise");
        assert_eq!(map.len(), 2);
        assert_eq!(map["/home/b"], 5.0);
        assert_eq!(payload["max"], json!(5.0));
    }

    #[test]
    fn update_and_publish_emits_once_then_deduplicates() {
        let mut shared = AggregateShared::default();
        let mut emitted: Vec<Value> = Vec::new();

        let outcome = update_and_publish(&mut shared, "/home/a", 1.0, Some("°C"), |payload| {
            emitted.push(payload.clone());
            Ok(EventId::mint())
        });
        assert!(matches!(outcome, PublishOutcome::Published));
        assert_eq!(emitted.len(), 1);
        assert_eq!(
            shared.last_emitted.as_ref(),
            Some(&emitted[0]),
            "the recorded payload must be exactly what was published"
        );

        // The same reading again leaves the aggregate unchanged: nothing is emitted.
        let mut calls = 0_usize;
        let outcome = update_and_publish(&mut shared, "/home/a", 1.0, Some("°C"), |_| {
            calls += 1;
            Ok(EventId::mint())
        });
        assert!(matches!(outcome, PublishOutcome::Unchanged));
        assert_eq!(calls, 0, "an unchanged aggregate must not be re-emitted");
    }

    #[test]
    fn a_second_source_publishes_a_new_payload() {
        let mut shared = AggregateShared::default();
        let mut emitted: Vec<Value> = Vec::new();
        for (path, value) in [("/home/a", 1.0), ("/home/b", 3.0)] {
            let outcome = update_and_publish(&mut shared, path, value, None, |payload| {
                emitted.push(payload.clone());
                Ok(EventId::mint())
            });
            assert!(matches!(outcome, PublishOutcome::Published));
        }

        assert_eq!(emitted.len(), 2);
        assert_eq!(emitted[1]["count"], json!(2));
        assert_eq!(shared.last_emitted.as_ref(), Some(&emitted[1]));
    }

    #[test]
    fn a_rejected_emit_is_not_recorded_and_is_retried() {
        let mut shared = AggregateShared::default();

        let outcome = update_and_publish(&mut shared, "/home/a", 1.0, None, |_| {
            Err(SdkError::Protocol("bus refused".to_owned()))
        });
        assert!(matches!(outcome, PublishOutcome::Rejected(_)));
        assert!(
            shared.last_emitted.is_none(),
            "a Fact the bus refused must stay pending, not be treated as published"
        );
        assert_eq!(
            shared.values["/home/a"], 1.0,
            "the source reading itself is still recorded"
        );

        // The next source Fact retries the same payload instead of suppressing it.
        let mut emitted: Vec<Value> = Vec::new();
        let outcome = update_and_publish(&mut shared, "/home/a", 1.0, None, |payload| {
            emitted.push(payload.clone());
            Ok(EventId::mint())
        });
        assert!(matches!(outcome, PublishOutcome::Published));
        assert_eq!(emitted.len(), 1);
        assert_eq!(shared.last_emitted.as_ref(), Some(&emitted[0]));
    }

    #[test]
    fn the_recorded_payload_always_matches_the_current_state() {
        // The stale-retained-Fact invariant: because the update, the emit and the recording
        // happen in one critical section, the payload recorded as published is always the
        // aggregate of the values as they stand — never an older snapshot.
        let mut shared = AggregateShared::default();
        let mut emitted: Vec<Value> = Vec::new();
        for (path, value) in [("/home/a", 1.0), ("/home/b", 2.0), ("/home/a", 5.0)] {
            let _ = update_and_publish(&mut shared, path, value, None, |payload| {
                emitted.push(payload.clone());
                Ok(EventId::mint())
            });
        }

        assert_eq!(emitted.len(), 3);
        let expected = aggregate_payload(&shared.values, None).expect("payload must serialise");
        assert_eq!(
            shared.last_emitted.as_ref(),
            Some(&expected),
            "the retained Fact must equal the aggregate of the current values"
        );
        assert_eq!(
            emitted.last(),
            Some(&expected),
            "the last Fact on the bus must be the newest aggregate"
        );
    }

    #[test]
    fn a_rejected_emit_followed_by_a_new_reading_publishes_the_newest_state() {
        let mut shared = AggregateShared::default();

        let outcome = update_and_publish(&mut shared, "/home/a", 1.0, None, |_| {
            Err(SdkError::Protocol("bus refused".to_owned()))
        });
        assert!(matches!(outcome, PublishOutcome::Rejected(_)));

        let mut emitted: Vec<Value> = Vec::new();
        let outcome = update_and_publish(&mut shared, "/home/a", 4.0, None, |payload| {
            emitted.push(payload.clone());
            Ok(EventId::mint())
        });
        assert!(matches!(outcome, PublishOutcome::Published));
        assert_eq!(emitted[0]["max"], json!(4.0));
        assert_eq!(shared.last_emitted.as_ref(), Some(&emitted[0]));
    }
}
