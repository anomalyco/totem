//! Thin imperative shell: subscribe to watched Things, fold Facts through the pure reducer and
//! emit `power@1`/`energy@1` Facts on the Things this adapter owns.
//!
//! Everything decision-shaped lives in the pure core ([`crate::reducer`], [`crate::model`],
//! [`crate::observe`]); this module only owns the bus, the lock and the async tasks:
//!
//! * one passive observer per distinct watched path, so a slow source cannot delay another;
//! * one `parking_lot::Mutex` around the reducer, held only while folding one Fact and emitting
//!   its derived Facts (bus emission is synchronous and never re-enters adapter code);
//! * one retained baseline Fact per virtual meter at startup, so a Flow attaching later still
//!   reads a value instead of waiting for the device to change.
//!
//! The adapter declares `EgressRule::None`: it never reaches the network.

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use wrath_adapter_sdk::wrath_core::{DeliveryClass, EventKind, SchemaPattern};
use wrath_adapter_sdk::{AdapterApp, AdapterRuntime, SdkError, SdkResult};

use crate::config::PowerCalcConfig;
use crate::error::PowerCalcError;
use crate::observe;
use crate::reducer::{DeviceReading, Observation, PowerCalcReducer};
use crate::schemas::{self, EnergyReading, PowerReading};

/// A runnable virtual power and energy estimator.
pub struct PowerCalcAdapter {
    app: Arc<AdapterApp>,
}

impl PowerCalcAdapter {
    /// Builds the adapter from `config`.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError`] when the configuration is invalid or the app cannot be built.
    pub fn new(config: PowerCalcConfig) -> SdkResult<Self> {
        Ok(Self {
            app: build_adapter(config)?,
        })
    }

    /// Returns the runnable [`AdapterApp`] for a `Supervisor` or `TestHarness`.
    pub fn app(&self) -> Arc<AdapterApp> {
        Arc::clone(&self.app)
    }
}

/// What one watched path feeds.
#[derive(Debug, Clone)]
enum Watch {
    /// A virtual device whose state lives on this path.
    Device {
        /// Device key.
        key: String,
        /// Owned Thing path the derived Facts are emitted on.
        thing: String,
    },
    /// A real `power@1` sensor whose wattage a group sums.
    Power,
}

/// Builds the runnable adapter for `config`.
///
/// # Errors
///
/// Returns [`SdkError`] when the configuration is invalid or the app cannot be built.
pub fn build_adapter(config: PowerCalcConfig) -> SdkResult<Arc<AdapterApp>> {
    config.validate().map_err(sdk_error)?;
    let reducer = PowerCalcReducer::new(&config).map_err(sdk_error)?;
    let shared = Arc::new(Mutex::new(reducer));

    let mut thing_paths = BTreeMap::new();
    let mut watches: BTreeMap<String, Vec<Watch>> = BTreeMap::new();
    for device in &config.devices {
        let thing = config.device_path(&device.key);
        thing_paths.insert(device.key.clone(), thing.clone());
        watches
            .entry(device.source_path.clone())
            .or_default()
            .push(Watch::Device {
                key: device.key.clone(),
                thing,
            });
    }
    for path in config.external_power_paths() {
        watches.entry(path).or_default().push(Watch::Power);
    }
    let thing_paths = Arc::new(thing_paths);

    let mut builder = AdapterApp::builder(&config.adapter_name, &config.owned_prefix)?
        .version(env!("CARGO_PKG_VERSION"))
        .egress_none()
        .register_schemas(schemas::all_schemas());

    for (path, targets) in &watches {
        builder = builder.allow_receive(path, SchemaPattern::Any)?;
        for target in targets {
            if let Watch::Device { thing, .. } = target {
                builder = builder.mount_thing(
                    thing,
                    vec![schemas::power(), schemas::energy()],
                    Vec::new(),
                )?;
            }
        }
    }

    // Publish a retained zero baseline for every device before readiness. A virtual meter that
    // has never seen its source still answers "0 W, 0 kWh" instead of "unknown".
    let init_shared = Arc::clone(&shared);
    let init_things = Arc::clone(&thing_paths);
    builder = builder.on_init(move |rt: AdapterRuntime<()>| {
        let shared = Arc::clone(&init_shared);
        let things = Arc::clone(&init_things);
        async move {
            let now = Utc::now();
            let snapshot = shared.lock().readings();
            for reading in snapshot {
                let Some(thing_path) = things.get(&reading.key) else {
                    continue;
                };
                let Some(thing) = rt.thing(thing_path) else {
                    tracing::warn!(path = %thing_path, "The power estimate is not set up in the hub");
                    continue;
                };
                emit_baseline(&thing, &reading, now);
            }
            Ok(())
        }
    });

    // One observer per distinct watched path. Observers hold no lock while waiting.
    for (path, targets) in watches {
        let observer_shared = Arc::clone(&shared);
        let observer_things = Arc::clone(&thing_paths);
        let targets = Arc::new(targets);
        builder = builder.on_run(move |rt: AdapterRuntime<()>| {
            let shared = Arc::clone(&observer_shared);
            let things = Arc::clone(&observer_things);
            let targets = Arc::clone(&targets);
            let path = path.clone();
            async move {
                let subscription = rt.subscribe_observer(
                    &path,
                    SchemaPattern::Any,
                    DeliveryClass::Latest { capacity: 256 },
                )?;
                let mut shutdown = rt.shutdown();
                loop {
                    let delivery = tokio::select! {
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                break;
                            }
                            continue;
                        }
                        maybe = subscription.recv() => match maybe {
                            Some(delivery) => delivery,
                            None => break,
                        },
                    };
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                    // Only Facts describe state; Requests, Responses and Rejections do not.
                    if !matches!(delivery.event.kind, EventKind::Fact) {
                        continue;
                    }
                    let observations = observe::from_fact(delivery.event.schema.as_str(), &delivery.event.payload);
                    if observations.is_empty() {
                        continue;
                    }
                    let at_ms = delivery.event.timestamp.timestamp_millis();
                    let Some(when) = DateTime::<Utc>::from_timestamp_millis(at_ms) else {
                        tracing::warn!(
                            path = %delivery.event.path,
                            at_ms,
                            "Skipped a reading with a time the hub cannot use"
                        );
                        continue;
                    };

                    // Fold and emit under one guard: bus emission is synchronous and never
                    // re-enters adapter code, so no `.await` happens while the lock is held.
                    let mut guard = shared.lock();
                    let readings = fold_event(&mut guard, &targets, &path, &observations, at_ms);
                    for reading in readings {
                        let Some(thing_path) = things.get(&reading.key) else {
                            continue;
                        };
                        let Some(thing) = rt.thing(thing_path) else {
                            continue;
                        };
                        emit_reading(&thing, &delivery.event, &reading, when);
                    }
                    drop(guard);
                }
                Ok(())
            }
        });
    }

    Ok(Arc::new(builder.build()?))
}

/// Folds one Fact into every target watching `path`.
///
/// Extracted so the shell's loop body stays readable; it is still a plain function over the
/// reducer and the event's observations.
fn fold_event(
    reducer: &mut PowerCalcReducer,
    targets: &[Watch],
    path: &str,
    observations: &[Observation],
    at_ms: i64,
) -> Vec<DeviceReading> {
    let mut readings = Vec::new();
    for target in targets {
        match target {
            Watch::Device { key, .. } => match reducer.observe_many(key, observations, at_ms) {
                Ok(mut produced) => readings.append(&mut produced),
                Err(err) => tracing::warn!(
                    key = %key,
                    at_ms,
                    error = %err,
                    "discarding an observation the power model refused"
                ),
            },
            Watch::Power => {
                let watts = observations
                    .iter()
                    .find_map(|observation| match observation {
                        Observation::Watts(watts) => Some(*watts),
                        _ => None,
                    });
                let Some(watts) = watts else {
                    continue;
                };
                match reducer.observe_power(path, watts, at_ms) {
                    Ok(mut produced) => readings.append(&mut produced),
                    Err(err) => tracing::warn!(
                        path = %path,
                        at_ms,
                        error = %err,
                        "discarding a real power reading"
                    ),
                }
            }
        }
    }
    readings
}

/// Emits the zero baseline for one device as two root Facts.
fn emit_baseline(
    thing: &wrath_adapter_sdk::ThingHandle,
    reading: &DeviceReading,
    now: DateTime<Utc>,
) {
    let power = PowerReading {
        watts: reading.watts,
        timestamp: Some(now),
    };
    if let Err(err) = thing.emit_typed(&power) {
        tracing::warn!(path = %thing.path(), error = %err, "Could not publish the standby power estimate");
    }
    let energy = EnergyReading::cumulative(reading.kwh, now);
    if let Err(err) = thing.emit_typed(&energy) {
        tracing::warn!(path = %thing.path(), error = %err, "Could not publish the standby energy estimate");
    }
}

/// Emits one `power@1` and one `energy@1` Fact caused by `parent`.
fn emit_reading(
    thing: &wrath_adapter_sdk::ThingHandle,
    parent: &wrath_adapter_sdk::wrath_core::Event,
    reading: &DeviceReading,
    when: DateTime<Utc>,
) {
    let power = PowerReading {
        watts: reading.watts,
        timestamp: Some(when),
    };
    if let Err(err) = thing.emit_typed_caused_by(parent, &power) {
        tracing::warn!(path = %thing.path(), error = %err, "Could not publish a power estimate");
    }
    let energy = EnergyReading::cumulative(reading.kwh, when);
    if let Err(err) = thing.emit_typed_caused_by(parent, &energy) {
        tracing::warn!(path = %thing.path(), error = %err, "Could not publish an energy estimate");
    }
}

/// Converts a core error into an SDK error without leaking a private type.
fn sdk_error(err: PowerCalcError) -> SdkError {
    SdkError::handler(err.code(), err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DeviceConfig;
    use crate::model::PowerModel;
    use wrath_adapter_sdk::wrath_core::Adapter;

    fn config() -> PowerCalcConfig {
        PowerCalcConfig::new("/adapters/powercalc").with_device(DeviceConfig::new(
            "kettle",
            "/home/kettle",
            PowerModel::Fixed {
                on_watts: 1_500.0,
                standby_watts: 0.0,
            },
        ))
    }

    #[test]
    fn building_a_valid_configuration_succeeds() {
        let app = build_adapter(config()).expect("valid adapter");
        assert_eq!(app.manifest().name, "powercalc");
        assert_eq!(app.manifest().owned_prefix.as_str(), "/adapters/powercalc");
        assert!(app.manifest().schemas_emitted.contains(&schemas::power()));
        assert!(app.manifest().schemas_emitted.contains(&schemas::energy()));
    }

    #[test]
    fn building_an_invalid_configuration_fails_before_mounting() {
        let mut invalid = config();
        invalid.devices[0].source_path = "not/absolute".to_owned();
        match build_adapter(invalid) {
            Ok(_) => panic!("an invalid configuration must be refused"),
            Err(err) => assert_eq!(err.error_code(), "invalid_path"),
        }
    }
}
