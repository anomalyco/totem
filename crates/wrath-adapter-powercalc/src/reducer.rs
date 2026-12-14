//! The pure `PowerCalcReducer`: state machine, power model evaluation and energy integration.
//!
//! One reducer owns a bounded device table and, for every device, the last normalised state,
//! the last estimated wattage and a cumulative energy counter. [`PowerCalcReducer::observe`]
//! folds one observation at one timestamp and returns the readings that changed, already in
//! dependency order, so the shell never decides what to integrate.
//!
//! Three rules keep the counter trustworthy:
//!
//! * **Bounded instants.** A sample dated outside [`MIN_TIMESTAMP_MS`]`..=`[`MAX_TIMESTAMP_MS`]
//!   is rejected before any state changes.
//! * **Monotonic time.** A sample older than the last accepted one contributes zero energy;
//!   the meter's baseline never moves backwards, so a replay cannot subtract energy.
//! * **Bounded gaps and magnitudes.** A gap longer than the configured maximum is integrated
//!   for at most that long, every wattage is clamped to the configured ceiling, and the
//!   cumulative counter is clamped to its own ceiling and is always finite and non-negative.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::config::{topological_order, IntegrationMethod, PowerCalcConfig};
use crate::error::{PowerCalcError, PowerCalcResult};
use crate::model::{DeviceState, GroupInputs, PowerModel, MAX_KELVIN, MIN_KELVIN};

/// Earliest accepted sample instant: 2000-01-01T00:00:00Z in Unix milliseconds.
pub const MIN_TIMESTAMP_MS: i64 = 946_684_800_000;

/// Latest accepted sample instant: 2100-01-01T00:00:00Z in Unix milliseconds.
pub const MAX_TIMESTAMP_MS: i64 = 4_102_444_800_000;

/// Milliseconds in one hour, used to turn watt-seconds into kilowatt-hours.
const WATT_SECONDS_PER_KWH: f64 = 3_600_000.0;

/// One normalised observation of a device.
///
/// This type is internal to the pure core and never crosses the bus, so it has no wire format.
#[derive(Debug, Clone, PartialEq)]
pub enum Observation {
    /// The device's on/off state.
    On(bool),
    /// A luminance or speed ratio, clamped to `0.0..=1.0`.
    Level(f64),
    /// A correlated colour temperature in Kelvin.
    Kelvin(u32),
    /// A normalised state word such as `playing`, `heat` or `docked`.
    State(String),
    /// A direct wattage reading from a real power sensor.
    Watts(f64),
}

/// The current estimate for one device after a fold.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceReading {
    /// Device key.
    pub key: String,
    /// Estimated instantaneous power, in watts.
    pub watts: f64,
    /// Cumulative energy, in kilowatt-hours, never negative.
    pub kwh: f64,
    /// Timestamp of the observation that produced this reading, in Unix milliseconds.
    pub at_ms: i64,
    /// Number of samples folded into this device's meter.
    pub samples: u64,
}

/// Bounds and integration policy copied out of [`PowerCalcConfig`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReducerLimits {
    /// Longest interval integrated across a sample gap, in seconds.
    pub max_gap_secs: i64,
    /// Ceiling on one estimated wattage.
    pub max_abs_watts: f64,
    /// Ceiling on a cumulative energy counter.
    pub max_cumulative_kwh: f64,
    /// Integration rule.
    pub integration: IntegrationMethod,
}

impl ReducerLimits {
    /// Copies the bounds out of a validated configuration.
    pub fn from_config(config: &PowerCalcConfig) -> Self {
        Self {
            max_gap_secs: config.max_gap_secs,
            max_abs_watts: config.max_abs_watts,
            max_cumulative_kwh: config.max_cumulative_kwh,
            integration: config.integration,
        }
    }
}

/// Per-device energy accumulator.
#[derive(Debug, Clone, Default, PartialEq)]
struct Meter {
    last_at_ms: Option<i64>,
    last_watts: f64,
    kwh: f64,
    samples: u64,
}

/// Pure estimator state: validated device table, last states and cumulative meters.
#[derive(Debug, Clone)]
pub struct PowerCalcReducer {
    /// Devices in dependency order: members before the groups that sum them.
    devices: Vec<crate::config::DeviceConfig>,
    by_key: BTreeMap<String, usize>,
    states: BTreeMap<String, DeviceState>,
    meters: BTreeMap<String, Meter>,
    watts: BTreeMap<String, f64>,
    path_watts: BTreeMap<String, f64>,
    /// Direct dependents of one device key.
    dependents: BTreeMap<String, Vec<String>>,
    /// Direct dependents of one real power sensor path.
    path_dependents: BTreeMap<String, Vec<String>>,
    limits: ReducerLimits,
}

impl PowerCalcReducer {
    /// Validates `config`, orders the device table and returns an empty reducer.
    ///
    /// # Errors
    ///
    /// Returns a [`PowerCalcError`] for an invalid configuration, a duplicate key, an unknown
    /// group member or a dependency cycle. No partial state is retained on failure.
    pub fn new(config: &PowerCalcConfig) -> PowerCalcResult<Self> {
        config.validate()?;
        let order = topological_order(&config.devices)?;
        let by_key_in_order: BTreeMap<&str, &crate::config::DeviceConfig> = config
            .devices
            .iter()
            .map(|device| (device.key.as_str(), device))
            .collect();
        let devices: Vec<crate::config::DeviceConfig> = order
            .iter()
            .map(|key| {
                by_key_in_order
                    .get(key.as_str())
                    .map(|device| (*device).clone())
                    .expect("topological order only names configured devices")
            })
            .collect();

        let mut by_key = BTreeMap::new();
        let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut path_dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (index, device) in devices.iter().enumerate() {
            by_key.insert(device.key.clone(), index);
            if let PowerModel::GroupSum { sources } = &device.model {
                for source in sources {
                    if let Some(member) = source.device_key() {
                        dependents
                            .entry(member.to_owned())
                            .or_default()
                            .push(device.key.clone());
                    }
                    if let Some(path) = source.power_path() {
                        path_dependents
                            .entry(path.to_owned())
                            .or_default()
                            .push(device.key.clone());
                    }
                }
            }
        }

        Ok(Self {
            devices,
            by_key,
            states: BTreeMap::new(),
            meters: BTreeMap::new(),
            watts: BTreeMap::new(),
            path_watts: BTreeMap::new(),
            dependents,
            path_dependents,
            limits: ReducerLimits::from_config(config),
        })
    }

    /// Number of configured devices.
    pub fn device_count(&self) -> usize {
        self.devices.len()
    }

    /// Iterates over device keys in dependency order.
    pub fn device_keys(&self) -> impl Iterator<Item = &str> {
        self.devices.iter().map(|device| device.key.as_str())
    }

    /// Returns the integration policy this reducer uses.
    pub fn integration(&self) -> IntegrationMethod {
        self.limits.integration
    }

    /// Returns the last estimated wattage for `key`.
    pub fn watts(&self, key: &str) -> Option<f64> {
        self.watts.get(key).copied()
    }

    /// Returns the cumulative energy in kWh for `key`.
    pub fn kwh(&self, key: &str) -> Option<f64> {
        self.meters.get(key).map(|meter| meter.kwh)
    }

    /// Returns a reading for every device without folding a new observation.
    ///
    /// A device that has never been observed reports zero watts, zero kWh and zero samples.
    pub fn readings(&self) -> Vec<DeviceReading> {
        self.devices
            .iter()
            .map(|device| {
                let meter = self.meters.get(&device.key);
                DeviceReading {
                    key: device.key.clone(),
                    watts: self.watts.get(&device.key).copied().unwrap_or(0.0),
                    kwh: meter.map_or(0.0, |meter| meter.kwh),
                    at_ms: meter.and_then(|meter| meter.last_at_ms).unwrap_or(0),
                    samples: meter.map_or(0, |meter| meter.samples),
                }
            })
            .collect()
    }

    /// Folds one observation into `key` at `at_ms`.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown device, a non-finite observation or a timestamp outside
    /// the supported window. Nothing changes when an error is returned.
    pub fn observe(
        &mut self,
        key: &str,
        observation: &Observation,
        at_ms: i64,
    ) -> PowerCalcResult<Vec<DeviceReading>> {
        self.observe_many(key, std::slice::from_ref(observation), at_ms)
    }

    /// Folds a batch of observations for one device at one instant.
    ///
    /// A `light.state@1` Fact carries the on/off flag, the brightness and the colour temperature
    /// together; folding them as one batch produces one coherent reading instead of three
    /// intermediate estimates.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown device, a non-finite observation or a timestamp outside
    /// the supported window. Nothing changes when an error is returned.
    pub fn observe_many(
        &mut self,
        key: &str,
        observations: &[Observation],
        at_ms: i64,
    ) -> PowerCalcResult<Vec<DeviceReading>> {
        check_timestamp(at_ms)?;
        if !self.by_key.contains_key(key) {
            return Err(PowerCalcError::UnknownDevice(key.to_owned()));
        }
        for observation in observations {
            check_observation(observation)?;
        }
        let max_abs_watts = self.limits.max_abs_watts;
        let state = self.states.entry(key.to_owned()).or_default();
        for observation in observations {
            apply(state, observation, max_abs_watts);
        }
        let roots = [key.to_owned()];
        let affected = self.affected_from_keys(&roots);
        Ok(self.recompute(&affected, at_ms))
    }

    /// Folds a real power sensor reading into every group that references `path`.
    ///
    /// A path no configured group references is ignored. A negative reading is clamped to zero
    /// because the virtual meters estimate consumption, never export.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-finite reading or a timestamp outside the supported window.
    /// An unreferenced path is not an error.
    pub fn observe_power(
        &mut self,
        path: &str,
        watts: f64,
        at_ms: i64,
    ) -> PowerCalcResult<Vec<DeviceReading>> {
        check_timestamp(at_ms)?;
        if !watts.is_finite() {
            return Err(PowerCalcError::NotFinite { field: "watts" });
        }
        let clamped = watts.clamp(0.0, self.limits.max_abs_watts);
        let Some(roots) = self.path_dependents.get(path).cloned() else {
            return Ok(Vec::new());
        };
        self.path_watts.insert(path.to_owned(), clamped);
        let affected = self.affected_from_keys(&roots);
        Ok(self.recompute(&affected, at_ms))
    }

    /// Expands a set of changed device keys into every dependent, as table indices.
    fn affected_from_keys(&self, roots: &[String]) -> BTreeSet<usize> {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut stack: Vec<String> = roots.to_vec();
        while let Some(key) = stack.pop() {
            if !seen.insert(key.clone()) {
                continue;
            }
            if let Some(children) = self.dependents.get(&key) {
                stack.extend(children.iter().cloned());
            }
        }
        seen.iter()
            .filter_map(|key| self.by_key.get(key).copied())
            .collect()
    }

    /// Re-evaluates every affected device in dependency order and integrates its meter.
    fn recompute(&mut self, affected: &BTreeSet<usize>, at_ms: i64) -> Vec<DeviceReading> {
        let limits = self.limits;
        let mut watts = std::mem::take(&mut self.watts);
        let mut readings = Vec::with_capacity(affected.len());
        for (index, device) in self.devices.iter().enumerate() {
            if !affected.contains(&index) {
                continue;
            }
            let state = self.states.get(&device.key).cloned().unwrap_or_default();
            let estimate = device.model.evaluate(
                &state,
                GroupInputs {
                    devices: &watts,
                    paths: &self.path_watts,
                },
            );
            let estimate = if estimate.is_finite() {
                estimate.clamp(0.0, limits.max_abs_watts)
            } else {
                0.0
            };
            watts.insert(device.key.clone(), estimate);
            let meter = self.meters.entry(device.key.clone()).or_default();
            let (kwh, samples) = integrate(meter, estimate, at_ms, limits);
            readings.push(DeviceReading {
                key: device.key.clone(),
                watts: estimate,
                kwh,
                at_ms,
                samples,
            });
        }
        self.watts = watts;
        readings
    }
}

/// Rejects an instant outside the supported window.
fn check_timestamp(at_ms: i64) -> PowerCalcResult<()> {
    if !(MIN_TIMESTAMP_MS..=MAX_TIMESTAMP_MS).contains(&at_ms) {
        return Err(PowerCalcError::TimestampOutOfRange { at_ms });
    }
    Ok(())
}

/// Rejects a non-finite observation before any state changes.
fn check_observation(observation: &Observation) -> PowerCalcResult<()> {
    match observation {
        Observation::Level(level) if !level.is_finite() => {
            Err(PowerCalcError::NotFinite { field: "level" })
        }
        Observation::Watts(watts) if !watts.is_finite() => {
            Err(PowerCalcError::NotFinite { field: "watts" })
        }
        _ => Ok(()),
    }
}

/// Applies one observation to a device state.
fn apply(state: &mut DeviceState, observation: &Observation, max_abs_watts: f64) {
    match observation {
        Observation::On(on) => state.on = *on,
        Observation::Level(level) => {
            state.level = level.clamp(0.0, 1.0);
            if state.level > 0.0 {
                state.on = true;
            }
        }
        Observation::Kelvin(kelvin) => {
            state.kelvin = Some((*kelvin).clamp(MIN_KELVIN, MAX_KELVIN));
        }
        Observation::State(word) => {
            state.state = Some(word.clone());
            state.on = !matches!(
                word.as_str(),
                "off" | "standby" | "unavailable" | "unknown" | "disabled"
            );
        }
        Observation::Watts(watts) => {
            state.watts = Some(watts.clamp(0.0, max_abs_watts));
        }
    }
}

/// Folds one sample into a meter, returning `(kwh, samples)`.
fn integrate(meter: &mut Meter, watts: f64, at_ms: i64, limits: ReducerLimits) -> (f64, u64) {
    let elapsed_secs = match meter.last_at_ms {
        Some(previous) => {
            let delta = at_ms.saturating_sub(previous).max(0);
            (delta as f64).min(limits.max_gap_secs as f64)
        }
        None => 0.0,
    };
    let watt_seconds = match limits.integration {
        IntegrationMethod::Trapezoidal => (meter.last_watts + watts) / 2.0 * elapsed_secs,
        IntegrationMethod::LeftRiemann => meter.last_watts * elapsed_secs,
    };
    let delta_kwh = (watt_seconds / WATT_SECONDS_PER_KWH).max(0.0);
    let next = (meter.kwh + delta_kwh).min(limits.max_cumulative_kwh);
    if next.is_finite() && next >= meter.kwh {
        meter.kwh = next;
    }
    meter.last_at_ms = Some(match meter.last_at_ms {
        Some(previous) => previous.max(at_ms),
        None => at_ms,
    });
    meter.last_watts = watts;
    meter.samples = meter.samples.saturating_add(1);
    (meter.kwh, meter.samples)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DeviceConfig;
    use crate::model::{ColorTempPoint, GroupSource};

    const HOUR_MS: i64 = 3_600_000;
    const BASE_MS: i64 = 1_700_000_000_000;

    fn fixed(key: &str, path: &str, on_watts: f64, standby_watts: f64) -> DeviceConfig {
        DeviceConfig::new(
            key,
            path,
            PowerModel::Fixed {
                on_watts,
                standby_watts,
            },
        )
    }

    fn reducer(devices: Vec<DeviceConfig>) -> PowerCalcReducer {
        let mut config = PowerCalcConfig::new("/adapters/powercalc");
        config.devices = devices;
        PowerCalcReducer::new(&config).expect("valid configuration")
    }

    #[test]
    fn first_sample_establishes_the_baseline_without_energy() {
        let mut reducer = reducer(vec![fixed("kettle", "/home/kettle", 1_500.0, 0.0)]);
        let readings = reducer
            .observe("kettle", &Observation::On(true), BASE_MS)
            .expect("first observation");
        assert_eq!(readings.len(), 1);
        assert_eq!(readings[0].watts, 1_500.0);
        assert_eq!(readings[0].kwh, 0.0);
        assert_eq!(readings[0].samples, 1);
    }

    #[test]
    fn trapezoidal_integration_matches_hand_math() {
        let mut reducer = reducer(vec![fixed("kettle", "/home/kettle", 2_000.0, 100.0)]);
        reducer
            .observe("kettle", &Observation::On(true), BASE_MS)
            .expect("baseline");
        let readings = reducer
            .observe("kettle", &Observation::On(false), BASE_MS + HOUR_MS)
            .expect("second sample");
        // (2000 W + 100 W) / 2 * 3600 s = 3_780_000 Ws = 1.05 kWh.
        assert!((readings[0].kwh - 1.05).abs() < 1e-9, "{:?}", readings[0]);
        assert_eq!(readings[0].watts, 100.0);
    }

    #[test]
    fn left_riemann_holds_the_previous_wattage() {
        let config = PowerCalcConfig::new("/adapters/powercalc")
            .with_integration(IntegrationMethod::LeftRiemann)
            .with_device(fixed("kettle", "/home/kettle", 2_000.0, 100.0));
        let mut reducer = PowerCalcReducer::new(&config).expect("valid");
        reducer
            .observe("kettle", &Observation::On(true), BASE_MS)
            .expect("baseline");
        let readings = reducer
            .observe("kettle", &Observation::On(false), BASE_MS + HOUR_MS)
            .expect("second sample");
        // 2000 W * 3600 s = 7_200_000 Ws = 2 kWh.
        assert!((readings[0].kwh - 2.0).abs() < 1e-9);
    }

    #[test]
    fn a_long_gap_is_capped_at_the_configured_budget() {
        let config = PowerCalcConfig::new("/adapters/powercalc")
            .with_max_gap_secs(60)
            .with_device(fixed("kettle", "/home/kettle", 1_000.0, 0.0));
        let mut reducer = PowerCalcReducer::new(&config).expect("valid");
        reducer
            .observe("kettle", &Observation::On(true), BASE_MS)
            .expect("baseline");
        let readings = reducer
            .observe("kettle", &Observation::On(true), BASE_MS + 24 * HOUR_MS)
            .expect("late sample");
        // 1000 W * 60 s = 60_000 Ws = 1/60 kWh.
        assert!((readings[0].kwh - (1.0 / 60.0)).abs() < 1e-12);
    }

    #[test]
    fn an_older_timestamp_never_subtracts_energy() {
        let mut reducer = reducer(vec![fixed("kettle", "/home/kettle", 1_000.0, 0.0)]);
        reducer
            .observe("kettle", &Observation::On(true), BASE_MS)
            .expect("baseline");
        let readings = reducer
            .observe("kettle", &Observation::On(true), BASE_MS - HOUR_MS)
            .expect("older sample");
        assert_eq!(readings[0].kwh, 0.0);
        assert_eq!(readings[0].at_ms, BASE_MS - HOUR_MS);
        assert_eq!(reducer.kwh("kettle"), Some(0.0));
    }

    #[test]
    fn absurd_timestamps_are_rejected_without_state_change() {
        let mut reducer = reducer(vec![fixed("kettle", "/home/kettle", 1.0, 0.0)]);
        assert!(matches!(
            reducer
                .observe("kettle", &Observation::On(true), 0)
                .unwrap_err(),
            PowerCalcError::TimestampOutOfRange { .. }
        ));
        assert!(matches!(
            reducer
                .observe("kettle", &Observation::On(true), MAX_TIMESTAMP_MS + 1)
                .unwrap_err(),
            PowerCalcError::TimestampOutOfRange { .. }
        ));
        assert!(reducer.watts("kettle").is_none());
    }

    #[test]
    fn unknown_devices_and_non_finite_observations_are_errors() {
        let mut reducer = reducer(vec![fixed("kettle", "/home/kettle", 1.0, 0.0)]);
        assert!(matches!(
            reducer
                .observe("missing", &Observation::On(true), BASE_MS)
                .unwrap_err(),
            PowerCalcError::UnknownDevice(_)
        ));
        assert!(matches!(
            reducer
                .observe("kettle", &Observation::Level(f64::INFINITY), BASE_MS)
                .unwrap_err(),
            PowerCalcError::NotFinite { .. }
        ));
    }

    #[test]
    fn a_batch_produces_one_coherent_reading() {
        let mut reducer = reducer(vec![DeviceConfig::new(
            "bulb",
            "/home/bulb",
            PowerModel::ColorTempLut {
                points: vec![
                    ColorTempPoint {
                        kelvin: 2_700,
                        min_watts: 2.0,
                        max_watts: 8.0,
                    },
                    ColorTempPoint {
                        kelvin: 6_500,
                        min_watts: 2.0,
                        max_watts: 12.0,
                    },
                ],
                standby_watts: 0.3,
            },
        )]);
        let readings = reducer
            .observe_many(
                "bulb",
                &[
                    Observation::On(true),
                    Observation::Level(0.5),
                    Observation::Kelvin(4_600),
                ],
                BASE_MS,
            )
            .expect("batch");
        assert_eq!(readings.len(), 1);
        assert!((readings[0].watts - 6.0).abs() < 1e-9);
    }

    #[test]
    fn a_group_sums_members_and_real_power_and_is_recomputed_transitively() {
        let mut config = PowerCalcConfig::new("/adapters/powercalc");
        config.devices = vec![
            fixed("lamp", "/home/lamp", 100.0, 0.0),
            fixed("tv", "/home/tv", 50.0, 0.0),
            DeviceConfig::new(
                "room",
                "/home/room",
                PowerModel::GroupSum {
                    sources: vec![
                        GroupSource::Device {
                            key: "lamp".to_owned(),
                        },
                        GroupSource::Device {
                            key: "tv".to_owned(),
                        },
                        GroupSource::Power {
                            path: "/home/solar/inverter".to_owned(),
                        },
                    ],
                },
            ),
            DeviceConfig::new(
                "house",
                "/home/house",
                PowerModel::GroupSum {
                    sources: vec![GroupSource::Device {
                        key: "room".to_owned(),
                    }],
                },
            ),
        ];
        let mut reducer = PowerCalcReducer::new(&config).expect("valid");
        reducer
            .observe("lamp", &Observation::On(true), BASE_MS)
            .expect("lamp");
        reducer
            .observe("tv", &Observation::On(true), BASE_MS)
            .expect("tv");
        reducer
            .observe_power("/home/solar/inverter", 25.0, BASE_MS)
            .expect("sensor");
        assert_eq!(reducer.watts("room"), Some(175.0));
        assert_eq!(reducer.watts("house"), Some(175.0));

        let readings = reducer
            .observe_power("/home/solar/inverter", 0.0, BASE_MS + HOUR_MS)
            .expect("sensor");
        let keys: Vec<&str> = readings.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(keys, vec!["room", "house"]);
        assert_eq!(reducer.watts("room"), Some(150.0));
    }

    #[test]
    fn an_unreferenced_power_path_is_ignored() {
        let mut reducer = reducer(vec![fixed("lamp", "/home/lamp", 1.0, 0.0)]);
        let readings = reducer
            .observe_power("/home/unrelated", 10.0, BASE_MS)
            .expect("ignored");
        assert!(readings.is_empty());
    }

    #[test]
    fn every_wattage_is_bounded_and_never_negative() {
        let mut config = PowerCalcConfig::new("/adapters/powercalc").with_device(fixed(
            "lamp",
            "/home/lamp",
            500.0,
            0.0,
        ));
        config.max_abs_watts = 100.0;
        let mut reducer = PowerCalcReducer::new(&config).expect("valid");
        let readings = reducer
            .observe("lamp", &Observation::On(true), BASE_MS)
            .expect("bounded");
        assert_eq!(readings[0].watts, 100.0);
    }

    #[test]
    fn readings_snapshot_is_deterministic_and_covers_every_device() {
        let mut reducer = reducer(vec![
            fixed("b", "/home/b", 2.0, 0.0),
            fixed("a", "/home/a", 1.0, 0.0),
        ]);
        reducer
            .observe("a", &Observation::On(true), BASE_MS)
            .expect("a");
        let keys: Vec<String> = reducer
            .readings()
            .into_iter()
            .map(|reading| reading.key)
            .collect();
        assert_eq!(keys, vec!["a".to_owned(), "b".to_owned()]);
    }
}
