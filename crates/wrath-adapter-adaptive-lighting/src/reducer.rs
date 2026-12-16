//! Pure `AdaptiveLightingState -> (AdaptiveLightingState, [Effect])` reducer.
//!
//! The adapter is one function. A sun reading, a clock tick, a light state fact or a command
//! goes in; the next state and a list of effects come out. Effects are either a retained
//! `adaptive_lighting.zone@1` status value or a fully planned `brightness@1` / `color_temp@1`
//! Request payload. Nothing here reads a clock, opens a socket, takes a lock or holds interior
//! mutability, so the same input sequence replays to byte-identical output.
//!
//! The shell is deliberately not allowed to decide anything: it turns the effect values into
//! bus operations and does nothing else.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wrath_adapter_sdk::pure::PureReducer;

use crate::config::{AdaptiveLightingConfig, Capability, ConfigError, ZoneConfig};
use crate::curve::{
    circadian_target, kelvin_to_mireds, CircadianTarget, MAX_ELEVATION_DEG, MIN_ELEVATION_DEG,
};

/// Canonical schema tag of the retained zone status Fact.
pub const ZONE_SCHEMA_TAG: &str = "adaptive_lighting.zone@1";

/// Canonical schema tag of the non-retained command Request.
pub const REQUEST_SCHEMA_TAG: &str = "adaptive_lighting.request@1";

/// Canonical schema tag of the on/off state a light reports.
pub const SWITCH_SCHEMA_TAG: &str = "switch@1";

/// Canonical schema tag of the brightness state a light reports and accepts.
pub const BRIGHTNESS_SCHEMA_TAG: &str = "brightness@1";

/// Canonical schema tag of the colour-temperature state a light reports and accepts.
pub const COLOR_TEMP_SCHEMA_TAG: &str = "color_temp@1";

/// Canonical schema tag of the solar position the adapter observes.
pub const SUN_SCHEMA_TAG: &str = "sun@1";

/// One solar observation, reduced to what the curve needs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SunReading {
    /// Solar elevation in degrees.
    pub elevation: f64,
    /// Whether the Sun adapter reported the sun above the horizon.
    pub above_horizon: bool,
    /// Whether elevation rose since the previous reading; `None` on the first reading.
    pub ascending: Option<bool>,
}

/// One command accepted on the adapter's own Request path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AdaptiveLightingCommand {
    /// Enable or disable the global sleep target.
    SetSleepMode {
        /// Whether sleep mode should be on.
        sleep: bool,
    },
    /// Enable or disable one zone.
    SetZoneEnabled {
        /// Zone name.
        zone: String,
        /// Whether adaptation should run for the zone.
        enabled: bool,
    },
    /// Clear manual-override state for one light or every light in one zone.
    ResetOverride {
        /// Absolute light path, mutually exclusive with `zone`.
        #[serde(default)]
        path: Option<String>,
        /// Zone name, mutually exclusive with `path`.
        #[serde(default)]
        zone: Option<String>,
    },
}

/// Why an adaptation Request was planned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdaptReason {
    /// First evaluation after startup.
    Startup,
    /// A new solar reading arrived.
    Sun,
    /// A clock tick asked the adapter to re-evaluate.
    Tick,
    /// A light switched on.
    LightOn,
    /// Sleep mode changed.
    SleepMode,
    /// A zone was enabled or disabled.
    ZoneEnabled,
    /// A manual override was explicitly cleared.
    OverrideReset,
}

/// One side effect the shell must perform.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AdaptiveLightingEffect {
    /// Publish a retained zone status Fact.
    ZoneStatus {
        /// Zone name.
        zone: String,
        /// Complete status payload.
        status: ZoneStatus,
    },
    /// Submit one light Request.
    Request {
        /// Absolute light path.
        path: String,
        /// Which of the two actuation schemas this Request uses.
        schema: ActuationSchema,
        /// Complete JSON payload.
        payload: Value,
        /// Why the Request was planned.
        reason: AdaptReason,
    },
}

/// The two schemas this adapter commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActuationSchema {
    /// `brightness@1`.
    Brightness,
    /// `color_temp@1`.
    ColorTemp,
}

impl ActuationSchema {
    /// Returns the canonical versioned schema tag.
    pub fn tag(self) -> &'static str {
        match self {
            Self::Brightness => BRIGHTNESS_SCHEMA_TAG,
            Self::ColorTemp => COLOR_TEMP_SCHEMA_TAG,
        }
    }
}

/// Retained per-zone status.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZoneStatus {
    /// Zone name.
    pub zone: String,
    /// Whether adaptation is enabled for the zone.
    pub enabled: bool,
    /// Whether the global sleep target is active.
    pub sleep_mode: bool,
    /// Last solar elevation, when one has been observed.
    pub solar_elevation: Option<f64>,
    /// Daylight progress in `0.0..=1.0`, when a target exists.
    pub solar_progress: Option<f64>,
    /// Brightness target, when a target exists.
    pub target_brightness: Option<f64>,
    /// Kelvin target, when a target exists.
    pub target_kelvin: Option<u32>,
    /// Number of configured lights in the zone.
    pub light_count: usize,
    /// Number of lights currently reporting `on`.
    pub active_lights: usize,
    /// Number of lights paused by a manual override.
    pub overridden_lights: usize,
}

/// Runtime state of one configured zone.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZoneRuntime {
    /// Whether adaptation is enabled.
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
enum Ack<T> {
    Idle {
        last_commanded: Option<T>,
        settled: Option<T>,
    },
    Awaiting {
        commanded: T,
        settled: Option<T>,
    },
}

impl<T> Default for Ack<T> {
    fn default() -> Self {
        Self::Idle {
            last_commanded: None,
            settled: None,
        }
    }
}

impl<T: Copy + Into<f64>> Ack<T> {
    fn last_commanded(self) -> Option<T> {
        match self {
            Self::Idle { last_commanded, .. } => last_commanded,
            Self::Awaiting { commanded, .. } => Some(commanded),
        }
    }

    fn settled(self) -> Option<T> {
        match self {
            Self::Idle { settled, .. } | Self::Awaiting { settled, .. } => settled,
        }
    }

    fn reset(&mut self) {
        *self = Self::Idle {
            last_commanded: self.last_commanded(),
            settled: None,
        };
    }

    // A matching reading cached while off cannot acknowledge this power cycle.
    fn plan(
        &mut self,
        target: T,
        reported: Option<T>,
        deadband: T,
        force: bool,
        turning_on: bool,
    ) -> bool {
        let close = |v: T| (v.into() - target.into()).abs() <= deadband.into();
        if !turning_on && matches!(self, Self::Idle { .. }) && reported.is_some_and(close) {
            *self = Self::Idle {
                last_commanded: Some(target),
                settled: reported,
            };
            return false;
        }
        if !force && self.last_commanded().is_some_and(close) {
            return false;
        }
        *self = Self::Awaiting {
            commanded: target,
            settled: self.settled(),
        };
        true
    }

    // While a command is pending, movement toward its target is part of the ramp.
    fn moved_manually(&mut self, report: T, tolerance: T, ack: T) -> bool {
        let Some(target) = self.last_commanded() else {
            return false;
        };
        let settled = self.settled();
        let awaiting = matches!(self, Self::Awaiting { .. });
        let distance = |v: T| (v.into() - target.into()).abs();
        let error = distance(report);
        if error <= ack.into() && (awaiting || settled.is_none_or(|old| error < distance(old))) {
            *self = Self::Idle {
                last_commanded: Some(target),
                settled: Some(report),
            };
            return false;
        }
        let Some(old) = settled else { return false };
        if awaiting && error <= distance(old) {
            return false;
        }
        (report.into() - old.into()).abs() > tolerance.into()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum OverrideState {
    None,
    Active(OverrideReason),
}

/// Runtime state of one configured light.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LightRuntime {
    /// Zone that owns the light.
    pub zone: String,
    /// Absolute path of the light.
    pub path: String,
    /// Last reported on/off state.
    pub on: Option<bool>,
    /// Last reported brightness level.
    pub level: Option<f64>,
    /// Last reported colour temperature.
    pub kelvin: Option<u32>,
    brightness: Ack<f64>,
    color_temp: Ack<u32>,
    override_state: OverrideState,
    /// Whether the light has ever reported `brightness@1`.
    pub supports_brightness: Option<bool>,
    /// Whether the light has ever reported `color_temp@1`.
    pub supports_color_temp: Option<bool>,
}

impl LightRuntime {
    /// Whether manual movement has paused adaptation.
    pub fn manually_overridden(&self) -> bool {
        self.override_reason().is_some()
    }

    /// The channel that caused a pause.
    pub fn override_reason(&self) -> Option<OverrideReason> {
        match self.override_state {
            OverrideState::None => None,
            OverrideState::Active(reason) => Some(reason),
        }
    }

    pub(crate) fn set_override(&mut self, reason: Option<OverrideReason>) {
        self.override_state = reason.map_or(OverrideState::None, OverrideState::Active);
        self.brightness.reset();
        self.color_temp.reset();
    }
}

/// What last triggered a manual override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideReason {
    /// Brightness moved away from the last planned level.
    Brightness,
    /// Colour temperature moved away from the last planned value.
    ColorTemp,
}

/// Everything the reducer remembers.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AdaptiveLightingState {
    /// Whether sleep mode is on.
    pub sleep_mode: bool,
    /// Whether the configuration defaults have been folded in.
    pub initialized: bool,
    /// Last solar reading.
    pub sun: Option<SunReading>,
    /// Zone runtime state, keyed by zone name.
    pub zones: BTreeMap<String, ZoneRuntime>,
    /// Light runtime state, keyed by absolute path.
    pub lights: BTreeMap<String, LightRuntime>,
    /// Last published status per zone, used to suppress identical Facts.
    pub last_status: BTreeMap<String, ZoneStatus>,
}

/// One input the reducer folds.
#[derive(Debug, Clone, PartialEq)]
pub enum AdaptiveLightingInput {
    /// Startup evaluation: seed state and publish initial statuses, but plan no Requests.
    Init,
    /// A clock tick asked for a fresh evaluation.
    Tick,
    /// A new solar reading.
    Sun(SunReading),
    /// A light reported `switch@1`.
    Switch {
        /// Absolute light path.
        path: String,
        /// Reported on/off state.
        on: bool,
    },
    /// A light reported `brightness@1`.
    Brightness {
        /// Absolute light path.
        path: String,
        /// Reported level in `0.0..=1.0`.
        level: f64,
    },
    /// A light reported `color_temp@1`.
    ColorTemp {
        /// Absolute light path.
        path: String,
        /// Reported Kelvin value.
        kelvin: u32,
    },
    /// A command arrived on the adapter's own Request path.
    Command(AdaptiveLightingCommand),
}

/// The pure Circadian Adaptive Lighting reducer.
#[derive(Debug, Clone, PartialEq)]
pub struct AdaptiveLightingReducer {
    config: AdaptiveLightingConfig,
}

impl AdaptiveLightingReducer {
    /// Creates a reducer from a configuration that has already been validated.
    pub fn new(config: AdaptiveLightingConfig) -> Self {
        Self { config }
    }

    /// Creates a reducer after validating `config`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] when the configuration is invalid.
    pub fn try_new(config: AdaptiveLightingConfig) -> Result<Self, ConfigError> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Returns the configuration this reducer uses.
    pub fn config(&self) -> &AdaptiveLightingConfig {
        &self.config
    }

    /// Folds one input into the next state and the effects it implies.
    pub fn step(
        &self,
        state: &AdaptiveLightingState,
        input: AdaptiveLightingInput,
    ) -> (AdaptiveLightingState, Vec<AdaptiveLightingEffect>) {
        let mut next = state.clone();
        self.seed(&mut next);

        let mut forced: BTreeSet<String> = BTreeSet::new();
        let mut reason = AdaptReason::Tick;

        match input {
            AdaptiveLightingInput::Init => {
                reason = AdaptReason::Startup;
            }
            AdaptiveLightingInput::Tick => {
                reason = AdaptReason::Tick;
            }
            AdaptiveLightingInput::Sun(reading) => {
                if !is_valid_reading(&reading) {
                    return (next, Vec::new());
                }
                let ascending = next.sun.as_ref().and_then(|previous| {
                    if (reading.elevation - previous.elevation).abs() < 0.01 {
                        previous.ascending
                    } else {
                        Some(reading.elevation > previous.elevation)
                    }
                });
                next.sun = Some(SunReading {
                    elevation: round_to(reading.elevation, 2),
                    above_horizon: reading.above_horizon,
                    ascending,
                });
                reason = AdaptReason::Sun;
            }
            AdaptiveLightingInput::Switch { path, on } => {
                let Some(runtime) = next.lights.get_mut(&path) else {
                    return (next, Vec::new());
                };
                let was_on = runtime.on;
                runtime.on = Some(on);
                if on {
                    if was_on == Some(false) {
                        runtime.set_override(None);
                        forced.insert(path);
                        reason = AdaptReason::LightOn;
                    }
                } else {
                    runtime.set_override(None);
                }
            }
            AdaptiveLightingInput::Brightness { path, level } => {
                if !level.is_finite() || !(0.0..=1.0).contains(&level) {
                    return (next, Vec::new());
                }
                let Some(runtime) = next.lights.get_mut(&path) else {
                    return (next, Vec::new());
                };
                runtime.supports_brightness = Some(true);
                runtime.level = Some(round_to(level, 4));
                if runtime.on == Some(true)
                    && !runtime.manually_overridden()
                    && runtime.brightness.moved_manually(
                        level,
                        self.config.tolerance.brightness,
                        self.config.tolerance.ack_brightness,
                    )
                {
                    runtime.set_override(Some(OverrideReason::Brightness));
                }
            }
            AdaptiveLightingInput::ColorTemp { path, kelvin } => {
                if !(1..=20_000).contains(&kelvin) {
                    return (next, Vec::new());
                }
                let Some(runtime) = next.lights.get_mut(&path) else {
                    return (next, Vec::new());
                };
                runtime.supports_color_temp = Some(true);
                runtime.kelvin = Some(kelvin);
                if runtime.on == Some(true)
                    && !runtime.manually_overridden()
                    && runtime.color_temp.moved_manually(
                        kelvin,
                        self.config.tolerance.kelvin,
                        self.config.tolerance.ack_kelvin,
                    )
                {
                    runtime.set_override(Some(OverrideReason::ColorTemp));
                }
            }
            AdaptiveLightingInput::Command(command) => match command {
                AdaptiveLightingCommand::SetSleepMode { sleep } => {
                    if next.sleep_mode != sleep {
                        next.sleep_mode = sleep;
                        forced.extend(next.lights.keys().cloned());
                        reason = AdaptReason::SleepMode;
                    }
                }
                AdaptiveLightingCommand::SetZoneEnabled { zone, enabled } => {
                    if let Some(runtime) = next.zones.get_mut(&zone) {
                        if runtime.enabled != enabled {
                            runtime.enabled = enabled;
                            forced.extend(
                                next.lights
                                    .iter()
                                    .filter(|(_, light)| light.zone == zone)
                                    .map(|(path, _)| path.clone()),
                            );
                            reason = AdaptReason::ZoneEnabled;
                        }
                    }
                }
                AdaptiveLightingCommand::ResetOverride { path, zone } => {
                    let mut touched = false;
                    for (light_path, runtime) in next.lights.iter_mut() {
                        let matches = match (&path, &zone) {
                            (Some(path), _) => light_path == path,
                            (None, Some(zone)) => &runtime.zone == zone,
                            (None, None) => false,
                        };
                        if matches {
                            runtime.set_override(None);
                            forced.insert(light_path.clone());
                            touched = true;
                        }
                    }
                    if touched {
                        reason = AdaptReason::OverrideReset;
                    }
                }
            },
        }

        let target = self.current_target(&next);
        let mut effects = Vec::new();

        for zone in &self.config.zones {
            let Some(zone_runtime) = next.zones.get(&zone.name) else {
                continue;
            };
            let status = self.status_for(zone, zone_runtime, &next, target.as_ref());
            if next.last_status.get(&zone.name) != Some(&status) {
                effects.push(AdaptiveLightingEffect::ZoneStatus {
                    zone: zone.name.clone(),
                    status: status.clone(),
                });
                next.last_status.insert(zone.name.clone(), status);
            }

            if !zone_runtime.enabled {
                continue;
            }
            let Some(target) = target.as_ref() else {
                continue;
            };

            for light in &zone.lights {
                let Some(runtime) = next.lights.get_mut(&light.path) else {
                    continue;
                };
                if runtime.zone != zone.name
                    || runtime.on != Some(true)
                    || runtime.manually_overridden()
                {
                    continue;
                }
                let force = forced.contains(&light.path);
                // A matching reading cached while off cannot acknowledge this power cycle.
                let turning_on = force && reason == AdaptReason::LightOn;

                if light.color_temp.should_command(runtime.supports_color_temp)
                    && runtime.color_temp.plan(
                        target.kelvin,
                        runtime.kelvin,
                        self.config.kelvin_deadband,
                        force,
                        turning_on,
                    )
                {
                    effects.push(AdaptiveLightingEffect::Request {
                        path: light.path.clone(),
                        schema: ActuationSchema::ColorTemp,
                        payload: json!({
                            "kelvin": target.kelvin,
                            "mireds": kelvin_to_mireds(target.kelvin),
                        }),
                        reason,
                    });
                }

                if light.brightness.should_command(runtime.supports_brightness)
                    && runtime.brightness.plan(
                        target.brightness,
                        runtime.level,
                        self.config.brightness_deadband,
                        force,
                        turning_on,
                    )
                {
                    effects.push(AdaptiveLightingEffect::Request {
                        path: light.path.clone(),
                        schema: ActuationSchema::Brightness,
                        payload: json!({ "level": target.brightness }),
                        reason,
                    });
                }
            }
        }

        (next, effects)
    }

    /// Seeds configured zones, lights and the startup sleep default into `state`.
    pub(crate) fn seed(&self, state: &mut AdaptiveLightingState) {
        if !state.initialized {
            state.sleep_mode = self.config.sleep.default_on;
            state.initialized = true;
        }

        let configured: BTreeSet<String> = self
            .config
            .zones
            .iter()
            .flat_map(|zone| zone.lights.iter().map(|light| light.path.clone()))
            .collect();
        state.lights.retain(|path, _| configured.contains(path));

        for zone in &self.config.zones {
            state.zones.entry(zone.name.clone()).or_insert(ZoneRuntime {
                enabled: zone.enabled,
            });
            for light in &zone.lights {
                state
                    .lights
                    .entry(light.path.clone())
                    .or_insert_with(|| LightRuntime {
                        zone: zone.name.clone(),
                        path: light.path.clone(),
                        on: None,
                        level: None,
                        kelvin: None,
                        brightness: Ack::default(),
                        color_temp: Ack::default(),
                        override_state: OverrideState::None,
                        supports_brightness: capability_seed(light.brightness),
                        supports_color_temp: capability_seed(light.color_temp),
                    });
            }
        }
    }

    /// Returns the current target, or `None` before the first solar reading unless sleeping.
    fn current_target(&self, state: &AdaptiveLightingState) -> Option<CircadianTarget> {
        if state.sleep_mode {
            return Some(circadian_target(
                0.0,
                None,
                true,
                &self.config.curve,
                &self.config.sleep,
            ));
        }
        state.sun.as_ref().map(|sun| {
            circadian_target(
                sun.elevation,
                sun.ascending,
                false,
                &self.config.curve,
                &self.config.sleep,
            )
        })
    }

    /// Builds one zone's status payload.
    fn status_for(
        &self,
        zone: &ZoneConfig,
        runtime: &ZoneRuntime,
        state: &AdaptiveLightingState,
        target: Option<&CircadianTarget>,
    ) -> ZoneStatus {
        let mut light_count = 0;
        let mut active_lights = 0;
        let mut overridden_lights = 0;
        for light in &zone.lights {
            if let Some(light_runtime) = state.lights.get(&light.path) {
                light_count += 1;
                if light_runtime.on == Some(true) {
                    active_lights += 1;
                }
                if light_runtime.manually_overridden() {
                    overridden_lights += 1;
                }
            }
        }

        ZoneStatus {
            zone: zone.name.clone(),
            enabled: runtime.enabled,
            sleep_mode: state.sleep_mode,
            solar_elevation: state.sun.as_ref().map(|sun| round_to(sun.elevation, 2)),
            solar_progress: target.map(|target| target.progress),
            target_brightness: target.map(|target| target.brightness),
            target_kelvin: target.map(|target| target.kelvin),
            light_count,
            active_lights,
            overridden_lights,
        }
    }
}

impl PureReducer for AdaptiveLightingReducer {
    type State = AdaptiveLightingState;
    type Input = AdaptiveLightingInput;
    type Output = AdaptiveLightingEffect;

    fn step(&self, state: &Self::State, input: Self::Input) -> (Self::State, Vec<Self::Output>) {
        AdaptiveLightingReducer::step(self, state, input)
    }
}

/// Projects one bus Fact into a reducer input.
///
/// `schema` is the versioned schema tag, `path` the absolute Thing path and `payload` the raw
/// JSON value. The function is total: an unknown schema, a missing field or a wrong JSON type
/// returns `None` instead of panicking or guessing.
pub fn input_from_fact(schema: &str, path: &str, payload: &Value) -> Option<AdaptiveLightingInput> {
    match schema {
        SUN_SCHEMA_TAG => {
            let elevation = payload.get("elevation").and_then(Value::as_f64)?;
            let above_horizon = payload.get("above_horizon").and_then(Value::as_bool)?;
            Some(AdaptiveLightingInput::Sun(SunReading {
                elevation,
                above_horizon,
                ascending: None,
            }))
        }
        "clock.tick@1" => Some(AdaptiveLightingInput::Tick),
        SWITCH_SCHEMA_TAG => {
            let on = payload.get("on").and_then(Value::as_bool)?;
            Some(AdaptiveLightingInput::Switch {
                path: path.to_owned(),
                on,
            })
        }
        BRIGHTNESS_SCHEMA_TAG => {
            let level = payload.get("level").and_then(Value::as_f64)?;
            Some(AdaptiveLightingInput::Brightness {
                path: path.to_owned(),
                level,
            })
        }
        COLOR_TEMP_SCHEMA_TAG => {
            let kelvin = payload.get("kelvin").and_then(Value::as_u64)?;
            let kelvin = u32::try_from(kelvin).ok()?;
            Some(AdaptiveLightingInput::ColorTemp {
                path: path.to_owned(),
                kelvin,
            })
        }
        _ => None,
    }
}

/// Validates a command against the configured zones and lights.
///
/// # Errors
///
/// [`ConfigError`] when the command names an unknown zone or light, or a reset names neither
/// or both of `path` and `zone`.
pub fn validate_command(
    config: &AdaptiveLightingConfig,
    command: &AdaptiveLightingCommand,
) -> Result<(), ConfigError> {
    match command {
        AdaptiveLightingCommand::SetSleepMode { .. } => Ok(()),
        AdaptiveLightingCommand::SetZoneEnabled { zone, .. } => {
            if config.zones.iter().any(|candidate| &candidate.name == zone) {
                Ok(())
            } else {
                Err(ConfigError::new(
                    "command.zone",
                    format!("unknown zone '{zone}'"),
                ))
            }
        }
        AdaptiveLightingCommand::ResetOverride { path, zone } => match (path, zone) {
            (Some(path), None) => {
                if config
                    .zones
                    .iter()
                    .flat_map(|candidate| candidate.lights.iter())
                    .any(|light| &light.path == path)
                {
                    Ok(())
                } else {
                    Err(ConfigError::new(
                        "command.path",
                        format!("unknown light '{path}'"),
                    ))
                }
            }
            (None, Some(zone)) => {
                if config.zones.iter().any(|candidate| &candidate.name == zone) {
                    Ok(())
                } else {
                    Err(ConfigError::new(
                        "command.zone",
                        format!("unknown zone '{zone}'"),
                    ))
                }
            }
            _ => Err(ConfigError::new(
                "command",
                "reset_override requires exactly one of 'path' or 'zone'",
            )),
        },
    }
}

/// Converts a configured capability into its initial observed value.
fn capability_seed(capability: Capability) -> Option<bool> {
    match capability {
        Capability::Auto => None,
        Capability::Yes => Some(true),
        Capability::No => Some(false),
    }
}

/// Returns `true` when a solar reading is finite and inside the physical range.
fn is_valid_reading(reading: &SunReading) -> bool {
    reading.elevation.is_finite()
        && (MIN_ELEVATION_DEG..=MAX_ELEVATION_DEG).contains(&reading.elevation)
}

/// Rounds `value` to `decimals` decimal places, mapping non-finite values to zero.
fn round_to(value: f64, decimals: u32) -> f64 {
    if !value.is_finite() {
        return 0.0;
    }
    let factor = 10_f64.powi(decimals as i32);
    (value * factor).round() / factor
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        AdaptiveLightingConfig, Capability, CircadianCurve, LightConfig, OverrideTolerance,
        SleepConfig, ZoneConfig,
    };

    const LAMP: &str = "/lights/lamp";

    fn config() -> AdaptiveLightingConfig {
        AdaptiveLightingConfig::new("/adaptive").with_zone(ZoneConfig::new(
            "living",
            vec![LightConfig::new(LAMP)
                .with_brightness(Capability::Yes)
                .with_color_temp(Capability::Yes)],
        ))
    }

    fn reducer() -> AdaptiveLightingReducer {
        AdaptiveLightingReducer::new(config())
    }

    fn ready(reducer: &AdaptiveLightingReducer) -> AdaptiveLightingState {
        let (state, _) = reducer.step(
            &AdaptiveLightingState::default(),
            AdaptiveLightingInput::Init,
        );
        let (state, _) = reducer.step(
            &state,
            AdaptiveLightingInput::Sun(SunReading {
                elevation: 60.0,
                above_horizon: true,
                ascending: Some(true),
            }),
        );
        // A real light reports its retained state before the adapter ever commands it.
        let (state, _) = reducer.step(
            &state,
            AdaptiveLightingInput::Brightness {
                path: LAMP.to_string(),
                level: 1.0,
            },
        );
        let (state, _) = reducer.step(
            &state,
            AdaptiveLightingInput::ColorTemp {
                path: LAMP.to_string(),
                kelvin: 2_700,
            },
        );
        let (state, _) = reducer.step(
            &state,
            AdaptiveLightingInput::Switch {
                path: LAMP.to_string(),
                on: true,
            },
        );
        let (state, _) = reducer.step(
            &state,
            AdaptiveLightingInput::Brightness {
                path: LAMP.to_string(),
                level: 1.0,
            },
        );
        state
    }

    fn requests(effects: &[AdaptiveLightingEffect]) -> Vec<(&str, ActuationSchema, &Value)> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                AdaptiveLightingEffect::Request {
                    path,
                    schema,
                    payload,
                    ..
                } => Some((path.as_str(), *schema, payload)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn startup_publishes_status_but_plans_no_requests() {
        let reducer = reducer();
        let (state, effects) = reducer.step(
            &AdaptiveLightingState::default(),
            AdaptiveLightingInput::Init,
        );
        assert!(state.initialized);
        assert!(state.zones.contains_key("living"));
        assert!(state.lights.contains_key(LAMP));
        assert_eq!(effects.len(), 1);
        assert!(matches!(
            &effects[0],
            AdaptiveLightingEffect::ZoneStatus { zone, status }
                if zone == "living"
                    && status.target_kelvin.is_none()
                    && status.light_count == 1
        ));
        assert!(requests(&effects).is_empty());
    }

    #[test]
    fn a_daylight_reading_commands_an_on_light_and_leaves_an_off_one_alone() {
        let reducer = reducer();
        let (state, _) = reducer.step(
            &AdaptiveLightingState::default(),
            AdaptiveLightingInput::Init,
        );
        let (state, _) = reducer.step(
            &state,
            AdaptiveLightingInput::Switch {
                path: LAMP.to_string(),
                on: true,
            },
        );
        let (state, _) = reducer.step(&state, AdaptiveLightingInput::Tick);
        // Tick before any solar reading: still no target.
        assert!(state.last_status["living"].target_kelvin.is_none());

        let (_, effects) = reducer.step(
            &state,
            AdaptiveLightingInput::Sun(SunReading {
                elevation: 60.0,
                above_horizon: true,
                ascending: Some(true),
            }),
        );
        let planned = requests(&effects);
        assert_eq!(planned.len(), 2, "brightness plus colour temperature");
        assert!(planned.iter().any(|(path, schema, payload)| {
            *path == LAMP
                && *schema == ActuationSchema::Brightness
                && payload["level"] == json!(1.0)
        }));
        assert!(planned.iter().any(|(path, schema, payload)| {
            *path == LAMP
                && *schema == ActuationSchema::ColorTemp
                && payload["kelvin"] == json!(5_500)
        }));
    }

    #[test]
    fn an_off_light_is_never_commanded() {
        let reducer = reducer();
        let (state, _) = reducer.step(
            &AdaptiveLightingState::default(),
            AdaptiveLightingInput::Init,
        );
        let (state, _) = reducer.step(
            &state,
            AdaptiveLightingInput::Switch {
                path: LAMP.to_string(),
                on: false,
            },
        );
        let (_, effects) = reducer.step(
            &state,
            AdaptiveLightingInput::Sun(SunReading {
                elevation: 60.0,
                above_horizon: true,
                ascending: Some(true),
            }),
        );
        assert!(requests(&effects).is_empty());
    }

    #[test]
    fn an_auto_capability_waits_for_an_observed_fact() {
        let config = AdaptiveLightingConfig::new("/adaptive")
            .with_zone(ZoneConfig::new("living", vec![LightConfig::new(LAMP)]));
        let reducer = AdaptiveLightingReducer::new(config);
        let (state, _) = reducer.step(
            &AdaptiveLightingState::default(),
            AdaptiveLightingInput::Init,
        );
        let (state, _) = reducer.step(
            &state,
            AdaptiveLightingInput::Switch {
                path: LAMP.to_string(),
                on: true,
            },
        );
        let (state, effects) = reducer.step(
            &state,
            AdaptiveLightingInput::Sun(SunReading {
                elevation: 60.0,
                above_horizon: true,
                ascending: Some(true),
            }),
        );
        assert!(
            requests(&effects).is_empty(),
            "auto has not observed support"
        );

        let (_, effects) = reducer.step(
            &state,
            AdaptiveLightingInput::Brightness {
                path: LAMP.to_string(),
                level: 0.5,
            },
        );
        assert_eq!(
            requests(&effects).len(),
            1,
            "the first observed capability unlocks adaptation"
        );
    }

    #[test]
    fn replay_is_byte_identical() {
        let reducer = reducer();
        let inputs = vec![
            AdaptiveLightingInput::Init,
            AdaptiveLightingInput::Sun(SunReading {
                elevation: 40.0,
                above_horizon: true,
                ascending: Some(true),
            }),
            AdaptiveLightingInput::Switch {
                path: LAMP.to_string(),
                on: true,
            },
            AdaptiveLightingInput::Brightness {
                path: LAMP.to_string(),
                level: 1.0,
            },
            AdaptiveLightingInput::ColorTemp {
                path: LAMP.to_string(),
                kelvin: 2_700,
            },
            AdaptiveLightingInput::Tick,
        ];

        let run = || {
            let mut state = AdaptiveLightingState::default();
            let mut all = Vec::new();
            for input in inputs.clone() {
                let (next, effects) = reducer.step(&state, input);
                state = next;
                all.extend(effects);
            }
            (state, all)
        };
        let (first_state, first_effects) = run();
        let (second_state, second_effects) = run();
        assert_eq!(first_state, second_state);
        assert_eq!(first_effects, second_effects);
        assert_eq!(
            serde_json::to_string(&first_effects).expect("effects serialize"),
            serde_json::to_string(&second_effects).expect("effects serialize")
        );
    }

    fn turn_on(
        reducer: &AdaptiveLightingReducer,
    ) -> (AdaptiveLightingState, Vec<AdaptiveLightingEffect>) {
        let mut state = ready(reducer);
        for input in [
            AdaptiveLightingInput::Switch {
                path: LAMP.into(),
                on: false,
            },
            AdaptiveLightingInput::Brightness {
                path: LAMP.into(),
                level: 0.2,
            },
            AdaptiveLightingInput::ColorTemp {
                path: LAMP.into(),
                kelvin: 2_700,
            },
        ] {
            state = reducer.step(&state, input).0;
        }
        reducer.step(
            &state,
            AdaptiveLightingInput::Switch {
                path: LAMP.into(),
                on: true,
            },
        )
    }

    #[test]
    fn a_retained_target_from_before_power_off_does_not_acknowledge_turn_on() {
        let reducer = reducer();
        let mut state = ready(&reducer);
        // Brightness was at the daylight target when switched off. Colour still needs adapting.
        for on in [false, true] {
            state = reducer
                .step(
                    &state,
                    AdaptiveLightingInput::Switch {
                        path: LAMP.into(),
                        on,
                    },
                )
                .0;
        }
        for level in [0.2, 0.7, 1.0] {
            state = reducer
                .step(
                    &state,
                    AdaptiveLightingInput::Brightness {
                        path: LAMP.into(),
                        level,
                    },
                )
                .0;
            assert!(!state.lights[LAMP].manually_overridden(), "{level}");
        }
    }

    #[test]
    fn turn_on_sets_colour_before_brightness() {
        let (_, effects) = turn_on(&reducer());
        let schemas: Vec<_> = requests(&effects)
            .into_iter()
            .map(|(_, schema, _)| schema)
            .collect();
        assert_eq!(
            schemas,
            [ActuationSchema::ColorTemp, ActuationSchema::Brightness]
        );
    }

    #[test]
    fn turn_on_ramps_do_not_pause_adaptation_before_acknowledgement() {
        let reducer = reducer();
        let (mut state, _) = turn_on(&reducer);
        for (level, kelvin) in [(0.1, 2_000), (0.6, 3_800), (0.94, 5_200), (1.0, 5_499)] {
            for input in [
                AdaptiveLightingInput::Brightness {
                    path: LAMP.into(),
                    level,
                },
                AdaptiveLightingInput::ColorTemp {
                    path: LAMP.into(),
                    kelvin,
                },
            ] {
                let (next, effects) = reducer.step(&state, input);
                assert!(
                    !next.lights[LAMP].manually_overridden(),
                    "{level} / {kelvin}"
                );
                assert!(requests(&effects).is_empty(), "do not restart the ramp");
                state = next;
            }
        }
        let light = &state.lights[LAMP];
        assert!(matches!(
            light.color_temp,
            Ack::Idle {
                settled: Some(_),
                ..
            }
        ));
        assert!(matches!(
            light.brightness,
            Ack::Idle {
                settled: Some(_),
                ..
            }
        ));
        let (state, _) = reducer.step(
            &state,
            AdaptiveLightingInput::ColorTemp {
                path: LAMP.into(),
                kelvin: 4_000,
            },
        );
        assert_eq!(
            state.lights[LAMP].override_reason(),
            Some(OverrideReason::ColorTemp)
        );
    }

    #[test]
    fn manual_dimming_before_acknowledgement_pauses_adaptation() {
        let mut config = config();
        config.curve.max_brightness = 0.50;
        config.sleep.brightness = 0.45;
        let reducer = AdaptiveLightingReducer::new(config);
        let brightness = |level| AdaptiveLightingInput::Brightness {
            path: LAMP.into(),
            level,
        };
        let sleep =
            |sleep| AdaptiveLightingInput::Command(AdaptiveLightingCommand::SetSleepMode { sleep });
        let (state, _) = reducer.step(&ready(&reducer), brightness(0.50));
        let (state, effects) = reducer.step(&state, sleep(true));
        assert!(requests(&effects).iter().any(|(_, schema, payload)| {
            *schema == ActuationSchema::Brightness && payload["level"] == json!(0.45)
        }));

        let (state, _) = reducer.step(&state, brightness(0.10));
        assert_eq!(
            state.lights[LAMP].override_reason(),
            Some(OverrideReason::Brightness)
        );
        let (_, effects) = reducer.step(&state, sleep(false));
        assert!(requests(&effects).is_empty());
    }

    #[test]
    fn pending_colour_command_allows_a_ramp_but_detects_movement_away() {
        let mut colour = Ack::default();
        assert!(!colour.plan(5_500_u32, Some(5_500), 20, false, false));
        assert!(colour.plan(2_000, Some(5_500), 20, false, false));
        assert!(!colour.moved_manually(3_800, 50, 350));
        assert!(colour.moved_manually(6_100, 50, 350));
    }

    #[test]
    fn override_discards_both_baselines_and_ignores_late_acknowledgements() {
        let reducer = reducer();
        let (state, _) = reducer.step(
            &ready(&reducer),
            AdaptiveLightingInput::Brightness {
                path: LAMP.into(),
                level: 0.1,
            },
        );
        let (state, _) = reducer.step(
            &state,
            AdaptiveLightingInput::ColorTemp {
                path: LAMP.into(),
                kelvin: 5_500,
            },
        );
        let light = &state.lights[LAMP];
        assert_eq!(light.override_reason(), Some(OverrideReason::Brightness));
        assert!(matches!(light.brightness, Ack::Idle { settled: None, .. }));
        assert!(matches!(light.color_temp, Ack::Idle { settled: None, .. }));
    }

    #[test]
    fn a_manual_brightness_change_pauses_until_the_light_cycles() {
        let reducer = reducer();
        let state = ready(&reducer);
        let (state, effects) = reducer.step(
            &state,
            AdaptiveLightingInput::Brightness {
                path: LAMP.to_string(),
                level: 0.55,
            },
        );
        assert!(
            state.lights[LAMP].manually_overridden(),
            "a change beyond tolerance is an override"
        );
        assert!(
            requests(&effects).is_empty(),
            "override detection issues nothing"
        );

        let (state, effects) = reducer.step(&state, AdaptiveLightingInput::Tick);
        assert!(requests(&effects).is_empty(), "adaptation is paused");

        // Off then on clears the override.
        let (state, _) = reducer.step(
            &state,
            AdaptiveLightingInput::Switch {
                path: LAMP.to_string(),
                on: false,
            },
        );
        assert!(!state.lights[LAMP].manually_overridden());
        let (state, effects) = reducer.step(
            &state,
            AdaptiveLightingInput::Switch {
                path: LAMP.to_string(),
                on: true,
            },
        );
        assert!(!state.lights[LAMP].manually_overridden());
        assert!(
            !requests(&effects).is_empty(),
            "turning the light back on forces a fresh Request"
        );
    }

    #[test]
    fn an_explicit_reset_clears_an_override() {
        let reducer = reducer();
        let state = ready(&reducer);
        let (state, _) = reducer.step(
            &state,
            AdaptiveLightingInput::Brightness {
                path: LAMP.to_string(),
                level: 0.55,
            },
        );
        assert!(state.lights[LAMP].manually_overridden());
        let (_, effects) = reducer.step(
            &state,
            AdaptiveLightingInput::Command(AdaptiveLightingCommand::ResetOverride {
                path: Some(LAMP.to_string()),
                zone: None,
            }),
        );
        assert!(!requests(&effects).is_empty(), "reset forces a new Request");
    }

    #[test]
    fn sleep_mode_uses_the_sleep_target_and_zone_disable_stops_requests() {
        let reducer = reducer();
        let state = ready(&reducer);
        let (state, effects) = reducer.step(
            &state,
            AdaptiveLightingInput::Command(AdaptiveLightingCommand::SetSleepMode { sleep: true }),
        );
        let planned = requests(&effects);
        assert!(planned.iter().any(|(_, schema, payload)| {
            *schema == ActuationSchema::Brightness && payload["level"] == json!(0.1)
        }));
        assert!(planned.iter().any(|(_, schema, payload)| {
            *schema == ActuationSchema::ColorTemp && payload["kelvin"] == json!(2_000)
        }));
        assert!(state.last_status["living"].sleep_mode);

        let (state, _) = reducer.step(
            &state,
            AdaptiveLightingInput::Command(AdaptiveLightingCommand::SetZoneEnabled {
                zone: "living".to_string(),
                enabled: false,
            }),
        );
        assert!(!state.zones["living"].enabled);
        let (_, effects) = reducer.step(&state, AdaptiveLightingInput::Tick);
        assert!(requests(&effects).is_empty());
    }

    #[test]
    fn identical_status_is_not_republished() {
        let reducer = reducer();
        let (state, _) = reducer.step(
            &AdaptiveLightingState::default(),
            AdaptiveLightingInput::Init,
        );
        let (_, effects) = reducer.step(&state, AdaptiveLightingInput::Tick);
        assert!(effects.is_empty(), "nothing changed, nothing is emitted");
    }

    #[test]
    fn an_impossible_solar_reading_is_ignored() {
        let reducer = reducer();
        let (state, _) = reducer.step(
            &AdaptiveLightingState::default(),
            AdaptiveLightingInput::Init,
        );
        let (next, effects) = reducer.step(
            &state,
            AdaptiveLightingInput::Sun(SunReading {
                elevation: 500.0,
                above_horizon: true,
                ascending: None,
            }),
        );
        assert_eq!(next, state);
        assert!(effects.is_empty());
    }

    #[test]
    fn commands_are_validated_against_the_configuration() {
        let config = config();
        assert!(validate_command(
            &config,
            &AdaptiveLightingCommand::SetZoneEnabled {
                zone: "living".to_string(),
                enabled: false,
            }
        )
        .is_ok());
        assert!(validate_command(
            &config,
            &AdaptiveLightingCommand::SetZoneEnabled {
                zone: "missing".to_string(),
                enabled: false,
            }
        )
        .is_err());
        assert!(validate_command(
            &config,
            &AdaptiveLightingCommand::ResetOverride {
                path: Some(LAMP.to_string()),
                zone: None,
            }
        )
        .is_ok());
        assert!(validate_command(
            &config,
            &AdaptiveLightingCommand::ResetOverride {
                path: Some(LAMP.to_string()),
                zone: Some("living".to_string()),
            }
        )
        .is_err());
        assert!(validate_command(
            &config,
            &AdaptiveLightingCommand::ResetOverride {
                path: None,
                zone: None,
            }
        )
        .is_err());
    }

    #[test]
    fn facts_project_only_when_the_schema_and_fields_match() {
        assert_eq!(
            input_from_fact(
                BRIGHTNESS_SCHEMA_TAG,
                "/lights/lamp",
                &json!({ "level": 0.42 })
            ),
            Some(AdaptiveLightingInput::Brightness {
                path: "/lights/lamp".to_string(),
                level: 0.42,
            })
        );
        assert_eq!(
            input_from_fact(SWITCH_SCHEMA_TAG, "/lights/lamp", &json!({ "on": true })),
            Some(AdaptiveLightingInput::Switch {
                path: "/lights/lamp".to_string(),
                on: true,
            })
        );
        assert_eq!(
            input_from_fact(
                COLOR_TEMP_SCHEMA_TAG,
                "/lights/lamp",
                &json!({ "kelvin": 2_700 })
            ),
            Some(AdaptiveLightingInput::ColorTemp {
                path: "/lights/lamp".to_string(),
                kelvin: 2_700,
            })
        );
        assert_eq!(
            input_from_fact(
                SUN_SCHEMA_TAG,
                "/astronomy/sun",
                &json!({ "elevation": 6.0, "above_horizon": true })
            ),
            Some(AdaptiveLightingInput::Sun(SunReading {
                elevation: 6.0,
                above_horizon: true,
                ascending: None,
            }))
        );
        assert_eq!(
            input_from_fact("clock.tick@1", "/adapters/clock/test", &json!({})),
            Some(AdaptiveLightingInput::Tick)
        );
        assert_eq!(
            input_from_fact(BRIGHTNESS_SCHEMA_TAG, "/lights/lamp", &json!({})),
            None
        );
        assert_eq!(
            input_from_fact(SWITCH_SCHEMA_TAG, "/lights/lamp", &json!({ "on": "yes" })),
            None
        );
        assert_eq!(input_from_fact("cover@1", "/lights/lamp", &json!({})), None);
    }

    #[test]
    fn command_payloads_deserialize() {
        let sleep: AdaptiveLightingCommand =
            serde_json::from_str(r#"{"action":"set_sleep_mode","sleep":true}"#).expect("sleep");
        assert_eq!(sleep, AdaptiveLightingCommand::SetSleepMode { sleep: true });
        let reset: AdaptiveLightingCommand =
            serde_json::from_str(r#"{"action":"reset_override","zone":"living"}"#).expect("reset");
        assert_eq!(
            reset,
            AdaptiveLightingCommand::ResetOverride {
                path: None,
                zone: Some("living".to_string())
            }
        );
    }

    #[test]
    fn overridden_count_is_reported_in_status() {
        let reducer = reducer();
        let state = ready(&reducer);
        let (_, effects) = reducer.step(
            &state,
            AdaptiveLightingInput::Brightness {
                path: LAMP.to_string(),
                level: 0.55,
            },
        );
        let status = effects
            .iter()
            .find_map(|effect| match effect {
                AdaptiveLightingEffect::ZoneStatus { status, .. } => Some(status),
                _ => None,
            })
            .expect("a status change is published with the triggering Fact");
        assert_eq!(status.overridden_lights, 1);
        assert_eq!(status.active_lights, 1);
    }

    #[test]
    fn a_curve_with_a_short_ramp_stays_deterministic() {
        let config = AdaptiveLightingConfig::new("/adaptive")
            .with_curve(CircadianCurve {
                sunrise_offset_minutes: 180,
                sunset_offset_minutes: -180,
                ..CircadianCurve::default()
            })
            .with_sleep(SleepConfig::default())
            .with_tolerance(OverrideTolerance::default())
            .with_zone(ZoneConfig::new(
                "living",
                vec![LightConfig::new(LAMP)
                    .with_brightness(Capability::Yes)
                    .with_color_temp(Capability::No)],
            ));
        let reducer = AdaptiveLightingReducer::new(config);
        let (state, _) = reducer.step(
            &AdaptiveLightingState::default(),
            AdaptiveLightingInput::Sun(SunReading {
                elevation: 2.0,
                above_horizon: true,
                ascending: Some(true),
            }),
        );
        let (_, effects) = reducer.step(
            &state,
            AdaptiveLightingInput::Switch {
                path: LAMP.to_string(),
                on: true,
            },
        );
        let planned = requests(&effects);
        assert_eq!(planned.len(), 1, "colour temperature is disabled");
        assert_eq!(planned[0].1, ActuationSchema::Brightness);
    }
}
