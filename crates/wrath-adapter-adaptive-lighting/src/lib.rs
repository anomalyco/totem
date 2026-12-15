//! `wrath-adapter-adaptive-lighting`: clean-room bus-wide Circadian Adaptive Lighting.
//!
//! The adapter is one pure function plus a thin shell:
//!
//! - [`config`] validates the curve, zones, sleep target and manual-override tolerances.
//! - [`curve`] maps solar elevation onto a smooth day/night progress and then onto brightness
//!   and Kelvin. It is arithmetic only: no clock, no allocation, no interior mutability.
//! - [`reducer`] is the state machine. It folds `sun@1`, `clock.tick@1`, `switch@1`,
//!   `brightness@1` and `color_temp@1` facts (plus commands) into a new [`reducer::AdaptiveLightingState`]
//!   and a list of [`reducer::AdaptiveLightingEffect`] values: retained
//!   `adaptive_lighting.zone@1` statuses and fully planned `brightness@1` /
//!   `color_temp@1` Requests.
//! - [`schemas`] holds the two versioned schema descriptors this crate owns.
//! - `adapter` (feature `host`, on by default) subscribes the bus routes, resolves light paths,
//!   submits Requests and publishes statuses. It declares `EgressRule::None`.
//!
//! # Manual overrides
//!
//! Every light remembers the last brightness and Kelvin this adapter planned. A report that
//! differs beyond the configured tolerance, after the plan was acknowledged, marks the light
//! [`reducer::LightRuntime::manually_overridden`] and pauses adaptation for it. Turning the light
//! off and on again, or sending an explicit `reset_override` command, clears the pause.
//!
//! # Prior art
//!
//! Behaviour was studied from the public description of Home Assistant's Adaptive Lighting
//! custom component (smooth sunrise/sunset colour and brightness, sleep mode, manual-control
//! detection): <https://github.com/basnijholt/adaptive-lighting>. No code was copied; every
//! type, schema and algorithm here is original and expressed in Wrath's own primitives.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod config;
pub mod curve;
pub mod reducer;
#[cfg(feature = "host")]
pub mod schemas;

#[cfg(feature = "host")]
pub mod adapter;
#[cfg(feature = "host")]
mod selection;

pub use config::{
    AdaptiveLightingConfig, Capability, CircadianCurve, ConfigError, LightConfig,
    OverrideTolerance, SleepConfig, ZoneConfig, DEFAULT_ADAPTER_NAME, DEFAULT_CLOCK_GLOB,
    DEFAULT_LIGHT_GLOB, DEFAULT_MAX_BRIGHTNESS, DEFAULT_MAX_KELVIN, DEFAULT_MIN_BRIGHTNESS,
    DEFAULT_MIN_KELVIN, DEFAULT_OWNED_PREFIX, DEFAULT_SLEEP_BRIGHTNESS, DEFAULT_SLEEP_KELVIN,
    DEFAULT_SUN_GLOB,
};
pub use curve::{
    brightness_for_progress, circadian_target, kelvin_for_progress, kelvin_to_mireds, smoothstep,
    solar_progress, CircadianTarget,
};
pub use reducer::{
    input_from_fact, validate_command, ActuationSchema, AdaptReason, AdaptiveLightingCommand,
    AdaptiveLightingEffect, AdaptiveLightingInput, AdaptiveLightingReducer, AdaptiveLightingState,
    LightRuntime, OverrideReason, SunReading, ZoneRuntime, ZoneStatus, BRIGHTNESS_SCHEMA_TAG,
    COLOR_TEMP_SCHEMA_TAG, REQUEST_SCHEMA_TAG, SUN_SCHEMA_TAG, SWITCH_SCHEMA_TAG, ZONE_SCHEMA_TAG,
};

#[cfg(feature = "host")]
pub use adapter::{build_adapter, AdaptiveLightingAdapter};
