//! `totem-adapter-powercalc`: a clean-room virtual power and energy estimator (PowerCalc
//! parity) built strictly on `totem-adapter-sdk` and `totem-core`'s public primitives.
//!
//! # What it provides
//!
//! Devices without a smart plug still describe their state on the bus (a switch, a brightness,
//! a colour temperature, a media state). This adapter watches those Things and estimates:
//!
//! | Fact | Schema | Meaning |
//! | --- | --- | --- |
//! | Instantaneous power | `power@1` | estimated watts right now |
//! | Cumulative energy | `energy@1` (`cumulative: true`) | kWh integrated since startup |
//!
//! Both payloads are byte-compatible with `totem-adapter-energy`, so the estimator feeds that
//! adapter directly with no glue: point its `subscribe_glob` at `/adapters/powercalc/**`.
//!
//! # Power models
//!
//! * [`model::PowerModel::Fixed`] — one wattage on, another in standby (`switch@1`).
//! * [`model::PowerModel::Linear`] — a dimmer or fan between a floor and a ceiling
//!   (`brightness@1`, `fan.state@1` percentage).
//! * [`model::PowerModel::ColorTempLut`] — an interpolated brightness × Kelvin curve for a
//!   smart bulb (`brightness@1` + `color_temp@1`).
//! * [`model::PowerModel::MultiState`] — one wattage per state word (`media_player@1`, HVAC,
//!   `vacuum@1`).
//! * [`model::PowerModel::GroupSum`] — the sum of other virtual devices and/or real `power@1`
//!   sensors.
//!
//! # Architecture
//!
//! The crate obeys a strict pure-functional core / thin imperative shell split:
//!
//! * [`config`], [`model`], [`observe`], [`reducer`] and [`schemas`] are pure functions of
//!   their arguments — no I/O, no clock, no lock, no async — audited by
//!   `tests/boundary_rules.rs`.
//! * [`adapter`] is the only module that owns the bus: it subscribes to watched paths, folds
//!   each Fact through [`reducer::PowerCalcReducer`] under one lock, and emits derived Facts on
//!   the Things it owns at `<owned_prefix>/<device>`.
//!
//! # Safety
//!
//! Both schemas are `SafetyClass::Standard`: an estimate describes observed state and never
//! actuates hardware. The adapter declares `EgressRule::None` and never reaches the network.
//! Absurd timestamps are rejected, negative or oversized wattages are clamped, integration
//! gaps are capped, and cumulative energy is monotonic and finite.
//!
//! # Prior art
//!
//! The *idea* of estimating power from a device's observable state follows PowerCalc's public
//! documentation of its model families (fixed, linear, lookup and composite). No code, table or
//! constant was copied; every type, algorithm and bound here is original and expressed in
//! Totem's own schema vocabulary.

#![forbid(unsafe_code)]

pub mod adapter;
pub mod config;
pub mod error;
pub mod model;
pub mod observe;
pub mod reducer;
pub mod schemas;

pub use adapter::{build_adapter, PowerCalcAdapter};
pub use config::{
    topological_order, DeviceConfig, IntegrationMethod, PowerCalcConfig, DEFAULT_ADAPTER_NAME,
    DEFAULT_MAX_ABS_WATTS, DEFAULT_MAX_CUMULATIVE_KWH, DEFAULT_MAX_GAP_SECS, DEFAULT_OWNED_PREFIX,
    MAX_DEVICES, MAX_PATH_LEN, MAX_WATCHED_PATHS,
};
pub use error::{PowerCalcError, PowerCalcResult};
pub use model::{
    ColorTempPoint, DeviceState, GroupInputs, GroupSource, PowerModel, MAX_GROUP_SOURCES,
    MAX_KELVIN, MAX_LUT_POINTS, MAX_MODEL_WATTS, MAX_STATE_ENTRIES, MIN_KELVIN,
};
pub use observe::observations;
pub use reducer::{
    DeviceReading, Observation, PowerCalcReducer, ReducerLimits, MAX_TIMESTAMP_MS, MIN_TIMESTAMP_MS,
};
pub use schemas::{EnergyReading, PowerReading};
