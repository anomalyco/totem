//! `totem-adapter-sun`: clean-room NOAA solar position and sunrise/sunset `PureReducer`.
//!
//! The crate is a pure function plus a thin host wrapper:
//!
//! - [`noaa`] holds the NOAA Global Monitoring Laboratory solar maths (derived from Jean
//!   Meeus, *Astronomical Algorithms*): <https://gml.noaa.gov/grad/solcalc/calcdetails.html>.
//!   It is synchronous, allocation-light and never panics on polar day or polar night.
//! - [`reducer`] is the adapter itself: `(SunState, ClockTick) -> (SunState, [ThingDelta])`.
//!   One `sun@1` upsert per tick, plus a `sun.transition@1` event whenever the sun crosses the
//!   horizon. No clock, no bus, no network, no interior mutability.
//! - `host` (feature `host`, on by default) turns that reducer into a
//!   `totem_adapter_sdk::interpreter::ReducerInterpreter` with `clock.tick@1` input bindings
//!   and `EgressRule::None` — the adapter has zero network egress.

#![forbid(unsafe_code)]

pub mod noaa;
pub mod reducer;

#[cfg(feature = "host")]
pub mod host;

pub use noaa::{compute_solar_position, julian_day, sunrise_sunset_for_date, SolarCoordinates};
pub use reducer::{
    sun_day, today_word, SolarTransitionKind, SunDay, SunReducer, SunState, SunTransition,
    DEFAULT_SUN_KEY, NO_SUNRISE_TODAY, NO_SUNSET_TODAY, SUN_SCHEMA_TAG, SUN_TRANSITION_SCHEMA,
};

#[cfg(feature = "host")]
pub use host::{
    build_sun_adapter, build_sun_interpreter, sun_reducer_bindings, sun_transition_schema,
    SunConfig,
};
