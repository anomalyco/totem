//! The hub's physical command vocabulary, in each wire schema's native units.
//! The kernel owns the join, authority, validation, leases and rate counters.

use totem_adapter_sdk::{
    schemas,
    totem_core::{safety::NumericRule, EventBus},
};

const fn range(family: &'static str, field: &'static str, min: f64, max: f64) -> NumericRule {
    NumericRule {
        family,
        field,
        min,
        max,
        integral: false,
    }
}

const fn integer(family: &'static str, field: &'static str, min: f64, max: f64) -> NumericRule {
    NumericRule {
        integral: true,
        ..range(family, field, min, max)
    }
}

pub const COMMAND_RANGES: &[NumericRule] = &[
    range("thermostat", "target_celsius", 5., 35.),
    range("thermostat", "heat_setpoint_celsius", 5., 35.),
    range("thermostat", "cool_setpoint_celsius", 5., 35.),
    range("climate", "target_celsius", 5., 35.),
    range("heater_cooler", "target_celsius", 5., 35.),
    integer("color_temp", "kelvin", 1000., 10000.),
    integer("color_temp", "mireds", 100., 1000.),
    range("brightness", "level", 0., 1.),
    range("brightness.request", "level", 0., 100.),
    range("media_player", "volume", 0., 1.),
    range("tv", "level", 0., 1.),
    range("fan", "speed", 0., 100.),
    range("cover", "position", 0., 1.),
    range("cover", "target_position", 0., 1.),
    range("blind", "position", 0., 1.),
    range("blind", "target_position", 0., 1.),
    range("blind", "tilt", 0., 1.),
    range("blind", "target_tilt", 0., 1.),
    range("helper.number", "value", f64::MIN, f64::MAX),
    range("helper.counter", "value", f64::MIN, f64::MAX),
    integer(
        "identify.request",
        "duration_s",
        schemas::MIN_IDENTIFY_DURATION_S as f64,
        schemas::MAX_IDENTIFY_DURATION_S as f64,
    ),
];

/// Install before any adapter starts, including on a hub with no saved Things.
pub fn install(bus: &EventBus) {
    bus.grants()
        .set_protected_kinds(schemas::PROTECTED_DEVICE_KINDS);
    bus.install_safety(COMMAND_RANGES);
}
