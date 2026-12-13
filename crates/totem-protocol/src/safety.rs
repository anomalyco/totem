//! Command families and ranges in native wire units. These are shared by
//! the production host, standalone server and simulated home.

pub use totem_core::safety::*;

pub const PROTECTED_DEVICE_KINDS: [&str; 14] = [
    "lock",
    "cover",
    "blind",
    "door",
    "window",
    "garage",
    "garage_door",
    "gate",
    "valve",
    "irrigation",
    "alarm",
    "security",
    "security_system",
    "printer3d",
];

pub const MIN_IDENTIFY_DURATION_S: u16 = 1;
pub const MAX_IDENTIFY_DURATION_S: u16 = 60;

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
        MIN_IDENTIFY_DURATION_S as f64,
        MAX_IDENTIFY_DURATION_S as f64,
    ),
];

/// External text in ordinary adapter reports carries taint just as it does
/// when the entire adapter is an untrusted feed.
pub const EXTERNAL_TEXT: &[(&str, &str)] = &[
    ("media_player", "title"),
    ("media_player", "artist"),
    ("media_player", "source"),
    ("media_player", "app"),
    ("media", "title"),
    ("tv", "title"),
];

/// Only absolute setters whose state and command use identical scalar fields.
pub const REVERSIBLE: &[(&str, &str)] = &[
    ("switch@1", "on"),
    ("brightness@1", "level"),
    ("color_temp@1", "kelvin"),
    ("thermostat@1", "target_celsius"),
    ("fan@1", "on"),
    ("outlet@1", "on"),
];

/// Host bootstrap, before any reports or commands reach the bus.
pub fn install(bus: &totem_core::EventBus) {
    bus.grants().set_protected_kinds(PROTECTED_DEVICE_KINDS);
    bus.install_safety(COMMAND_RANGES, EXTERNAL_TEXT, REVERSIBLE);
}
