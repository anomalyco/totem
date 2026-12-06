//! The simulated house blueprint: five generic rooms and one device per contract row.
//!
//! Every name here is deliberately generic (no personal, room or device names) so the
//! example is safe to publish and to run on a developer machine.

use totem_core::{Path, SchemaName};

use crate::schemas;

/// Root path prefix owned by the simulated house adapter.
pub const OWNED_PREFIX: &str = "/simulated";

/// Path glob matching every simulated device (used for the adapter's bus grants).
pub const OWNED_GLOB: &str = "/simulated/**";

/// Path glob the HomeKit bridge observes and controls.
pub const ROOMS_GLOB: &str = "/simulated/rooms/**";

/// Path of the simulated house adapter's own health Thing.
pub const HEALTH_PATH: &str = "/simulated/house";

/// One of the five generic rooms in the simulated house.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Room {
    /// Living Room.
    LivingRoom,
    /// Kitchen.
    Kitchen,
    /// Bedroom.
    Bedroom,
    /// Garage.
    Garage,
    /// Patio.
    Patio,
}

impl Room {
    /// Every room, in a stable order.
    pub const ALL: [Room; 5] = [
        Room::LivingRoom,
        Room::Kitchen,
        Room::Bedroom,
        Room::Garage,
        Room::Patio,
    ];

    /// Path segment for this room (for example `living-room`).
    pub fn slug(self) -> &'static str {
        match self {
            Room::LivingRoom => "living-room",
            Room::Kitchen => "kitchen",
            Room::Bedroom => "bedroom",
            Room::Garage => "garage",
            Room::Patio => "patio",
        }
    }

    /// Human-readable generic room name (for example `Living Room`).
    pub fn display_name(self) -> &'static str {
        match self {
            Room::LivingRoom => "Living Room",
            Room::Kitchen => "Kitchen",
            Room::Bedroom => "Bedroom",
            Room::Garage => "Garage",
            Room::Patio => "Patio",
        }
    }
}

/// Simulation behaviour of a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    /// Dimmable light (`switch@1` + `brightness@1`).
    Dimmer,
    /// Colour bulb (`switch@1` + `brightness@1` + `color@1` + `color_temp@1`).
    ColorBulb,
    /// Tunable-white bulb (`switch@1` + `brightness@1` + `color_temp@1`).
    ColorTempBulb,
    /// Plain switch (`switch@1`).
    Switch,
    /// Wall outlet (`outlet@1`).
    Outlet,
    /// Fan (`fan@1`).
    Fan,
    /// Thermostat with simulated ambient drift toward the setpoint (`thermostat@1`).
    Thermostat,
    /// Temperature and humidity sensor.
    ClimateSensor,
    /// Motion sensor.
    MotionSensor,
    /// Occupancy sensor (deliberately distinct from motion).
    OccupancySensor,
    /// Contact sensor.
    ContactSensor,
    /// Motorised garage door (`cover@1`, `SafetyClass::Critical`).
    GarageDoor,
    /// Door lock (`lock@1`, `SafetyClass::Critical`).
    DoorLock,
    /// Smoke sensor.
    SmokeSensor,
    /// Carbon monoxide sensor.
    CoSensor,
    /// Water leak sensor.
    LeakSensor,
    /// Security system panel.
    SecuritySystem,
    /// Window blinds.
    Blinds,
    /// Simulated outdoor weather station.
    Weather,
    /// Simulated whole-home energy meter.
    Energy,
}

/// Mutable simulated state of one device.
///
/// One flat struct keeps the simulation and the payload projections simple; each
/// device kind only reads and writes the fields that belong to its schemas.
#[derive(Debug, Clone)]
pub struct DeviceState {
    /// Binary power state (`switch@1`, `outlet@1`, `fan@1`).
    pub on: bool,
    /// Luminance level in percent (`brightness@1`).
    pub level: u8,
    /// Hue in arcdegrees (`color@1`).
    pub hue: f64,
    /// Saturation in percent (`color@1`).
    pub saturation: f64,
    /// Correlated colour temperature in Kelvin (`color_temp@1`).
    pub kelvin: u32,
    /// Ambient temperature in Celsius (`temperature@1`, `thermostat@1`).
    pub celsius: f64,
    /// Relative humidity in percent (`humidity@1`).
    pub humidity: f64,
    /// Detection flag (`motion@1`, `smoke@1`, `co@1`, `leak@1`).
    pub detected: bool,
    /// Occupancy flag (`occupancy@1`).
    pub occupied: bool,
    /// Contact open flag (`contact@1`).
    pub open: bool,
    /// Locked flag (`lock@1`).
    pub locked: bool,
    /// Requested lock position (`lock@1` `target_state`).
    pub lock_target: bool,
    /// Lock transition pending (`lock@1` reports `current_state = 3` while pending).
    pub lock_pending: bool,
    /// Barrier position 0.0 (closed) ..= 1.0 (open) (`cover@1`).
    pub position: f64,
    /// Barrier motion state (`cover@1`).
    pub cover_state: CoverState,
    /// Barrier target (`cover@1`).
    pub cover_target: CoverTarget,
    /// Obstruction flag (`cover@1`).
    pub obstructed: bool,
    /// Window covering position in percent (`blind@1`).
    pub blind_position: u8,
    /// Window covering target position in percent (`blind@1`).
    pub blind_target: u8,
    /// Window covering motion state (`blind@1`).
    pub blind_state: BlindState,
    /// Fan rotation speed in percent (`fan@1`).
    pub speed: u8,
    /// Outlet load detection (`outlet@1`).
    pub in_use: bool,
    /// Thermostat setpoint in Celsius (`thermostat@1`).
    pub target_temp: f64,
    /// Thermostat target mode (`thermostat@1`).
    pub target_mode: u8,
    /// Thermostat display units (`thermostat@1`).
    pub display_units: u8,
    /// Security system current state (`security_system@1`).
    pub security_state: SecurityState,
    /// Security system target state (`security_system@1`).
    pub security_target: SecurityState,
    /// Battery level in percent (`battery@1`).
    pub battery_level: u8,
    /// Battery charging flag (`battery@1`).
    pub charging: bool,
    /// Simulated wind speed in km/h (`weather@1`).
    pub wind_kph: f64,
    /// Simulated barometric pressure in hPa (`weather@1`).
    pub pressure_hpa: f64,
    /// Simulated instantaneous power draw in watts (`energy@1`).
    pub power_watts: f64,
    /// Simulated accumulated energy in kWh (`energy@1`).
    pub energy_kwh: f64,
    /// Ticks a transient detection stays asserted before clearing itself.
    pub hold_ticks: u32,
    /// Blind slat tilt in degrees, -90 to 90 (`blind@1`).
    pub tilt: i16,
    /// Blind slat tilt asked for, in degrees (`blind@1`).
    pub tilt_target: i16,
    /// Vertical slat tilt in degrees, -90 to 90 (`blind@1`).
    pub vertical_tilt: i16,
    /// Vertical slat tilt asked for, in degrees (`blind@1`).
    pub vertical_tilt_target: i16,
    /// Whether the fan swings (`fan@1`).
    pub swing: bool,
    /// Fan rotation: 0 clockwise, 1 counterclockwise (`fan@1`).
    pub direction: u8,
    /// Fan mode: 0 manual, 1 auto (`fan@1`).
    pub fan_auto: u8,
    /// Whether the fan's own buttons are locked (`fan@1`).
    pub child_lock: u8,
    /// Thermostat: cool above this, in Celsius, when set to auto (`thermostat@1`).
    pub cooling_threshold: f64,
    /// Thermostat: heat below this, in Celsius, when set to auto (`thermostat@1`).
    pub heating_threshold: f64,
    /// Thermostat humidity setpoint in percent (`thermostat@1`).
    pub target_humidity: f64,
}

impl Default for DeviceState {
    fn default() -> Self {
        Self {
            on: false,
            level: 0,
            hue: 0.0,
            saturation: 0.0,
            kelvin: 2700,
            celsius: 21.0,
            humidity: 45.0,
            detected: false,
            occupied: false,
            open: false,
            locked: true,
            lock_target: true,
            lock_pending: false,
            position: 0.0,
            cover_state: CoverState::Closed,
            cover_target: CoverTarget::Closed,
            obstructed: false,
            blind_position: 0,
            blind_target: 0,
            blind_state: BlindState::Stopped,
            speed: 0,
            in_use: false,
            target_temp: 21.0,
            target_mode: 1,
            display_units: 0,
            security_state: SecurityState::Disarmed,
            security_target: SecurityState::Disarmed,
            battery_level: 100,
            charging: false,
            wind_kph: 8.0,
            pressure_hpa: 1013.0,
            power_watts: 320.0,
            energy_kwh: 0.0,
            hold_ticks: 0,
            tilt: 0,
            tilt_target: 0,
            vertical_tilt: 0,
            vertical_tilt_target: 0,
            swing: false,
            direction: 0,
            fan_auto: 0,
            child_lock: 0,
            cooling_threshold: 24.0,
            heating_threshold: 20.0,
            target_humidity: 45.0,
        }
    }
}

/// Motion state of a motorised barrier (`cover@1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverState {
    /// Fully open.
    Open,
    /// Fully closed.
    Closed,
    /// Travelling toward open.
    Opening,
    /// Travelling toward closed.
    Closing,
    /// Stopped part-way.
    Stopped,
}

impl CoverState {
    /// Contract string for this state.
    pub fn as_str(self) -> &'static str {
        match self {
            CoverState::Open => "open",
            CoverState::Closed => "closed",
            CoverState::Opening => "opening",
            CoverState::Closing => "closing",
            CoverState::Stopped => "stopped",
        }
    }
}

/// Target of a motorised barrier (`cover@1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverTarget {
    /// Drive to fully open.
    Open,
    /// Drive to fully closed.
    Closed,
}

impl CoverTarget {
    /// Contract string for this target.
    pub fn as_str(self) -> &'static str {
        match self {
            CoverTarget::Open => "open",
            CoverTarget::Closed => "closed",
        }
    }
}

/// Motion state of a window covering (`blind@1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlindState {
    /// Moving toward a lower position value.
    Closing,
    /// Moving toward a higher position value.
    Opening,
    /// Not moving.
    Stopped,
}

impl BlindState {
    /// Contract string for this state.
    pub fn as_str(self) -> &'static str {
        match self {
            BlindState::Closing => "closing",
            BlindState::Opening => "opening",
            BlindState::Stopped => "stopped",
        }
    }
}

/// Security system state (`security_system@1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityState {
    /// Disarmed.
    Disarmed,
    /// Armed for staying at home.
    ArmedHome,
    /// Armed for leaving.
    ArmedAway,
    /// Armed at night.
    ArmedNight,
    /// Alarm triggered.
    Alarm,
}

impl SecurityState {
    /// Contract string for this state.
    pub fn as_str(self) -> &'static str {
        match self {
            SecurityState::Disarmed => "disarmed",
            SecurityState::ArmedHome => "armed_home",
            SecurityState::ArmedAway => "armed_away",
            SecurityState::ArmedNight => "armed_night",
            SecurityState::Alarm => "alarm",
        }
    }

    /// Parses a contract string, returning `None` for anything else.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "disarmed" => Some(SecurityState::Disarmed),
            "armed_home" => Some(SecurityState::ArmedHome),
            "armed_away" => Some(SecurityState::ArmedAway),
            "armed_night" => Some(SecurityState::ArmedNight),
            "alarm" => Some(SecurityState::Alarm),
            _ => None,
        }
    }
}

/// Declarative description of one simulated device before it is mounted on the bus.
#[derive(Debug, Clone)]
pub struct DeviceBlueprint {
    /// Room this device lives in, or `None` for the extra weather/energy Things.
    pub room: Option<Room>,
    /// Absolute Totem path of the device.
    pub path: Path,
    /// Generic display name (never personal).
    pub display_name: &'static str,
    /// Simulation behaviour.
    pub kind: DeviceKind,
    /// State schemas this device emits.
    pub emitted: Vec<SchemaName>,
    /// Request schemas this device answers.
    pub accepted: Vec<SchemaName>,
    /// Initial simulated state.
    pub initial: DeviceState,
}

fn room_path(room: Room, slug: &str) -> Path {
    Path::new(format!("{OWNED_PREFIX}/rooms/{}/{}", room.slug(), slug))
        .expect("static simulated device path is valid")
}

fn extra_path(slug: &str) -> Path {
    Path::new(format!("{OWNED_PREFIX}/{slug}")).expect("static simulated extra path is valid")
}

fn bp(
    room: Room,
    slug: &'static str,
    display_name: &'static str,
    kind: DeviceKind,
    emitted: Vec<SchemaName>,
    accepted: Vec<SchemaName>,
    initial: DeviceState,
) -> DeviceBlueprint {
    DeviceBlueprint {
        room: Some(room),
        path: room_path(room, slug),
        display_name,
        kind,
        emitted,
        accepted,
        initial,
    }
}

/// Returns the full simulated house blueprint: 18 devices across five rooms plus two
/// extra Things (weather and energy).
pub fn blueprint() -> Vec<DeviceBlueprint> {
    use schemas as s;

    vec![
        // ---- Living Room -------------------------------------------------
        bp(
            Room::LivingRoom,
            "ceiling-lamp",
            "Ceiling Lamp",
            DeviceKind::Dimmer,
            vec![s::switch(), s::brightness()],
            vec![
                s::request_for(&s::switch()),
                s::request_for(&s::brightness()),
            ],
            DeviceState {
                on: true,
                level: 80,
                ..DeviceState::default()
            },
        ),
        bp(
            Room::LivingRoom,
            "color-bulb",
            "Colour Bulb",
            DeviceKind::ColorBulb,
            vec![s::switch(), s::brightness(), s::color(), s::color_temp()],
            vec![
                s::request_for(&s::switch()),
                s::request_for(&s::brightness()),
                s::request_for(&s::color()),
                s::request_for(&s::color_temp()),
            ],
            DeviceState {
                on: true,
                level: 60,
                hue: 210.0,
                saturation: 80.0,
                kelvin: 2700,
                ..DeviceState::default()
            },
        ),
        bp(
            Room::LivingRoom,
            "thermostat",
            "Thermostat",
            DeviceKind::Thermostat,
            vec![s::thermostat()],
            vec![s::request_for(&s::thermostat())],
            DeviceState {
                celsius: 20.5,
                target_temp: 21.5,
                target_mode: 1,
                display_units: 0,
                ..DeviceState::default()
            },
        ),
        bp(
            Room::LivingRoom,
            "climate-sensor",
            "Climate Sensor",
            DeviceKind::ClimateSensor,
            vec![s::temperature(), s::humidity()],
            Vec::new(),
            DeviceState {
                celsius: 21.2,
                humidity: 44.0,
                ..DeviceState::default()
            },
        ),
        bp(
            Room::LivingRoom,
            "motion-sensor",
            "Motion Sensor",
            DeviceKind::MotionSensor,
            vec![s::motion(), s::battery()],
            Vec::new(),
            DeviceState {
                battery_level: 92,
                ..DeviceState::default()
            },
        ),
        bp(
            Room::LivingRoom,
            "front-door-lock",
            "Front Door Lock",
            DeviceKind::DoorLock,
            vec![s::lock()],
            vec![s::request_for(&s::lock())],
            DeviceState {
                locked: true,
                ..DeviceState::default()
            },
        ),
        // ---- Kitchen -----------------------------------------------------
        bp(
            Room::Kitchen,
            "counter-light",
            "Counter Light",
            DeviceKind::Switch,
            vec![s::switch()],
            vec![s::request_for(&s::switch())],
            DeviceState {
                on: false,
                ..DeviceState::default()
            },
        ),
        bp(
            Room::Kitchen,
            "counter-outlet",
            "Counter Outlet",
            DeviceKind::Outlet,
            vec![s::outlet()],
            vec![s::request_for(&s::outlet())],
            DeviceState {
                on: true,
                in_use: true,
                ..DeviceState::default()
            },
        ),
        bp(
            Room::Kitchen,
            "leak-sensor",
            "Leak Sensor",
            DeviceKind::LeakSensor,
            vec![s::leak()],
            Vec::new(),
            DeviceState::default(),
        ),
        bp(
            Room::Kitchen,
            "smoke-sensor",
            "Smoke Sensor",
            DeviceKind::SmokeSensor,
            vec![s::smoke()],
            Vec::new(),
            DeviceState::default(),
        ),
        // ---- Bedroom -----------------------------------------------------
        bp(
            Room::Bedroom,
            "occupancy-sensor",
            "Occupancy Sensor",
            DeviceKind::OccupancySensor,
            vec![s::occupancy()],
            Vec::new(),
            DeviceState {
                occupied: true,
                ..DeviceState::default()
            },
        ),
        bp(
            Room::Bedroom,
            "blinds",
            "Blinds",
            DeviceKind::Blinds,
            vec![s::blind()],
            vec![s::request_for(&s::blind())],
            DeviceState {
                blind_position: 40,
                blind_target: 40,
                blind_state: BlindState::Stopped,
                ..DeviceState::default()
            },
        ),
        bp(
            Room::Bedroom,
            "ceiling-fan",
            "Ceiling Fan",
            DeviceKind::Fan,
            vec![s::fan()],
            vec![s::request_for(&s::fan())],
            DeviceState {
                on: false,
                speed: 40,
                ..DeviceState::default()
            },
        ),
        // ---- Garage ------------------------------------------------------
        bp(
            Room::Garage,
            "garage-door",
            "Garage Door",
            DeviceKind::GarageDoor,
            vec![s::cover()],
            vec![s::request_for(&s::cover())],
            DeviceState {
                position: 0.0,
                cover_state: CoverState::Closed,
                cover_target: CoverTarget::Closed,
                ..DeviceState::default()
            },
        ),
        bp(
            Room::Garage,
            "carbon-monoxide-sensor",
            "Carbon Monoxide Sensor",
            DeviceKind::CoSensor,
            vec![s::co()],
            Vec::new(),
            DeviceState::default(),
        ),
        bp(
            Room::Garage,
            "security-system",
            "Security System",
            DeviceKind::SecuritySystem,
            vec![s::security_system()],
            vec![s::request_for(&s::security_system())],
            DeviceState {
                security_state: SecurityState::Disarmed,
                security_target: SecurityState::Disarmed,
                ..DeviceState::default()
            },
        ),
        // ---- Patio -------------------------------------------------------
        bp(
            Room::Patio,
            "patio-door-contact",
            "Patio Door Contact",
            DeviceKind::ContactSensor,
            vec![s::contact()],
            Vec::new(),
            DeviceState {
                open: false,
                ..DeviceState::default()
            },
        ),
        bp(
            Room::Patio,
            "patio-light",
            "Patio Light",
            DeviceKind::ColorTempBulb,
            vec![s::switch(), s::brightness(), s::color_temp()],
            vec![
                s::request_for(&s::switch()),
                s::request_for(&s::brightness()),
                s::request_for(&s::color_temp()),
            ],
            DeviceState {
                on: false,
                level: 50,
                kelvin: 4000,
                ..DeviceState::default()
            },
        ),
        // ---- Extra Things (outside the HomeKit bridge scope) --------------
        DeviceBlueprint {
            room: None,
            path: extra_path("weather/outdoor"),
            display_name: "Outdoor Weather",
            kind: DeviceKind::Weather,
            emitted: vec![s::weather()],
            accepted: Vec::new(),
            initial: DeviceState {
                celsius: 14.0,
                humidity: 62.0,
                wind_kph: 9.0,
                pressure_hpa: 1014.0,
                ..DeviceState::default()
            },
        },
        DeviceBlueprint {
            room: None,
            path: extra_path("energy/whole-home"),
            display_name: "Whole Home Energy",
            kind: DeviceKind::Energy,
            emitted: vec![s::energy()],
            accepted: Vec::new(),
            initial: DeviceState {
                power_watts: 420.0,
                energy_kwh: 12.5,
                ..DeviceState::default()
            },
        },
    ]
}
