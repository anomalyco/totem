//! Clean-room projector from HAP `GET /accessories` JSON to normalized Wrath Things.
//!
//! The projection is deliberately data-driven and bounded:
//! - Service/characteristic UUIDs are normalized from either the short uppercase
//!   hex form (`"43"`, `"F"`, `"6A"`) or the full Apple base-128-bit form
//!   (`"00000043-0000-1000-8000-0026BB765291"`), case-insensitively.
//! - Every collection is capped ([`MAX_ACCESSORIES`], [`MAX_SERVICES_PER_ACCESSORY`],
//!   [`MAX_CHARACTERISTICS_PER_SERVICE`], [`MAX_BINDINGS`]) so a hostile or broken
//!   accessory cannot exhaust Controller memory.
//! - Only *controllable/sensor* services become Things; pure metadata accessories
//!   (for example a bridge root carrying only `3E`/`A2`) are skipped.
//! - **One Thing per functional service.** An accessory with a single functional
//!   service mounts `<prefix>/<slug>`; an accessory with several (two garage
//!   doors, two locks, a light plus a switch, ...) mounts each one as
//!   `<prefix>/<slug>-svc<service_iid>`. Writes are planned per service, so one
//!   Wrath Request (and one Critical `Ask`) can only ever actuate that service.
//! - Two bidirectional tables are produced: `(aid, iid) -> Thing schema` for
//!   `EVENT/1.0` push notifications and `(Path, Schema) -> HAP write` for Wrath
//!   Requests.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};
use thiserror::Error;
use wrath_adapter_homekit::mapper::hap_uuid;
use wrath_adapter_homekit::parity::{Setting, HAP_SETPOINT};
use wrath_adapter_sdk::schemas;
use wrath_adapter_sdk::traits::{
    thermostat_fields as thermostat, FieldSpec, SecurityState, SecurityTarget, ThermostatCommand,
    ThermostatSetpointC, ValveCommand, ValveType,
};
use wrath_adapter_sdk::wrath_core::{CoreError, Path, SafetyClass, Schema, SchemaName};

/// Maximum accessories accepted from a single `GET /accessories` payload.
pub const MAX_ACCESSORIES: usize = 150;

/// Maximum services accepted per accessory.
pub const MAX_SERVICES_PER_ACCESSORY: usize = 64;

/// Maximum characteristics accepted per service.
pub const MAX_CHARACTERISTICS_PER_SERVICE: usize = 64;

/// Maximum total projected characteristic bindings across all Things.
pub const MAX_BINDINGS: usize = 4096;

/// Maximum characteristic updates honoured from one `EVENT/1.0` payload.
pub const MAX_UPDATES_PER_EVENT: usize = 512;

/// Maximum characters kept in a generated Wrath path segment.
pub const MAX_SLUG_CHARS: usize = 48;

/// Most characteristics read back after one write (one HAP service never has more).
pub const MAX_READ_BACK_IDS: usize = MAX_CHARACTERISTICS_PER_SERVICE;

// HAP service and characteristic short UUIDs are *not* duplicated here: this
// projector reads every one of them from [`hap_uuid`], the single audited table in
// `wrath-adapter-homekit`. Two historical mistakes are worth naming, because both
// were live in this file:
// - `GarageDoorOpener` is `41` (HAP R2 Section 8.9). `40` is the *legacy* `Fan`
//   service and must never be projected as a physical barrier.
// - `TargetPosition` is `7C` (HAP R2 Section 9.34). `6B` is not `TargetPosition`
//   and must never be written.

/// HAP service and characteristic short UUIDs this Controller projects but the
/// audited [`hap_uuid`] table in `wrath-adapter-homekit` does not carry.
///
/// The table in `wrath-adapter-homekit` is shared with the *Bridge* direction and
/// deliberately stops at the services the Bridge itself advertises. The Controller
/// direction must additionally read the sensors, barriers and appliances a real
/// third-party accessory exposes, so the remaining Apple-defined short UUIDs live
/// here instead of widening the Bridge's table.
///
/// Every value is the short hex form used by [`normalize_hap_uuid`], taken from the
/// Apple HomeKit Accessory Protocol Specification (Non-Commercial Version), Release
/// R2, Chapters 8 (services) and 9 (characteristics) —
/// <https://developer.apple.com/homekit/specification/>. Where a public listing was
/// used to cross-check a value, the source is named on the constant.
///
/// Service and characteristic UUIDs are **separate namespaces**: `7E` is both the
/// `Security System` service and the `Target Vertical Tilt Angle` characteristic,
/// and `6B` is `Current Ambient Light Level` while *not* being `TargetPosition`
/// (`7C`). Nothing in this module is ever matched without also matching the owning
/// service type.
pub mod hap_uuid_ext {
    // ---- Services (HAP R2 Chapter 8) ----------------------------------------

    /// `Fan` (legacy) service (HAP R2 Section 8.7). Superseded by [`super::hap_uuid::FAN`]
    /// (`B7`, Fan v2). Never a garage door.
    pub const FAN_LEGACY: &str = "40";
    /// `Security System` service — also in [`super::hap_uuid::SECURITY_SYSTEM`].
    pub const SECURITY_SYSTEM: &str = "7E";
    /// `Smoke Sensor` service — also in [`super::hap_uuid::SMOKE_SENSOR`].
    pub const SMOKE_SENSOR: &str = "87";
    /// `Carbon Monoxide Sensor` — also in [`super::hap_uuid::CARBON_MONOXIDE_SENSOR`].
    pub const CARBON_MONOXIDE_SENSOR: &str = "7F";
    /// `Leak Sensor` service — also in [`super::hap_uuid::LEAK_SENSOR`].
    pub const LEAK_SENSOR: &str = "83";
    /// `Light Sensor` service (HAP R2 Section 8.14).
    pub const LIGHT_SENSOR: &str = "84";
    /// `Carbon Dioxide Sensor` service (HAP R2 Section 8.4).
    pub const CARBON_DIOXIDE_SENSOR: &str = "97";
    /// `Air Quality Sensor` service (HAP R2 Section 8.1).
    pub const AIR_QUALITY_SENSOR: &str = "8D";
    /// `Door` service (HAP R2 Section 8.7): a *motorized* door.
    pub const DOOR: &str = "81";
    /// `Window` service (HAP R2 Section 8.45): a motorized window.
    pub const WINDOW: &str = "8B";
    /// `Valve` service (HAP R2 Section 8.43); covers sprinklers and faucets.
    pub const VALVE: &str = "D0";
    /// `Air Purifier` service (HAP R2 Section 8.2).
    pub const AIR_PURIFIER: &str = "BB";
    /// `Humidifier Dehumidifier` service (HAP R2 Section 8.19).
    pub const HUMIDIFIER_DEHUMIDIFIER: &str = "BD";
    /// `Heater Cooler` service (HAP R2 Section 8.18).
    pub const HEATER_COOLER: &str = "BC";
    /// `Stateless Programmable Switch` service (HAP R2 Section 8.37).
    pub const STATELESS_PROGRAMMABLE_SWITCH: &str = "89";
    /// `Doorbell` service (HAP R2 Section 8.8).
    pub const DOORBELL: &str = "121";
    /// `Television` service (HAP R2 Section 8.41).
    pub const TELEVISION: &str = "D8";

    // ---- Characteristics (HAP R2 Chapter 9) --------------------------------

    /// `Current Ambient Light Level`, lux (HAP R2 Section 9.10). **Not** `TargetPosition`.
    pub const CURRENT_AMBIENT_LIGHT_LEVEL: &str = "6B";
    /// `Carbon Monoxide Level` (HAP R2 Section 9.7).
    pub const CARBON_MONOXIDE_LEVEL: &str = "90";
    /// `Carbon Monoxide Peak Level` (HAP R2 Section 9.7).
    pub const CARBON_MONOXIDE_PEAK_LEVEL: &str = "91";
    /// `Carbon Dioxide Detected`, 0 normal / 1 abnormal (HAP R2 Section 9.8).
    pub const CARBON_DIOXIDE_DETECTED: &str = "92";
    /// `Carbon Dioxide Level` (HAP R2 Section 9.8).
    pub const CARBON_DIOXIDE_LEVEL: &str = "93";
    /// `Carbon Dioxide Peak Level` (HAP R2 Section 9.8).
    pub const CARBON_DIOXIDE_PEAK_LEVEL: &str = "94";
    /// `Air Quality`, 0 unknown .. 5 poor (HAP R2 Section 9.3).
    pub const AIR_QUALITY: &str = "95";
    /// `Security System Alarm Type` (HAP R2 Section 9.33).
    pub const SECURITY_SYSTEM_ALARM_TYPE: &str = "8E";

    /// `Temperature Display Units`, 0 Celsius / 1 Fahrenheit (HAP R2 Section 9.36).
    pub const TEMPERATURE_DISPLAY_UNITS: &str = "36";
    /// `Cooling Threshold Temperature` (HAP R2 Section 9.9).
    pub const COOLING_THRESHOLD_TEMPERATURE: &str = "D";
    /// `Heating Threshold Temperature` (HAP R2 Section 9.16).
    pub const HEATING_THRESHOLD_TEMPERATURE: &str = "12";
    /// `Target Relative Humidity` (HAP R2 Section 9.35).
    pub const TARGET_RELATIVE_HUMIDITY: &str = "34";

    /// `Current Horizontal Tilt Angle`, arcdegrees -90..=90 (HAP R2 Section 9.12).
    pub const CURRENT_HORIZONTAL_TILT_ANGLE: &str = "6C";
    /// `Target Horizontal Tilt Angle` (HAP R2 Section 9.33).
    pub const TARGET_HORIZONTAL_TILT_ANGLE: &str = "7B";
    /// `Current Vertical Tilt Angle` (HAP R2 Section 9.13).
    pub const CURRENT_VERTICAL_TILT_ANGLE: &str = "6E";
    /// `Target Vertical Tilt Angle` (HAP R2 Section 9.34).
    pub const TARGET_VERTICAL_TILT_ANGLE: &str = "7D";

    /// `Rotation Direction`, 0 clockwise / 1 counter-clockwise (HAP R2 Section 9.28).
    pub const ROTATION_DIRECTION: &str = "28";
    /// `Current Fan State`, 0 inactive / 1 idle / 2 blowing air (HAP R2 Section 9.11).
    pub const CURRENT_FAN_STATE: &str = "AF";
    /// `Target Fan State`, 0 manual / 1 auto (HAP R2 Section 9.33).
    pub const TARGET_FAN_STATE: &str = "BF";
    /// `Swing Mode`, 0 disabled / 1 enabled (HAP R2 Section 9.32).
    pub const SWING_MODE: &str = "B6";
    /// `Lock Physical Controls`, 0 unlocked / 1 locked (HAP R2 Section 9.20).
    pub const LOCK_PHYSICAL_CONTROLS: &str = "A7";

    /// `Current Air Purifier State`, 0 inactive / 1 idle / 2 purifying (HAP R2 Section 9.11).
    pub const CURRENT_AIR_PURIFIER_STATE: &str = "A9";
    /// `Target Air Purifier State`, 0 manual / 1 auto (HAP R2 Section 9.33).
    pub const TARGET_AIR_PURIFIER_STATE: &str = "A8";

    /// `Current Heater Cooler State`, 0 inactive / 1 idle / 2 heating / 3 cooling
    /// (HAP R2 Section 9.11).
    pub const CURRENT_HEATER_COOLER_STATE: &str = "B1";
    /// `Target Heater Cooler State`, 0 auto / 1 heat / 2 cool (HAP R2 Section 9.33).
    pub const TARGET_HEATER_COOLER_STATE: &str = "B2";

    /// `Current Humidifier Dehumidifier State`, 0 inactive / 1 idle / 2 humidifying /
    /// 3 dehumidifying (HAP R2 Section 9.11).
    pub const CURRENT_HUMIDIFIER_DEHUMIDIFIER_STATE: &str = "B3";
    /// `Target Humidifier Dehumidifier State`, 0 humidifier / 1 dehumidifier / 2 auto
    /// (HAP R2 Section 9.33).
    pub const TARGET_HUMIDIFIER_DEHUMIDIFIER_STATE: &str = "B4";
    /// `Water Level`, percentage 0..=100 (HAP R2 Section 9.39).
    pub const WATER_LEVEL: &str = "B5";
    /// `Relative Humidity Dehumidifier Threshold` (HAP R2 Section 9.27).
    pub const RELATIVE_HUMIDITY_DEHUMIDIFIER_THRESHOLD: &str = "C9";
    /// `Relative Humidity Humidifier Threshold` (HAP R2 Section 9.27).
    pub const RELATIVE_HUMIDITY_HUMIDIFIER_THRESHOLD: &str = "CA";

    /// `In Use`, 0 not in use / 1 in use (HAP R2 Section 9.17).
    pub const IN_USE: &str = "D2";
    /// `Program Mode` (HAP R2 Section 9.25).
    pub const PROGRAM_MODE: &str = "D1";
    /// `Set Duration`, seconds (HAP R2 Section 9.30).
    pub const SET_DURATION: &str = "D3";
    /// `Remaining Duration`, seconds (HAP R2 Section 9.28).
    pub const REMAINING_DURATION: &str = "D4";
    /// `Valve Type`, 0 generic / 1 irrigation / 2 shower head / 3 water faucet
    /// (HAP R2 Section 9.38).
    pub const VALVE_TYPE: &str = "D5";

    /// `Programmable Switch Event`, 0 single / 1 double / 2 long press
    /// (HAP R2 Section 9.26).
    pub const PROGRAMMABLE_SWITCH_EVENT: &str = "73";
    /// `Service Label Index`, 1..=255 (HAP R2 Section 9.31).
    pub const SERVICE_LABEL_INDEX: &str = "CB";

    /// `Volume`, percentage 0..=100 (HAP R2 Section 9.38).
    pub const VOLUME: &str = "119";
    /// `Mute`, 0 not muted / 1 muted (HAP R2 Section 9.23).
    pub const MUTE: &str = "11A";

    /// `Active Identifier` (HAP R2 Section 9.2).
    pub const ACTIVE_IDENTIFIER: &str = "E7";
    /// `Configured Name` (HAP R2 Section 9.9).
    pub const CONFIGURED_NAME: &str = "E3";
    /// `Sleep Discovery Mode`, 0 not discoverable / 1 always discoverable
    /// (HAP R2 Section 9.31).
    pub const SLEEP_DISCOVERY_MODE: &str = "E8";
    /// `Closed Captions`, 0 disabled / 1 enabled (HAP R2 Section 9.8).
    pub const CLOSED_CAPTIONS: &str = "DD";
    /// `Display Order` (HAP R2 Section 9.13).
    pub const DISPLAY_ORDER: &str = "136";
    /// `Current Media State`, 0 play / 1 pause / 2 stop / 3 unknown (HAP R2 Section 9.11).
    pub const CURRENT_MEDIA_STATE: &str = super::hap_uuid::CURRENT_MEDIA_STATE;
    /// `Target Media State`, 0 play / 1 pause / 2 stop (HAP R2 Section 9.34).
    pub const TARGET_MEDIA_STATE: &str = super::hap_uuid::TARGET_MEDIA_STATE;
    /// `Remote Key` (HAP R2 Section 9.28).
    pub const REMOTE_KEY: &str = "E1";
    /// `Power Mode Selection`, 0 show / 1 hide (HAP R2 Section 9.25).
    pub const POWER_MODE_SELECTION: &str = "DF";
    /// `Picture Mode` (HAP R2 Section 9.24).
    pub const PICTURE_MODE: &str = "E2";
}

/// Lowest HAP `ColorTemperature` value this projector reads or writes (mireds).
///
/// HAP R2 pins `ColorTemperature` to `minValue 140` / `maxValue 500`; values outside
/// that range are clamped so a hostile or buggy accessory can never push a Fact
/// outside the range every Wrath consumer expects.
pub const MIN_COLOR_TEMPERATURE_MIREDS: u64 = 140;

/// Highest HAP `ColorTemperature` value this projector reads or writes (mireds).
pub const MAX_COLOR_TEMPERATURE_MIREDS: u64 = 500;

/// Errors returned while projecting a HAP accessory database.
#[derive(Debug, Error)]
pub enum ProjectionError {
    #[error("invalid /accessories payload: {0}")]
    Invalid(String),

    #[error("too many accessories (max {MAX_ACCESSORIES})")]
    TooManyAccessories,

    #[error("too many services on accessory {aid} (max {MAX_SERVICES_PER_ACCESSORY})")]
    TooManyServices { aid: u64 },

    #[error(
        "too many characteristics on accessory {aid} service {iid} (max {MAX_CHARACTERISTICS_PER_SERVICE})"
    )]
    TooManyCharacteristics { aid: u64, iid: u64 },

    #[error("too many projected characteristic bindings (max {MAX_BINDINGS})")]
    TooManyBindings,

    #[error("invalid Wrath path: {0}")]
    Core(#[from] CoreError),
}

/// Canonical schema name for `contact@1`.
pub fn contact() -> SchemaName {
    schema_name("contact@1")
}

/// Canonical schema name for `lock@1`.
pub fn lock() -> SchemaName {
    schema_name("lock@1")
}

/// Canonical schema name for `motion@1`.
pub fn motion() -> SchemaName {
    schema_name("motion@1")
}

/// Canonical schema name for `color@1`.
pub fn color() -> SchemaName {
    schema_name("color@1")
}

/// Canonical schema name for `fan@1`.
pub fn fan() -> SchemaName {
    schema_name("fan@1")
}

/// Canonical schema name for `outlet@1`.
pub fn outlet() -> SchemaName {
    schema_name("outlet@1")
}

/// Canonical schema name for `battery@1`.
pub fn battery() -> SchemaName {
    schema_name("battery@1")
}

/// Canonical schema name for `blind@1`.
pub fn blind() -> SchemaName {
    schema_name("blind@1")
}

/// Canonical schema name for `security_system@1` (**`SafetyClass::Critical`**).
pub fn security_system() -> SchemaName {
    schema_name("security_system@1")
}

/// Canonical schema name for `smoke@1`.
pub fn smoke() -> SchemaName {
    schema_name("smoke@1")
}

/// Canonical schema name for `co@1`.
pub fn co() -> SchemaName {
    schema_name("co@1")
}

/// Canonical schema name for `leak@1`.
pub fn leak() -> SchemaName {
    schema_name("leak@1")
}

/// Canonical schema name for `illuminance@1`.
pub fn illuminance() -> SchemaName {
    schema_name("illuminance@1")
}

/// Canonical schema name for `co2@1`.
pub fn co2() -> SchemaName {
    schema_name("co2@1")
}

/// Canonical schema name for `air_quality@1`.
pub fn air_quality() -> SchemaName {
    schema_name("air_quality@1")
}

/// Canonical schema name for `door@1` (**`SafetyClass::Critical`**).
pub fn door() -> SchemaName {
    schema_name("door@1")
}

/// Canonical schema name for `window@1`.
pub fn window() -> SchemaName {
    schema_name("window@1")
}

/// Canonical schema name for `valve@1` (**`SafetyClass::Critical`**).
pub fn valve() -> SchemaName {
    schema_name("valve@1")
}

/// Canonical schema name for `air_purifier@1`.
pub fn air_purifier() -> SchemaName {
    schema_name("air_purifier@1")
}

/// Canonical schema name for `humidifier@1`.
pub fn humidifier() -> SchemaName {
    schema_name("humidifier@1")
}

/// Canonical schema name for `heater_cooler@1`.
pub fn heater_cooler() -> SchemaName {
    schema_name("heater_cooler@1")
}

/// Canonical schema name for `button@1`.
pub fn button() -> SchemaName {
    schema_name("button@1")
}

/// Canonical schema name for `doorbell.ring@1`.
pub fn doorbell_ring() -> SchemaName {
    schema_name("doorbell.ring@1")
}

/// Canonical schema name for `tv@1`.
pub fn tv() -> SchemaName {
    schema_name("tv@1")
}

/// Canonical schema name for `media_player@1`.
pub fn media_player() -> SchemaName {
    schema_name("media_player@1")
}

/// Descriptor for `security_system@1` (retained, **`SafetyClass::Critical`**).
///
/// Projected from the HAP `Security System` service (`7E`):
/// `CurrentSecuritySystemState` (`66`, 0 stay arm / 1 away arm / 2 night arm /
/// 3 disarmed / 4 triggered) and `TargetSecuritySystemState` (`67`, 0..=3).
///
/// Classified [`SafetyClass::Critical`] because arming and disarming a security
/// system is a physical security action: a path-glob Grant on a newly mounted Thing
/// downgrades to `Ask`.
pub fn security_system_schema() -> Schema {
    wrath_adapter_sdk::schemas::security_system_schema()
}

/// Descriptor for `smoke@1` (retained, `SafetyClass::Standard`, **read-only**).
///
/// Projected from the HAP `Smoke Sensor` service (`87`) / `SmokeDetected` (`76`).
pub fn smoke_schema() -> Schema {
    wrath_adapter_sdk::schemas::smoke_schema()
}

/// Descriptor for `co@1` (retained, `SafetyClass::Standard`, **read-only**).
///
/// Projected from the HAP `Carbon Monoxide Sensor` service (`7F`):
/// `CarbonMonoxideDetected` (`69`), `CarbonMonoxideLevel` (`90`) and
/// `CarbonMonoxidePeakLevel` (`91`).
pub fn co_schema() -> Schema {
    wrath_adapter_sdk::schemas::co_schema()
}

/// Descriptor for `leak@1` (retained, `SafetyClass::Standard`, **read-only**).
///
/// Projected from the HAP `Leak Sensor` service (`83`) / `LeakDetected` (`70`).
pub fn leak_schema() -> Schema {
    wrath_adapter_sdk::schemas::leak_schema()
}

/// Descriptor for `illuminance@1` (retained, `SafetyClass::Standard`, **read-only**).
///
/// Projected from the HAP `Light Sensor` service (`84`) /
/// `CurrentAmbientLightLevel` (`6B`, lux).
pub fn illuminance_schema() -> Schema {
    wrath_adapter_sdk::schemas::illuminance_schema()
}

/// Descriptor for `co2@1` (retained, `SafetyClass::Standard`, **read-only**).
///
/// Projected from the HAP `Carbon Dioxide Sensor` service (`97`):
/// `CarbonDioxideDetected` (`92`), `CarbonDioxideLevel` (`93`) and
/// `CarbonDioxidePeakLevel` (`94`).
pub fn co2_schema() -> Schema {
    Schema::new(
        co2(),
        json!({
            "type": "object",
            "properties": {
                "detected": { "type": "boolean" },
                "level": { "type": "number", "minimum": 0.0 },
                "peak_level": { "type": "number", "minimum": 0.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized carbon-dioxide detection and concentration reading")
}

/// Descriptor for `air_quality@1` (retained, `SafetyClass::Standard`, **read-only**).
///
/// Projected from the HAP `Air Quality Sensor` service (`8D`) / `AirQuality` (`95`,
/// 0 unknown / 1 excellent / 2 good / 3 fair / 4 inferior / 5 poor).
pub fn air_quality_schema() -> Schema {
    Schema::new(
        air_quality(),
        json!({
            "type": "object",
            "required": ["quality"],
            "properties": {
                "quality": { "type": "string" },
                "level": { "type": "integer", "minimum": 0, "maximum": 5 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized air-quality index reading")
}

/// Descriptor for `door@1` (retained, **`SafetyClass::Critical`**).
///
/// Projected from the HAP `Door` service (`81`): `CurrentPosition` (`6D`),
/// `TargetPosition` (`7C`) and `PositionState` (`72`). A motorized door is a
/// physical barrier, so it is [`SafetyClass::Critical`] exactly like `cover@1`.
pub fn door_schema() -> Schema {
    Schema::new(
        door(),
        json!({
            "type": "object",
            "properties": {
                "position": { "type": "integer", "minimum": 0, "maximum": 100 },
                "target_position": { "type": "integer", "minimum": 0, "maximum": 100 },
                "state": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Critical)
    .with_description("Normalized motorized door position and control (SafetyClass::Critical)")
}

/// Descriptor for `window@1` (retained, `SafetyClass::Standard`).
///
/// Projected from the HAP `Window` service (`8B`) with the same position
/// characteristics as [`door_schema`], but deliberately **not**
/// [`SafetyClass::Critical`]: a motorized window is not a security barrier.
pub fn window_schema() -> Schema {
    Schema::new(
        window(),
        json!({
            "type": "object",
            "properties": {
                "position": { "type": "integer", "minimum": 0, "maximum": 100 },
                "target_position": { "type": "integer", "minimum": 0, "maximum": 100 },
                "state": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized motorized window position and control")
}

/// Descriptor for `valve@1` (retained, **`SafetyClass::Critical`**).
///
/// Projected from the HAP `Valve` service (`D0`) — sprinklers, irrigation zones and
/// faucets: `Active` (`B0`), `InUse` (`D2`), `ValveType` (`D5`), `ProgramMode`
/// (`D1`), `SetDuration` (`D3`) and `RemainingDuration` (`D4`).
///
/// Classified [`SafetyClass::Critical`] because opening a valve releases water (or
/// gas) into a building: an unattended write is a physical actuation.
pub fn valve_schema() -> Schema {
    wrath_adapter_sdk::schemas::valve_schema()
}

/// Descriptor for `air_purifier@1` (retained, `SafetyClass::Standard`).
///
/// Projected from the HAP `Air Purifier` service (`BB`): `Active` (`B0`),
/// `CurrentAirPurifierState` (`A9`), `TargetAirPurifierState` (`A8`), `SwingMode`
/// (`B6`), `LockPhysicalControls` (`A7`) and `RotationSpeed` (`29`).
pub fn air_purifier_schema() -> Schema {
    Schema::new(
        air_purifier(),
        json!({
            "type": "object",
            "properties": {
                "on": { "type": "boolean" },
                "state": { "type": "string" },
                "mode": { "type": "string" },
                "swing": { "type": "boolean" },
                "locked": { "type": "boolean" },
                "speed": { "type": "number", "minimum": 0.0, "maximum": 100.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized air-purifier state and control")
}

/// Descriptor for `humidifier@1` (retained, `SafetyClass::Standard`).
///
/// Projected from the HAP `Humidifier Dehumidifier` service (`BD`).
pub fn humidifier_schema() -> Schema {
    Schema::new(
        humidifier(),
        json!({
            "type": "object",
            "properties": {
                "on": { "type": "boolean" },
                "state": { "type": "string" },
                "mode": { "type": "string" },
                "humidity_percent": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "humidifier_threshold_percent": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "dehumidifier_threshold_percent": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "water_level_percent": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "swing": { "type": "boolean" },
                "speed": { "type": "number", "minimum": 0.0, "maximum": 100.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized humidifier/dehumidifier state and control")
}

/// Descriptor for `heater_cooler@1` (retained, `SafetyClass::Standard`).
///
/// Projected from the HAP `Heater Cooler` service (`BC`).
pub fn heater_cooler_schema() -> Schema {
    Schema::new(
        heater_cooler(),
        json!({
            "type": "object",
            "properties": {
                "on": { "type": "boolean" },
                "state": { "type": "string" },
                "mode": { "type": "string" },
                "current_celsius": { "type": "number" },
                "target_celsius": { "type": "number" },
                "cooling_threshold_celsius": { "type": "number" },
                "heating_threshold_celsius": { "type": "number" },
                "display_units": { "type": "string" },
                "swing": { "type": "boolean" },
                "speed": { "type": "number", "minimum": 0.0, "maximum": 100.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized heater/cooler state and control")
}

/// Descriptor for `button@1` (non-retained, `SafetyClass::Standard`, **read-only**).
///
/// Projected from the HAP `Stateless Programmable Switch` service (`89`) /
/// `ProgrammableSwitchEvent` (`73`). A stateless switch has no state to retain, so
/// every press is an edge, never a level.
pub fn button_schema() -> Schema {
    wrath_adapter_sdk::schemas::button_schema()
}

/// Descriptor for `doorbell.ring@1` under the hub's default rule (live only, never stored).
///
/// The shared definition from `wrath_adapter_sdk::schemas`, projected from the HAP `Doorbell`
/// service (`121`) / `ProgrammableSwitchEvent` (`73`). A ring is an edge, never a retained
/// level; the chime's `Volume` and `Mute` are settings, not part of a ring. The hub passes its
/// rule for keeping rings in history through [`crate::HomeKitControllerConfig::with_event_history`].
pub fn doorbell_ring_schema() -> Schema {
    schemas::doorbell_ring_schema(schemas::CameraEventHistory::default())
}

/// Descriptor for `tv@1` (retained, `SafetyClass::Standard`).
///
/// Projected from the HAP `Television` service (`D8`): `Active` (`B0`),
/// `ActiveIdentifier` (`E7`), `ConfiguredName` (`E3`), `SleepDiscoveryMode` (`E8`),
/// `Brightness` (`8`), `ClosedCaptions` (`DD`), `PictureMode` (`E2`),
/// `PowerModeSelection` (`DF`) and `RemoteKey` (`E1`).
pub fn tv_schema() -> Schema {
    Schema::new(
        tv(),
        json!({
            "type": "object",
            "properties": {
                "on": { "type": "boolean" },
                "active_identifier": { "type": "integer", "minimum": 0 },
                "configured_name": { "type": "string" },
                "sleep_discovery_mode": { "type": "string" },
                "level": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "closed_captions": { "type": "boolean" },
                "picture_mode": { "type": "string" },
                "power_mode_selection": { "type": "string" },
                "remote_key": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized television power, input and remote-key state and control")
}

/// Descriptor for `media_player@1` (retained, `SafetyClass::Standard`).
///
/// Projected from the HAP `Television` service (`D8`): `CurrentMediaState` (`E0`),
/// `TargetMediaState` (`137`), `Volume` (`119`) and `Mute` (`11A`).
pub fn media_player_schema() -> Schema {
    schemas::media_player_schema()
}

/// Descriptor for `contact@1` (retained, `SafetyClass::Standard`).
pub fn contact_schema() -> Schema {
    wrath_adapter_sdk::schemas::contact_schema()
}

/// Descriptor for `lock@1` (retained, **`SafetyClass::Critical`**).
///
/// Classified [`SafetyClass::Critical`] because unlock commands are physical
/// security actions: path-glob Grants on newly mounted Things downgrade to `Ask`.
pub fn lock_schema() -> Schema {
    wrath_adapter_sdk::schemas::lock_schema()
}

/// Descriptor for `motion@1` (retained, `SafetyClass::Standard`).
///
/// Projected from the HAP `MotionSensor` service (`85`) / `MotionDetected` (`22`).
/// `motion@1` and `occupancy@1` are deliberately distinct: a motion detector reports
/// movement, an occupancy sensor reports presence.
pub fn motion_schema() -> Schema {
    wrath_adapter_sdk::schemas::motion_schema()
}

/// Descriptor for `color@1` (retained, `SafetyClass::Standard`).
///
/// Projected from the HAP `Lightbulb` service (`43`) `Hue` (`13`, arcdegrees
/// 0..=360) and `Saturation` (`2F`, percentage 0..=100) characteristics; the shared
/// definition counts saturation from 0.0 to 1.0, so it is converted here.
pub fn color_schema() -> Schema {
    wrath_adapter_sdk::schemas::color_schema()
}

/// Descriptor for `fan@1` (retained, `SafetyClass::Standard`).
///
/// Projected from the HAP `Fan` service (`B7`): `Active` (`B0`) -> `on`,
/// `RotationSpeed` (`29`, percentage 0..=100) -> `speed`.
pub fn fan_schema() -> Schema {
    wrath_adapter_sdk::schemas::fan_schema()
}

/// Descriptor for `outlet@1` (retained, `SafetyClass::Standard`).
///
/// Projected from the HAP `Outlet` service (`47`): `On` (`25`) -> `on`,
/// `OutletInUse` (`26`) -> `in_use`. Only `on` is writable; `in_use` is read-only.
pub fn outlet_schema() -> Schema {
    wrath_adapter_sdk::schemas::outlet_schema()
}

/// Descriptor for `battery@1` (retained, `SafetyClass::Standard`, **read-only**).
///
/// Projected from the HAP `BatteryService` (`96`): `BatteryLevel` (`68`) -> `level`,
/// `ChargingState` (`8F`) -> `charging`, `StatusLowBattery` (`79`) -> `low`. No
/// characteristic of `BatteryService` is writable, so this schema is emitted but never
/// accepted as a Request.
pub fn battery_schema() -> Schema {
    wrath_adapter_sdk::schemas::battery_schema()
}

/// Descriptor for `blind@1` (retained, `SafetyClass::Standard`).
///
/// Projected from the HAP `WindowCovering` service (`8C`): `CurrentPosition` (`6D`)
/// -> `position`, `TargetPosition` (`7C`) -> `target_position`, `PositionState` (`72`)
/// -> `state`. A window covering is **not** a physical security barrier, so it is kept
/// out of the [`SafetyClass::Critical`] `cover@1` schema used for garage doors.
pub fn blind_schema() -> Schema {
    schemas::blind_schema()
}

/// Schemas this projector can accept as Wrath Requests (writable HAP characteristics).
///
/// `battery@1`, `occupancy@1` and every pure sensor schema (`smoke@1`, `co@1`,
/// `leak@1`, `illuminance@1`, `co2@1`, `air_quality@1`, `motion@1`, `contact@1`,
/// `button@1`, `doorbell.ring@1`) are deliberately absent: every characteristic of
/// the matching HAP service is read-only, or — for the two stateless switch
/// services — write-only-event, so there is nothing to actuate.
pub fn writable_schemas() -> Vec<SchemaName> {
    vec![
        schemas::switch(),
        schemas::brightness(),
        color(),
        schemas::color_temp(),
        lock(),
        schemas::cover(),
        schemas::thermostat(),
        fan(),
        outlet(),
        blind(),
        security_system(),
        door(),
        window(),
        valve(),
        air_purifier(),
        humidifier(),
        heater_cooler(),
        tv(),
        media_player(),
    ]
}

/// Schemas this projector can emit as Wrath Facts.
pub fn emitted_schemas() -> Vec<SchemaName> {
    vec![
        schemas::switch(),
        schemas::brightness(),
        color(),
        schemas::color_temp(),
        schemas::temperature(),
        schemas::humidity(),
        motion(),
        schemas::occupancy(),
        contact(),
        lock(),
        schemas::cover(),
        schemas::thermostat(),
        fan(),
        outlet(),
        battery(),
        blind(),
        security_system(),
        smoke(),
        co(),
        leak(),
        illuminance(),
        co2(),
        air_quality(),
        door(),
        window(),
        valve(),
        air_purifier(),
        humidifier(),
        heater_cooler(),
        button(),
        doorbell_ring(),
        tv(),
        media_player(),
    ]
}

/// Normalizes a HAP UUID string to short canonical uppercase hex without leading zeros.
///
/// Delegates to [`hap_uuid::normalize_uuid`] so the Controller and the Bridge share a
/// single HAP UUID parser. Accepts `"43"`, `"f"`, `"00000043-0000-1000-8000-0026BB765291"`
/// and the dash-less full form, and rejects anything else (including over-long,
/// non-hex, all-zero or non-Apple-suffix identifiers).
pub fn normalize_hap_uuid(raw: &str) -> Option<String> {
    hap_uuid::normalize_uuid(raw)
}

/// One normalized Wrath Thing projected from a HAP accessory.
#[derive(Debug, Clone)]
pub struct ProjectedThing {
    /// Wrath path: `<owned_prefix>/<slug>` for a single-service accessory or
    /// `<owned_prefix>/<slug>-svc<service_iid>` when the accessory exposes more
    /// than one functional service.
    pub path: Path,
    /// HAP accessory identifier this Thing was projected from.
    pub accessory_id: u64,
    /// HAP service instance (`iid`) this Thing projects.
    pub service_iid: u64,
    /// Accessory display name (Accessory Information `Name`), for diagnostics only.
    pub name: String,
    /// Schemas this Thing emits state under.
    pub schemas_emitted: Vec<SchemaName>,
    /// Schemas this Thing accepts Requests for.
    pub schemas_accepted: Vec<SchemaName>,
}

/// A single Wrath Fact update derived from HAP values.
#[derive(Debug, Clone)]
pub struct FactUpdate {
    /// Target Thing path.
    pub path: Path,
    /// Schema of the Fact payload.
    pub schema: SchemaName,
    /// Normalized payload.
    pub payload: Value,
}

/// Role a HAP characteristic plays inside a projected Wrath schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FieldRole {
    /// HAP `On` (`25`) -> `switch@1` `on`.
    SwitchOn,
    /// HAP `Brightness` (`8`) -> `brightness@1` `level`.
    Brightness,
    /// HAP `Hue` (`13`) -> `color@1` `hue`.
    Hue,
    /// HAP `Saturation` (`2F`) -> `color@1` `saturation`.
    Saturation,
    /// HAP `ColorTemperature` (`CE`) -> `color_temp@1` `mireds` / `kelvin`.
    ColorTemperature,
    /// HAP `CurrentTemperature` (`11`) -> `temperature@1` `celsius`.
    Celsius,
    /// HAP `CurrentRelativeHumidity` (`10`) -> `humidity@1` `percent`.
    Percent,
    /// HAP `MotionDetected` (`22`) -> `motion@1` `detected`.
    Motion,
    /// HAP `OccupancyDetected` (`71`) -> `occupancy@1` `occupied`.
    Occupancy,
    /// HAP `ContactSensorState` (`6A`) -> `contact@1` `contact` / `open`.
    ContactState,
    /// HAP `LockCurrentState` (`1D`) -> `lock@1` `locked` / `state`.
    LockCurrent,
    /// HAP `LockTargetState` (`1E`) -> `lock@1` target (diagnostics only).
    LockTarget,
    /// HAP `CurrentDoorState` (`E`) -> `cover@1` `state` / `position`.
    CoverDoorState,
    /// HAP `TargetDoorState` (`32`) -> `cover@1` `target_state`.
    CoverDoorTarget,
    /// HAP `ObstructionDetected` (`24`) -> `cover@1` `obstructed`.
    CoverObstruction,
    /// HAP `CurrentPosition` (`6D`) -> `blind@1` `position`.
    BlindCurrent,
    /// HAP `TargetPosition` (`7C`) -> `blind@1` `target_position`.
    BlindTarget,
    /// HAP `PositionState` (`72`) -> `blind@1` `state`.
    BlindState,
    /// HAP `Active` (`B0`) -> `fan@1` `on`.
    FanActive,
    /// HAP `RotationSpeed` (`29`) -> `fan@1` `speed`.
    FanSpeed,
    /// HAP `On` (`25`) on an `Outlet` service -> `outlet@1` `on`.
    OutletOn,
    /// HAP `OutletInUse` (`26`) -> `outlet@1` `in_use`.
    OutletInUse,
    /// HAP `BatteryLevel` (`68`) -> `battery@1` `level`.
    BatteryLevel,
    /// HAP `ChargingState` (`8F`) -> `battery@1` `charging`.
    BatteryCharging,
    /// HAP `StatusLowBattery` (`79`) -> `battery@1` `low`.
    BatteryLow,
    /// HAP `CurrentHeatingCoolingState` (`F`) -> `thermostat@1` `mode`.
    ThermoCurrentMode,
    /// HAP `TargetHeatingCoolingState` (`33`) -> `thermostat@1` target mode.
    ThermoTargetMode,
    /// HAP `TargetTemperature` (`35`) -> `thermostat@1` `target_celsius`.
    ThermoTargetTemp,
    /// HAP `TemperatureDisplayUnits` (`36`) -> `thermostat@1` `display_units`.
    ThermoDisplayUnits,
    /// HAP `CoolingThresholdTemperature` (`D`) -> `thermostat@1` `cool_setpoint_celsius`.
    ThermoCoolingThreshold,
    /// HAP `HeatingThresholdTemperature` (`12`) -> `thermostat@1` `heat_setpoint_celsius`.
    ThermoHeatingThreshold,
    /// HAP `CurrentRelativeHumidity` (`10`) on a `Thermostat` -> `thermostat@1` humidity.
    ThermoHumidity,
    /// HAP `TargetRelativeHumidity` (`34`) -> `thermostat@1` `target_humidity_percent`.
    ThermoTargetHumidity,

    /// HAP `RotationDirection` (`28`) -> `fan@1` `direction`.
    FanDirection,
    /// HAP `SwingMode` (`B6`) -> `fan@1` `swing`.
    FanSwing,
    /// HAP `CurrentFanState` (`AF`) -> `fan@1` `state`.
    FanCurrentState,
    /// HAP `TargetFanState` (`BF`) -> `fan@1` `mode`.
    FanTargetState,
    /// HAP `On` (`25`) on the *legacy* `Fan` service (`40`) -> `fan@1` `on`.
    FanLegacyOn,

    /// HAP `ObstructionDetected` (`24`) on a `WindowCovering` -> `blind@1` `obstructed`.
    BlindObstruction,
    /// HAP `CurrentHorizontalTiltAngle` (`6C`) -> `blind@1` `tilt`.
    BlindTiltCurrent,
    /// HAP `TargetHorizontalTiltAngle` (`7B`) -> `blind@1` `target_tilt`.
    BlindTiltTarget,
    /// HAP `CurrentVerticalTiltAngle` (`6E`) -> `blind@1` `vertical_tilt`.
    BlindVerticalTiltCurrent,
    /// HAP `TargetVerticalTiltAngle` (`7D`) -> `blind@1` `target_vertical_tilt`.
    BlindVerticalTiltTarget,

    /// HAP `CurrentSecuritySystemState` (`66`) -> `security_system@1` `state`.
    SecurityCurrent,
    /// HAP `TargetSecuritySystemState` (`67`) -> `security_system@1` `target_state`.
    SecurityTarget,
    /// HAP `SecuritySystemAlarmType` (`8E`) -> `security_system@1` `alarm_type`.
    SecurityAlarmType,

    /// HAP `SmokeDetected` (`76`) -> `smoke@1` `detected`.
    SmokeDetected,
    /// HAP `CarbonMonoxideDetected` (`69`) -> `co@1` `detected`.
    CoDetected,
    /// HAP `CarbonMonoxideLevel` (`90`) -> `co@1` `level`.
    CoLevel,
    /// HAP `CarbonMonoxidePeakLevel` (`91`) -> `co@1` `peak_level`.
    CoPeakLevel,
    /// HAP `LeakDetected` (`70`) -> `leak@1` `detected`.
    LeakDetected,
    /// HAP `CurrentAmbientLightLevel` (`6B`) -> `illuminance@1` `lux`.
    Lux,
    /// HAP `CarbonDioxideDetected` (`92`) -> `co2@1` `detected`.
    Co2Detected,
    /// HAP `CarbonDioxideLevel` (`93`) -> `co2@1` `level`.
    Co2Level,
    /// HAP `CarbonDioxidePeakLevel` (`94`) -> `co2@1` `peak_level`.
    Co2PeakLevel,
    /// HAP `AirQuality` (`95`) -> `air_quality@1` `quality` / `level`.
    AirQuality,

    /// HAP `Active` (`B0`) on a `Valve` -> `valve@1` `active`.
    ValveActive,
    /// HAP `InUse` (`D2`) -> `valve@1` `in_use`.
    ValveInUse,
    /// HAP `ValveType` (`D5`) -> `valve@1` `valve_type`.
    ValveType,
    /// HAP `ProgramMode` (`D1`) -> `valve@1` `program_mode`.
    ValveProgramMode,
    /// HAP `SetDuration` (`D3`) -> `valve@1` `set_duration_secs`.
    ValveSetDuration,
    /// HAP `RemainingDuration` (`D4`) -> `valve@1` `remaining_duration_secs`.
    ValveRemainingDuration,

    /// HAP `Active` (`B0`) on an `Air Purifier` -> `air_purifier@1` `on`.
    PurifierActive,
    /// HAP `CurrentAirPurifierState` (`A9`) -> `air_purifier@1` `state`.
    PurifierCurrentState,
    /// HAP `TargetAirPurifierState` (`A8`) -> `air_purifier@1` `mode`.
    PurifierTargetState,
    /// HAP `SwingMode` (`B6`) on an `Air Purifier` -> `air_purifier@1` `swing`.
    PurifierSwing,
    /// HAP `LockPhysicalControls` (`A7`) -> `air_purifier@1` `locked`.
    PurifierLock,
    /// HAP `RotationSpeed` (`29`) on an `Air Purifier` -> `air_purifier@1` `speed`.
    PurifierSpeed,

    /// HAP `Active` (`B0`) on a `Humidifier Dehumidifier` -> `humidifier@1` `on`.
    HumidifierActive,
    /// HAP `CurrentHumidifierDehumidifierState` (`B3`) -> `humidifier@1` `state`.
    HumidifierCurrentState,
    /// HAP `TargetHumidifierDehumidifierState` (`B4`) -> `humidifier@1` `mode`.
    HumidifierTargetState,
    /// HAP `CurrentRelativeHumidity` (`10`) on a humidifier -> `humidifier@1` humidity.
    HumidifierHumidity,
    /// HAP `RelativeHumidityHumidifierThreshold` (`CA`) -> `humidifier@1` threshold.
    HumidifierHumidThreshold,
    /// HAP `RelativeHumidityDehumidifierThreshold` (`C9`) -> `humidifier@1` threshold.
    HumidifierDehumidThreshold,
    /// HAP `WaterLevel` (`B5`) -> `humidifier@1` `water_level_percent`.
    HumidifierWaterLevel,
    /// HAP `SwingMode` (`B6`) on a humidifier -> `humidifier@1` `swing`.
    HumidifierSwing,
    /// HAP `RotationSpeed` (`29`) on a humidifier -> `humidifier@1` `speed`.
    HumidifierSpeed,

    /// HAP `Active` (`B0`) on a `Heater Cooler` -> `heater_cooler@1` `on`.
    HeaterActive,
    /// HAP `CurrentHeaterCoolerState` (`B1`) -> `heater_cooler@1` `state`.
    HeaterCurrentState,
    /// HAP `TargetHeaterCoolerState` (`B2`) -> `heater_cooler@1` `mode`.
    HeaterTargetState,
    /// HAP `CurrentTemperature` (`11`) on a `Heater Cooler` -> `current_celsius`.
    HeaterCelsius,
    /// HAP `TargetTemperature` (`35`) on a `Heater Cooler` -> `target_celsius`.
    HeaterTargetTemp,
    /// HAP `CoolingThresholdTemperature` (`D`) on a `Heater Cooler`.
    HeaterCoolingThreshold,
    /// HAP `HeatingThresholdTemperature` (`12`) on a `Heater Cooler`.
    HeaterHeatingThreshold,
    /// HAP `TemperatureDisplayUnits` (`36`) on a `Heater Cooler`.
    HeaterDisplayUnits,
    /// HAP `SwingMode` (`B6`) on a `Heater Cooler` -> `heater_cooler@1` `swing`.
    HeaterSwing,
    /// HAP `RotationSpeed` (`29`) on a `Heater Cooler` -> `heater_cooler@1` `speed`.
    HeaterSpeed,

    /// HAP `ProgrammableSwitchEvent` (`73`) on a `Stateless Programmable Switch`.
    ButtonEvent,
    /// HAP `ServiceLabelIndex` (`CB`) -> `button@1` `index`.
    ButtonIndex,
    /// HAP `ProgrammableSwitchEvent` (`73`) on a `Doorbell` -> a `doorbell.ring@1` ring.
    DoorbellEvent,

    /// HAP `Active` (`B0`) on a `Television` -> `tv@1` `on`.
    TvActive,
    /// HAP `ActiveIdentifier` (`E7`) -> `tv@1` `active_identifier`.
    TvActiveIdentifier,
    /// HAP `ConfiguredName` (`E3`) -> `tv@1` `configured_name`.
    TvConfiguredName,
    /// HAP `SleepDiscoveryMode` (`E8`) -> `tv@1` `sleep_discovery_mode`.
    TvSleepDiscoveryMode,
    /// HAP `Brightness` (`8`) on a `Television` -> `tv@1` `level`.
    TvBrightness,
    /// HAP `ClosedCaptions` (`DD`) -> `tv@1` `closed_captions`.
    TvClosedCaptions,
    /// HAP `PictureMode` (`E2`) -> `tv@1` `picture_mode`.
    TvPictureMode,
    /// HAP `PowerModeSelection` (`DF`) -> `tv@1` `power_mode_selection`.
    TvPowerModeSelection,
    /// HAP `RemoteKey` (`E1`) -> `tv@1` `remote_key`.
    TvRemoteKey,
    /// HAP `CurrentMediaState` (`E0`) -> `media_player@1` `state`.
    MediaCurrentState,
    /// HAP `TargetMediaState` (`137`) -> `media_player@1` `target_state`.
    MediaTargetState,
    /// HAP `Volume` (`119`) on a `Television` -> `media_player@1` `volume`.
    MediaVolume,
    /// HAP `Mute` (`11A`) on a `Television` -> `media_player@1` `muted`.
    MediaMute,
}

/// Encoder turning a normalized Wrath payload into a HAP characteristic value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteEncoder {
    /// `switch@1` `{ on }` -> HAP `On` boolean.
    SwitchOn,
    /// `brightness@1` `{ level }` (0.0..=1.0) -> HAP `Brightness` integer 0..=100.
    Brightness,
    /// `color@1` `{ hue }` -> HAP `Hue` float arcdegrees 0..=360.
    ColorHue,
    /// `color@1` `{ saturation }` (0.0..=1.0) -> HAP `Saturation` float percentage 0..=100.
    ColorSaturation,
    /// `color_temp@1` `{ mireds }` or `{ kelvin }` -> HAP `ColorTemperature` mireds.
    ColorTemperature,
    /// `lock@1` `{ locked }` -> HAP `TargetLockState` (1 locked / 0 unlocked).
    LockTarget,
    /// `cover@1` `{ target_state }` / `{ position }` -> HAP `TargetDoorState`
    /// (0 open / 1 closed).
    CoverDoorTarget,
    /// `blind@1` `{ position }` (0.0..=1.0) -> HAP `TargetPosition` 0..=100.
    BlindPosition,
    /// `door@1` / `window@1` `{ target_position }` (whole percent) -> HAP `TargetPosition` 0..=100.
    PercentPosition,
    /// `fan@1` `{ on }` -> HAP `Active` (1 active / 0 inactive).
    FanActive,
    /// `fan@1` `{ speed }` (0..=100) -> HAP `RotationSpeed` percentage.
    FanSpeed,
    /// `outlet@1` `{ on }` -> HAP `On` boolean.
    OutletOn,
    /// `thermostat@1` `{ mode }` -> HAP `TargetHeatingCoolingState`.
    ThermoMode,
    /// `thermostat@1` `{ target_celsius }` -> HAP `TargetTemperature`.
    ThermoTargetTemp,
    /// `thermostat@1` `{ display_units }` -> HAP `TemperatureDisplayUnits` (`36`).
    ThermoDisplayUnits,
    /// `thermostat@1` `{ cool_setpoint_celsius }` -> HAP `CoolingThresholdTemperature`.
    ThermoCoolingThreshold,
    /// `thermostat@1` `{ heat_setpoint_celsius }` -> HAP `HeatingThresholdTemperature`.
    ThermoHeatingThreshold,
    /// `thermostat@1` `{ target_humidity_percent }` -> HAP `TargetRelativeHumidity` (`34`).
    ThermoTargetHumidity,
    /// `fan@1` `{ swing }` -> HAP `SwingMode` (`B6`, 1 enabled / 0 disabled).
    FanSwing,
    /// `fan@1` `{ direction }` -> HAP `RotationDirection` (`28`).
    FanDirection,
    /// `blind@1` `{ tilt }` (0..=100) -> HAP `TargetHorizontalTiltAngle` arcdegrees.
    BlindTilt,
    /// `security_system@1` `{ state }` / `{ target_state }` -> HAP
    /// `TargetSecuritySystemState` (`67`).
    SecurityTarget,
    /// `valve@1` `{ active }` -> HAP `Active` (`B0`).
    ValveActive,
    /// `valve@1` `{ set_duration_secs }` -> HAP `SetDuration` (`D3`).
    ValveSetDuration,
    /// `air_purifier@1` `{ on }` -> HAP `Active` (`B0`).
    PurifierActive,
    /// `air_purifier@1` `{ mode }` -> HAP `TargetAirPurifierState` (`A8`).
    PurifierMode,
    /// `humidifier@1` `{ on }` -> HAP `Active` (`B0`).
    HumidifierActive,
    /// `humidifier@1` `{ mode }` -> HAP `TargetHumidifierDehumidifierState` (`B4`).
    HumidifierMode,
    /// `heater_cooler@1` `{ on }` -> HAP `Active` (`B0`).
    HeaterActive,
    /// `heater_cooler@1` `{ mode }` -> HAP `TargetHeaterCoolerState` (`B2`).
    HeaterMode,
    /// `heater_cooler@1` `{ target_celsius }` -> HAP `TargetTemperature` (`35`).
    HeaterTargetTemp,
    /// `tv@1` `{ on }` -> HAP `Active` (`B0`).
    TvActive,
    /// `tv@1` `{ remote_key }` -> HAP `RemoteKey` (`E1`).
    TvRemoteKey,
    /// `media_player@1` `{ target_state }` -> HAP `TargetMediaState` (`137`).
    MediaTargetState,
    /// An additional characteristic shared with the bridge.
    Setting(Setting),
}

fn security_target(payload: &Value) -> Option<SecurityTarget> {
    let raw = payload
        .get("target_state")
        .or_else(|| payload.get("state"))?
        .as_str()?;
    // Only the canonical targets and the three historical controller names
    // are commands. Reporting aliases such as "off" must never disarm a panel.
    match raw {
        "stay_armed" => Some(SecurityTarget::ArmedHome),
        "away_armed" => Some(SecurityTarget::ArmedAway),
        "night_armed" => Some(SecurityTarget::ArmedNight),
        _ => serde::Deserialize::deserialize(Value::String(raw.into())).ok(),
    }
}

fn hap_setpoint(payload: &Value, field: FieldSpec) -> Option<ThermostatSetpointC> {
    let requested = ThermostatSetpointC::read(payload, field).ok()??;
    ThermostatSetpointC::try_new(HAP_SETPOINT.clamp(requested.as_f64()))
}

impl WriteEncoder {
    /// Converts a Wrath payload into the HAP characteristic value, or `None` when invalid.
    pub fn encode(self, payload: &Value) -> Option<Value> {
        match self {
            Self::SwitchOn => {
                let on = payload.get("on").and_then(Value::as_bool)?;
                Some(Value::Bool(on))
            }
            Self::OutletOn => {
                let on = payload.get("on").and_then(Value::as_bool)?;
                Some(Value::Bool(on))
            }
            Self::Brightness => {
                let level = payload.get("level").and_then(as_number)?;
                let clamped = level.clamp(0.0, 1.0);
                Some(json!((clamped * 100.0).round() as u64))
            }
            Self::ColorHue => {
                let hue = payload.get("hue").and_then(as_number)?;
                Some(json!(hue.clamp(0.0, 360.0)))
            }
            Self::ColorSaturation => {
                // `color@1` counts 0.0 to 1.0; HAP `Saturation` counts percent.
                let saturation = payload.get("saturation").and_then(as_number)?;
                Some(json!((saturation.clamp(0.0, 1.0) * 100.0).round()))
            }
            Self::ColorTemperature => Some(json!(color_temperature_mireds(payload)?)),
            Self::LockTarget => {
                let locked = lock_target_state(payload)?;
                Some(json!(u64::from(locked)))
            }
            Self::CoverDoorTarget => {
                // HAP TargetDoorState: 0 = open, 1 = closed.
                Some(json!(u64::from(cover_target_closed(payload)?)))
            }
            Self::BlindPosition => Some(json!(blind_target_percent(payload)?)),
            Self::PercentPosition => {
                let position = payload
                    .get("target_position")
                    .or_else(|| payload.get("position"))
                    .and_then(as_number)?;
                Some(json!(position.clamp(0.0, 100.0).round() as u64))
            }
            Self::FanActive => {
                let on = payload.get("on").and_then(Value::as_bool)?;
                Some(json!(u64::from(on)))
            }
            Self::FanSpeed => {
                let speed = payload.get("speed").and_then(as_number)?;
                Some(json!(speed.clamp(0.0, 100.0)))
            }
            Self::ThermoMode => {
                let mode = payload.get("mode").and_then(Value::as_str)?;
                Some(json!(hvac_mode_code(mode)?))
            }
            Self::ThermoTargetTemp => Some(json!(hap_setpoint(payload, thermostat::TARGET)?)),
            Self::ThermoDisplayUnits => Setting::DisplayUnits.encode(payload),
            Self::ThermoCoolingThreshold => Some(json!(hap_setpoint(payload, thermostat::COOL)?)),
            Self::ThermoHeatingThreshold => Some(json!(hap_setpoint(payload, thermostat::HEAT)?)),
            Self::ThermoTargetHumidity => {
                let percent = payload.get("target_humidity_percent").and_then(as_number)?;
                Some(json!(percent.clamp(0.0, 100.0)))
            }
            Self::FanSwing => Setting::Swing.encode(payload),
            Self::FanDirection => Setting::Direction.encode(payload),
            Self::BlindTilt => {
                // HAP tilt angles are arcdegrees -90..=90; `blind@1` tilt is a 0.0..=1.0
                // fraction, so the two ends map onto the two HAP extremes rather than being
                // silently clamped to one side.
                let tilt = blind_tilt(payload)? * 100.0;
                Some(json!(((tilt - 50.0) * 1.8).round() as i64))
            }
            Self::SecurityTarget => Some(json!(match security_target(payload)? {
                SecurityTarget::ArmedHome => 0,
                SecurityTarget::ArmedAway => 1,
                SecurityTarget::ArmedNight => 2,
                SecurityTarget::Disarmed => 3,
            })),
            Self::ValveActive => Some(json!(u8::from(
                payload
                    .get("active")
                    .or_else(|| payload.get("on"))?
                    .as_bool()?
            ))),
            Self::ValveSetDuration => {
                let secs = payload.get("set_duration_secs").and_then(as_u64)?;
                Some(json!(secs))
            }
            Self::PurifierActive | Self::HumidifierActive | Self::HeaterActive | Self::TvActive => {
                Setting::On.encode(payload)
            }
            Self::PurifierMode => Setting::ManualAuto.encode(payload),
            Self::HumidifierMode => Setting::HumidifierMode.encode(payload),
            Self::HeaterMode => Setting::HeaterMode.encode(payload),
            Self::HeaterTargetTemp => Setting::Target.encode(payload),
            Self::TvRemoteKey => Setting::RemoteKey.encode(payload),
            Self::MediaTargetState => Setting::Playback.encode(payload),
            Self::Setting(field) => field.encode(payload),
        }
    }

    /// Returns the normalized Wrath payload actually applied for `payload`.
    pub fn normalize(self, payload: &Value) -> Option<Value> {
        match self {
            Self::SwitchOn => {
                let on = payload.get("on").and_then(Value::as_bool)?;
                Some(json!({ "on": on }))
            }
            Self::OutletOn => {
                let on = payload.get("on").and_then(Value::as_bool)?;
                Some(json!({ "on": on }))
            }
            Self::Brightness => {
                let level = payload.get("level").and_then(as_number)?.clamp(0.0, 1.0);
                Some(json!({ "level": level }))
            }
            Self::ColorHue => {
                let hue = payload.get("hue").and_then(as_number)?.clamp(0.0, 360.0);
                Some(json!({ "hue": hue }))
            }
            Self::ColorSaturation => {
                let saturation = payload
                    .get("saturation")
                    .and_then(as_number)?
                    .clamp(0.0, 1.0);
                Some(json!({ "saturation": saturation }))
            }
            Self::ColorTemperature => {
                let mireds = color_temperature_mireds(payload)?;
                Some(json!({ "mireds": mireds, "kelvin": mireds_to_kelvin(mireds) }))
            }
            Self::LockTarget => {
                let locked = lock_target_state(payload)?;
                Some(json!({ "locked": locked, "state": u64::from(locked) }))
            }
            Self::CoverDoorTarget => {
                let closed = cover_target_closed(payload)?;
                Some(json!({
                    "target_state": if closed { "closed" } else { "open" },
                }))
            }
            Self::BlindPosition => Some(json!({
                "position": percent_to_fraction(blind_target_percent(payload)? as f64)
            })),
            Self::PercentPosition => Some(json!({"target_position": self.encode(payload)?})),
            Self::FanActive => {
                let on = payload.get("on").and_then(Value::as_bool)?;
                Some(json!({ "on": on }))
            }
            Self::FanSpeed => {
                let speed = payload.get("speed").and_then(as_number)?.clamp(0.0, 100.0);
                Some(json!({ "speed": speed }))
            }
            Self::ThermoMode => {
                let mode = payload.get("mode").and_then(Value::as_str)?;
                Some(json!({ "mode": mode }))
            }
            Self::ThermoTargetTemp => Some(ThermostatCommand::SetTarget(hap_setpoint(payload, thermostat::TARGET)?).to_value()),
            Self::ThermoDisplayUnits => Setting::DisplayUnits.state(&self.encode(payload)?),
            Self::ThermoCoolingThreshold => Some(ThermostatCommand::SetCool(hap_setpoint(payload, thermostat::COOL)?).to_value()),
            Self::ThermoHeatingThreshold => Some(ThermostatCommand::SetHeat(hap_setpoint(payload, thermostat::HEAT)?).to_value()),
            Self::ThermoTargetHumidity => {
                let percent = payload.get("target_humidity_percent").and_then(as_number)?;
                Some(json!({ "target_humidity_percent": percent.clamp(0.0, 100.0) }))
            }
            Self::FanSwing => Setting::Swing.state(&self.encode(payload)?),
            Self::FanDirection => Setting::Direction.state(&self.encode(payload)?),
            Self::BlindTilt => Some(json!({
                "tilt": percent_to_fraction(blind_tilt(payload)? * 100.0)
            })),
            Self::SecurityTarget => Some(security_target(payload)?.to_value()),
            Self::ValveActive => {
                Some(ValveCommand::SetActive(self.encode(payload)?.as_u64()? == 1).to_value())
            }
            Self::ValveSetDuration => {
                let secs = payload.get("set_duration_secs").and_then(as_u64)?;
                Some(json!({ "set_duration_secs": secs }))
            }
            Self::PurifierActive | Self::HumidifierActive | Self::HeaterActive | Self::TvActive => {
                Setting::On.state(&self.encode(payload)?)
            }
            Self::PurifierMode => Setting::ManualAuto.state(&self.encode(payload)?),
            Self::HumidifierMode => Setting::HumidifierMode.state(&self.encode(payload)?),
            Self::HeaterMode => Setting::HeaterMode.state(&self.encode(payload)?),
            Self::HeaterTargetTemp => Setting::Target.state(&self.encode(payload)?),
            Self::TvRemoteKey => Setting::RemoteKey.state(&self.encode(payload)?),
            Self::MediaTargetState => Setting::Playback.state(&self.encode(payload)?),
            Self::Setting(field) => field.state(&self.encode(payload)?),
        }
    }
}

/// A single HAP characteristic write belonging to a projected schema.
#[derive(Debug, Clone)]
pub struct WriteOp {
    pub aid: u64,
    pub iid: u64,
    /// HAP service instance (`iid`) this write belongs to. Every [`WriteOp`] under
    /// one `(Thing path, schema)` key carries the same `service_iid`.
    pub service_iid: u64,
    pub encoder: WriteEncoder,
}

/// One planned `PUT /characteristics` body for a single `(Thing path, schema)`.
#[derive(Debug, Clone)]
pub struct WritePlan {
    /// Ready-to-send HAP `PUT /characteristics` body.
    pub body: Value,
    /// Normalized Wrath payload actually applied by this write.
    pub normalized: Value,
    /// `true` when every characteristic planned for this `(path, schema)` was
    /// encoded; `false` when at least one optional field was absent from the
    /// Request payload and its characteristic was therefore skipped.
    pub complete: bool,
}

#[derive(Debug)]
struct ThingBinding {
    thing: usize,
    schema: SchemaName,
    fields: FieldMap,
}

struct CharRef {
    iid: u64,
    value: Value,
    ev: bool,
    /// Whether the accessory takes writes to it (HAP `pw`).
    pw: bool,
}

/// `FieldRole -> (aid, iid)` map for one projected Wrath schema.
type FieldMap = BTreeMap<FieldRole, (u64, u64)>;

/// `Schema -> (aid, iid)` fields planned for one HAP service.
type FieldGroups = BTreeMap<SchemaName, BTreeMap<FieldRole, CharRef>>;

pub(crate) fn protected(schema: &SchemaName) -> bool {
    matches!(
        schema.family(),
        "lock" | "cover" | "door" | "valve" | "security_system"
    )
}

/// Complete projection of one accessory database into Wrath Things.
#[derive(Debug, Default)]
pub struct Projection {
    things: Vec<ProjectedThing>,
    bindings: Vec<ThingBinding>,
    by_characteristic: BTreeMap<(u64, u64), Vec<usize>>,
    roles: BTreeMap<(u64, u64), FieldRole>,
    writes: BTreeMap<(String, SchemaName), Vec<WriteOp>>,
    subscribe_ids: Vec<(u64, u64)>,
    // Last reader position per characteristic. A late reply must not undo a
    // newer push when the next partial change recomposes a multi-field Fact.
    values: BTreeMap<(u64, u64), (u64, Value)>,
    latest: BTreeMap<Path, u64>,
}

impl Projection {
    /// Parses HAP `GET /accessories` JSON into a bounded Wrath projection.
    pub fn parse(accessories: &Value, owned_prefix: &Path) -> Result<Self, ProjectionError> {
        let list = accessories
            .get("accessories")
            .and_then(Value::as_array)
            .ok_or_else(|| ProjectionError::Invalid("missing 'accessories' array".to_string()))?;
        if list.len() > MAX_ACCESSORIES {
            return Err(ProjectionError::TooManyAccessories);
        }

        let mut projection = Self::default();
        let mut used_slugs = BTreeSet::new();
        for accessory in list {
            projection.add_accessory(accessory, owned_prefix.as_str(), &mut used_slugs)?;
        }
        projection.subscribe_ids.sort_unstable();
        projection.subscribe_ids.dedup();
        Ok(projection)
    }

    /// All projected Things in deterministic accessory order.
    pub fn things(&self) -> &[ProjectedThing] {
        &self.things
    }

    /// `(aid, iid)` pairs that support `ev` push notifications.
    pub fn subscription_ids(&self) -> &[(u64, u64)] {
        &self.subscribe_ids
    }

    /// Every `(aid, iid)` the Thing at `path` is read from, in order, at most
    /// [`MAX_READ_BACK_IDS`]: what to read again after a write, because an accessory never
    /// pushes the effects of a write back to the controller that made it (a thermostat set
    /// to its room's temperature stops heating).
    pub fn readable_ids(&self, path: &Path) -> Vec<(u64, u64)> {
        let mut ids: BTreeSet<(u64, u64)> = BTreeSet::new();
        for binding in &self.bindings {
            if self
                .things
                .get(binding.thing)
                .is_some_and(|thing| &thing.path == path)
            {
                ids.extend(binding.fields.values().copied());
            }
        }
        ids.into_iter().take(MAX_READ_BACK_IDS).collect()
    }

    /// The accessory's own name for the Thing at `path`, or "The device".
    pub fn thing_name(&self, path: &Path) -> String {
        self.things
            .iter()
            .find(|thing| &thing.path == path)
            .map_or_else(|| "The device".to_string(), |thing| thing.name.clone())
    }

    /// Why the accessory refused a write, in words: which of the Thing's settings at
    /// `(aid, iid)` it refused, and what HAP `status` says. The answer the hub shows.
    pub fn refusal_words(&self, path: &Path, aid: u64, iid: u64, status: i64) -> (&'static str, String) {
        let name = self.thing_name(path);
        let setting = self
            .roles
            .get(&(aid, iid))
            .map_or("one of its settings", |role| role.setting_words());
        let (code, why) = hap_status_words(status);
        (code, format!("{name} did not take its {setting}: {why}"))
    }

    /// Composes initial Facts from the values advertised in `GET /accessories`.
    pub fn initial_updates(&self) -> Vec<FactUpdate> {
        self.bindings
            .iter()
            .filter_map(|binding| self.compose(binding))
            .collect()
    }

    /// Applies one `EVENT/1.0` JSON payload, returning normalized Wrath Facts.
    pub fn event_updates(&mut self, event: &Value) -> Vec<FactUpdate> {
        self.apply_at(u64::MAX, event)
    }

    // Only an unmodified whole write needs a path-wide ordering check.
    // Recomposition instead rejects stale fields individually in apply_at.
    pub(crate) fn record_position(&mut self, path: Path, position: u64) -> bool {
        let latest = self.latest.entry(path).or_default();
        *latest = (*latest).max(position);
        *latest == position
    }

    pub(crate) fn apply_at(&mut self, position: u64, event: &Value) -> Vec<FactUpdate> {
        let Some(changes) = event.get("characteristics").and_then(Value::as_array) else {
            return Vec::new();
        };

        let mut affected = BTreeSet::new();
        for change in changes.iter().take(MAX_UPDATES_PER_EVENT) {
            let (Some(aid), Some(iid), Some(raw)) = (
                change.get("aid").and_then(Value::as_u64),
                change.get("iid").and_then(Value::as_u64),
                change.get("value"),
            ) else {
                continue;
            };
            let key = (aid, iid);
            if self.values.get(&key).is_some_and(|(at, _)| *at > position) {
                continue;
            }
            let Some(value) = self.roles.get(&key).and_then(|role| normalize_value(*role, raw)) else {
                continue;
            };
            self.values.insert(key, (position, value));
            if let Some(indices) = self.by_characteristic.get(&key) {
                affected.extend(indices.iter().copied());
            }
        }
        affected
            .into_iter()
            .filter_map(|index| {
                let path = self.things[self.bindings[index].thing].path.clone();
                self.record_position(path, position);
                self.compose(&self.bindings[index])
            })
            .collect()
    }

    /// Builds the HAP `PUT /characteristics` body for a Wrath Request payload,
    /// returning `(body, normalized_payload)`.
    ///
    /// Encoders whose optional field is absent from `payload` are skipped (for
    /// example a `thermostat@1` write that only carries `mode` or only
    /// `target_celsius`); a payload no encoder can satisfy returns `None`. Every
    /// write op under one `(path, schema)` belongs to a single HAP service, so the
    /// produced body can never address two doors, locks or switches at once.
    ///
    /// Use [`Projection::write_plan`] when the caller also needs to know whether the
    /// write was *complete* (no characteristic skipped), which decides whether the
    /// applied payload may safely be echoed as a retained Fact.
    pub fn write_body(
        &self,
        path: &Path,
        schema: &SchemaName,
        payload: &Value,
    ) -> Option<(Value, Value)> {
        self.write_plan(path, schema, payload)
            .map(|plan| (plan.body, plan.normalized))
    }

    /// Plans the HAP `PUT /characteristics` body for a Wrath Request payload.
    ///
    /// Returns `None` when no characteristic of this `(path, schema)` can be encoded
    /// from `payload`. `complete` is `false` when at least one planned characteristic
    /// was skipped because its optional field was absent, so a partially applied
    /// payload must never replace the retained Fact with a partial one.
    pub fn write_plan(
        &self,
        path: &Path,
        schema: &SchemaName,
        payload: &Value,
    ) -> Option<WritePlan> {
        let ops = self
            .writes
            .get(&(path.as_str().to_string(), schema.clone()))?;
        if ops.is_empty() {
            return None;
        }

        let mut characteristics = Vec::with_capacity(ops.len());
        let mut normalized = Map::new();
        let mut complete = true;
        for op in ops {
            let Some(value) = op.encoder.encode(payload) else {
                complete = false;
                continue;
            };
            if let Some(Value::Object(part)) = op.encoder.normalize(payload) {
                for (key, item) in part {
                    normalized.insert(key, item);
                }
            }
            characteristics.push(json!({ "aid": op.aid, "iid": op.iid, "value": value }));
        }
        if characteristics.is_empty() {
            return None;
        }
        Some(WritePlan {
            body: json!({ "characteristics": characteristics }),
            normalized: Value::Object(normalized),
            complete,
        })
    }

    /// The state a successful, non-protected write leaves, as Facts.
    ///
    /// HAP never pushes a write back to the controller that made it (HAP R2 Section 6.8), so
    /// what the accessory took is applied to the same values its pushes update. A write to a
    /// protected kind (lock, garage door, door, valve, alarm) never is: only the accessory's
    /// own report says a bolt or a barrier moved.
    pub fn confirmed_write_updates(&mut self, schema: &SchemaName, plan: &WritePlan) -> Vec<FactUpdate> {
        if protected(schema) {
            return Vec::new();
        }
        self.event_updates(&plan.body)
    }

    fn compose(&self, binding: &ThingBinding) -> Option<FactUpdate> {
        let thing = self.things.get(binding.thing)?;
        let get = |role: FieldRole| -> Option<&Value> {
            self.values
                .get(binding.fields.get(&role)?)
                .map(|(_, value)| value)
        };

        let payload = match binding.schema.family() {
            "switch" => json!({ "on": get(FieldRole::SwitchOn)?.as_bool()? }),
            "brightness" => {
                let hap = as_number(get(FieldRole::Brightness)?)?;
                json!({ "level": (hap / 100.0).clamp(0.0, 1.0) })
            }
            "color" => {
                let mut object = Map::new();
                if let Some(hue) = get(FieldRole::Hue).and_then(as_number) {
                    object.insert("hue".to_string(), json!(hue.clamp(0.0, 360.0)));
                }
                if let Some(saturation) = get(FieldRole::Saturation).and_then(as_number) {
                    // HAP `Saturation` is a percent; `color@1` counts 0.0 to 1.0.
                    object.insert(
                        "saturation".to_string(),
                        json!(percent_to_fraction(saturation)),
                    );
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            "color_temp" => {
                // HAP `ColorTemperature` is uint16 mireds (140..=500); Wrath
                // `color_temp@1` carries both mireds and the derived Kelvin value.
                let mireds = get(FieldRole::ColorTemperature)?
                    .as_u64()?
                    .clamp(MIN_COLOR_TEMPERATURE_MIREDS, MAX_COLOR_TEMPERATURE_MIREDS);
                json!({ "mireds": mireds, "kelvin": mireds_to_kelvin(mireds) })
            }
            "temperature" => json!({ "celsius": as_number(get(FieldRole::Celsius)?)? }),
            "humidity" => {
                let percent = as_number(get(FieldRole::Percent)?)?.clamp(0.0, 100.0);
                json!({ "percent": percent })
            }
            "motion" => json!({ "detected": get(FieldRole::Motion)?.as_bool()? }),
            "occupancy" => {
                // HAP `OccupancyDetected`: 0 = not occupied, 1 = occupied.
                let occupied = get(FieldRole::Occupancy)?.as_u64()? != 0;
                json!({ "occupied": occupied })
            }
            "contact" => {
                // HAP: 0 = contact detected (closed), 1 = contact not detected (open).
                let state = get(FieldRole::ContactState)?.as_u64()?;
                let open = state == 1;
                json!({ "contact": !open, "open": open })
            }
            "lock" => {
                let state = get(FieldRole::LockCurrent)?.as_u64()?;
                json!({ "locked": state == 1, "state": state })
            }
            "cover" => {
                // Garage doors expose `CurrentDoorState` only. Every HAP value 0..=4
                // maps to a distinct Wrath state so a transitional push never leaves a
                // stale "closed" Fact behind.
                let door = get(FieldRole::CoverDoorState)?.as_u64()?;
                let label = door_state_label(door)?;
                let position = match door {
                    0 => 1.0,
                    1 => 0.0,
                    // Opening/closing/stopped: the true travel position is unknown, so
                    // report mid-position like other Wrath adapters.
                    _ => 0.5,
                };
                let mut object = Map::new();
                object.insert("position".to_string(), json!(position));
                object.insert("state".to_string(), json!(label));
                if let Some(obstructed) = get(FieldRole::CoverObstruction).and_then(Value::as_bool)
                {
                    object.insert("obstructed".to_string(), json!(obstructed));
                }
                if let Some(target) = get(FieldRole::CoverDoorTarget).and_then(Value::as_u64) {
                    if let Some(label) = door_target_label(target) {
                        object.insert("target_state".to_string(), json!(label));
                    }
                }
                Value::Object(object)
            }
            "blind" => {
                // HAP `CurrentPosition` / `TargetPosition` are uint8 percentages, 100 fully
                // open; `blind@1` is the same direction as a `0.0..=1.0` fraction.
                let position = get(FieldRole::BlindCurrent)?.as_u64()?.min(100);
                let mut object = Map::new();
                object.insert(
                    "position".to_string(),
                    json!(percent_to_fraction(position as f64)),
                );
                if let Some(target) = get(FieldRole::BlindTarget).and_then(Value::as_u64) {
                    object.insert(
                        "target_position".to_string(),
                        json!(percent_to_fraction(target.min(100) as f64)),
                    );
                }
                object.insert(
                    "state".to_string(),
                    json!(blind_state_label(
                        get(FieldRole::BlindState).and_then(Value::as_u64)
                    )),
                );
                // Tilt and obstruction are optional on a real WindowCovering, so they
                // are only reported when the accessory actually advertises them.
                if let Some(tilt) = get(FieldRole::BlindTiltCurrent).and_then(as_number) {
                    object.insert("tilt".to_string(), json!(tilt_to_fraction(tilt)));
                }
                if let Some(tilt) = get(FieldRole::BlindTiltTarget).and_then(as_number) {
                    object.insert("target_tilt".to_string(), json!(tilt_to_fraction(tilt)));
                }
                if let Some(tilt) = get(FieldRole::BlindVerticalTiltCurrent).and_then(as_number) {
                    object.insert("vertical_tilt".to_string(), json!(tilt_to_fraction(tilt)));
                }
                if let Some(tilt) = get(FieldRole::BlindVerticalTiltTarget).and_then(as_number) {
                    object.insert(
                        "target_vertical_tilt".to_string(),
                        json!(tilt_to_fraction(tilt)),
                    );
                }
                if let Some(obstructed) = get(FieldRole::BlindObstruction).and_then(Value::as_bool)
                {
                    object.insert("obstructed".to_string(), json!(obstructed));
                }
                Value::Object(object)
            }
            "fan" => {
                let mut object = Map::new();
                if let Some(active) = get(FieldRole::FanActive).and_then(Value::as_u64) {
                    // HAP `Active`: 0 = inactive, 1 = active.
                    object.insert("on".to_string(), json!(active != 0));
                } else if let Some(on) = get(FieldRole::FanLegacyOn).and_then(Value::as_bool) {
                    // The legacy `Fan` service (`40`) carries `On` instead of `Active`.
                    object.insert("on".to_string(), json!(on));
                }
                if let Some(speed) = get(FieldRole::FanSpeed).and_then(as_number) {
                    object.insert("speed".to_string(), json!(speed.clamp(0.0, 100.0)));
                }
                if let Some(Value::Object(part)) =
                    get(FieldRole::FanDirection).and_then(|v| Setting::Direction.state(v))
                {
                    object.extend(part);
                }
                if let Some(swing) = get(FieldRole::FanSwing).and_then(Value::as_u64) {
                    object.insert("swing".to_string(), json!(swing != 0));
                }
                if let Some(state) = get(FieldRole::FanCurrentState).and_then(Value::as_u64) {
                    object.insert("state".to_string(), json!(fan_state_label(state)));
                }
                if let Some(Value::Object(part)) =
                    get(FieldRole::FanTargetState).and_then(|v| Setting::ManualAuto.state(v))
                {
                    object.extend(part);
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            "outlet" => {
                let mut object = Map::new();
                if let Some(on) = get(FieldRole::OutletOn).and_then(Value::as_bool) {
                    object.insert("on".to_string(), json!(on));
                }
                if let Some(in_use) = get(FieldRole::OutletInUse).and_then(Value::as_bool) {
                    object.insert("in_use".to_string(), json!(in_use));
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            "battery" => {
                let mut object = Map::new();
                if let Some(level) = get(FieldRole::BatteryLevel).and_then(Value::as_u64) {
                    object.insert("level".to_string(), json!(level.min(100)));
                }
                if let Some(state) = get(FieldRole::BatteryCharging).and_then(Value::as_u64) {
                    // HAP `ChargingState`: 0 not charging, 1 charging, 2 not chargeable.
                    object.insert("charging".to_string(), json!(state == 1));
                }
                if let Some(low) = get(FieldRole::BatteryLow).and_then(Value::as_u64) {
                    // HAP `StatusLowBattery`: 0 normal, 1 low.
                    object.insert("low".to_string(), json!(low == 1));
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            "thermostat" => {
                let mut object = Map::new();
                // The mode is what the thermostat is set to (HAP `TargetHeatingCoolingState`):
                // a thermostat set to heat that has reached its target is idle, not off. What
                // it is doing right now (HAP `CurrentHeatingCoolingState`) is `hvac_action`.
                let target_mode = get(FieldRole::ThermoTargetMode).and_then(Value::as_u64);
                let current_mode = get(FieldRole::ThermoCurrentMode).and_then(Value::as_u64);
                if let Some(mode) = target_mode.or(current_mode) {
                    object.insert("mode".to_string(), json!(hvac_mode_label(mode)));
                }
                if let Some(current) = current_mode {
                    object.insert(
                        "hvac_action".to_string(),
                        json!(hvac_action_label(current, target_mode)),
                    );
                }
                if let Some(target) = get(FieldRole::ThermoTargetTemp).and_then(as_number) {
                    object.insert("target_celsius".to_string(), json!(target));
                }
                if let Some(current) = get(FieldRole::Celsius).and_then(as_number) {
                    object.insert("current_celsius".to_string(), json!(current));
                }
                if let Some(Value::Object(part)) =
                    get(FieldRole::ThermoDisplayUnits).and_then(|v| Setting::DisplayUnits.state(v))
                {
                    object.extend(part);
                }
                // Existing subscribers also read the original threshold names.
                let (heat_alias, cool_alias) = thermostat::RangeKeys::Thresholds.keys();
                if let Some(value) = get(FieldRole::ThermoCoolingThreshold).and_then(as_number) {
                    object.insert(thermostat::COOL_SETPOINT_C.into(), json!(value));
                    object.insert(cool_alias.into(), json!(value));
                }
                if let Some(value) = get(FieldRole::ThermoHeatingThreshold).and_then(as_number) {
                    object.insert(thermostat::HEAT_SETPOINT_C.into(), json!(value));
                    object.insert(heat_alias.into(), json!(value));
                }
                if let Some(value) = get(FieldRole::ThermoHumidity).and_then(as_number) {
                    object.insert(
                        "humidity_percent".to_string(),
                        json!(value.clamp(0.0, 100.0)),
                    );
                }
                if let Some(value) = get(FieldRole::ThermoTargetHumidity).and_then(as_number) {
                    object.insert(
                        "target_humidity_percent".to_string(),
                        json!(value.clamp(0.0, 100.0)),
                    );
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            "security_system" => {
                let mut object = Map::new();
                if let Some(state) = get(FieldRole::SecurityCurrent).and_then(Value::as_u64) {
                    object.insert("state".to_string(), security_state_label(state));
                }
                if let Some(target) = get(FieldRole::SecurityTarget).and_then(Value::as_u64) {
                    object.insert("target_state".to_string(), security_target_label(target));
                }
                if let Some(alarm) = get(FieldRole::SecurityAlarmType).and_then(Value::as_u64) {
                    object.insert("alarm_type".to_string(), json!(security_alarm_label(alarm)));
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            "smoke" => json!({ "detected": get(FieldRole::SmokeDetected)?.as_u64()? != 0 }),
            "co" => {
                let mut object = Map::new();
                if let Some(detected) = get(FieldRole::CoDetected).and_then(Value::as_u64) {
                    object.insert("detected".to_string(), json!(detected != 0));
                }
                if let Some(level) = get(FieldRole::CoLevel).and_then(as_number) {
                    object.insert("level".to_string(), json!(level.max(0.0)));
                }
                if let Some(peak) = get(FieldRole::CoPeakLevel).and_then(as_number) {
                    object.insert("peak_level".to_string(), json!(peak.max(0.0)));
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            "leak" => json!({ "detected": get(FieldRole::LeakDetected)?.as_u64()? != 0 }),
            "illuminance" => {
                let lux = as_number(get(FieldRole::Lux)?)?;
                json!({ "lux": lux.max(0.0) })
            }
            "co2" => {
                let mut object = Map::new();
                if let Some(detected) = get(FieldRole::Co2Detected).and_then(Value::as_u64) {
                    object.insert("detected".to_string(), json!(detected != 0));
                }
                if let Some(level) = get(FieldRole::Co2Level).and_then(as_number) {
                    object.insert("level".to_string(), json!(level.max(0.0)));
                }
                if let Some(peak) = get(FieldRole::Co2PeakLevel).and_then(as_number) {
                    object.insert("peak_level".to_string(), json!(peak.max(0.0)));
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            "air_quality" => {
                let level = get(FieldRole::AirQuality)?.as_u64()?;
                let mut object = Map::new();
                object.insert("quality".to_string(), json!(air_quality_label(level)));
                object.insert("level".to_string(), json!(level.min(5)));
                Value::Object(object)
            }
            "door" | "window" => {
                // `Door` (81) and `Window` (8B) use the same position characteristics
                // as `WindowCovering` (8C); only the SafetyClass differs.
                let position = get(FieldRole::BlindCurrent)?.as_u64()?.min(100);
                let mut object = Map::new();
                object.insert("position".to_string(), json!(position));
                if let Some(target) = get(FieldRole::BlindTarget).and_then(Value::as_u64) {
                    object.insert("target_position".to_string(), json!(target.min(100)));
                }
                object.insert(
                    "state".to_string(),
                    json!(blind_state_label(
                        get(FieldRole::BlindState).and_then(Value::as_u64)
                    )),
                );
                Value::Object(object)
            }
            "valve" => {
                let mut object = Map::new();
                if let Some(active) = get(FieldRole::ValveActive).and_then(Value::as_u64) {
                    object.insert("active".to_string(), json!(active != 0));
                }
                if let Some(in_use) = get(FieldRole::ValveInUse).and_then(Value::as_bool) {
                    object.insert("in_use".to_string(), json!(in_use));
                }
                if let Some(kind) = get(FieldRole::ValveType).and_then(Value::as_u64) {
                    object.insert("valve_type".to_string(), json!(valve_type_label(kind)));
                }
                if let Some(mode) = get(FieldRole::ValveProgramMode).and_then(Value::as_u64) {
                    object.insert("program_mode".to_string(), json!(program_mode_label(mode)));
                }
                if let Some(secs) = get(FieldRole::ValveSetDuration).and_then(as_number) {
                    object.insert(
                        "set_duration_secs".to_string(),
                        json!(secs.max(0.0).round() as u64),
                    );
                }
                if let Some(secs) = get(FieldRole::ValveRemainingDuration).and_then(as_number) {
                    object.insert(
                        "remaining_duration_secs".to_string(),
                        json!(secs.max(0.0).round() as u64),
                    );
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            "air_purifier" => {
                let mut object = Map::new();
                if let Some(active) = get(FieldRole::PurifierActive).and_then(Value::as_u64) {
                    object.insert("on".to_string(), json!(active != 0));
                }
                if let Some(state) = get(FieldRole::PurifierCurrentState).and_then(Value::as_u64) {
                    object.insert("state".to_string(), json!(purifier_state_label(state)));
                }
                if let Some(Value::Object(part)) =
                    get(FieldRole::PurifierTargetState).and_then(|v| Setting::ManualAuto.state(v))
                {
                    object.extend(part);
                }
                if let Some(swing) = get(FieldRole::PurifierSwing).and_then(Value::as_u64) {
                    object.insert("swing".to_string(), json!(swing != 0));
                }
                if let Some(locked) = get(FieldRole::PurifierLock).and_then(Value::as_bool) {
                    object.insert("locked".to_string(), json!(locked));
                }
                if let Some(speed) = get(FieldRole::PurifierSpeed).and_then(as_number) {
                    object.insert("speed".to_string(), json!(speed.clamp(0.0, 100.0)));
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            "humidifier" => {
                let mut object = Map::new();
                if let Some(active) = get(FieldRole::HumidifierActive).and_then(Value::as_u64) {
                    object.insert("on".to_string(), json!(active != 0));
                }
                if let Some(state) = get(FieldRole::HumidifierCurrentState).and_then(Value::as_u64)
                {
                    object.insert("state".to_string(), json!(humidifier_state_label(state)));
                }
                if let Some(Value::Object(part)) = get(FieldRole::HumidifierTargetState)
                    .and_then(|v| Setting::HumidifierMode.state(v))
                {
                    object.extend(part);
                }
                if let Some(value) = get(FieldRole::HumidifierHumidity).and_then(as_number) {
                    object.insert(
                        "humidity_percent".to_string(),
                        json!(value.clamp(0.0, 100.0)),
                    );
                }
                if let Some(value) = get(FieldRole::HumidifierHumidThreshold).and_then(as_number) {
                    object.insert(
                        "humidifier_threshold_percent".to_string(),
                        json!(value.clamp(0.0, 100.0)),
                    );
                }
                if let Some(value) = get(FieldRole::HumidifierDehumidThreshold).and_then(as_number)
                {
                    object.insert(
                        "dehumidifier_threshold_percent".to_string(),
                        json!(value.clamp(0.0, 100.0)),
                    );
                }
                if let Some(value) = get(FieldRole::HumidifierWaterLevel).and_then(as_number) {
                    object.insert(
                        "water_level_percent".to_string(),
                        json!(value.clamp(0.0, 100.0)),
                    );
                }
                if let Some(swing) = get(FieldRole::HumidifierSwing).and_then(Value::as_u64) {
                    object.insert("swing".to_string(), json!(swing != 0));
                }
                if let Some(speed) = get(FieldRole::HumidifierSpeed).and_then(as_number) {
                    object.insert("speed".to_string(), json!(speed.clamp(0.0, 100.0)));
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            "heater_cooler" => {
                let mut object = Map::new();
                if let Some(active) = get(FieldRole::HeaterActive).and_then(Value::as_u64) {
                    object.insert("on".to_string(), json!(active != 0));
                }
                if let Some(state) = get(FieldRole::HeaterCurrentState).and_then(Value::as_u64) {
                    object.insert("state".to_string(), json!(heater_cooler_state_label(state)));
                }
                if let Some(Value::Object(part)) =
                    get(FieldRole::HeaterTargetState).and_then(|v| Setting::HeaterMode.state(v))
                {
                    object.extend(part);
                }
                if let Some(value) = get(FieldRole::HeaterCelsius).and_then(as_number) {
                    object.insert("current_celsius".to_string(), json!(value));
                }
                if let Some(value) = get(FieldRole::HeaterTargetTemp).and_then(as_number) {
                    object.insert("target_celsius".to_string(), json!(value));
                }
                if let Some(value) = get(FieldRole::HeaterCoolingThreshold).and_then(as_number) {
                    object.insert("cooling_threshold_celsius".to_string(), json!(value));
                }
                if let Some(value) = get(FieldRole::HeaterHeatingThreshold).and_then(as_number) {
                    object.insert("heating_threshold_celsius".to_string(), json!(value));
                }
                if let Some(Value::Object(part)) =
                    get(FieldRole::HeaterDisplayUnits).and_then(|v| Setting::DisplayUnits.state(v))
                {
                    object.extend(part);
                }
                if let Some(swing) = get(FieldRole::HeaterSwing).and_then(Value::as_u64) {
                    object.insert("swing".to_string(), json!(swing != 0));
                }
                if let Some(speed) = get(FieldRole::HeaterSpeed).and_then(as_number) {
                    object.insert("speed".to_string(), json!(speed.clamp(0.0, 100.0)));
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            "button" => {
                // The shared `button@1`: `action` in the shared words, `button` from the
                // `ServiceLabelIndex`.
                let event = get(FieldRole::ButtonEvent)?.as_u64()?;
                let mut object = Map::new();
                object.insert("action".to_string(), json!(button_action_word(event)?));
                if let Some(index) = get(FieldRole::ButtonIndex).and_then(Value::as_u64) {
                    object.insert("button".to_string(), json!(index.clamp(1, 255)));
                }
                Value::Object(object)
            }
            "doorbell.ring" => {
                // The shared `doorbell.ring@1`: a press of a kind HAP names is a ring, stamped
                // with its own id and the time the hub heard it.
                let event = get(FieldRole::DoorbellEvent)?.as_u64()?;
                switch_event_label(event)?;
                schemas::doorbell_ring_now()
            }
            "tv" => {
                let mut object = Map::new();
                if let Some(active) = get(FieldRole::TvActive).and_then(Value::as_u64) {
                    object.insert("on".to_string(), json!(active != 0));
                }
                if let Some(id) = get(FieldRole::TvActiveIdentifier).and_then(Value::as_u64) {
                    object.insert("active_identifier".to_string(), json!(id));
                }
                if let Some(name) = get(FieldRole::TvConfiguredName).and_then(Value::as_str) {
                    object.insert("configured_name".to_string(), json!(name));
                }
                if let Some(mode) = get(FieldRole::TvSleepDiscoveryMode).and_then(Value::as_u64) {
                    object.insert(
                        "sleep_discovery_mode".to_string(),
                        json!(sleep_discovery_mode_label(mode)),
                    );
                }
                if let Some(hap) = get(FieldRole::TvBrightness).and_then(as_number) {
                    object.insert("level".to_string(), json!((hap / 100.0).clamp(0.0, 1.0)));
                }
                if let Some(captions) = get(FieldRole::TvClosedCaptions).and_then(Value::as_u64) {
                    object.insert("closed_captions".to_string(), json!(captions != 0));
                }
                if let Some(mode) = get(FieldRole::TvPictureMode).and_then(Value::as_u64) {
                    object.insert("picture_mode".to_string(), json!(picture_mode_label(mode)));
                }
                if let Some(mode) = get(FieldRole::TvPowerModeSelection).and_then(Value::as_u64) {
                    object.insert(
                        "power_mode_selection".to_string(),
                        json!(power_mode_selection_label(mode)),
                    );
                }
                if let Some(Value::Object(key)) =
                    get(FieldRole::TvRemoteKey).and_then(|v| Setting::RemoteKey.state(v))
                {
                    object.extend(key);
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            "media_player" => {
                // The shared `media_player@1`: the shared state words and volume from 0.0
                // to 1.0. A state HAP cannot name (`unknown`) is left out, not guessed.
                let mut object = Map::new();
                let state = get(FieldRole::MediaCurrentState)
                    .and_then(Value::as_u64)
                    .and_then(media_state_word);
                if let Some(state) = state {
                    object.insert("state".to_string(), json!(state));
                }
                if let Some(volume) = get(FieldRole::MediaVolume).and_then(as_number) {
                    object.insert("volume".to_string(), json!(percent_to_fraction(volume)));
                }
                if let Some(muted) = get(FieldRole::MediaMute).and_then(Value::as_bool) {
                    object.insert("muted".to_string(), json!(muted));
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            _ => return None,
        };

        Some(FactUpdate {
            path: thing.path.clone(),
            schema: binding.schema.clone(),
            payload,
        })
    }

    fn add_accessory(
        &mut self,
        accessory: &Value,
        prefix: &str,
        used_slugs: &mut BTreeSet<String>,
    ) -> Result<(), ProjectionError> {
        let aid = accessory
            .get("aid")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                ProjectionError::Invalid("accessory missing numeric 'aid'".to_string())
            })?;
        let services = accessory
            .get("services")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                ProjectionError::Invalid(format!("accessory {aid} missing 'services'"))
            })?;
        if services.len() > MAX_SERVICES_PER_ACCESSORY {
            return Err(ProjectionError::TooManyServices { aid });
        }

        let mut parsed = Vec::with_capacity(services.len());
        // HAP instance identifiers (`iid`) are unique within one accessory. A repeated
        // `iid` is malformed, and accepting it would let two different characteristics
        // share one `(aid, iid)` key — cross-contaminating the role/value tables. The
        // first occurrence wins and later duplicates are ignored.
        let mut seen_iids: BTreeSet<u64> = BTreeSet::new();
        for service in services {
            let service_type = service
                .get("type")
                .and_then(Value::as_str)
                .and_then(normalize_hap_uuid)
                .unwrap_or_default();
            let service_iid = service.get("iid").and_then(Value::as_u64).unwrap_or(0);
            let raw_chars = service
                .get("characteristics")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    ProjectionError::Invalid(format!(
                        "accessory {aid} service missing characteristics"
                    ))
                })?;
            if raw_chars.len() > MAX_CHARACTERISTICS_PER_SERVICE {
                return Err(ProjectionError::TooManyCharacteristics {
                    aid,
                    iid: service_iid,
                });
            }
            if !seen_iids.insert(service_iid) {
                continue;
            }

            let mut chars: BTreeMap<String, CharRef> = BTreeMap::new();
            for characteristic in raw_chars {
                let (Some(iid), Some(kind)) = (
                    characteristic.get("iid").and_then(Value::as_u64),
                    characteristic
                        .get("type")
                        .and_then(Value::as_str)
                        .and_then(normalize_hap_uuid),
                ) else {
                    continue;
                };
                if !seen_iids.insert(iid) {
                    continue;
                };
                let perms = characteristic.get("perms").and_then(Value::as_array);
                let has = |perm: &str| {
                    perms.is_some_and(|perms| perms.iter().any(|p| p.as_str() == Some(perm)))
                };
                let ev = has("ev");
                // An accessory that lists its permissions says which characteristics it
                // takes: one without `pw` is only reported, never written.
                let pw = perms.is_none() || has("pw");
                chars.insert(
                    kind,
                    CharRef {
                        iid,
                        value: characteristic.get("value").cloned().unwrap_or(Value::Null),
                        ev,
                        pw,
                    },
                );
            }
            parsed.push((service_iid, service_type, chars));
        }

        let name = parsed
            .iter()
            .find(|(_, service_type, _)| service_type == hap_uuid::ACCESSORY_INFORMATION)
            .and_then(|(_, _, chars)| chars.get(hap_uuid::NAME))
            .and_then(|reference| reference.value.as_str())
            .map(str::to_string);

        // Plan each functional service independently. `groups` and `write_ops`
        // for one service only ever reference that service's own characteristics.
        let mut service_plans: Vec<ServicePlan> = Vec::with_capacity(parsed.len());
        for (service_iid, service_type, chars) in &parsed {
            let (groups, write_ops) = plan_service(aid, *service_iid, service_type, chars);
            if groups.is_empty() {
                continue;
            }
            service_plans.push(ServicePlan {
                service_iid: *service_iid,
                groups,
                write_ops,
            });
        }
        if service_plans.is_empty() {
            return Ok(());
        }

        let planned_bindings: usize = service_plans.iter().map(|plan| plan.groups.len()).sum();
        if self.bindings.len() + planned_bindings > MAX_BINDINGS {
            return Err(ProjectionError::TooManyBindings);
        }

        // A multi-service accessory (two garage doors, two locks, a light plus a
        // switch, ...) must never collapse into a single Thing: one Wrath Request
        // — and one Critical `Ask` approval — would then actuate every service.
        // Services that only report (a sensor's temperature and humidity, a motion
        // sensor's battery) are one device as the accessory is: they are kept together
        // when at most one of them can be controlled and no reading repeats.
        let service_plans = merge_reporting_services(service_plans);
        let multi_service = service_plans.len() > 1;
        let base = name
            .as_deref()
            .map(slugify)
            .filter(|slug| !slug.is_empty())
            .unwrap_or_else(|| format!("accessory-{aid}"));

        for plan in service_plans {
            let slug = if multi_service {
                Self::reserve_slug(used_slugs, &format!("{base}-svc{}", plan.service_iid), aid)
            } else {
                Self::reserve_slug(used_slugs, &base, aid)
            };
            let path = Path::new(format!("{}/{slug}", prefix.trim_end_matches('/')))?;
            let thing_index = self.things.len();

            let mut emitted = Vec::with_capacity(plan.groups.len());
            for (schema, fields) in plan.groups {
                let mut field_map = BTreeMap::new();
                for (role, reference) in fields {
                    let key = (aid, reference.iid);
                    field_map.insert(role, key);
                    self.roles.entry(key).or_insert(role);
                    if let Some(normalized) = normalize_value(role, &reference.value) {
                        self.values.insert(key, (0, normalized));
                    }
                    if reference.ev {
                        self.subscribe_ids.push(key);
                    }
                }
                if field_map.is_empty() {
                    continue;
                }
                let binding_index = self.bindings.len();
                for key in field_map.values() {
                    self.by_characteristic
                        .entry(*key)
                        .or_default()
                        .push(binding_index);
                }
                emitted.push(schema.clone());
                self.bindings.push(ThingBinding {
                    thing: thing_index,
                    schema,
                    fields: field_map,
                });
            }
            if emitted.is_empty() {
                continue;
            }
            if self.roles.len() > MAX_BINDINGS {
                return Err(ProjectionError::TooManyBindings);
            }

            let mut accepted = Vec::new();
            for (schema, ops) in plan.write_ops {
                if ops.is_empty() {
                    continue;
                }
                accepted.push(schema.clone());
                self.writes.insert((path.as_str().to_string(), schema), ops);
            }

            self.things.push(ProjectedThing {
                path,
                accessory_id: aid,
                service_iid: plan.service_iid,
                name: name.clone().unwrap_or_else(|| format!("accessory-{aid}")),
                schemas_emitted: emitted,
                schemas_accepted: accepted,
            });
        }
        Ok(())
    }

    /// Reserves `base`, falling back to deterministic `-<aid>` suffixed variants.
    fn reserve_slug(used_slugs: &mut BTreeSet<String>, base: &str, aid: u64) -> String {
        if used_slugs.insert(base.to_string()) {
            return base.to_string();
        }
        for suffix in 0..MAX_ACCESSORIES {
            let candidate = if suffix == 0 {
                format!("{base}-{aid}")
            } else {
                format!("{base}-{aid}-{suffix}")
            };
            if used_slugs.insert(candidate.clone()) {
                return candidate;
            }
        }
        format!("{base}-{aid}-{MAX_ACCESSORIES}")
    }
}

/// Planning state for exactly one HAP service, which becomes one Wrath Thing.
struct ServicePlan {
    service_iid: u64,
    groups: FieldGroups,
    write_ops: BTreeMap<SchemaName, Vec<WriteOp>>,
}

/// One plan for all of an accessory's services when they are one device: what it is (one
/// kind of device, or a temperature and humidity sensor) plus its battery, at most one of
/// them controlled and no reading repeated. Otherwise each service is its own device.
fn merge_reporting_services(plans: Vec<ServicePlan>) -> Vec<ServicePlan> {
    if plans.len() < 2 {
        return plans;
    }
    let controllable = plans
        .iter()
        .filter(|plan| plan.write_ops.values().any(|ops| !ops.is_empty()))
        .count();
    let mut seen: BTreeSet<&SchemaName> = BTreeSet::new();
    let repeats = plans
        .iter()
        .flat_map(|plan| plan.groups.keys())
        .any(|schema| !seen.insert(schema));
    // What the accessory is: its readings without its battery. A temperature and humidity
    // sensor is one climate sensor; any other pair (motion and occupancy) is kept apart.
    let mut kinds: BTreeSet<&str> = plans
        .iter()
        .flat_map(|plan| plan.groups.keys().map(SchemaName::family))
        .filter(|family| *family != "battery")
        .collect();
    if kinds == BTreeSet::from(["temperature", "humidity"]) {
        kinds = BTreeSet::from(["temperature"]);
    }
    if controllable > 1 || repeats || kinds.len() > 1 {
        return plans;
    }
    let lead = plans
        .iter()
        .position(|plan| plan.write_ops.values().any(|ops| !ops.is_empty()))
        .unwrap_or(0);
    let service_iid = plans[lead].service_iid;
    let mut merged = ServicePlan {
        service_iid,
        groups: FieldGroups::default(),
        write_ops: BTreeMap::new(),
    };
    for plan in plans {
        merged.groups.extend(plan.groups);
        merged.write_ops.extend(plan.write_ops);
    }
    vec![merged]
}

/// Plans the Wrath schemas of exactly one HAP service.
///
/// Every returned field and write op references a characteristic of `chars`, so a
/// projected `(path, schema)` write can never straddle two HAP services.
fn plan_service(
    aid: u64,
    service_iid: u64,
    service_type: &str,
    chars: &BTreeMap<String, CharRef>,
) -> (FieldGroups, BTreeMap<SchemaName, Vec<WriteOp>>) {
    let mut groups: FieldGroups = BTreeMap::new();
    let mut write_ops: BTreeMap<SchemaName, Vec<WriteOp>> = BTreeMap::new();

    match service_type {
        hap_uuid::LIGHTBULB => {
            add_field(
                &mut groups,
                schemas::switch(),
                FieldRole::SwitchOn,
                chars.get(hap_uuid::ON),
            );
            add_field(
                &mut groups,
                schemas::brightness(),
                FieldRole::Brightness,
                chars.get(hap_uuid::BRIGHTNESS),
            );
            // A colour lightbulb adds `Hue` / `Saturation` and/or `ColorTemperature`
            // to the very same HAP service, so all four Wrath schemas share it.
            add_field(
                &mut groups,
                color(),
                FieldRole::Hue,
                chars.get(hap_uuid::HUE),
            );
            add_field(
                &mut groups,
                color(),
                FieldRole::Saturation,
                chars.get(hap_uuid::SATURATION),
            );
            add_field(
                &mut groups,
                schemas::color_temp(),
                FieldRole::ColorTemperature,
                chars.get(hap_uuid::COLOR_TEMPERATURE),
            );
            add_write(
                &mut write_ops,
                schemas::switch(),
                aid,
                service_iid,
                chars.get(hap_uuid::ON),
                WriteEncoder::SwitchOn,
            );
            add_write(
                &mut write_ops,
                schemas::brightness(),
                aid,
                service_iid,
                chars.get(hap_uuid::BRIGHTNESS),
                WriteEncoder::Brightness,
            );
            add_write(
                &mut write_ops,
                color(),
                aid,
                service_iid,
                chars.get(hap_uuid::HUE),
                WriteEncoder::ColorHue,
            );
            add_write(
                &mut write_ops,
                color(),
                aid,
                service_iid,
                chars.get(hap_uuid::SATURATION),
                WriteEncoder::ColorSaturation,
            );
            add_write(
                &mut write_ops,
                schemas::color_temp(),
                aid,
                service_iid,
                chars.get(hap_uuid::COLOR_TEMPERATURE),
                WriteEncoder::ColorTemperature,
            );
        }
        hap_uuid::SWITCH => {
            add_field(
                &mut groups,
                schemas::switch(),
                FieldRole::SwitchOn,
                chars.get(hap_uuid::ON),
            );
            add_write(
                &mut write_ops,
                schemas::switch(),
                aid,
                service_iid,
                chars.get(hap_uuid::ON),
                WriteEncoder::SwitchOn,
            );
        }
        hap_uuid::OUTLET => {
            // HAP `Outlet` (47) carries `On` + `OutletInUse`, so it projects onto
            // `outlet@1` rather than the plain `switch@1` of a `Switch` (49).
            add_field(
                &mut groups,
                outlet(),
                FieldRole::OutletOn,
                chars.get(hap_uuid::ON),
            );
            add_field(
                &mut groups,
                outlet(),
                FieldRole::OutletInUse,
                chars.get(hap_uuid::OUTLET_IN_USE),
            );
            add_write(
                &mut write_ops,
                outlet(),
                aid,
                service_iid,
                chars.get(hap_uuid::ON),
                WriteEncoder::OutletOn,
            );
        }
        hap_uuid::FAN => {
            add_field(
                &mut groups,
                fan(),
                FieldRole::FanActive,
                chars.get(hap_uuid::ACTIVE),
            );
            add_field(
                &mut groups,
                fan(),
                FieldRole::FanSpeed,
                chars.get(hap_uuid::ROTATION_SPEED),
            );
            add_field(
                &mut groups,
                fan(),
                FieldRole::FanDirection,
                chars.get(hap_uuid_ext::ROTATION_DIRECTION),
            );
            add_field(
                &mut groups,
                fan(),
                FieldRole::FanSwing,
                chars.get(hap_uuid_ext::SWING_MODE),
            );
            add_field(
                &mut groups,
                fan(),
                FieldRole::FanCurrentState,
                chars.get(hap_uuid_ext::CURRENT_FAN_STATE),
            );
            add_field(
                &mut groups,
                fan(),
                FieldRole::FanTargetState,
                chars.get(hap_uuid_ext::TARGET_FAN_STATE),
            );
            add_write(
                &mut write_ops,
                fan(),
                aid,
                service_iid,
                chars.get(hap_uuid::ACTIVE),
                WriteEncoder::FanActive,
            );
            add_write(
                &mut write_ops,
                fan(),
                aid,
                service_iid,
                chars.get(hap_uuid::ROTATION_SPEED),
                WriteEncoder::FanSpeed,
            );
            add_write(
                &mut write_ops,
                fan(),
                aid,
                service_iid,
                chars.get(hap_uuid_ext::SWING_MODE),
                WriteEncoder::FanSwing,
            );
            add_write(
                &mut write_ops,
                fan(),
                aid,
                service_iid,
                chars.get(hap_uuid_ext::ROTATION_DIRECTION),
                WriteEncoder::FanDirection,
            );
            add_write(
                &mut write_ops,
                fan(),
                aid,
                service_iid,
                chars.get(hap_uuid::TARGET_FAN_STATE),
                WriteEncoder::Setting(Setting::ManualAuto),
            );
        }
        // The legacy `Fan` service (`40`) carries `On` (25) instead of `Active` (B0).
        // It is projected as `fan@1` and **never** as the `41` `GarageDoorOpener`,
        // so an accessory advertising `40` with door characteristics yields nothing.
        hap_uuid_ext::FAN_LEGACY => {
            add_field(
                &mut groups,
                fan(),
                FieldRole::FanLegacyOn,
                chars.get(hap_uuid::ON),
            );
            add_field(
                &mut groups,
                fan(),
                FieldRole::FanSpeed,
                chars.get(hap_uuid::ROTATION_SPEED),
            );
            add_write(
                &mut write_ops,
                fan(),
                aid,
                service_iid,
                chars.get(hap_uuid::ON),
                WriteEncoder::SwitchOn,
            );
            add_write(
                &mut write_ops,
                fan(),
                aid,
                service_iid,
                chars.get(hap_uuid::ROTATION_SPEED),
                WriteEncoder::FanSpeed,
            );
        }
        // Every `BatteryService` characteristic is read-only: `battery@1` is emitted
        // and never accepted as a Request.
        hap_uuid::BATTERY_SERVICE => {
            add_field(
                &mut groups,
                battery(),
                FieldRole::BatteryLevel,
                chars.get(hap_uuid::BATTERY_LEVEL),
            );
            add_field(
                &mut groups,
                battery(),
                FieldRole::BatteryCharging,
                chars.get(hap_uuid::CHARGING_STATE),
            );
            add_field(
                &mut groups,
                battery(),
                FieldRole::BatteryLow,
                chars.get(hap_uuid::STATUS_LOW_BATTERY),
            );
        }
        hap_uuid::TEMPERATURE_SENSOR => add_field(
            &mut groups,
            schemas::temperature(),
            FieldRole::Celsius,
            chars.get(hap_uuid::CURRENT_TEMPERATURE),
        ),
        hap_uuid::HUMIDITY_SENSOR => add_field(
            &mut groups,
            schemas::humidity(),
            FieldRole::Percent,
            chars.get(hap_uuid::CURRENT_RELATIVE_HUMIDITY),
        ),
        hap_uuid::MOTION_SENSOR => add_field(
            &mut groups,
            motion(),
            FieldRole::Motion,
            chars.get(hap_uuid::MOTION_DETECTED),
        ),
        // `OccupancySensor` (86) is read-only, exactly like `BatteryService`.
        hap_uuid::OCCUPANCY_SENSOR => add_field(
            &mut groups,
            schemas::occupancy(),
            FieldRole::Occupancy,
            chars.get(hap_uuid::OCCUPANCY_DETECTED),
        ),
        hap_uuid::CONTACT_SENSOR => add_field(
            &mut groups,
            contact(),
            FieldRole::ContactState,
            chars.get(hap_uuid::CONTACT_SENSOR_STATE),
        ),
        hap_uuid::LOCK_MECHANISM => {
            add_field(
                &mut groups,
                lock(),
                FieldRole::LockCurrent,
                chars.get(hap_uuid::LOCK_CURRENT_STATE),
            );
            add_field(
                &mut groups,
                lock(),
                FieldRole::LockTarget,
                chars.get(hap_uuid::LOCK_TARGET_STATE),
            );
            add_write(
                &mut write_ops,
                lock(),
                aid,
                service_iid,
                chars.get(hap_uuid::LOCK_TARGET_STATE),
                WriteEncoder::LockTarget,
            );
        }
        hap_uuid::GARAGE_DOOR_OPENER => {
            add_field(
                &mut groups,
                schemas::cover(),
                FieldRole::CoverDoorState,
                chars.get(hap_uuid::CURRENT_DOOR_STATE),
            );
            add_field(
                &mut groups,
                schemas::cover(),
                FieldRole::CoverDoorTarget,
                chars.get(hap_uuid::TARGET_DOOR_STATE),
            );
            add_field(
                &mut groups,
                schemas::cover(),
                FieldRole::CoverObstruction,
                chars.get(hap_uuid::OBSTRUCTION_DETECTED),
            );
            add_write(
                &mut write_ops,
                schemas::cover(),
                aid,
                service_iid,
                chars.get(hap_uuid::TARGET_DOOR_STATE),
                WriteEncoder::CoverDoorTarget,
            );
        }
        hap_uuid::WINDOW_COVERING => {
            add_field(
                &mut groups,
                blind(),
                FieldRole::BlindCurrent,
                chars.get(hap_uuid::CURRENT_POSITION),
            );
            add_field(
                &mut groups,
                blind(),
                FieldRole::BlindTarget,
                chars.get(hap_uuid::TARGET_POSITION),
            );
            add_field(
                &mut groups,
                blind(),
                FieldRole::BlindState,
                chars.get(hap_uuid::POSITION_STATE),
            );
            add_field(
                &mut groups,
                blind(),
                FieldRole::BlindObstruction,
                chars.get(hap_uuid::OBSTRUCTION_DETECTED),
            );
            add_field(
                &mut groups,
                blind(),
                FieldRole::BlindTiltCurrent,
                chars.get(hap_uuid_ext::CURRENT_HORIZONTAL_TILT_ANGLE),
            );
            add_field(
                &mut groups,
                blind(),
                FieldRole::BlindTiltTarget,
                chars.get(hap_uuid_ext::TARGET_HORIZONTAL_TILT_ANGLE),
            );
            add_field(
                &mut groups,
                blind(),
                FieldRole::BlindVerticalTiltCurrent,
                chars.get(hap_uuid_ext::CURRENT_VERTICAL_TILT_ANGLE),
            );
            add_field(
                &mut groups,
                blind(),
                FieldRole::BlindVerticalTiltTarget,
                chars.get(hap_uuid_ext::TARGET_VERTICAL_TILT_ANGLE),
            );
            add_write(
                &mut write_ops,
                blind(),
                aid,
                service_iid,
                chars.get(hap_uuid::TARGET_POSITION),
                WriteEncoder::BlindPosition,
            );
            add_write(
                &mut write_ops,
                blind(),
                aid,
                service_iid,
                chars.get(hap_uuid_ext::TARGET_HORIZONTAL_TILT_ANGLE),
                WriteEncoder::BlindTilt,
            );
        }
        hap_uuid::THERMOSTAT => {
            add_field(
                &mut groups,
                schemas::thermostat(),
                FieldRole::ThermoCurrentMode,
                chars.get(hap_uuid::CURRENT_HEATING_COOLING_STATE),
            );
            add_field(
                &mut groups,
                schemas::thermostat(),
                FieldRole::ThermoTargetMode,
                chars.get(hap_uuid::TARGET_HEATING_COOLING_STATE),
            );
            add_field(
                &mut groups,
                schemas::thermostat(),
                FieldRole::Celsius,
                chars.get(hap_uuid::CURRENT_TEMPERATURE),
            );
            add_field(
                &mut groups,
                schemas::thermostat(),
                FieldRole::ThermoTargetTemp,
                chars.get(hap_uuid::TARGET_TEMPERATURE),
            );
            add_field(
                &mut groups,
                schemas::thermostat(),
                FieldRole::ThermoDisplayUnits,
                chars.get(hap_uuid_ext::TEMPERATURE_DISPLAY_UNITS),
            );
            add_field(
                &mut groups,
                schemas::thermostat(),
                FieldRole::ThermoCoolingThreshold,
                chars.get(hap_uuid_ext::COOLING_THRESHOLD_TEMPERATURE),
            );
            add_field(
                &mut groups,
                schemas::thermostat(),
                FieldRole::ThermoHeatingThreshold,
                chars.get(hap_uuid_ext::HEATING_THRESHOLD_TEMPERATURE),
            );
            add_field(
                &mut groups,
                schemas::thermostat(),
                FieldRole::ThermoHumidity,
                chars.get(hap_uuid::CURRENT_RELATIVE_HUMIDITY),
            );
            add_field(
                &mut groups,
                schemas::thermostat(),
                FieldRole::ThermoTargetHumidity,
                chars.get(hap_uuid_ext::TARGET_RELATIVE_HUMIDITY),
            );
            add_write(
                &mut write_ops,
                schemas::thermostat(),
                aid,
                service_iid,
                chars.get(hap_uuid::TARGET_HEATING_COOLING_STATE),
                WriteEncoder::ThermoMode,
            );
            add_write(
                &mut write_ops,
                schemas::thermostat(),
                aid,
                service_iid,
                chars.get(hap_uuid::TARGET_TEMPERATURE),
                WriteEncoder::ThermoTargetTemp,
            );
            add_write(
                &mut write_ops,
                schemas::thermostat(),
                aid,
                service_iid,
                chars.get(hap_uuid_ext::TEMPERATURE_DISPLAY_UNITS),
                WriteEncoder::ThermoDisplayUnits,
            );
            add_write(
                &mut write_ops,
                schemas::thermostat(),
                aid,
                service_iid,
                chars.get(hap_uuid_ext::COOLING_THRESHOLD_TEMPERATURE),
                WriteEncoder::ThermoCoolingThreshold,
            );
            add_write(
                &mut write_ops,
                schemas::thermostat(),
                aid,
                service_iid,
                chars.get(hap_uuid_ext::HEATING_THRESHOLD_TEMPERATURE),
                WriteEncoder::ThermoHeatingThreshold,
            );
            add_write(
                &mut write_ops,
                schemas::thermostat(),
                aid,
                service_iid,
                chars.get(hap_uuid_ext::TARGET_RELATIVE_HUMIDITY),
                WriteEncoder::ThermoTargetHumidity,
            );
        }
        // `Security System` (7E) is SafetyClass::Critical: arming and disarming a
        // security system is a physical security action.
        hap_uuid::SECURITY_SYSTEM => {
            add_field(
                &mut groups,
                security_system(),
                FieldRole::SecurityCurrent,
                chars.get(hap_uuid::CURRENT_SECURITY_SYSTEM_STATE),
            );
            add_field(
                &mut groups,
                security_system(),
                FieldRole::SecurityTarget,
                chars.get(hap_uuid::TARGET_SECURITY_SYSTEM_STATE),
            );
            add_field(
                &mut groups,
                security_system(),
                FieldRole::SecurityAlarmType,
                chars.get(hap_uuid_ext::SECURITY_SYSTEM_ALARM_TYPE),
            );
            add_write(
                &mut write_ops,
                security_system(),
                aid,
                service_iid,
                chars.get(hap_uuid::TARGET_SECURITY_SYSTEM_STATE),
                WriteEncoder::SecurityTarget,
            );
        }
        // Every smoke / CO / leak / light / CO2 / air-quality sensor characteristic is
        // read-only: the schemas are emitted and never accepted as a Request.
        hap_uuid::SMOKE_SENSOR => add_field(
            &mut groups,
            smoke(),
            FieldRole::SmokeDetected,
            chars.get(hap_uuid::SMOKE_DETECTED),
        ),
        hap_uuid::CARBON_MONOXIDE_SENSOR => {
            add_field(
                &mut groups,
                co(),
                FieldRole::CoDetected,
                chars.get(hap_uuid::CARBON_MONOXIDE_DETECTED),
            );
            add_field(
                &mut groups,
                co(),
                FieldRole::CoLevel,
                chars.get(hap_uuid_ext::CARBON_MONOXIDE_LEVEL),
            );
            add_field(
                &mut groups,
                co(),
                FieldRole::CoPeakLevel,
                chars.get(hap_uuid_ext::CARBON_MONOXIDE_PEAK_LEVEL),
            );
        }
        hap_uuid::LEAK_SENSOR => add_field(
            &mut groups,
            leak(),
            FieldRole::LeakDetected,
            chars.get(hap_uuid::LEAK_DETECTED),
        ),
        hap_uuid_ext::LIGHT_SENSOR => add_field(
            &mut groups,
            illuminance(),
            FieldRole::Lux,
            chars.get(hap_uuid_ext::CURRENT_AMBIENT_LIGHT_LEVEL),
        ),
        hap_uuid_ext::CARBON_DIOXIDE_SENSOR => {
            add_field(
                &mut groups,
                co2(),
                FieldRole::Co2Detected,
                chars.get(hap_uuid_ext::CARBON_DIOXIDE_DETECTED),
            );
            add_field(
                &mut groups,
                co2(),
                FieldRole::Co2Level,
                chars.get(hap_uuid_ext::CARBON_DIOXIDE_LEVEL),
            );
            add_field(
                &mut groups,
                co2(),
                FieldRole::Co2PeakLevel,
                chars.get(hap_uuid_ext::CARBON_DIOXIDE_PEAK_LEVEL),
            );
        }
        hap_uuid_ext::AIR_QUALITY_SENSOR => add_field(
            &mut groups,
            air_quality(),
            FieldRole::AirQuality,
            chars.get(hap_uuid_ext::AIR_QUALITY),
        ),
        // `Door` (81) is SafetyClass::Critical: a motorized door is a physical barrier.
        hap_uuid_ext::DOOR => {
            add_field(
                &mut groups,
                door(),
                FieldRole::BlindCurrent,
                chars.get(hap_uuid::CURRENT_POSITION),
            );
            add_field(
                &mut groups,
                door(),
                FieldRole::BlindTarget,
                chars.get(hap_uuid::TARGET_POSITION),
            );
            add_field(
                &mut groups,
                door(),
                FieldRole::BlindState,
                chars.get(hap_uuid::POSITION_STATE),
            );
            add_write(
                &mut write_ops,
                door(),
                aid,
                service_iid,
                chars.get(hap_uuid::TARGET_POSITION),
                WriteEncoder::PercentPosition,
            );
        }
        // `Window` (8B) uses the same position characteristics but is deliberately not
        // Critical: a motorized window is not a security barrier.
        hap_uuid_ext::WINDOW => {
            add_field(
                &mut groups,
                window(),
                FieldRole::BlindCurrent,
                chars.get(hap_uuid::CURRENT_POSITION),
            );
            add_field(
                &mut groups,
                window(),
                FieldRole::BlindTarget,
                chars.get(hap_uuid::TARGET_POSITION),
            );
            add_field(
                &mut groups,
                window(),
                FieldRole::BlindState,
                chars.get(hap_uuid::POSITION_STATE),
            );
            add_write(
                &mut write_ops,
                window(),
                aid,
                service_iid,
                chars.get(hap_uuid::TARGET_POSITION),
                WriteEncoder::PercentPosition,
            );
        }
        // `Valve` (D0) covers sprinklers, irrigation zones and faucets; opening one
        // releases water or gas, so it is SafetyClass::Critical.
        hap_uuid_ext::VALVE => {
            add_field(
                &mut groups,
                valve(),
                FieldRole::ValveActive,
                chars.get(hap_uuid::ACTIVE),
            );
            add_field(
                &mut groups,
                valve(),
                FieldRole::ValveInUse,
                chars.get(hap_uuid_ext::IN_USE),
            );
            add_field(
                &mut groups,
                valve(),
                FieldRole::ValveType,
                chars.get(hap_uuid_ext::VALVE_TYPE),
            );
            add_field(
                &mut groups,
                valve(),
                FieldRole::ValveProgramMode,
                chars.get(hap_uuid_ext::PROGRAM_MODE),
            );
            add_field(
                &mut groups,
                valve(),
                FieldRole::ValveSetDuration,
                chars.get(hap_uuid_ext::SET_DURATION),
            );
            add_field(
                &mut groups,
                valve(),
                FieldRole::ValveRemainingDuration,
                chars.get(hap_uuid_ext::REMAINING_DURATION),
            );
            add_write(
                &mut write_ops,
                valve(),
                aid,
                service_iid,
                chars.get(hap_uuid::ACTIVE),
                WriteEncoder::ValveActive,
            );
            add_write(
                &mut write_ops,
                valve(),
                aid,
                service_iid,
                chars.get(hap_uuid_ext::SET_DURATION),
                WriteEncoder::ValveSetDuration,
            );
        }
        hap_uuid_ext::AIR_PURIFIER => {
            add_field(
                &mut groups,
                air_purifier(),
                FieldRole::PurifierActive,
                chars.get(hap_uuid::ACTIVE),
            );
            add_field(
                &mut groups,
                air_purifier(),
                FieldRole::PurifierCurrentState,
                chars.get(hap_uuid_ext::CURRENT_AIR_PURIFIER_STATE),
            );
            add_field(
                &mut groups,
                air_purifier(),
                FieldRole::PurifierTargetState,
                chars.get(hap_uuid_ext::TARGET_AIR_PURIFIER_STATE),
            );
            add_field(
                &mut groups,
                air_purifier(),
                FieldRole::PurifierSwing,
                chars.get(hap_uuid_ext::SWING_MODE),
            );
            add_field(
                &mut groups,
                air_purifier(),
                FieldRole::PurifierLock,
                chars.get(hap_uuid_ext::LOCK_PHYSICAL_CONTROLS),
            );
            add_field(
                &mut groups,
                air_purifier(),
                FieldRole::PurifierSpeed,
                chars.get(hap_uuid::ROTATION_SPEED),
            );
            add_write(
                &mut write_ops,
                air_purifier(),
                aid,
                service_iid,
                chars.get(hap_uuid::ACTIVE),
                WriteEncoder::PurifierActive,
            );
            add_write(
                &mut write_ops,
                air_purifier(),
                aid,
                service_iid,
                chars.get(hap_uuid_ext::TARGET_AIR_PURIFIER_STATE),
                WriteEncoder::PurifierMode,
            );
            for (kind, field) in [
                (hap_uuid::ROTATION_SPEED, Setting::Speed),
                (hap_uuid::SWING_MODE, Setting::Swing),
                (hap_uuid::LOCK_PHYSICAL_CONTROLS, Setting::Locked),
            ] {
                add_write(
                    &mut write_ops,
                    air_purifier(),
                    aid,
                    service_iid,
                    chars.get(kind),
                    WriteEncoder::Setting(field),
                );
            }
        }
        hap_uuid_ext::HUMIDIFIER_DEHUMIDIFIER => {
            add_field(
                &mut groups,
                humidifier(),
                FieldRole::HumidifierActive,
                chars.get(hap_uuid::ACTIVE),
            );
            add_field(
                &mut groups,
                humidifier(),
                FieldRole::HumidifierCurrentState,
                chars.get(hap_uuid_ext::CURRENT_HUMIDIFIER_DEHUMIDIFIER_STATE),
            );
            add_field(
                &mut groups,
                humidifier(),
                FieldRole::HumidifierTargetState,
                chars.get(hap_uuid_ext::TARGET_HUMIDIFIER_DEHUMIDIFIER_STATE),
            );
            add_field(
                &mut groups,
                humidifier(),
                FieldRole::HumidifierHumidity,
                chars.get(hap_uuid::CURRENT_RELATIVE_HUMIDITY),
            );
            add_field(
                &mut groups,
                humidifier(),
                FieldRole::HumidifierHumidThreshold,
                chars.get(hap_uuid_ext::RELATIVE_HUMIDITY_HUMIDIFIER_THRESHOLD),
            );
            add_field(
                &mut groups,
                humidifier(),
                FieldRole::HumidifierDehumidThreshold,
                chars.get(hap_uuid_ext::RELATIVE_HUMIDITY_DEHUMIDIFIER_THRESHOLD),
            );
            add_field(
                &mut groups,
                humidifier(),
                FieldRole::HumidifierWaterLevel,
                chars.get(hap_uuid_ext::WATER_LEVEL),
            );
            add_field(
                &mut groups,
                humidifier(),
                FieldRole::HumidifierSwing,
                chars.get(hap_uuid_ext::SWING_MODE),
            );
            add_field(
                &mut groups,
                humidifier(),
                FieldRole::HumidifierSpeed,
                chars.get(hap_uuid::ROTATION_SPEED),
            );
            add_write(
                &mut write_ops,
                humidifier(),
                aid,
                service_iid,
                chars.get(hap_uuid::ACTIVE),
                WriteEncoder::HumidifierActive,
            );
            add_write(
                &mut write_ops,
                humidifier(),
                aid,
                service_iid,
                chars.get(hap_uuid_ext::TARGET_HUMIDIFIER_DEHUMIDIFIER_STATE),
                WriteEncoder::HumidifierMode,
            );
            for (kind, field) in [
                (hap_uuid::ROTATION_SPEED, Setting::Speed),
                (hap_uuid::SWING_MODE, Setting::Swing),
                (
                    hap_uuid::RELATIVE_HUMIDITY_HUMIDIFIER_THRESHOLD,
                    Setting::Humidify,
                ),
                (
                    hap_uuid::RELATIVE_HUMIDITY_DEHUMIDIFIER_THRESHOLD,
                    Setting::Dehumidify,
                ),
            ] {
                add_write(
                    &mut write_ops,
                    humidifier(),
                    aid,
                    service_iid,
                    chars.get(kind),
                    WriteEncoder::Setting(field),
                );
            }
        }
        hap_uuid_ext::HEATER_COOLER => {
            add_field(
                &mut groups,
                heater_cooler(),
                FieldRole::HeaterActive,
                chars.get(hap_uuid::ACTIVE),
            );
            add_field(
                &mut groups,
                heater_cooler(),
                FieldRole::HeaterCurrentState,
                chars.get(hap_uuid_ext::CURRENT_HEATER_COOLER_STATE),
            );
            add_field(
                &mut groups,
                heater_cooler(),
                FieldRole::HeaterTargetState,
                chars.get(hap_uuid_ext::TARGET_HEATER_COOLER_STATE),
            );
            add_field(
                &mut groups,
                heater_cooler(),
                FieldRole::HeaterCelsius,
                chars.get(hap_uuid::CURRENT_TEMPERATURE),
            );
            add_field(
                &mut groups,
                heater_cooler(),
                FieldRole::HeaterTargetTemp,
                chars.get(hap_uuid::TARGET_TEMPERATURE),
            );
            add_field(
                &mut groups,
                heater_cooler(),
                FieldRole::HeaterCoolingThreshold,
                chars.get(hap_uuid_ext::COOLING_THRESHOLD_TEMPERATURE),
            );
            add_field(
                &mut groups,
                heater_cooler(),
                FieldRole::HeaterHeatingThreshold,
                chars.get(hap_uuid_ext::HEATING_THRESHOLD_TEMPERATURE),
            );
            add_field(
                &mut groups,
                heater_cooler(),
                FieldRole::HeaterDisplayUnits,
                chars.get(hap_uuid_ext::TEMPERATURE_DISPLAY_UNITS),
            );
            add_field(
                &mut groups,
                heater_cooler(),
                FieldRole::HeaterSwing,
                chars.get(hap_uuid_ext::SWING_MODE),
            );
            add_field(
                &mut groups,
                heater_cooler(),
                FieldRole::HeaterSpeed,
                chars.get(hap_uuid::ROTATION_SPEED),
            );
            add_write(
                &mut write_ops,
                heater_cooler(),
                aid,
                service_iid,
                chars.get(hap_uuid::ACTIVE),
                WriteEncoder::HeaterActive,
            );
            add_write(
                &mut write_ops,
                heater_cooler(),
                aid,
                service_iid,
                chars.get(hap_uuid_ext::TARGET_HEATER_COOLER_STATE),
                WriteEncoder::HeaterMode,
            );
            add_write(
                &mut write_ops,
                heater_cooler(),
                aid,
                service_iid,
                chars.get(hap_uuid::TARGET_TEMPERATURE),
                WriteEncoder::HeaterTargetTemp,
            );
            for (kind, field) in [
                (hap_uuid::ROTATION_SPEED, Setting::Speed),
                (hap_uuid::SWING_MODE, Setting::Swing),
                (hap_uuid::HEATING_THRESHOLD_TEMPERATURE, Setting::Heat),
                (hap_uuid::COOLING_THRESHOLD_TEMPERATURE, Setting::Cool),
                (hap_uuid::TEMPERATURE_DISPLAY_UNITS, Setting::DisplayUnits),
            ] {
                add_write(
                    &mut write_ops,
                    heater_cooler(),
                    aid,
                    service_iid,
                    chars.get(kind),
                    WriteEncoder::Setting(field),
                );
            }
        }
        // A stateless programmable switch has no state to actuate: `button@1` is
        // emitted and never accepted as a Request.
        hap_uuid_ext::STATELESS_PROGRAMMABLE_SWITCH => {
            add_field(
                &mut groups,
                button(),
                FieldRole::ButtonEvent,
                chars.get(hap_uuid_ext::PROGRAMMABLE_SWITCH_EVENT),
            );
            add_field(
                &mut groups,
                button(),
                FieldRole::ButtonIndex,
                chars.get(hap_uuid_ext::SERVICE_LABEL_INDEX),
            );
        }
        // A doorbell ring is an edge, never a retained level.
        hap_uuid_ext::DOORBELL => {
            add_field(
                &mut groups,
                doorbell_ring(),
                FieldRole::DoorbellEvent,
                chars.get(hap_uuid_ext::PROGRAMMABLE_SWITCH_EVENT),
            );
        }
        // One `Television` (D8) service projects two Wrath schemas: `tv@1` for the
        // device-level power/input/remote state and `media_player@1` for transport,
        // volume and mute.
        hap_uuid_ext::TELEVISION => {
            add_field(
                &mut groups,
                tv(),
                FieldRole::TvActive,
                chars.get(hap_uuid::ACTIVE),
            );
            add_field(
                &mut groups,
                tv(),
                FieldRole::TvActiveIdentifier,
                chars.get(hap_uuid_ext::ACTIVE_IDENTIFIER),
            );
            add_field(
                &mut groups,
                tv(),
                FieldRole::TvConfiguredName,
                chars.get(hap_uuid_ext::CONFIGURED_NAME),
            );
            add_field(
                &mut groups,
                tv(),
                FieldRole::TvSleepDiscoveryMode,
                chars.get(hap_uuid_ext::SLEEP_DISCOVERY_MODE),
            );
            add_field(
                &mut groups,
                tv(),
                FieldRole::TvBrightness,
                chars.get(hap_uuid::BRIGHTNESS),
            );
            add_field(
                &mut groups,
                tv(),
                FieldRole::TvClosedCaptions,
                chars.get(hap_uuid_ext::CLOSED_CAPTIONS),
            );
            add_field(
                &mut groups,
                tv(),
                FieldRole::TvPictureMode,
                chars.get(hap_uuid_ext::PICTURE_MODE),
            );
            add_field(
                &mut groups,
                tv(),
                FieldRole::TvPowerModeSelection,
                chars.get(hap_uuid_ext::POWER_MODE_SELECTION),
            );
            add_field(
                &mut groups,
                tv(),
                FieldRole::TvRemoteKey,
                chars.get(hap_uuid_ext::REMOTE_KEY),
            );
            add_field(
                &mut groups,
                media_player(),
                FieldRole::MediaCurrentState,
                chars.get(hap_uuid_ext::CURRENT_MEDIA_STATE),
            );
            add_field(
                &mut groups,
                media_player(),
                FieldRole::MediaTargetState,
                chars.get(hap_uuid_ext::TARGET_MEDIA_STATE),
            );
            add_field(
                &mut groups,
                media_player(),
                FieldRole::MediaVolume,
                chars.get(hap_uuid_ext::VOLUME),
            );
            add_field(
                &mut groups,
                media_player(),
                FieldRole::MediaMute,
                chars.get(hap_uuid_ext::MUTE),
            );
            add_write(
                &mut write_ops,
                tv(),
                aid,
                service_iid,
                chars.get(hap_uuid::ACTIVE),
                WriteEncoder::TvActive,
            );
            add_write(
                &mut write_ops,
                tv(),
                aid,
                service_iid,
                chars.get(hap_uuid_ext::REMOTE_KEY),
                WriteEncoder::TvRemoteKey,
            );
            add_write(
                &mut write_ops,
                tv(),
                aid,
                service_iid,
                chars.get(hap_uuid::ACTIVE_IDENTIFIER),
                WriteEncoder::Setting(Setting::Input),
            );
            add_write(
                &mut write_ops,
                media_player(),
                aid,
                service_iid,
                chars.get(hap_uuid_ext::TARGET_MEDIA_STATE),
                WriteEncoder::MediaTargetState,
            );
            for (kind, field) in [
                (hap_uuid::VOLUME, Setting::Volume),
                (hap_uuid::MUTE, Setting::Mute),
            ] {
                add_write(
                    &mut write_ops,
                    media_player(),
                    aid,
                    service_iid,
                    chars.get(kind),
                    WriteEncoder::Setting(field),
                );
            }
        }
        // Metadata-only services (`3E` Accessory Information, `A2` Protocol
        // Information) and unknown services never become Things.
        _ => {}
    }

    (groups, write_ops)
}

fn add_field(
    groups: &mut FieldGroups,
    schema: SchemaName,
    role: FieldRole,
    characteristic: Option<&CharRef>,
) {
    let Some(reference) = characteristic else {
        return;
    };
    groups.entry(schema).or_default().insert(
        role,
        CharRef {
            iid: reference.iid,
            value: reference.value.clone(),
            ev: reference.ev,
            pw: reference.pw,
        },
    );
}

fn add_write(
    writes: &mut BTreeMap<SchemaName, Vec<WriteOp>>,
    schema: SchemaName,
    aid: u64,
    service_iid: u64,
    characteristic: Option<&CharRef>,
    encoder: WriteEncoder,
) {
    let Some(reference) = characteristic.filter(|reference| reference.pw) else {
        return;
    };
    writes.entry(schema).or_default().push(WriteOp {
        aid,
        iid: reference.iid,
        service_iid,
        encoder,
    });
}

/// Normalizes a raw HAP characteristic value into the representation `role` expects.
fn normalize_value(role: FieldRole, raw: &Value) -> Option<Value> {
    match role {
        FieldRole::SwitchOn
        | FieldRole::Motion
        | FieldRole::OutletOn
        | FieldRole::OutletInUse
        | FieldRole::CoverObstruction
        | FieldRole::BlindObstruction
        | FieldRole::FanLegacyOn
        | FieldRole::ValveInUse
        | FieldRole::PurifierLock
        | FieldRole::MediaMute => as_bool(raw).map(Value::Bool),
        FieldRole::Brightness
        | FieldRole::Hue
        | FieldRole::Saturation
        | FieldRole::Celsius
        | FieldRole::Percent
        | FieldRole::FanSpeed
        | FieldRole::ThermoTargetTemp
        | FieldRole::ThermoCoolingThreshold
        | FieldRole::ThermoHeatingThreshold
        | FieldRole::ThermoHumidity
        | FieldRole::ThermoTargetHumidity
        | FieldRole::BlindTiltCurrent
        | FieldRole::BlindTiltTarget
        | FieldRole::BlindVerticalTiltCurrent
        | FieldRole::BlindVerticalTiltTarget
        | FieldRole::CoLevel
        | FieldRole::CoPeakLevel
        | FieldRole::Lux
        | FieldRole::Co2Level
        | FieldRole::Co2PeakLevel
        | FieldRole::ValveSetDuration
        | FieldRole::ValveRemainingDuration
        | FieldRole::PurifierSpeed
        | FieldRole::HumidifierHumidity
        | FieldRole::HumidifierHumidThreshold
        | FieldRole::HumidifierDehumidThreshold
        | FieldRole::HumidifierWaterLevel
        | FieldRole::HumidifierSpeed
        | FieldRole::HeaterCelsius
        | FieldRole::HeaterTargetTemp
        | FieldRole::HeaterCoolingThreshold
        | FieldRole::HeaterHeatingThreshold
        | FieldRole::HeaterSpeed
        | FieldRole::TvBrightness
        | FieldRole::MediaVolume => as_number(raw).map(|n| json!(n)),
        FieldRole::TvConfiguredName => raw.as_str().map(|text| json!(text)),
        FieldRole::ColorTemperature
        | FieldRole::Occupancy
        | FieldRole::ContactState
        | FieldRole::LockCurrent
        | FieldRole::LockTarget
        | FieldRole::CoverDoorState
        | FieldRole::CoverDoorTarget
        | FieldRole::BlindCurrent
        | FieldRole::BlindTarget
        | FieldRole::BlindState
        | FieldRole::FanActive
        | FieldRole::FanDirection
        | FieldRole::FanSwing
        | FieldRole::FanCurrentState
        | FieldRole::FanTargetState
        | FieldRole::BatteryLevel
        | FieldRole::BatteryCharging
        | FieldRole::BatteryLow
        | FieldRole::ThermoCurrentMode
        | FieldRole::ThermoTargetMode
        | FieldRole::ThermoDisplayUnits
        | FieldRole::SecurityCurrent
        | FieldRole::SecurityTarget
        | FieldRole::SecurityAlarmType
        | FieldRole::SmokeDetected
        | FieldRole::CoDetected
        | FieldRole::LeakDetected
        | FieldRole::Co2Detected
        | FieldRole::AirQuality
        | FieldRole::ValveActive
        | FieldRole::ValveType
        | FieldRole::ValveProgramMode
        | FieldRole::PurifierActive
        | FieldRole::PurifierCurrentState
        | FieldRole::PurifierTargetState
        | FieldRole::PurifierSwing
        | FieldRole::HumidifierActive
        | FieldRole::HumidifierCurrentState
        | FieldRole::HumidifierTargetState
        | FieldRole::HumidifierSwing
        | FieldRole::HeaterActive
        | FieldRole::HeaterCurrentState
        | FieldRole::HeaterTargetState
        | FieldRole::HeaterDisplayUnits
        | FieldRole::HeaterSwing
        | FieldRole::ButtonEvent
        | FieldRole::ButtonIndex
        | FieldRole::DoorbellEvent
        | FieldRole::TvActive
        | FieldRole::TvActiveIdentifier
        | FieldRole::TvSleepDiscoveryMode
        | FieldRole::TvClosedCaptions
        | FieldRole::TvPictureMode
        | FieldRole::TvPowerModeSelection
        | FieldRole::TvRemoteKey
        | FieldRole::MediaCurrentState
        | FieldRole::MediaTargetState => as_u64(raw).map(|n| json!(n)),
    }
}

fn as_number(value: &Value) -> Option<f64> {
    value.as_f64().or_else(|| value.as_u64().map(|n| n as f64))
}

fn as_u64(value: &Value) -> Option<u64> {
    if let Some(n) = value.as_u64() {
        return Some(n);
    }
    let float = value.as_f64()?;
    if float.is_finite() && (0.0..=u32::MAX as f64).contains(&float) {
        Some(float.round() as u64)
    } else {
        None
    }
}

/// Reads a HAP boolean characteristic.
///
/// HAP declares `On`, `MotionDetected`, `OutletInUse` and `ObstructionDetected` as
/// `bool` (HAP R2 Table 6-5), but accessories are known to encode them as `0`/`1`,
/// so a numeric value is accepted and normalized to a JSON boolean.
fn as_bool(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(flag) => Some(*flag),
        other => as_u64(other).map(|n| n != 0),
    }
}

/// Converts HAP `ColorTemperature` mireds into Kelvin (`K = 1_000_000 / mireds`).
fn mireds_to_kelvin(mireds: u64) -> u64 {
    if mireds == 0 {
        return 0;
    }
    (1_000_000.0 / mireds as f64).round() as u64
}

/// Resolves the HAP `ColorTemperature` value (mireds) for a `color_temp@1` payload.
///
/// An explicit `mireds` wins over `kelvin` because mireds is the HAP-native unit; the
/// result is clamped to the HAP range [`MIN_COLOR_TEMPERATURE_MIREDS`]..=
/// [`MAX_COLOR_TEMPERATURE_MIREDS`] so an out-of-range Request can never be written.
fn color_temperature_mireds(payload: &Value) -> Option<u64> {
    let mireds = match payload.get("mireds").and_then(as_u64) {
        Some(mireds) => mireds,
        None => {
            let kelvin = payload.get("kelvin").and_then(as_number)?;
            if !kelvin.is_finite() || kelvin <= 0.0 {
                return None;
            }
            (1_000_000.0 / kelvin).round() as u64
        }
    };
    Some(mireds.clamp(MIN_COLOR_TEMPERATURE_MIREDS, MAX_COLOR_TEMPERATURE_MIREDS))
}

/// Resolves the HAP `TargetDoorState` (`0` open / `1` closed) from a `cover@1` payload.
///
/// The `cover@1` contract's `action` (`open` / `close`) or an explicit `target_state` of
/// `"open"` / `"closed"` wins; otherwise the normalized `position` (`0.0` fully closed ..
/// `1.0` fully open) decides. Anything else (`stop`, which a garage door opener cannot do)
/// is rejected rather than guessed, because a wrong guess moves a physical barrier.
fn cover_target_closed(payload: &Value) -> Option<bool> {
    match payload.get("action") {
        Some(Value::String(action)) => {
            return match action.as_str() {
                "open" => Some(false),
                "close" => Some(true),
                _ => None,
            }
        }
        Some(_) => return None,
        None => {}
    }
    match payload.get("target_state") {
        Some(Value::String(state)) => match state.as_str() {
            "open" => Some(false),
            "closed" => Some(true),
            _ => None,
        },
        Some(_) => None,
        None => {
            let position = payload.get("position").and_then(as_number)?.clamp(0.0, 1.0);
            Some(position < 0.5)
        }
    }
}

/// Resolves the HAP `TargetLockState` from a `lock@1` payload.
///
/// Only an explicit `locked` boolean or an unambiguous `state` of `0`
/// (unsecured) / `1` (secured) is accepted. A jammed (`2`) or unknown (`3`)
/// state is rejected even when `locked` is also present, so a contradictory
/// payload can never fail open to "unlocked".
fn lock_target_state(payload: &Value) -> Option<bool> {
    let state = match payload.get("state") {
        Some(raw) => match as_u64(raw) {
            Some(0) => Some(false),
            Some(1) => Some(true),
            _ => return None,
        },
        None => None,
    };
    match payload.get("locked").and_then(Value::as_bool) {
        Some(locked) => Some(locked),
        None => state,
    }
}

fn hvac_mode_code(mode: &str) -> Option<u64> {
    match mode {
        "off" => Some(0),
        "heat" => Some(1),
        "cool" => Some(2),
        "auto" => Some(3),
        _ => None,
    }
}

/// HAP R2 Table 6-11 status codes as a refusal code the hub sorts by, and words.
fn hap_status_words(status: i64) -> (&'static str, &'static str) {
    match status {
        -70401 | -70411 => ("not_allowed", "the device does not let this hub change it"),
        -70402 => ("unreachable", "the device could not be reached"),
        -70403 => ("busy", "the device is busy, try again in a moment"),
        -70404 => ("not_supported", "the device only reports it, it can't be set"),
        -70405 => ("not_supported", "the device only takes it, it can't be read"),
        -70407 => ("busy", "the device has no room for more right now"),
        -70408 => ("device_timeout", "the device did not answer in time"),
        -70409 => ("not_supported", "the device no longer has it"),
        -70410 => ("out_of_range", "the device does not take that value"),
        _ => ("failed", "the device said it could not do it"),
    }
}

impl FieldRole {
    /// The setting this field is, in words, for a refusal.
    fn setting_words(self) -> &'static str {
        match self {
            Self::SwitchOn | Self::OutletOn | Self::FanActive | Self::FanLegacyOn => "on or off",
            Self::Brightness => "brightness",
            Self::Hue | Self::Saturation => "colour",
            Self::ColorTemperature => "colour temperature",
            Self::FanSpeed => "speed",
            Self::FanSwing => "swing",
            Self::FanDirection => "direction",
            Self::FanTargetState => "fan mode",
            Self::BlindTarget | Self::BlindCurrent => "position",
            Self::BlindTiltCurrent
            | Self::BlindTiltTarget
            | Self::BlindVerticalTiltCurrent
            | Self::BlindVerticalTiltTarget => "tilt",
            Self::ThermoTargetMode | Self::ThermoCurrentMode => "heating or cooling mode",
            Self::ThermoTargetTemp => "target temperature",
            Self::ThermoDisplayUnits => "temperature unit",
            Self::ThermoCoolingThreshold | Self::ThermoHeatingThreshold => "auto range",
            Self::ThermoTargetHumidity => "target humidity",
            _ => "setting",
        }
    }
}

/// What a thermostat is doing right now, from HAP `CurrentHeatingCoolingState` (0 not
/// heating or cooling, 1 heating, 2 cooling): a thermostat that is on but doing neither is
/// idle; one that is set to off is off.
fn hvac_action_label(current: u64, target_mode: Option<u64>) -> &'static str {
    match current {
        1 => "heating",
        2 => "cooling",
        _ if target_mode.is_some_and(|mode| mode != 0) => "idle",
        _ => "off",
    }
}

fn hvac_mode_label(code: u64) -> &'static str {
    match code {
        1 => "heat",
        2 => "cool",
        3 => "auto",
        _ => "off",
    }
}

fn door_state_label(code: u64) -> Option<&'static str> {
    match code {
        0 => Some("open"),
        1 => Some("closed"),
        2 => Some("opening"),
        3 => Some("closing"),
        4 => Some("stopped"),
        _ => None,
    }
}

/// Maps HAP `TargetDoorState` (`0` open / `1` closed) to the `cover@1` label.
fn door_target_label(code: u64) -> Option<&'static str> {
    match code {
        0 => Some("open"),
        1 => Some("closed"),
        _ => None,
    }
}

/// Maps HAP `PositionState` to the `blind@1` travel state.
///
/// HAP R2 defines `0` = decreasing, `1` = increasing, `2` = stopped; a missing or
/// unknown value is reported as `"stopped"`, never as motion.
fn blind_state_label(code: Option<u64>) -> &'static str {
    match code {
        Some(0) => "closing",
        Some(1) => "opening",
        _ => "stopped",
    }
}

/// The HAP `TargetPosition` (whole percent, 100 fully open) a `blind@1` request moves to.
///
/// `blind@1` counts from `0.0` fully closed to `1.0` fully open; `position` and
/// `target_position` both mean "move to", and `action` `open` and `close` move to the ends.
fn blind_target_percent(payload: &Value) -> Option<u64> {
    match payload.get("action").and_then(Value::as_str) {
        Some("open") => return Some(100),
        Some("close") => return Some(0),
        Some(_) => return None,
        None => {}
    }
    let position = payload
        .get("position")
        .or_else(|| payload.get("target_position"))
        .and_then(as_number)?;
    Some((position.clamp(0.0, 1.0) * 100.0).round() as u64)
}

/// The tilt a `blind@1` request asks for, as a `0.0..=1.0` fraction.
fn blind_tilt(payload: &Value) -> Option<f64> {
    let tilt = payload
        .get("tilt")
        .or_else(|| payload.get("target_tilt"))
        .and_then(as_number)?;
    Some(tilt.clamp(0.0, 1.0))
}

/// A HAP whole percent as a `blind@1` fraction, to two decimals.
fn percent_to_fraction(percent: f64) -> f64 {
    (percent.clamp(0.0, 100.0)).round() / 100.0
}

/// Maps a HAP tilt angle (arcdegrees, `-90..=90`) onto a `0.0..=1.0` fraction.
///
/// HAP R2 Section 9.12 pins both horizontal tilt angles to `-90..=90` arcdegrees;
/// the `blind@1` payload is a fraction so `0.0` is fully tilted one way, `0.5` is level
/// and `1.0` is fully tilted the other way.
fn tilt_to_fraction(degrees: f64) -> f64 {
    percent_to_fraction((degrees.clamp(-90.0, 90.0) / 1.8) + 50.0)
}

/// Maps HAP `CurrentFanState` (`AF`) to a label.
fn fan_state_label(code: u64) -> &'static str {
    match code {
        0 => "inactive",
        1 => "idle",
        2 => "blowing",
        _ => "unknown",
    }
}

fn security_state_label(code: u64) -> Value {
    match code {
        0 => json!(SecurityState::ArmedHome),
        1 => json!(SecurityState::ArmedAway),
        2 => json!(SecurityState::ArmedNight),
        3 => json!(SecurityState::Disarmed),
        4 => json!(SecurityState::Alarm),
        _ => json!("unknown"),
    }
}

fn security_target_label(code: u64) -> Value {
    match code {
        0 => json!(SecurityTarget::ArmedHome),
        1 => json!(SecurityTarget::ArmedAway),
        2 => json!(SecurityTarget::ArmedNight),
        3 => json!(SecurityTarget::Disarmed),
        _ => json!("unknown"),
    }
}

/// Maps HAP `SecuritySystemAlarmType` (`8E`) to a label.
fn security_alarm_label(code: u64) -> &'static str {
    match code {
        0 => "none",
        1 => "unknown",
        _ => "unknown",
    }
}

/// Maps HAP `AirQuality` (`95`) to a label.
fn air_quality_label(code: u64) -> &'static str {
    match code {
        1 => "excellent",
        2 => "good",
        3 => "fair",
        4 => "inferior",
        5 => "poor",
        _ => "unknown",
    }
}

/// Maps HAP `ValveType` (`D5`) to a label.
fn valve_type_label(code: u64) -> ValveType {
    match code {
        1 => ValveType::Irrigation,
        2 => ValveType::ShowerHead,
        3 => ValveType::WaterFaucet,
        _ => ValveType::Generic,
    }
}

/// Maps HAP `ProgramMode` (`D1`) to a label.
fn program_mode_label(code: u64) -> &'static str {
    match code {
        1 => "scheduled",
        2 => "active",
        _ => "none",
    }
}

/// Maps HAP `CurrentAirPurifierState` (`A9`) to a label.
fn purifier_state_label(code: u64) -> &'static str {
    match code {
        0 => "inactive",
        1 => "idle",
        2 => "purifying",
        _ => "unknown",
    }
}

/// Maps HAP `CurrentHumidifierDehumidifierState` (`B3`) to a label.
fn humidifier_state_label(code: u64) -> &'static str {
    match code {
        0 => "inactive",
        1 => "idle",
        2 => "humidifying",
        3 => "dehumidifying",
        _ => "unknown",
    }
}

/// Maps HAP `CurrentHeaterCoolerState` (`B1`) to a label.
fn heater_cooler_state_label(code: u64) -> &'static str {
    match code {
        0 => "inactive",
        1 => "idle",
        2 => "heating",
        3 => "cooling",
        _ => "unknown",
    }
}

/// Maps HAP `ProgrammableSwitchEvent` (`73`) to a label.
///
/// HAP R2 defines only `0..=2`; an unknown code returns `None` so a malformed push
/// never becomes a fabricated "single press".
fn switch_event_label(code: u64) -> Option<&'static str> {
    match code {
        0 => Some("single_press"),
        1 => Some("double_press"),
        2 => Some("long_press"),
        _ => None,
    }
}

/// Maps HAP `ProgrammableSwitchEvent` (`73`) to the shared `button@1` word.
fn button_action_word(code: u64) -> Option<&'static str> {
    match code {
        0 => Some("press"),
        1 => Some("double_press"),
        2 => Some("long_press"),
        _ => None,
    }
}

/// Maps HAP `SleepDiscoveryMode` (`E8`) to a label.
fn sleep_discovery_mode_label(code: u64) -> &'static str {
    match code {
        1 => "always_discoverable",
        _ => "not_discoverable",
    }
}

/// Maps HAP `PictureMode` (`E2`) to a label.
fn picture_mode_label(code: u64) -> &'static str {
    match code {
        0 => "other",
        1 => "standard",
        2 => "calibrated",
        3 => "calibrated_dark",
        4 => "vivid",
        5 => "game",
        6 => "computer",
        7 => "custom",
        _ => "unknown",
    }
}

/// Maps HAP `PowerModeSelection` (`DF`) to a label.
fn power_mode_selection_label(code: u64) -> &'static str {
    match code {
        1 => "hide",
        _ => "show",
    }
}

/// Maps HAP `CurrentMediaState` (`E0`) to the shared `media_player@1` state word.
///
/// `loading` is on its way to playing; `interrupted` has stopped for now, like a pause.
fn media_state_word(code: u64) -> Option<&'static str> {
    match code {
        0 | 4 => Some("playing"),
        1 | 5 => Some("paused"),
        2 => Some("idle"),
        _ => None,
    }
}

/// Slugifies an accessory name into a safe Wrath path segment.
///
/// Only ASCII lowercase alphanumerics, `_` and `-` survive; whitespace and dots
/// become `-`. Everything else is dropped, so no traversal or control characters
/// can ever reach a Wrath [`Path`].
pub fn slugify(name: &str) -> String {
    let mut out = String::with_capacity(name.len().min(MAX_SLUG_CHARS));
    for character in name.chars() {
        if out.len() >= MAX_SLUG_CHARS {
            break;
        }
        if character.is_ascii_alphanumeric() {
            out.push(character.to_ascii_lowercase());
        } else if matches!(character, '_' | '-') {
            out.push(character);
        } else if matches!(character, ' ' | '.' | '/' | ':') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

fn schema_name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static schema name is valid")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use wrath_adapter_sdk::wrath_core::SafetyClass;

    fn prefix() -> Path {
        Path::new("/homekit").expect("static prefix")
    }

    #[test]
    fn normalizes_short_and_full_apple_uuids() {
        assert_eq!(normalize_hap_uuid("43").as_deref(), Some("43"));
        assert_eq!(normalize_hap_uuid("f").as_deref(), Some("F"));
        assert_eq!(
            normalize_hap_uuid("00000043-0000-1000-8000-0026BB765291").as_deref(),
            Some("43")
        );
        assert_eq!(
            normalize_hap_uuid("0000000F-0000-1000-8000-0026bb765291").as_deref(),
            Some("F")
        );
        assert_eq!(normalize_hap_uuid("6A").as_deref(), Some("6A"));
        assert_eq!(normalize_hap_uuid("not-a-uuid"), None);
        // A full UUID with a non-Apple suffix is not a HAP UUID.
        assert_eq!(
            normalize_hap_uuid("00000043-0000-1000-8000-0026BB765292"),
            None
        );
        assert_eq!(normalize_hap_uuid("0"), None);
        assert_eq!(normalize_hap_uuid(""), None);
    }

    #[test]
    fn hap_type_constants_match_the_contract_table() {
        // The two constants that were wrong in this file, plus every UUID this
        // projector relies on (HAP R2 Chapters 8 and 9).
        assert_eq!(hap_uuid::GARAGE_DOOR_OPENER, "41");
        assert_eq!(hap_uuid::TARGET_POSITION, "7C");
        for (actual, expected) in [
            (hap_uuid::LIGHTBULB, "43"),
            (hap_uuid::SWITCH, "49"),
            (hap_uuid::OUTLET, "47"),
            (hap_uuid::FAN, "B7"),
            (hap_uuid::BATTERY_SERVICE, "96"),
            (hap_uuid::OCCUPANCY_SENSOR, "86"),
            (hap_uuid::MOTION_SENSOR, "85"),
            (hap_uuid::CONTACT_SENSOR, "80"),
            (hap_uuid::LOCK_MECHANISM, "45"),
            (hap_uuid::THERMOSTAT, "4A"),
            (hap_uuid::TEMPERATURE_SENSOR, "8A"),
            (hap_uuid::HUMIDITY_SENSOR, "82"),
            (hap_uuid::WINDOW_COVERING, "8C"),
            (hap_uuid::ON, "25"),
            (hap_uuid::BRIGHTNESS, "8"),
            (hap_uuid::HUE, "13"),
            (hap_uuid::SATURATION, "2F"),
            (hap_uuid::COLOR_TEMPERATURE, "CE"),
            (hap_uuid::CURRENT_TEMPERATURE, "11"),
            (hap_uuid::CURRENT_RELATIVE_HUMIDITY, "10"),
            (hap_uuid::MOTION_DETECTED, "22"),
            (hap_uuid::OCCUPANCY_DETECTED, "71"),
            (hap_uuid::CONTACT_SENSOR_STATE, "6A"),
            (hap_uuid::LOCK_CURRENT_STATE, "1D"),
            (hap_uuid::LOCK_TARGET_STATE, "1E"),
            (hap_uuid::CURRENT_DOOR_STATE, "E"),
            (hap_uuid::TARGET_DOOR_STATE, "32"),
            (hap_uuid::OBSTRUCTION_DETECTED, "24"),
            (hap_uuid::CURRENT_POSITION, "6D"),
            (hap_uuid::POSITION_STATE, "72"),
            (hap_uuid::ACTIVE, "B0"),
            (hap_uuid::ROTATION_SPEED, "29"),
            (hap_uuid::OUTLET_IN_USE, "26"),
            (hap_uuid::BATTERY_LEVEL, "68"),
            (hap_uuid::CHARGING_STATE, "8F"),
            (hap_uuid::STATUS_LOW_BATTERY, "79"),
            (hap_uuid::CURRENT_HEATING_COOLING_STATE, "F"),
            (hap_uuid::TARGET_HEATING_COOLING_STATE, "33"),
            (hap_uuid::TARGET_TEMPERATURE, "35"),
        ] {
            assert_eq!(actual, expected);
        }
        // The legacy Fan service must never be mistaken for a garage door.
        assert_ne!(hap_uuid::GARAGE_DOOR_OPENER, "40");
        assert_ne!(hap_uuid::TARGET_POSITION, "6B");
    }

    #[test]
    fn lock_schema_is_critical_and_cover_reuses_sdk_descriptor() {
        assert_eq!(lock_schema().safety, SafetyClass::Critical);
        assert_eq!(schemas::cover_schema().safety, SafetyClass::Critical);
        assert_eq!(contact_schema().safety, SafetyClass::Standard);
    }

    #[test]
    fn projects_lightbulb_temperature_and_skips_metadata_root() {
        let accessories = json!({
            "accessories": [
                {
                    "aid": 1,
                    "services": [
                        { "iid": 1, "type": "3E", "characteristics": [
                            { "iid": 5, "type": "23", "value": "Wrath Bridge", "perms": ["pr"] }
                        ]},
                        { "iid": 8, "type": "A2", "characteristics": [
                            { "iid": 9, "type": "37", "value": "1.1.0", "perms": ["pr"] }
                        ]}
                    ]
                },
                {
                    "aid": 3,
                    "services": [
                        { "iid": 1, "type": "3E", "characteristics": [
                            { "iid": 5, "type": "23", "value": "Living Lamp", "perms": ["pr"] }
                        ]},
                        { "iid": 8, "type": "00000043-0000-1000-8000-0026BB765291", "characteristics": [
                            { "iid": 9, "type": "25", "value": true, "perms": ["pr", "pw", "ev"] },
                            { "iid": 10, "type": "8", "value": 40, "perms": ["pr", "pw", "ev"] }
                        ]}
                    ]
                },
                {
                    "aid": 4,
                    "services": [
                        { "iid": 1, "type": "3E", "characteristics": [
                            { "iid": 5, "type": "23", "value": "Living Temp", "perms": ["pr"] }
                        ]},
                        { "iid": 8, "type": "8A", "characteristics": [
                            { "iid": 9, "type": "11", "value": 21.5, "perms": ["pr", "ev"] }
                        ]}
                    ]
                }
            ]
        });

        let mut projection = Projection::parse(&accessories, &prefix()).expect("projection");
        // The bridge root (only 3E + A2) is skipped.
        assert_eq!(projection.things().len(), 2);
        assert_eq!(projection.things()[0].path.as_str(), "/homekit/living-lamp");
        assert_eq!(projection.things()[1].path.as_str(), "/homekit/living-temp");
        assert_eq!(projection.subscription_ids().len(), 3);

        let updates = projection.initial_updates();
        assert!(updates
            .iter()
            .any(|u| u.schema == schemas::switch() && u.payload == json!({ "on": true })));
        assert!(updates
            .iter()
            .any(|u| u.schema == schemas::brightness() && u.payload == json!({ "level": 0.4 })));
        assert!(
            updates
                .iter()
                .any(|u| u.schema == schemas::temperature()
                    && u.payload == json!({ "celsius": 21.5 }))
        );

        let (body, normalized) = projection
            .write_body(
                &Path::new("/homekit/living-lamp").expect("path"),
                &schemas::brightness(),
                &json!({ "level": 0.75 }),
            )
            .expect("write body");
        assert_eq!(normalized, json!({ "level": 0.75 }));
        assert_eq!(body["characteristics"][0]["value"], json!(75));

        let facts = projection.event_updates(&json!({
            "characteristics": [{ "aid": 4, "iid": 9, "value": 23.5 }]
        }));
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].path.as_str(), "/homekit/living-temp");
        assert_eq!(facts[0].payload, json!({ "celsius": 23.5 }));
    }

    #[test]
    fn duplicate_names_are_disambiguated_with_aid() {
        let accessories = json!({
            "accessories": [
                { "aid": 2, "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Lamp", "perms": ["pr"] }]},
                    { "iid": 8, "type": "49", "characteristics": [
                        { "iid": 9, "type": "25", "value": false, "perms": ["pr", "pw"] }]}
                ]},
                { "aid": 5, "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Lamp", "perms": ["pr"] }]},
                    { "iid": 8, "type": "47", "characteristics": [
                        { "iid": 9, "type": "25", "value": false, "perms": ["pr", "pw"] }]}
                ]}
            ]
        });
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let paths: Vec<&str> = projection
            .things()
            .iter()
            .map(|t| t.path.as_str())
            .collect();
        assert_eq!(paths, vec!["/homekit/lamp", "/homekit/lamp-5"]);
    }

    #[test]
    fn enforces_accessory_cap() {
        let mut list = Vec::new();
        for aid in 1..=(MAX_ACCESSORIES as u64 + 1) {
            list.push(json!({ "aid": aid, "services": [] }));
        }
        let err = Projection::parse(&json!({ "accessories": list }), &prefix())
            .expect_err("must reject oversized accessory list");
        assert!(matches!(err, ProjectionError::TooManyAccessories));
    }

    #[test]
    fn contact_and_lock_payloads_are_normalized() {
        let accessories = json!({
            "accessories": [
                { "aid": 2, "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Front Door", "perms": ["pr"] }]},
                    { "iid": 8, "type": "80", "characteristics": [
                        { "iid": 9, "type": "6A", "value": 1, "perms": ["pr", "ev"] }]}
                ]},
                { "aid": 3, "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Front Lock", "perms": ["pr"] }]},
                    { "iid": 8, "type": "45", "characteristics": [
                        { "iid": 9, "type": "1D", "value": 1, "perms": ["pr", "ev"] },
                        { "iid": 10, "type": "1E", "value": 1, "perms": ["pr", "pw", "ev"] }]}
                ]}
            ]
        });
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let updates = projection.initial_updates();
        assert!(updates.iter().any(
            |u| u.schema == contact() && u.payload == json!({ "contact": false, "open": true })
        ));
        assert!(updates
            .iter()
            .any(|u| u.schema == lock() && u.payload == json!({ "locked": true, "state": 1 })));

        let (_, normalized) = projection
            .write_body(
                &Path::new("/homekit/front-lock").expect("path"),
                &lock(),
                &json!({ "locked": false }),
            )
            .expect("lock write");
        assert_eq!(normalized, json!({ "locked": false, "state": 0 }));
    }

    fn garage_door_accessory(door_state: u64) -> Value {
        json!({
            "accessories": [{
                "aid": 2,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Garage", "perms": ["pr"] }]},
                    { "iid": 8, "type": "41", "characteristics": [
                        { "iid": 9, "type": "E", "value": door_state, "perms": ["pr", "ev"] },
                        { "iid": 10, "type": "32", "value": 1, "perms": ["pr", "pw"] },
                        { "iid": 11, "type": "24", "value": false, "perms": ["pr", "ev"] }]}
                ]
            }]
        })
    }

    #[test]
    fn garage_door_states_map_to_normalized_cover_payloads() {
        for (code, label, position) in [
            (0u64, "open", 1.0),
            (1, "closed", 0.0),
            (2, "opening", 0.5),
            (3, "closing", 0.5),
            (4, "stopped", 0.5),
        ] {
            let projection =
                Projection::parse(&garage_door_accessory(code), &prefix()).expect("projection");
            let updates = projection.initial_updates();
            let cover = updates
                .iter()
                .find(|update| update.schema == schemas::cover())
                .expect("cover@1 Fact");
            assert_eq!(cover.payload["state"], json!(label), "door state {code}");
            assert_eq!(
                cover.payload["position"],
                json!(position),
                "door state {code}"
            );
        }

        // A transitional EVENT/1.0 push must replace a previously "closed" Fact.
        let mut projection =
            Projection::parse(&garage_door_accessory(1), &prefix()).expect("projection");
        let facts = projection.event_updates(&json!({
            "characteristics": [{ "aid": 2, "iid": 9, "value": 3 }]
        }));
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].schema, schemas::cover());
        assert_eq!(facts[0].payload["state"], json!("closing"));
        assert_eq!(facts[0].payload["position"], json!(0.5));
    }

    #[test]
    fn multi_service_accessory_isolates_writes_and_facts_per_service() {
        // One accessory with two garage doors and two lock mechanisms: the classic
        // "one Critical Ask actuates every door" hazard (C2).
        let accessories = json!({
            "accessories": [{
                "aid": 7,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Garage", "perms": ["pr"] }]},
                    { "iid": 8, "type": "41", "characteristics": [
                        { "iid": 9, "type": "E", "value": 1, "perms": ["pr", "ev"] },
                        { "iid": 10, "type": "32", "value": 1, "perms": ["pr", "pw"] }]},
                    { "iid": 11, "type": "41", "characteristics": [
                        { "iid": 12, "type": "E", "value": 0, "perms": ["pr", "ev"] },
                        { "iid": 13, "type": "32", "value": 0, "perms": ["pr", "pw"] }]},
                    { "iid": 20, "type": "45", "characteristics": [
                        { "iid": 21, "type": "1D", "value": 1, "perms": ["pr", "ev"] },
                        { "iid": 22, "type": "1E", "value": 1, "perms": ["pr", "pw"] }]},
                    { "iid": 30, "type": "45", "characteristics": [
                        { "iid": 31, "type": "1D", "value": 0, "perms": ["pr", "ev"] },
                        { "iid": 32, "type": "1E", "value": 0, "perms": ["pr", "pw"] }]}
                ]
            }]
        });

        let projection =
            Projection::parse(&accessories, &prefix()).expect("multi-service projection");
        let paths: Vec<&str> = projection
            .things()
            .iter()
            .map(|thing| thing.path.as_str())
            .collect();
        assert_eq!(
            paths,
            vec![
                "/homekit/garage-svc8",
                "/homekit/garage-svc11",
                "/homekit/garage-svc20",
                "/homekit/garage-svc30",
            ]
        );
        for thing in projection.things() {
            assert_eq!(thing.accessory_id, 7);
        }
        assert_eq!(projection.things()[0].service_iid, 8);
        assert_eq!(projection.things()[3].service_iid, 30);

        // Structural invariant: no `(path, schema)` write key straddles services.
        for ops in projection.writes.values() {
            let services: BTreeSet<u64> = ops.iter().map(|op| op.service_iid).collect();
            assert_eq!(
                services.len(),
                1,
                "write ops must belong to exactly one HAP service"
            );
        }

        // Writing door 1 addresses door 1's TargetDoorState (iid 10) only.
        let (body, _) = projection
            .write_body(
                &Path::new("/homekit/garage-svc8").expect("path"),
                &schemas::cover(),
                &json!({ "position": 0.0 }),
            )
            .expect("door 1 write");
        let items = body["characteristics"].as_array().expect("array");
        assert_eq!(
            items.len(),
            1,
            "one Request must address exactly one characteristic"
        );
        assert_eq!(items[0]["aid"], json!(7));
        assert_eq!(items[0]["iid"], json!(10));
        assert_eq!(items[0]["value"], json!(1));
        assert!(
            items.iter().all(|item| item["iid"] != json!(13)),
            "door 2 must never be actuated by a door 1 Request"
        );

        // Writing lock 1 addresses lock 1's TargetLockState (iid 22) only.
        let (body, normalized) = projection
            .write_body(
                &Path::new("/homekit/garage-svc20").expect("path"),
                &lock(),
                &json!({ "locked": false }),
            )
            .expect("lock 1 write");
        assert_eq!(normalized, json!({ "locked": false, "state": 0 }));
        let items = body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["iid"], json!(22));
        assert!(
            items.iter().all(|item| item["iid"] != json!(32)),
            "lock 2 must never be actuated by a lock 1 Request"
        );

        // Initial retained Facts are per service, never merged.
        let updates = projection.initial_updates();
        fn fact<'a>(updates: &'a [FactUpdate], path: &str) -> &'a FactUpdate {
            updates
                .iter()
                .find(|update| update.path.as_str() == path)
                .unwrap_or_else(|| panic!("missing Fact for {path}"))
        }
        assert_eq!(
            fact(&updates, "/homekit/garage-svc8").payload["state"],
            json!("closed")
        );
        assert_eq!(
            fact(&updates, "/homekit/garage-svc11").payload["state"],
            json!("open")
        );
        assert_eq!(
            fact(&updates, "/homekit/garage-svc20").payload,
            json!({ "locked": true, "state": 1 })
        );
        assert_eq!(
            fact(&updates, "/homekit/garage-svc30").payload,
            json!({ "locked": false, "state": 0 })
        );
    }

    #[test]
    fn light_and_switch_services_on_one_accessory_do_not_share_writes() {
        let accessories = json!({
            "accessories": [{
                "aid": 9,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Ceiling", "perms": ["pr"] }]},
                    { "iid": 8, "type": "43", "characteristics": [
                        { "iid": 9, "type": "25", "value": false, "perms": ["pr", "pw", "ev"] },
                        { "iid": 10, "type": "8", "value": 20, "perms": ["pr", "pw", "ev"] }]},
                    { "iid": 11, "type": "49", "characteristics": [
                        { "iid": 12, "type": "25", "value": true, "perms": ["pr", "pw", "ev"] }]}
                ]
            }]
        });
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let paths: Vec<&str> = projection
            .things()
            .iter()
            .map(|thing| thing.path.as_str())
            .collect();
        assert_eq!(
            paths,
            vec!["/homekit/ceiling-svc8", "/homekit/ceiling-svc11"]
        );

        let (body, _) = projection
            .write_body(
                &Path::new("/homekit/ceiling-svc8").expect("path"),
                &schemas::switch(),
                &json!({ "on": true }),
            )
            .expect("lightbulb switch write");
        let items = body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["iid"], json!(9));

        let (body, _) = projection
            .write_body(
                &Path::new("/homekit/ceiling-svc11").expect("path"),
                &schemas::switch(),
                &json!({ "on": false }),
            )
            .expect("switch write");
        let items = body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["iid"], json!(12));
    }

    #[test]
    fn a_setting_the_accessory_only_reports_is_never_written() {
        // These blinds report their slat tilt but do not take one: their target tilt is
        // read-only. Writing it would fail on every scene that puts the blinds back.
        let accessories = json!({
            "accessories": [{
                "aid": 2,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Blinds", "perms": ["pr"] }]},
                    { "iid": 8, "type": "8C", "characteristics": [
                        { "iid": 9, "type": "6D", "value": 40, "perms": ["pr", "ev"] },
                        { "iid": 10, "type": "7C", "value": 40, "perms": ["pr", "pw", "ev"] },
                        { "iid": 11, "type": "72", "value": 2, "perms": ["pr", "ev"] },
                        { "iid": 12, "type": "6C", "value": 0, "perms": ["pr", "ev"] },
                        { "iid": 13, "type": "7B", "value": 0, "perms": ["pr", "ev"] }]}
                ]
            }]
        });
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let path = Path::new("/homekit/blinds").expect("path");
        assert!(
            projection.write_body(&path, &blind(), &json!({ "tilt": 1.0 })).is_none(),
            "a tilt the blinds only report is not written"
        );
        let (body, _) = projection
            .write_body(&path, &blind(), &json!({ "target_position": 0.5, "tilt": 1.0 }))
            .expect("the position is written");
        let iids: Vec<&Value> = body["characteristics"]
            .as_array()
            .expect("array")
            .iter()
            .map(|item| &item["iid"])
            .collect();
        assert_eq!(iids, vec![&json!(10)], "{body}");
    }

    #[test]
    fn a_refused_write_says_which_setting_and_why_in_words() {
        let accessories = json!({
            "accessories": [{
                "aid": 3,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Ceiling Fan", "perms": ["pr"] }]},
                    { "iid": 8, "type": "B7", "characteristics": [
                        { "iid": 9, "type": "B0", "value": 1, "perms": ["pr", "pw", "ev"] },
                        { "iid": 14, "type": "B6", "value": 0, "perms": ["pr", "pw", "ev"] }]}
                ]
            }]
        });
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let path = Path::new("/homekit/ceiling-fan").expect("path");
        assert_eq!(
            projection.refusal_words(&path, 3, 14, -70410),
            ("out_of_range", "Ceiling Fan did not take its swing: the device does not take that value".to_string())
        );
        assert_eq!(projection.refusal_words(&path, 3, 9, -70402).0, "unreachable");
    }

    #[test]
    fn lock_write_rejects_jammed_and_unknown_target_states() {
        let accessories = json!({
            "accessories": [{
                "aid": 3,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Front Lock", "perms": ["pr"] }]},
                    { "iid": 8, "type": "45", "characteristics": [
                        { "iid": 9, "type": "1D", "value": 1, "perms": ["pr", "ev"] },
                        { "iid": 10, "type": "1E", "value": 1, "perms": ["pr", "pw"] }]}
                ]
            }]
        });
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let path = Path::new("/homekit/front-lock").expect("path");

        // Jammed (2), unknown (3) and out-of-range targets must never fail open,
        // even when a contradictory `locked` boolean is also present.
        for payload in [
            json!({ "state": 2 }),
            json!({ "state": 3 }),
            json!({ "state": 9 }),
            json!({ "state": -1 }),
            json!({ "locked": false, "state": 2 }),
            json!({ "locked": true, "state": 3 }),
            json!({}),
        ] {
            assert!(
                projection.write_body(&path, &lock(), &payload).is_none(),
                "lock@1 {payload} must never encode a HAP write"
            );
        }

        let (body, normalized) = projection
            .write_body(&path, &lock(), &json!({ "state": 1 }))
            .expect("secured write");
        assert_eq!(normalized, json!({ "locked": true, "state": 1 }));
        assert_eq!(body["characteristics"][0]["value"], json!(1));

        let (_, normalized) = projection
            .write_body(&path, &lock(), &json!({ "state": 0 }))
            .expect("unsecured write");
        assert_eq!(normalized, json!({ "locked": false, "state": 0 }));
    }

    #[test]
    fn thermostat_writes_accept_partial_optional_fields() {
        let accessories = json!({
            "accessories": [{
                "aid": 4,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Hall Thermostat", "perms": ["pr"] }]},
                    { "iid": 8, "type": "4A", "characteristics": [
                        { "iid": 9, "type": "F", "value": 1, "perms": ["pr", "ev"] },
                        { "iid": 10, "type": "33", "value": 1, "perms": ["pr", "pw", "ev"] },
                        { "iid": 11, "type": "11", "value": 20.5, "perms": ["pr", "ev"] },
                        { "iid": 12, "type": "35", "value": 21.0, "perms": ["pr", "pw", "ev"] }]}
                ]
            }]
        });
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let path = Path::new("/homekit/hall-thermostat").expect("path");

        let (body, normalized) = projection
            .write_body(&path, &schemas::thermostat(), &json!({ "mode": "cool" }))
            .expect("mode-only write");
        assert_eq!(normalized, json!({ "mode": "cool" }));
        let items = body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["iid"], json!(10));

        let (body, normalized) = projection
            .write_body(
                &path,
                &schemas::thermostat(),
                &json!({ "target_celsius": 19.5 }),
            )
            .expect("target-only write");
        assert_eq!(normalized, json!({ "target_celsius": 19.5 }));
        let items = body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["iid"], json!(12));

        for payload in [
            json!({ "mode": "invalid" }),
            json!({ "mode": 7 }),
            json!({}),
        ] {
            assert!(
                projection
                    .write_body(&path, &schemas::thermostat(), &payload)
                    .is_none(),
                "thermostat@1 {payload} has no valid writable field"
            );
        }
    }

    /// Builds a single-service accessory named `name` on `aid`.
    fn accessory(
        aid: u64,
        name: &str,
        service_iid: u64,
        service_type: &str,
        chars: Value,
    ) -> Value {
        json!({
            "accessories": [{
                "aid": aid,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": name, "perms": ["pr"] }]},
                    { "iid": service_iid, "type": service_type, "characteristics": chars }
                ]
            }]
        })
    }

    fn fact<'a>(updates: &'a [FactUpdate], schema: &SchemaName) -> &'a FactUpdate {
        updates
            .iter()
            .find(|update| &update.schema == schema)
            .unwrap_or_else(|| panic!("missing Fact for {schema}"))
    }

    /// Compose the accessory's initial Fact, pass it through the live bridge,
    /// then route each writable characteristic back to its original IID.
    fn round_trip(service: &str, schema: SchemaName, fields: &[(&str, Value, bool)]) {
        use wrath_adapter_homekit::mapper::{
            BridgeMapper, BridgeMetadata, ProjectionRegistry, WriteResolution,
        };
        use wrath_adapter_sdk::wrath_core::PathTree;
        let chars: Vec<_> = fields
            .iter()
            .enumerate()
            .map(|(index, (kind, value, writable))| {
                let perms = if *writable {
                    vec!["pr", "pw", "ev"]
                } else {
                    vec!["pr", "ev"]
                };
                json!({"iid":index + 10, "type":kind, "value":value, "perms":perms})
            })
            .collect();
        let projection =
            Projection::parse(&accessory(2, "Device", 8, service, json!(chars)), &prefix())
                .unwrap();
        let updates = projection.initial_updates();
        let update = fact(&updates, &schema);
        let tree = PathTree::new();
        let id = tree
            .register(
                update.path.clone(),
                vec![schema.clone()],
                vec![schema.clone()],
            )
            .unwrap();
        let mut mapper = BridgeMapper::new(
            BridgeMetadata::default(),
            ProjectionRegistry::with_builtins(),
        );
        mapper.sync_things(&tree.list());
        mapper.apply_wrath_event(id, &schema, &update.payload);
        for (index, (kind, expected, writable)) in fields.iter().enumerate() {
            let (aid, iid) = mapper
                .find_characteristic(id, kind)
                .unwrap_or_else(|| panic!("{schema} missing {kind}"));
            if *kind != hap_uuid::REMOTE_KEY {
                assert_eq!(
                    mapper.read_characteristic(aid, iid).unwrap(),
                    *expected,
                    "{schema} {kind}: {}",
                    update.payload
                );
            }
            if !writable {
                continue;
            }
            let WriteResolution::WrathRequest(target) = mapper.resolve_write(aid, iid, expected)
            else {
                panic!("{schema} {kind}")
            };
            assert_eq!(target.request_schema, schema);
            let plan = projection
                .write_plan(&update.path, &schema, &target.payload)
                .unwrap_or_else(|| panic!("{schema} {kind}: {}", target.payload));
            assert_eq!(
                plan.body["characteristics"],
                json!([{"aid":2,"iid":index+10,"value":expected}]),
                "{schema} {kind}: {}",
                target.payload
            );
        }
    }

    #[test]
    fn appliance_settings_round_trip() {
        round_trip(
            "BB",
            air_purifier(),
            &[
                ("B0", json!(1), true),
                ("A9", json!(2), false),
                ("A8", json!(1), true),
                ("B6", json!(1), true),
                ("A7", json!(1), true),
                ("29", json!(57.5), true),
            ],
        );
        round_trip(
            "BD",
            humidifier(),
            &[
                ("B0", json!(1), true),
                ("B3", json!(3), false),
                ("B4", json!(2), true),
                ("10", json!(51.5), false),
                ("C9", json!(65.5), true),
                ("CA", json!(36.5), true),
                ("B5", json!(27.5), false),
                ("B6", json!(1), true),
                ("29", json!(35.5), true),
            ],
        );
        round_trip(
            "BC",
            heater_cooler(),
            &[
                ("B0", json!(1), true),
                ("B1", json!(2), false),
                ("B2", json!(1), true),
                ("11", json!(17.5), false),
                ("35", json!(25.5), true),
                ("D", json!(32.5), true),
                ("12", json!(28.5), true),
                ("36", json!(1), true),
                ("B6", json!(1), true),
                ("29", json!(73.5), true),
            ],
        );
        round_trip(
            "B7",
            fan(),
            &[
                ("B0", json!(1), true),
                ("AF", json!(2), false),
                ("BF", json!(1), true),
                ("28", json!(1), true),
                ("B6", json!(1), true),
            ],
        );
    }

    #[test]
    fn media_and_tv_settings_round_trip() {
        round_trip(
            "D8",
            tv(),
            &[
                ("B0", json!(1), true),
                ("E7", json!(513), true),
                ("E3", json!("Display"), false),
                ("E8", json!(1), false),
                ("E2", json!(4), false),
                ("E1", json!(15), true),
            ],
        );
        assert_eq!(
            Setting::RemoteKey.request(&json!(8)),
            Some(json!({"remote_key":"select"}))
        );
        assert!(Setting::RemoteKey.request(&json!(12)).is_none());
        for (code, muted) in [(0, true), (1, false), (2, true)] {
            round_trip(
                "D8",
                media_player(),
                &[
                    ("E0", json!(code), false),
                    ("137", json!(code), true),
                    ("119", json!(34), true),
                    ("11A", json!(muted), true),
                ],
            );
        }
    }

    #[test]
    fn brightness_settings_round_trip() {
        for percent in [1, 50, 100] {
            round_trip("43", schemas::brightness(), &[("8", json!(percent), true)]);
        }
    }

    #[test]
    fn safety_and_sensor_settings_round_trip() {
        for code in 0..=3 {
            round_trip(
                "7E",
                security_system(),
                &[("66", json!(code), false), ("67", json!(code), true)],
            );
            round_trip(
                "45",
                lock(),
                &[
                    ("1D", json!(code), false),
                    ("1E", json!(u8::from(code == 1)), true),
                ],
            );
        }
        for (kind, schema) in [("81", door()), ("8B", window())] {
            round_trip(
                kind,
                schema,
                &[("6D", json!(15), false), ("7C", json!(84), true)],
            );
        }
        round_trip(
            "D0",
            valve(),
            &[
                ("B0", json!(1), true),
                ("D5", json!(3), false),
                ("D1", json!(2), false),
                ("D2", json!(1), false),
                ("D3", json!(180), true),
                ("D4", json!(97), false),
            ],
        );
        round_trip(
            "97",
            co2(),
            &[
                ("92", json!(1), false),
                ("93", json!(410.), false),
                ("94", json!(865.), false),
            ],
        );
        round_trip("8D", air_quality(), &[("95", json!(4), false)]);
        round_trip(
            "4A",
            schemas::thermostat(),
            &[("D", json!(32.5), true), ("12", json!(29.5), true)],
        );
    }

    #[test]
    fn threshold_writes_use_the_hap_intersection_and_reject_conflicting_aliases() {
        for (encoder, key, alias) in [
            (
                WriteEncoder::ThermoHeatingThreshold,
                "heat_setpoint_celsius",
                "heating_threshold_celsius",
            ),
            (
                WriteEncoder::ThermoCoolingThreshold,
                "cool_setpoint_celsius",
                "cooling_threshold_celsius",
            ),
        ] {
            for (input, output) in [(5., 10.), (30., 30.), (35., 35.)] {
                assert_eq!(encoder.encode(&json!({key:input})), Some(json!(output)));
                assert_eq!(
                    encoder.normalize(&json!({alias:input})),
                    Some(json!({key:output}))
                );
            }
            assert!(encoder.encode(&json!({key:20.,alias:22.})).is_none());
        }
    }

    pub(crate) fn ceiling_fan() -> Projection {
        let accessories = accessory(
            5,
            "Ceiling Fan",
            8,
            "B7",
            json!([
                { "iid": 9, "type": "B0", "value": 0, "perms": ["pr", "pw", "ev"] },
                { "iid": 10, "type": "29", "value": 40.0, "perms": ["pr", "pw", "ev"] }
            ]),
        );
        Projection::parse(&accessories, &prefix()).expect("projection")
    }

    #[test]
    fn a_confirmed_fan_write_is_the_fans_state_since_the_accessory_never_echoes_it() {
        let mut projection = ceiling_fan();
        let path = Path::new("/homekit/ceiling-fan").expect("path");
        let plan = projection
            .write_plan(&path, &fan(), &json!({ "on": true }))
            .expect("fan on-only write");
        let updates = projection.confirmed_write_updates(&fan(), &plan);
        assert_eq!(fact(&updates, &fan()).payload, json!({ "on": true, "speed": 40.0 }));
    }

    #[test]
    fn late_replies_cannot_roll_back_the_next_partial_fan_update() {
        let mut projection = ceiling_fan();
        let change = |iid, value| json!({ "characteristics": [{ "aid": 5, "iid": iid, "value": value }] });

        projection.apply_at(4, &change(10, 80));
        assert!(projection.apply_at(2, &change(10, 10)).is_empty());
        // An earlier reply about a different characteristic still matters.
        projection.apply_at(3, &change(9, 1));
        let updates = projection.apply_at(5, &change(10, 60));
        assert_eq!(
            fact(&updates, &fan()).payload,
            json!({ "on": true, "speed": 60.0 })
        );
        assert!(projection.apply_at(1, &change(10, 10)).is_empty());
        let updates = projection.apply_at(6, &change(9, 0));
        assert_eq!(
            fact(&updates, &fan()).payload,
            json!({ "on": false, "speed": 60.0 })
        );
    }

    #[test]
    fn a_protected_write_is_never_taken_as_its_state() {
        let accessories = accessory(
            3,
            "Front Lock",
            8,
            "45",
            json!([
                { "iid": 9, "type": "1D", "value": 1, "perms": ["pr", "ev"] },
                { "iid": 10, "type": "1E", "value": 1, "perms": ["pr", "pw", "ev"] }
            ]),
        );
        let mut projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let path = Path::new("/homekit/front-lock").expect("path");
        let plan = projection
            .write_plan(&path, &lock(), &json!({ "locked": false }))
            .expect("lock write");
        assert!(projection.confirmed_write_updates(&lock(), &plan).is_empty());
    }

    #[test]
    fn a_garage_door_opens_and_closes_on_the_cover_action() {
        let accessories = accessory(
            4,
            "Garage Door",
            8,
            "41",
            json!([
                { "iid": 9, "type": "0E", "value": 1, "perms": ["pr", "ev"] },
                { "iid": 10, "type": "32", "value": 1, "perms": ["pr", "pw", "ev"] },
                { "iid": 11, "type": "24", "value": false, "perms": ["pr", "ev"] }
            ]),
        );
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let path = Path::new("/homekit/garage-door").expect("path");
        for (action, target) in [("open", 0), ("close", 1)] {
            let (body, _) = projection
                .write_body(&path, &schemas::cover(), &json!({ "action": action }))
                .unwrap_or_else(|| panic!("{action} must be writable"));
            assert_eq!(body["characteristics"][0]["value"], json!(target), "{action}");
        }
        assert!(projection
            .write_body(&path, &schemas::cover(), &json!({ "action": "stop" }))
            .is_none());
    }

    #[test]
    fn legacy_fan_service_uuid_is_never_projected_as_a_garage_door() {
        // HAP R2 assigns `41` to GarageDoorOpener; `40` is the legacy Fan service.
        // A hostile or buggy accessory advertising `40` must never become a Critical
        // `cover@1` Thing.
        let accessories = accessory(
            2,
            "Not A Door",
            8,
            "40",
            json!([
                { "iid": 9, "type": "E", "value": 1, "perms": ["pr", "ev"] },
                { "iid": 10, "type": "32", "value": 1, "perms": ["pr", "pw"] }
            ]),
        );
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        assert!(
            projection.things().is_empty(),
            "the legacy Fan UUID must never project a cover@1 Thing"
        );
        assert!(projection.initial_updates().is_empty());
    }

    #[test]
    fn garage_door_projects_obstruction_and_target_state() {
        let mut projection =
            Projection::parse(&garage_door_accessory(1), &prefix()).expect("projection");
        let updates = projection.initial_updates();
        let cover = fact(&updates, &schemas::cover());
        assert_eq!(cover.payload["state"], json!("closed"));
        assert_eq!(cover.payload["position"], json!(0.0));
        assert_eq!(cover.payload["obstructed"], json!(false));
        assert_eq!(cover.payload["target_state"], json!("closed"));

        // An obstruction push must surface as `obstructed: true` on the same Thing.
        let facts = projection.event_updates(&json!({
            "characteristics": [{ "aid": 2, "iid": 11, "value": true }]
        }));
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].payload["obstructed"], json!(true));

        // `target_state` is honoured; a position-only payload keeps working.
        let path = Path::new("/homekit/garage").expect("path");
        let (body, normalized) = projection
            .write_body(&path, &schemas::cover(), &json!({ "target_state": "open" }))
            .expect("target_state write");
        assert_eq!(normalized, json!({ "target_state": "open" }));
        assert_eq!(body["characteristics"][0]["value"], json!(0));

        let (body, _) = projection
            .write_body(&path, &schemas::cover(), &json!({ "position": 1.0 }))
            .expect("position write");
        assert_eq!(body["characteristics"][0]["value"], json!(0));

        // An unknown target must never move a physical barrier.
        for payload in [
            json!({ "target_state": "ajar" }),
            json!({ "target_state": 1 }),
            json!({}),
        ] {
            assert!(
                projection
                    .write_body(&path, &schemas::cover(), &payload)
                    .is_none(),
                "cover@1 {payload} must never encode a HAP write"
            );
        }
    }

    #[test]
    fn window_covering_projects_blind_and_writes_target_position_7c() {
        let accessories = accessory(
            3,
            "Patio Blind",
            8,
            "8C",
            json!([
                { "iid": 9, "type": "6D", "value": 40, "perms": ["pr", "ev"] },
                { "iid": 10, "type": "7C", "value": 100, "perms": ["pr", "pw", "ev"] },
                { "iid": 11, "type": "72", "value": 1, "perms": ["pr", "ev"] }
            ]),
        );
        let mut projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let updates = projection.initial_updates();
        let blind_fact = fact(&updates, &blind());
        assert_eq!(
            blind_fact.payload,
            json!({ "position": 0.4, "target_position": 1.0, "state": "opening" })
        );
        // A window covering is not a Critical physical barrier.
        assert!(!updates.iter().any(|u| u.schema == schemas::cover()));
        assert_eq!(projection.things()[0].schemas_accepted, vec![blind()]);

        // HAP `TargetPosition` is `7C`: the write must address iid 10, never `6B`.
        let (body, normalized) = projection
            .write_body(
                &Path::new("/homekit/patio-blind").expect("path"),
                &blind(),
                &json!({ "position": 0.75 }),
            )
            .expect("blind write");
        assert_eq!(normalized, json!({ "position": 0.75 }));
        let items = body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["iid"], json!(10));
        assert_eq!(items[0]["value"], json!(75));

        // Out-of-range positions are clamped into HAP's uint8 percentage range.
        let (body, normalized) = projection
            .write_body(
                &Path::new("/homekit/patio-blind").expect("path"),
                &blind(),
                &json!({ "position": 2.5 }),
            )
            .expect("clamped blind write");
        assert_eq!(normalized, json!({ "position": 1.0 }));
        assert_eq!(body["characteristics"][0]["value"], json!(100));

        // The command line and Apple Home say `target_position`; `action` moves to an end.
        for (request, value) in [
            (json!({ "target_position": 0.5 }), 50),
            (json!({ "action": "close" }), 0),
            (json!({ "action": "open" }), 100),
        ] {
            let (body, _) = projection
                .write_body(&Path::new("/homekit/patio-blind").expect("path"), &blind(), &request)
                .expect("blind write");
            assert_eq!(body["characteristics"][0]["value"], json!(value), "{request}");
        }

        for (code, label) in [
            (0u64, "closing"),
            (1, "opening"),
            (2, "stopped"),
            (9, "stopped"),
        ] {
            let facts = projection.event_updates(&json!({
                "characteristics": [{ "aid": 3, "iid": 11, "value": code }]
            }));
            assert_eq!(
                facts[0].payload["state"],
                json!(label),
                "PositionState {code}"
            );
        }
    }

    #[test]
    fn a_6b_characteristic_is_never_treated_as_target_position() {
        // `6B` is not HAP `TargetPosition` (`7C`); a WindowCovering that only exposes
        // it must stay read-only instead of being written to the wrong iid.
        let accessories = accessory(
            3,
            "Odd Blind",
            8,
            "8C",
            json!([
                { "iid": 9, "type": "6D", "value": 10, "perms": ["pr", "ev"] },
                { "iid": 10, "type": "6B", "value": 10, "perms": ["pr", "pw"] }
            ]),
        );
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        assert!(projection.things()[0].schemas_accepted.is_empty());
        assert!(projection
            .write_body(
                &Path::new("/homekit/odd-blind").expect("path"),
                &blind(),
                &json!({ "position": 50 })
            )
            .is_none());
    }

    #[test]
    fn colour_lightbulb_projects_color_and_color_temp() {
        let accessories = accessory(
            4,
            "Kitchen Lamp",
            8,
            "43",
            json!([
                { "iid": 9, "type": "25", "value": true, "perms": ["pr", "pw", "ev"] },
                { "iid": 10, "type": "8", "value": 50, "perms": ["pr", "pw", "ev"] },
                { "iid": 11, "type": "13", "value": 120.0, "perms": ["pr", "pw", "ev"] },
                { "iid": 12, "type": "2F", "value": 80.0, "perms": ["pr", "pw", "ev"] },
                { "iid": 13, "type": "CE", "value": 250, "perms": ["pr", "pw", "ev"] }
            ]),
        );
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let updates = projection.initial_updates();
        assert_eq!(
            fact(&updates, &color()).payload,
            json!({ "hue": 120.0, "saturation": 0.8 })
        );
        // 250 mireds -> 4000 K.
        assert_eq!(
            fact(&updates, &schemas::color_temp()).payload,
            json!({ "mireds": 250, "kelvin": 4000 })
        );

        let path = Path::new("/homekit/kitchen-lamp").expect("path");
        let plan = projection
            .write_plan(
                &path,
                &color(),
                &json!({ "hue": 400.0, "saturation": -5.0 }),
            )
            .expect("colour write");
        assert!(plan.complete, "a hue+saturation write is complete");
        assert_eq!(plan.normalized, json!({ "hue": 360.0, "saturation": 0.0 }));
        let items = plan.body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["iid"], json!(11));
        assert_eq!(items[0]["value"], json!(360.0));
        assert_eq!(items[1]["iid"], json!(12));
        assert_eq!(items[1]["value"], json!(0.0));

        let plan = projection
            .write_plan(&path, &color(), &json!({ "hue": 30.0, "saturation": 0.8 }))
            .expect("colour write");
        assert_eq!(
            plan.body["characteristics"][1]["value"],
            json!(80.0),
            "the shared 0.8 is HAP's 80 percent"
        );

        // A hue-only write skips `Saturation` and must be reported as incomplete so
        // the caller never echoes a partial retained Fact.
        let plan = projection
            .write_plan(&path, &color(), &json!({ "hue": 10.0 }))
            .expect("hue-only write");
        assert!(!plan.complete);
        assert_eq!(
            plan.body["characteristics"]
                .as_array()
                .expect("array")
                .len(),
            1
        );

        // Kelvin -> mireds, clamped to the HAP 140..=500 range.
        let (body, normalized) = projection
            .write_body(&path, &schemas::color_temp(), &json!({ "kelvin": 2000 }))
            .expect("kelvin write");
        assert_eq!(body["characteristics"][0]["value"], json!(500));
        assert_eq!(normalized, json!({ "mireds": 500, "kelvin": 2000 }));

        let (body, _) = projection
            .write_body(&path, &schemas::color_temp(), &json!({ "mireds": 100 }))
            .expect("mireds write");
        assert_eq!(body["characteristics"][0]["value"], json!(140));

        for payload in [json!({}), json!({ "kelvin": 0 }), json!({ "kelvin": -5 })] {
            assert!(
                projection
                    .write_body(&path, &schemas::color_temp(), &payload)
                    .is_none(),
                "color_temp@1 {payload} must never encode a HAP write"
            );
        }
    }

    #[test]
    fn fan_projects_active_and_rotation_speed() {
        let accessories = accessory(
            5,
            "Bedroom Fan",
            8,
            "B7",
            json!([
                { "iid": 9, "type": "B0", "value": 1, "perms": ["pr", "pw", "ev"] },
                { "iid": 10, "type": "29", "value": 66.5, "perms": ["pr", "pw", "ev"] }
            ]),
        );
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let updates = projection.initial_updates();
        assert_eq!(
            fact(&updates, &fan()).payload,
            json!({ "on": true, "speed": 66.5 })
        );

        let path = Path::new("/homekit/bedroom-fan").expect("path");
        let plan = projection
            .write_plan(&path, &fan(), &json!({ "on": false, "speed": 150.0 }))
            .expect("fan write");
        assert!(plan.complete);
        assert_eq!(plan.normalized, json!({ "on": false, "speed": 100.0 }));
        let items = plan.body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["iid"], json!(9));
        assert_eq!(items[0]["value"], json!(0));
        assert_eq!(items[1]["iid"], json!(10));
        assert_eq!(items[1]["value"], json!(100.0));

        // `on` alone is a legal but incomplete write: only `Active` is sent.
        let plan = projection
            .write_plan(&path, &fan(), &json!({ "on": true }))
            .expect("fan on-only write");
        assert!(!plan.complete);
        let items = plan.body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["iid"], json!(9));

        assert!(projection
            .write_body(&path, &fan(), &json!({ "speed": "fast" }))
            .is_none());
    }

    #[test]
    fn outlet_projects_on_and_in_use_and_writes_only_on() {
        let accessories = accessory(
            6,
            "Living Outlet",
            8,
            "47",
            json!([
                { "iid": 9, "type": "25", "value": false, "perms": ["pr", "pw", "ev"] },
                { "iid": 10, "type": "26", "value": true, "perms": ["pr", "ev"] }
            ]),
        );
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let updates = projection.initial_updates();
        assert_eq!(
            fact(&updates, &outlet()).payload,
            json!({ "on": false, "in_use": true })
        );
        // An Outlet is not a plain Switch: it never projects `switch@1`.
        assert!(!updates.iter().any(|u| u.schema == schemas::switch()));

        let (body, normalized) = projection
            .write_body(
                &Path::new("/homekit/living-outlet").expect("path"),
                &outlet(),
                &json!({ "on": true }),
            )
            .expect("outlet write");
        assert_eq!(normalized, json!({ "on": true }));
        let items = body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["iid"], json!(9));
        assert_eq!(items[0]["value"], json!(true));

        // `in_use` is read-only, so a payload carrying only `in_use` writes nothing.
        assert!(projection
            .write_body(
                &Path::new("/homekit/living-outlet").expect("path"),
                &outlet(),
                &json!({ "in_use": true })
            )
            .is_none());
    }

    #[test]
    fn battery_service_is_emitted_but_never_writable() {
        let accessories = accessory(
            7,
            "Door Sensor",
            8,
            "96",
            json!([
                { "iid": 9, "type": "68", "value": 82, "perms": ["pr", "ev"] },
                { "iid": 10, "type": "8F", "value": 1, "perms": ["pr", "ev"] },
                { "iid": 11, "type": "79", "value": 0, "perms": ["pr", "ev"] }
            ]),
        );
        let mut projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let updates = projection.initial_updates();
        assert_eq!(
            fact(&updates, &battery()).payload,
            json!({ "level": 82, "charging": true, "low": false })
        );
        assert!(projection.things()[0].schemas_accepted.is_empty());
        assert!(!writable_schemas().contains(&battery()));
        assert!(emitted_schemas().contains(&battery()));

        // HAP `ChargingState` 2 (not chargeable) and `StatusLowBattery` 1 (low).
        let facts = projection.event_updates(&json!({
            "characteristics": [
                { "aid": 7, "iid": 10, "value": 2 },
                { "aid": 7, "iid": 11, "value": 1 },
                { "aid": 7, "iid": 9, "value": 250 }
            ]
        }));
        assert_eq!(facts.len(), 1);
        assert_eq!(
            facts[0].payload,
            json!({ "level": 100, "charging": false, "low": true })
        );
    }

    #[test]
    fn occupancy_and_motion_sensors_project_distinct_read_only_schemas() {
        let accessories = json!({
            "accessories": [{
                "aid": 8,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Hall", "perms": ["pr"] }]},
                    { "iid": 8, "type": "86", "characteristics": [
                        { "iid": 9, "type": "71", "value": 1, "perms": ["pr", "ev"] }]},
                    { "iid": 11, "type": "85", "characteristics": [
                        { "iid": 12, "type": "22", "value": true, "perms": ["pr", "ev"] }]}
                ]
            }]
        });
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let updates = projection.initial_updates();
        assert_eq!(
            fact(&updates, &schemas::occupancy()).payload,
            json!({ "occupied": true })
        );
        assert_eq!(
            fact(&updates, &motion()).payload,
            json!({ "detected": true })
        );
        for thing in projection.things() {
            assert!(
                thing.schemas_accepted.is_empty(),
                "sensor services must never accept a Request"
            );
        }
        assert!(!writable_schemas().contains(&schemas::occupancy()));
        assert!(!writable_schemas().contains(&motion()));
    }

    #[test]
    fn rejects_a_hostile_accessory_database_at_every_bound() {
        // Too many services on one accessory.
        let mut services = vec![json!({ "iid": 1, "type": "3E", "characteristics": [] })];
        for iid in 2..=(MAX_SERVICES_PER_ACCESSORY as u64 + 2) {
            services.push(json!({ "iid": iid, "type": "8A", "characteristics": [
                { "iid": iid + 1000, "type": "11", "value": 20.0, "perms": ["pr", "ev"] }
            ]}));
        }
        let err = Projection::parse(
            &json!({ "accessories": [{ "aid": 1, "services": services }] }),
            &prefix(),
        )
        .expect_err("oversized service list must be rejected");
        assert!(matches!(err, ProjectionError::TooManyServices { aid: 1 }));

        // Too many characteristics on one service.
        let mut characteristics = Vec::new();
        for iid in 1..=(MAX_CHARACTERISTICS_PER_SERVICE as u64 + 1) {
            characteristics
                .push(json!({ "iid": iid, "type": "11", "value": 20.0, "perms": ["pr"] }));
        }
        let err = Projection::parse(
            &json!({ "accessories": [{ "aid": 2, "services": [
                { "iid": 8, "type": "8A", "characteristics": characteristics }
            ]}]}),
            &prefix(),
        )
        .expect_err("oversized characteristic list must be rejected");
        assert!(matches!(
            err,
            ProjectionError::TooManyCharacteristics { aid: 2, .. }
        ));

        // Too many projected bindings: every colour lightbulb service contributes four
        // Wrath schemas, so a few accessories of maximum size cross MAX_BINDINGS.
        let mut list = Vec::new();
        for aid in 1..=20u64 {
            let mut services = Vec::with_capacity(MAX_SERVICES_PER_ACCESSORY);
            for index in 0..MAX_SERVICES_PER_ACCESSORY as u64 {
                let base = 100 + index * 10;
                services.push(json!({
                    "iid": index + 2,
                    "type": "43",
                    "characteristics": [
                        { "iid": base, "type": "25", "value": true, "perms": ["pr", "pw", "ev"] },
                        { "iid": base + 1, "type": "8", "value": 50, "perms": ["pr", "pw", "ev"] },
                        { "iid": base + 2, "type": "13", "value": 10.0, "perms": ["pr", "pw", "ev"] },
                        { "iid": base + 3, "type": "2F", "value": 10.0, "perms": ["pr", "pw", "ev"] },
                        { "iid": base + 4, "type": "CE", "value": 250, "perms": ["pr", "pw", "ev"] }
                    ],
                }));
            }
            list.push(json!({ "aid": aid, "services": services }));
        }
        let err = Projection::parse(&json!({ "accessories": list }), &prefix())
            .expect_err("an unbounded binding table must be rejected");
        assert!(matches!(err, ProjectionError::TooManyBindings));
    }

    #[test]
    fn honours_only_the_bounded_prefix_of_one_event_payload() {
        let mut projection = Projection::parse(
            &accessory(
                9,
                "Patio Temp",
                8,
                "8A",
                json!([{ "iid": 9, "type": "11", "value": 20.0, "perms": ["pr", "ev"] }]),
            ),
            &prefix(),
        )
        .expect("projection");

        // The last update beyond MAX_UPDATES_PER_EVENT must be ignored, so the
        // retained value stays the last *bounded* one.
        let mut changes = Vec::with_capacity(MAX_UPDATES_PER_EVENT + 1);
        for index in 0..MAX_UPDATES_PER_EVENT {
            changes.push(json!({ "aid": 9, "iid": 9, "value": 20.0 + index as f64 }));
        }
        changes.push(json!({ "aid": 9, "iid": 9, "value": -100.0 }));
        let facts = projection.event_updates(&json!({ "characteristics": changes }));
        assert_eq!(facts.len(), 1);
        assert_eq!(
            facts[0].payload["celsius"],
            json!(20.0 + (MAX_UPDATES_PER_EVENT - 1) as f64)
        );
    }

    #[test]
    fn boolean_characteristics_accept_numeric_encodings() {
        let projection = Projection::parse(
            &accessory(
                10,
                "Numeric Outlet",
                8,
                "47",
                json!([
                    { "iid": 9, "type": "25", "value": 1, "perms": ["pr", "pw", "ev"] },
                    { "iid": 10, "type": "26", "value": 0, "perms": ["pr", "ev"] }
                ]),
            ),
            &prefix(),
        )
        .expect("projection");
        assert_eq!(
            fact(&projection.initial_updates(), &outlet()).payload,
            json!({ "on": true, "in_use": false })
        );
    }

    #[test]
    fn duplicate_instance_identifiers_cannot_cross_contaminate_roles() {
        // HAP `iid`s are unique within an accessory. A hostile database reusing one
        // must not let two different characteristics share a single `(aid, iid)` key.
        let accessories = json!({
            "accessories": [{
                "aid": 12,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Confused", "perms": ["pr"] }]},
                    { "iid": 8, "type": "49", "characteristics": [
                        { "iid": 9, "type": "25", "value": true, "perms": ["pr", "pw", "ev"] },
                        // Same iid as `On`, different type: must be ignored.
                        { "iid": 9, "type": "6A", "value": 1, "perms": ["pr", "ev"] }]}
                ]
            }]
        });
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let updates = projection.initial_updates();
        assert_eq!(updates.len(), 1, "only the first `iid` may project a Fact");
        assert_eq!(updates[0].payload, json!({ "on": true }));
    }

    #[test]
    fn mireds_and_kelvin_round_trip_inside_the_hap_range() {
        for mireds in [
            MIN_COLOR_TEMPERATURE_MIREDS,
            250,
            MAX_COLOR_TEMPERATURE_MIREDS,
        ] {
            let kelvin = mireds_to_kelvin(mireds);
            assert_eq!(
                color_temperature_mireds(&json!({ "kelvin": kelvin })),
                Some(mireds)
            );
        }
        assert_eq!(
            color_temperature_mireds(&json!({ "mireds": 1 })),
            Some(MIN_COLOR_TEMPERATURE_MIREDS)
        );
        assert_eq!(
            color_temperature_mireds(&json!({ "mireds": 10_000 })),
            Some(MAX_COLOR_TEMPERATURE_MIREDS)
        );
        assert_eq!(color_temperature_mireds(&json!({ "kelvin": 0 })), None);
        assert_eq!(color_temperature_mireds(&json!({})), None);
    }

    // ---- HAP service parity: every remaining Apple-defined service -----------

    /// Every extra UUID this projector relies on, checked against the HAP R2 table.
    #[test]
    fn extended_hap_type_constants_match_the_contract_table() {
        for (actual, expected) in [
            (hap_uuid_ext::FAN_LEGACY, "40"),
            (hap_uuid_ext::SECURITY_SYSTEM, "7E"),
            (hap_uuid_ext::SMOKE_SENSOR, "87"),
            (hap_uuid_ext::CARBON_MONOXIDE_SENSOR, "7F"),
            (hap_uuid_ext::LEAK_SENSOR, "83"),
            (hap_uuid_ext::LIGHT_SENSOR, "84"),
            (hap_uuid_ext::CARBON_DIOXIDE_SENSOR, "97"),
            (hap_uuid_ext::AIR_QUALITY_SENSOR, "8D"),
            (hap_uuid_ext::DOOR, "81"),
            (hap_uuid_ext::WINDOW, "8B"),
            (hap_uuid_ext::VALVE, "D0"),
            (hap_uuid_ext::AIR_PURIFIER, "BB"),
            (hap_uuid_ext::HUMIDIFIER_DEHUMIDIFIER, "BD"),
            (hap_uuid_ext::HEATER_COOLER, "BC"),
            (hap_uuid_ext::STATELESS_PROGRAMMABLE_SWITCH, "89"),
            (hap_uuid_ext::DOORBELL, "121"),
            (hap_uuid_ext::TELEVISION, "D8"),
            (hap_uuid_ext::CURRENT_AMBIENT_LIGHT_LEVEL, "6B"),
            (hap_uuid_ext::CARBON_MONOXIDE_LEVEL, "90"),
            (hap_uuid_ext::CARBON_MONOXIDE_PEAK_LEVEL, "91"),
            (hap_uuid_ext::CARBON_DIOXIDE_DETECTED, "92"),
            (hap_uuid_ext::CARBON_DIOXIDE_LEVEL, "93"),
            (hap_uuid_ext::CARBON_DIOXIDE_PEAK_LEVEL, "94"),
            (hap_uuid_ext::AIR_QUALITY, "95"),
            (hap_uuid_ext::SECURITY_SYSTEM_ALARM_TYPE, "8E"),
            (hap_uuid_ext::TEMPERATURE_DISPLAY_UNITS, "36"),
            (hap_uuid_ext::COOLING_THRESHOLD_TEMPERATURE, "D"),
            (hap_uuid_ext::HEATING_THRESHOLD_TEMPERATURE, "12"),
            (hap_uuid_ext::TARGET_RELATIVE_HUMIDITY, "34"),
            (hap_uuid_ext::CURRENT_HORIZONTAL_TILT_ANGLE, "6C"),
            (hap_uuid_ext::TARGET_HORIZONTAL_TILT_ANGLE, "7B"),
            (hap_uuid_ext::CURRENT_VERTICAL_TILT_ANGLE, "6E"),
            (hap_uuid_ext::TARGET_VERTICAL_TILT_ANGLE, "7D"),
            (hap_uuid_ext::ROTATION_DIRECTION, "28"),
            (hap_uuid_ext::CURRENT_FAN_STATE, "AF"),
            (hap_uuid_ext::TARGET_FAN_STATE, "BF"),
            (hap_uuid_ext::SWING_MODE, "B6"),
            (hap_uuid_ext::LOCK_PHYSICAL_CONTROLS, "A7"),
            (hap_uuid_ext::CURRENT_AIR_PURIFIER_STATE, "A9"),
            (hap_uuid_ext::TARGET_AIR_PURIFIER_STATE, "A8"),
            (hap_uuid_ext::CURRENT_HEATER_COOLER_STATE, "B1"),
            (hap_uuid_ext::TARGET_HEATER_COOLER_STATE, "B2"),
            (hap_uuid_ext::CURRENT_HUMIDIFIER_DEHUMIDIFIER_STATE, "B3"),
            (hap_uuid_ext::TARGET_HUMIDIFIER_DEHUMIDIFIER_STATE, "B4"),
            (hap_uuid_ext::WATER_LEVEL, "B5"),
            (hap_uuid_ext::RELATIVE_HUMIDITY_DEHUMIDIFIER_THRESHOLD, "C9"),
            (hap_uuid_ext::RELATIVE_HUMIDITY_HUMIDIFIER_THRESHOLD, "CA"),
            (hap_uuid_ext::IN_USE, "D2"),
            (hap_uuid_ext::PROGRAM_MODE, "D1"),
            (hap_uuid_ext::SET_DURATION, "D3"),
            (hap_uuid_ext::REMAINING_DURATION, "D4"),
            (hap_uuid_ext::VALVE_TYPE, "D5"),
            (hap_uuid_ext::PROGRAMMABLE_SWITCH_EVENT, "73"),
            (hap_uuid_ext::SERVICE_LABEL_INDEX, "CB"),
            (hap_uuid_ext::VOLUME, "119"),
            (hap_uuid_ext::MUTE, "11A"),
            (hap_uuid_ext::ACTIVE_IDENTIFIER, "E7"),
            (hap_uuid_ext::CONFIGURED_NAME, "E3"),
            (hap_uuid_ext::SLEEP_DISCOVERY_MODE, "E8"),
            (hap_uuid_ext::CLOSED_CAPTIONS, "DD"),
            (hap_uuid_ext::DISPLAY_ORDER, "136"),
            (hap_uuid_ext::CURRENT_MEDIA_STATE, "E0"),
            (hap_uuid_ext::TARGET_MEDIA_STATE, "137"),
            (hap_uuid_ext::REMOTE_KEY, "E1"),
            (hap_uuid_ext::POWER_MODE_SELECTION, "DF"),
            (hap_uuid_ext::PICTURE_MODE, "E2"),
        ] {
            assert_eq!(actual, expected);
            // Every constant must round-trip through the shared HAP UUID normalizer,
            // so a full 128-bit Apple UUID in an accessory database resolves to it.
            assert_eq!(normalize_hap_uuid(actual).as_deref(), Some(expected));
        }
        // `6B` is `CurrentAmbientLightLevel`, never `TargetPosition` (`7C`).
        assert_ne!(hap_uuid_ext::CURRENT_AMBIENT_LIGHT_LEVEL, "7C");
        // `40` is the legacy Fan, never `GarageDoorOpener` (`41`).
        assert_ne!(hap_uuid_ext::FAN_LEGACY, hap_uuid::GARAGE_DOOR_OPENER);
    }

    #[test]
    fn security_system_projects_a_critical_writable_thing() {
        let projection = Projection::parse(
            &accessory(
                20,
                "Alarm",
                8,
                hap_uuid::SECURITY_SYSTEM,
                json!([
                    { "iid": 9, "type": "66", "value": 3, "perms": ["pr", "ev"] },
                    { "iid": 10, "type": "67", "value": 1, "perms": ["pr", "pw", "ev"] },
                    { "iid": 11, "type": "8E", "value": 0, "perms": ["pr", "ev"] }
                ]),
            ),
            &prefix(),
        )
        .expect("projection");
        let security_updates = projection.initial_updates();
        let update = fact(&security_updates, &security_system());
        assert_eq!(
            update.payload,
            json!({ "state": "disarmed", "target_state": "armed_away", "alarm_type": "none" })
        );
        assert_eq!(security_system_schema().safety, SafetyClass::Critical);

        let path = Path::new("/homekit/alarm").expect("path");
        let (body, normalized) = projection
            .write_body(
                &path,
                &security_system(),
                &json!({ "target_state": "night_armed" }),
            )
            .expect("arm write");
        assert_eq!(normalized, json!({ "target_state": "armed_night" }));
        assert_eq!(body["characteristics"][0]["iid"], json!(10));
        assert_eq!(body["characteristics"][0]["value"], json!(2));

        // An unknown arm state must never be guessed: it would arm or disarm a house.
        for payload in [
            json!({ "target_state": "triggered" }),
            json!({ "target_state": "off" }),
            json!({ "target_state": 1 }),
            json!({}),
        ] {
            assert!(
                projection
                    .write_body(&path, &security_system(), &payload)
                    .is_none(),
                "security_system@1 {payload} must never encode a HAP write"
            );
        }
    }

    #[test]
    fn smoke_co_leak_light_co2_and_air_quality_sensors_are_read_only() {
        let cases: Vec<(&str, Value, SchemaName, Value)> = vec![
            (
                hap_uuid::SMOKE_SENSOR,
                json!([{ "iid": 9, "type": "76", "value": 1, "perms": ["pr", "ev"] }]),
                smoke(),
                json!({ "detected": true }),
            ),
            (
                hap_uuid::CARBON_MONOXIDE_SENSOR,
                json!([
                    { "iid": 9, "type": "69", "value": 1, "perms": ["pr", "ev"] },
                    { "iid": 10, "type": "90", "value": 42.0, "perms": ["pr", "ev"] },
                    { "iid": 11, "type": "91", "value": 55.0, "perms": ["pr", "ev"] }
                ]),
                co(),
                json!({ "detected": true, "level": 42.0, "peak_level": 55.0 }),
            ),
            (
                hap_uuid::LEAK_SENSOR,
                json!([{ "iid": 9, "type": "70", "value": 1, "perms": ["pr", "ev"] }]),
                leak(),
                json!({ "detected": true }),
            ),
            (
                hap_uuid_ext::LIGHT_SENSOR,
                json!([{ "iid": 9, "type": "6B", "value": 320.5, "perms": ["pr", "ev"] }]),
                illuminance(),
                json!({ "lux": 320.5 }),
            ),
            (
                hap_uuid_ext::CARBON_DIOXIDE_SENSOR,
                json!([
                    { "iid": 9, "type": "92", "value": 0, "perms": ["pr", "ev"] },
                    { "iid": 10, "type": "93", "value": 812.0, "perms": ["pr", "ev"] },
                    { "iid": 11, "type": "94", "value": 900.0, "perms": ["pr", "ev"] }
                ]),
                co2(),
                json!({ "detected": false, "level": 812.0, "peak_level": 900.0 }),
            ),
            (
                hap_uuid_ext::AIR_QUALITY_SENSOR,
                json!([{ "iid": 9, "type": "95", "value": 2, "perms": ["pr", "ev"] }]),
                air_quality(),
                json!({ "quality": "good", "level": 2 }),
            ),
        ];

        for (index, (service_type, chars, schema, expected)) in cases.into_iter().enumerate() {
            let projection = Projection::parse(
                &accessory(
                    30 + index as u64,
                    &format!("Sensor {index}"),
                    8,
                    service_type,
                    chars,
                ),
                &prefix(),
            )
            .expect("projection");
            let sensor_updates = projection.initial_updates();
            let update = fact(&sensor_updates, &schema);
            assert_eq!(update.payload, expected, "service {service_type}");
            assert!(
                projection.things()[0].schemas_accepted.is_empty(),
                "{service_type} is read-only and must never accept a Request"
            );
        }
    }

    #[test]
    fn door_is_critical_and_window_is_not() {
        let chars = json!([
            { "iid": 9, "type": "6D", "value": 40, "perms": ["pr", "ev"] },
            { "iid": 10, "type": "7C", "value": 100, "perms": ["pr", "pw", "ev"] },
            { "iid": 11, "type": "72", "value": 1, "perms": ["pr", "ev"] }
        ]);
        let door_projection = Projection::parse(
            &accessory(40, "Front Door", 8, hap_uuid_ext::DOOR, chars.clone()),
            &prefix(),
        )
        .expect("door projection");
        let door_updates = door_projection.initial_updates();
        let door_update = fact(&door_updates, &door());
        assert_eq!(
            door_update.payload,
            json!({ "position": 40, "target_position": 100, "state": "opening" })
        );
        assert_eq!(door_schema().safety, SafetyClass::Critical);

        let window_projection = Projection::parse(
            &accessory(41, "Kitchen Window", 8, hap_uuid_ext::WINDOW, chars),
            &prefix(),
        )
        .expect("window projection");
        let window_updates = window_projection.initial_updates();
        let window_update = fact(&window_updates, &window());
        assert_eq!(window_update.payload["position"], json!(40));
        assert_eq!(window_schema().safety, SafetyClass::Standard);

        // Both write `TargetPosition` (7C), never `6B`.
        for (projection, schema, path) in [
            (&door_projection, door(), "/homekit/front-door"),
            (&window_projection, window(), "/homekit/kitchen-window"),
        ] {
            let (body, normalized) = projection
                .write_body(
                    &Path::new(path).expect("path"),
                    &schema,
                    &json!({ "position": 75 }),
                )
                .expect("position write");
            assert_eq!(normalized, json!({ "target_position": 75 }));
            assert_eq!(body["characteristics"][0]["iid"], json!(10));
            assert_eq!(body["characteristics"][0]["value"], json!(75));
        }
    }

    #[test]
    fn valve_projects_a_critical_sprinkler_thing() {
        let projection = Projection::parse(
            &accessory(
                50,
                "Sprinkler",
                8,
                hap_uuid_ext::VALVE,
                json!([
                    { "iid": 9, "type": "B0", "value": 1, "perms": ["pr", "pw", "ev"] },
                    { "iid": 10, "type": "D2", "value": 1, "perms": ["pr", "ev"] },
                    { "iid": 11, "type": "D5", "value": 1, "perms": ["pr"] },
                    { "iid": 12, "type": "D1", "value": 1, "perms": ["pr", "ev"] },
                    { "iid": 13, "type": "D3", "value": 600, "perms": ["pr", "pw", "ev"] },
                    { "iid": 14, "type": "D4", "value": 120, "perms": ["pr", "ev"] }
                ]),
            ),
            &prefix(),
        )
        .expect("projection");
        let valve_updates = projection.initial_updates();
        assert_eq!(
            fact(&valve_updates, &valve()).payload,
            json!({
                "active": true,
                "in_use": true,
                "valve_type": "irrigation",
                "program_mode": "scheduled",
                "set_duration_secs": 600,
                "remaining_duration_secs": 120
            })
        );
        assert_eq!(valve_schema().safety, SafetyClass::Critical);

        let path = Path::new("/homekit/sprinkler").expect("path");
        let (body, normalized) = projection
            .write_body(&path, &valve(), &json!({ "on": false }))
            .expect("valve off write");
        assert_eq!(normalized, json!({ "active": false }));
        assert_eq!(body["characteristics"][0]["iid"], json!(9));
        assert_eq!(body["characteristics"][0]["value"], json!(0));
    }

    #[test]
    fn air_purifier_humidifier_and_heater_cooler_project_and_write() {
        let purifier = Projection::parse(
            &accessory(
                60,
                "Purifier",
                8,
                hap_uuid_ext::AIR_PURIFIER,
                json!([
                    { "iid": 9, "type": "B0", "value": 1, "perms": ["pr", "pw", "ev"] },
                    { "iid": 10, "type": "A9", "value": 2, "perms": ["pr", "ev"] },
                    { "iid": 11, "type": "A8", "value": 1, "perms": ["pr", "pw", "ev"] },
                    { "iid": 12, "type": "B6", "value": 1, "perms": ["pr", "pw", "ev"] },
                    { "iid": 13, "type": "A7", "value": 0, "perms": ["pr", "pw", "ev"] },
                    { "iid": 14, "type": "29", "value": 66.0, "perms": ["pr", "pw", "ev"] }
                ]),
            ),
            &prefix(),
        )
        .expect("purifier projection");
        let purifier_updates = purifier.initial_updates();
        assert_eq!(
            fact(&purifier_updates, &air_purifier()).payload,
            json!({
                "on": true,
                "state": "purifying",
                "mode": "auto",
                "swing": true,
                "locked": false,
                "speed": 66.0
            })
        );
        let (body, normalized) = purifier
            .write_body(
                &Path::new("/homekit/purifier").expect("path"),
                &air_purifier(),
                &json!({ "mode": "manual" }),
            )
            .expect("purifier mode write");
        assert_eq!(normalized, json!({ "mode": "manual" }));
        assert_eq!(body["characteristics"][0]["iid"], json!(11));
        assert_eq!(body["characteristics"][0]["value"], json!(0));

        let humidifier_projection = Projection::parse(
            &accessory(
                61,
                "Humidifier",
                8,
                hap_uuid_ext::HUMIDIFIER_DEHUMIDIFIER,
                json!([
                    { "iid": 9, "type": "B0", "value": 1, "perms": ["pr", "pw", "ev"] },
                    { "iid": 10, "type": "B3", "value": 2, "perms": ["pr", "ev"] },
                    { "iid": 11, "type": "B4", "value": 2, "perms": ["pr", "pw", "ev"] },
                    { "iid": 12, "type": "10", "value": 48.0, "perms": ["pr", "ev"] },
                    { "iid": 13, "type": "CA", "value": 55.0, "perms": ["pr", "pw", "ev"] },
                    { "iid": 14, "type": "C9", "value": 45.0, "perms": ["pr", "pw", "ev"] },
                    { "iid": 15, "type": "B5", "value": 70.0, "perms": ["pr", "ev"] }
                ]),
            ),
            &prefix(),
        )
        .expect("humidifier projection");
        let humidifier_updates = humidifier_projection.initial_updates();
        assert_eq!(
            fact(&humidifier_updates, &humidifier()).payload,
            json!({
                "on": true,
                "state": "humidifying",
                "mode": "auto",
                "humidity_percent": 48.0,
                "humidifier_threshold_percent": 55.0,
                "dehumidifier_threshold_percent": 45.0,
                "water_level_percent": 70.0
            })
        );
        assert!(humidifier_projection
            .write_body(
                &Path::new("/homekit/humidifier").expect("path"),
                &humidifier(),
                &json!({ "mode": "dehumidifier" }),
            )
            .is_some());

        let heater = Projection::parse(
            &accessory(
                62,
                "Heater",
                8,
                hap_uuid_ext::HEATER_COOLER,
                json!([
                    { "iid": 9, "type": "B0", "value": 1, "perms": ["pr", "pw", "ev"] },
                    { "iid": 10, "type": "B1", "value": 2, "perms": ["pr", "ev"] },
                    { "iid": 11, "type": "B2", "value": 1, "perms": ["pr", "pw", "ev"] },
                    { "iid": 12, "type": "11", "value": 19.5, "perms": ["pr", "ev"] },
                    { "iid": 13, "type": "35", "value": 22.0, "perms": ["pr", "pw", "ev"] },
                    { "iid": 14, "type": "D", "value": 26.0, "perms": ["pr", "pw", "ev"] },
                    { "iid": 15, "type": "12", "value": 18.0, "perms": ["pr", "pw", "ev"] },
                    { "iid": 16, "type": "36", "value": 0, "perms": ["pr", "pw", "ev"] }
                ]),
            ),
            &prefix(),
        )
        .expect("heater projection");
        let heater_updates = heater.initial_updates();
        assert_eq!(
            fact(&heater_updates, &heater_cooler()).payload,
            json!({
                "on": true,
                "state": "heating",
                "mode": "heat",
                "current_celsius": 19.5,
                "target_celsius": 22.0,
                "cooling_threshold_celsius": 26.0,
                "heating_threshold_celsius": 18.0,
                "display_units": "celsius"
            })
        );
        let (body, _) = heater
            .write_body(
                &Path::new("/homekit/heater").expect("path"),
                &heater_cooler(),
                &json!({ "mode": "cool" }),
            )
            .expect("heater mode write");
        assert_eq!(body["characteristics"][0]["value"], json!(2));
        // `TargetHeaterCoolerState` has no OFF value: an unknown mode must be refused.
        assert!(heater
            .write_body(
                &Path::new("/homekit/heater").expect("path"),
                &heater_cooler(),
                &json!({ "mode": "off" }),
            )
            .is_none());
    }

    #[test]
    fn stateless_switch_and_doorbell_are_non_retained_edges() {
        let button_projection = Projection::parse(
            &accessory(
                70,
                "Wall Button",
                8,
                hap_uuid_ext::STATELESS_PROGRAMMABLE_SWITCH,
                json!([
                    { "iid": 9, "type": "73", "value": 1, "perms": ["pr", "ev"] },
                    { "iid": 10, "type": "CB", "value": 3, "perms": ["pr"] }
                ]),
            ),
            &prefix(),
        )
        .expect("button projection");
        let button_updates = button_projection.initial_updates();
        assert_eq!(
            fact(&button_updates, &button()).payload,
            json!({ "action": "double_press", "button": 3 })
        );
        assert!(button_projection.things()[0].schemas_accepted.is_empty());
        assert!(!button_schema().retained);

        // An unknown `ProgrammableSwitchEvent` must never become a fabricated press.
        let unknown = Projection::parse(
            &accessory(
                71,
                "Odd Button",
                8,
                hap_uuid_ext::STATELESS_PROGRAMMABLE_SWITCH,
                json!([{ "iid": 9, "type": "73", "value": 9, "perms": ["pr", "ev"] }]),
            ),
            &prefix(),
        )
        .expect("odd button projection");
        assert!(unknown.initial_updates().is_empty());

        let mut doorbell = Projection::parse(
            &accessory(
                72,
                "Doorbell",
                8,
                hap_uuid_ext::DOORBELL,
                json!([
                    { "iid": 9, "type": "73", "value": 0, "perms": ["pr", "ev"] },
                    { "iid": 10, "type": "119", "value": 80.0, "perms": ["pr", "pw", "ev"] },
                    { "iid": 11, "type": "11A", "value": 0, "perms": ["pr", "pw", "ev"] }
                ]),
            ),
            &prefix(),
        )
        .expect("doorbell projection");
        let doorbell_updates = doorbell.initial_updates();
        // The shared `doorbell.ring@1`: an id for this press and when it was heard.
        let ring = fact(&doorbell_updates, &doorbell_ring()).payload.clone();
        let mut keys: Vec<&str> = ring.as_object().expect("object").keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["pressed_at", "ring_id"], "{ring}");
        assert!(ring["ring_id"].as_str().is_some_and(|id| uuid::Uuid::parse_str(id).is_ok()));
        assert!(!doorbell_ring_schema().retained);
        // Turning the chime down is not a ring.
        let quieter = doorbell.event_updates(&json!({
            "characteristics": [{ "aid": 72, "iid": 10, "value": 20.0 }]
        }));
        assert!(
            quieter.iter().all(|update| update.schema != doorbell_ring()),
            "{quieter:?}"
        );
    }

    #[test]
    fn one_television_service_projects_tv_and_media_player() {
        let projection = Projection::parse(
            &accessory(
                80,
                "Living TV",
                8,
                hap_uuid_ext::TELEVISION,
                json!([
                    { "iid": 9, "type": "B0", "value": 1, "perms": ["pr", "pw", "ev"] },
                    { "iid": 10, "type": "E7", "value": 2, "perms": ["pr", "pw", "ev"] },
                    { "iid": 11, "type": "E3", "value": "Apple TV", "perms": ["pr", "pw", "ev"] },
                    { "iid": 12, "type": "E8", "value": 1, "perms": ["pr", "ev"] },
                    { "iid": 13, "type": "8", "value": 50, "perms": ["pr", "pw", "ev"] },
                    { "iid": 14, "type": "DD", "value": 1, "perms": ["pr", "pw", "ev"] },
                    { "iid": 15, "type": "E2", "value": 4, "perms": ["pr", "pw", "ev"] },
                    { "iid": 16, "type": "DF", "value": 0, "perms": ["pr", "pw", "ev"] },
                    { "iid": 17, "type": "E1", "value": 11, "perms": ["pw"] },
                    { "iid": 18, "type": "E0", "value": 1, "perms": ["pr", "ev"] },
                    { "iid": 19, "type": "137", "value": 0, "perms": ["pr", "pw", "ev"] },
                    { "iid": 20, "type": "119", "value": 35.0, "perms": ["pr", "pw", "ev"] },
                    { "iid": 21, "type": "11A", "value": 1, "perms": ["pr", "pw", "ev"] }
                ]),
            ),
            &prefix(),
        )
        .expect("tv projection");
        let updates = projection.initial_updates();
        assert_eq!(
            fact(&updates, &tv()).payload,
            json!({
                "on": true,
                "active_identifier": 2,
                "configured_name": "Apple TV",
                "sleep_discovery_mode": "always_discoverable",
                "level": 0.5,
                "closed_captions": true,
                "picture_mode": "vivid",
                "power_mode_selection": "show",
                "remote_key": "play_pause"
            })
        );
        assert_eq!(
            fact(&updates, &media_player()).payload,
            json!({ "state": "paused", "volume": 0.35, "muted": true })
        );
        // One HAP service, one Thing: the two schemas never straddle services.
        assert_eq!(projection.things().len(), 1);

        let path = Path::new("/homekit/living-tv").expect("path");
        let (body, normalized) = projection
            .write_body(&path, &tv(), &json!({ "remote_key": "select" }))
            .expect("remote key write");
        assert_eq!(normalized, json!({ "remote_key": "select" }));
        assert_eq!(body["characteristics"][0]["iid"], json!(17));
        assert_eq!(body["characteristics"][0]["value"], json!(8));

        // The shared `media_player@1` actions, the same the app sends to every player.
        let (body, normalized) = projection
            .write_body(&path, &media_player(), &json!({ "action": "stop" }))
            .expect("media target write");
        assert_eq!(body["characteristics"][0]["iid"], json!(19));
        assert_eq!(body["characteristics"][0]["value"], json!(2));
        assert_eq!(normalized, json!({ "state": "idle" }));
        let (body, _) = projection
            .write_body(&path, &media_player(), &json!({ "action": "play" }))
            .expect("play");
        assert_eq!(body["characteristics"][0]["value"], json!(0));
        // An action a television has no characteristic for is refused, never guessed.
        for refused in [
            json!({ "action": "next" }),
            json!({ "target_state": "stop" }),
        ] {
            assert!(
                projection.write_body(&path, &media_player(), &refused).is_none(),
                "{refused}"
            );
        }
    }

    #[test]
    fn fan_v2_projects_direction_swing_and_state_and_legacy_40_stays_a_fan() {
        let fan_v2 = Projection::parse(
            &accessory(
                90,
                "Ceiling Fan",
                8,
                hap_uuid::FAN,
                json!([
                    { "iid": 9, "type": "B0", "value": 1, "perms": ["pr", "pw", "ev"] },
                    { "iid": 10, "type": "29", "value": 40.0, "perms": ["pr", "pw", "ev"] },
                    { "iid": 11, "type": "28", "value": 1, "perms": ["pr", "pw", "ev"] },
                    { "iid": 12, "type": "B6", "value": 1, "perms": ["pr", "pw", "ev"] },
                    { "iid": 13, "type": "AF", "value": 2, "perms": ["pr", "ev"] },
                    { "iid": 14, "type": "BF", "value": 1, "perms": ["pr", "pw", "ev"] }
                ]),
            ),
            &prefix(),
        )
        .expect("fan v2 projection");
        let fan_v2_updates = fan_v2.initial_updates();
        assert_eq!(
            fact(&fan_v2_updates, &fan()).payload,
            json!({
                "on": true,
                "speed": 40.0,
                "direction": "counter_clockwise",
                "swing": true,
                "state": "blowing",
                "mode": "auto"
            })
        );
        let path = Path::new("/homekit/ceiling-fan").expect("path");
        let (body, normalized) = fan_v2
            .write_body(&path, &fan(), &json!({ "swing": false }))
            .expect("swing write");
        assert_eq!(normalized, json!({ "swing": false }));
        assert_eq!(body["characteristics"][0]["iid"], json!(12));
        assert_eq!(body["characteristics"][0]["value"], json!(0));

        // The legacy `Fan` service (`40`) carries `On` instead of `Active` and is
        // projected as `fan@1` — never as the `41` `GarageDoorOpener`.
        let legacy = Projection::parse(
            &accessory(
                91,
                "Old Fan",
                8,
                hap_uuid_ext::FAN_LEGACY,
                json!([
                    { "iid": 9, "type": "25", "value": true, "perms": ["pr", "pw", "ev"] },
                    { "iid": 10, "type": "29", "value": 20.0, "perms": ["pr", "pw", "ev"] }
                ]),
            ),
            &prefix(),
        )
        .expect("legacy fan projection");
        let legacy_updates = legacy.initial_updates();
        assert_eq!(
            fact(&legacy_updates, &fan()).payload,
            json!({ "on": true, "speed": 20.0 })
        );
        assert!(!legacy_updates
            .iter()
            .any(|update| update.schema == schemas::cover()));
    }

    #[test]
    fn window_covering_projects_tilt_and_obstruction_and_writes_target_tilt() {
        let projection = Projection::parse(
            &accessory(
                95,
                "Patio Blind",
                8,
                hap_uuid::WINDOW_COVERING,
                json!([
                    { "iid": 9, "type": "6D", "value": 60, "perms": ["pr", "ev"] },
                    { "iid": 10, "type": "7C", "value": 100, "perms": ["pr", "pw", "ev"] },
                    { "iid": 11, "type": "72", "value": 1, "perms": ["pr", "ev"] },
                    { "iid": 12, "type": "24", "value": true, "perms": ["pr", "ev"] },
                    { "iid": 13, "type": "6C", "value": 45, "perms": ["pr", "ev"] },
                    { "iid": 14, "type": "7B", "value": -90, "perms": ["pr", "pw", "ev"] },
                    { "iid": 15, "type": "6E", "value": 0, "perms": ["pr", "ev"] },
                    { "iid": 16, "type": "7D", "value": 90, "perms": ["pr", "pw", "ev"] },
                    // `6B` is `CurrentAmbientLightLevel`, never a covering position.
                    { "iid": 17, "type": "6B", "value": 12, "perms": ["pr", "pw", "ev"] }
                ]),
            ),
            &prefix(),
        )
        .expect("projection");
        let blind_updates = projection.initial_updates();
        let payload = fact(&blind_updates, &blind()).payload.clone();
        assert_eq!(payload["position"], json!(0.6));
        assert_eq!(payload["target_position"], json!(1.0));
        assert_eq!(payload["state"], json!("opening"));
        assert_eq!(payload["obstructed"], json!(true));
        assert_eq!(payload["tilt"], json!(0.75));
        assert_eq!(payload["target_tilt"], json!(0.0));
        assert_eq!(payload["vertical_tilt"], json!(0.5));
        assert_eq!(payload["target_vertical_tilt"], json!(1.0));
        assert!(
            payload.get("target_position").is_some(),
            "6B must never be read as a covering position"
        );

        let path = Path::new("/homekit/patio-blind").expect("path");
        let (body, normalized) = projection
            .write_body(&path, &blind(), &json!({ "tilt": 1.0 }))
            .expect("tilt write");
        assert_eq!(normalized, json!({ "tilt": 1.0 }));
        assert_eq!(body["characteristics"][0]["iid"], json!(14));
        assert_eq!(body["characteristics"][0]["value"], json!(90));
    }

    #[test]
    fn thermostat_projects_and_writes_the_extended_characteristics() {
        let projection = Projection::parse(
            &accessory(
                99,
                "Hall Thermostat",
                8,
                hap_uuid::THERMOSTAT,
                json!([
                    { "iid": 9, "type": "F", "value": 1, "perms": ["pr", "ev"] },
                    { "iid": 10, "type": "33", "value": 1, "perms": ["pr", "pw", "ev"] },
                    { "iid": 11, "type": "11", "value": 20.5, "perms": ["pr", "ev"] },
                    { "iid": 12, "type": "35", "value": 21.0, "perms": ["pr", "pw", "ev"] },
                    { "iid": 13, "type": "36", "value": 1, "perms": ["pr", "pw", "ev"] },
                    { "iid": 14, "type": "D", "value": 27.0, "perms": ["pr", "pw", "ev"] },
                    { "iid": 15, "type": "12", "value": 17.0, "perms": ["pr", "pw", "ev"] },
                    { "iid": 16, "type": "10", "value": 44.0, "perms": ["pr", "ev"] },
                    { "iid": 17, "type": "34", "value": 50.0, "perms": ["pr", "pw", "ev"] }
                ]),
            ),
            &prefix(),
        )
        .expect("projection");
        let thermostat_updates = projection.initial_updates();
        let payload = fact(&thermostat_updates, &schemas::thermostat())
            .payload
            .clone();
        assert_eq!(payload["mode"], json!("heat"));
        assert_eq!(payload["current_celsius"], json!(20.5));
        assert_eq!(payload["target_celsius"], json!(21.0));
        assert_eq!(payload["display_units"], json!("fahrenheit"));
        assert_eq!(payload["cool_setpoint_celsius"], json!(27.0));
        assert_eq!(payload["heat_setpoint_celsius"], json!(17.0));
        assert_eq!(
            payload["cooling_threshold_celsius"],
            payload["cool_setpoint_celsius"]
        );
        assert_eq!(
            payload["heating_threshold_celsius"],
            payload["heat_setpoint_celsius"]
        );
        assert_eq!(payload["humidity_percent"], json!(44.0));
        assert_eq!(payload["target_humidity_percent"], json!(50.0));

        let path = Path::new("/homekit/hall-thermostat").expect("path");
        let (body, normalized) = projection
            .write_body(
                &path,
                &schemas::thermostat(),
                &json!({ "display_units": "celsius" }),
            )
            .expect("display units write");
        assert_eq!(normalized, json!({ "display_units": "celsius" }));
        assert_eq!(body["characteristics"][0]["iid"], json!(13));
        assert_eq!(body["characteristics"][0]["value"], json!(0));

        // An unknown display unit must never be guessed.
        assert!(projection
            .write_body(
                &path,
                &schemas::thermostat(),
                &json!({ "display_units": "kelvin" }),
            )
            .is_none());
    }
}
