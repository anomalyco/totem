//! Dynamic Wrath Thing <-> Apple HomeKit HAP Bridge Mapper.
//!
//! Projects Wrath Things dynamically onto HAP accessories (Bridge root `AID = 1`,
//! bridged Things `AID = 2..=149`) strictly from the `Schema`s each Thing speaks,
//! using a pure, extensible `ProjectionRegistry` with zero hardcoded vendor hacks.
//!
//! # HAP attribute identity
//!
//! Apple controllers match services and characteristics by UUID, so
//! [`BridgeMapper::accessories_json`] emits the full canonical 128-bit HAP UUID
//! (`"00000043-0000-1000-8000-0026BB765291"`, HAP R2 Section 6.6.1) for every
//! service and characteristic `type`, while every internal comparison runs on the
//! normalized short hex form ([`hap_uuid::normalize_uuid`]) so full and short
//! inputs behave identically.
//!
//! # One HAP service per service type
//!
//! Several projection rules may contribute characteristics to the same HAP
//! service (a colour bulb contributes `On`, `Brightness`, `Hue`, `Saturation` and
//! `ColorTemperature` to a single `Lightbulb`). [`BridgeMapper`] merges all
//! matched rules by HAP service type, so one accessory never exposes two
//! instances of the same HAP service, which real iOS controllers reject.
//! Characteristics are de-duplicated by HAP characteristic type (first rule
//! wins) and IIDs stay stable and unique per accessory. HAP treats the first
//! non-`Accessory Information` service as the accessory's primary service
//! (HAP R2 Section 2.3.2.3), so the `Battery` service is always emitted last.
//!
//! # `SafetyClass::Critical` awareness (locks and garage doors)
//!
//! The `lock@1` and `cover@1` (garage door) projections are
//! [`SafetyClass::Critical`]; see [`is_critical_rule`]. Apple Home writes never
//! actuate anything here: [`BridgeMapper::resolve_write`] only turns a HAP write
//! into a Wrath Request event, which the HAP server dispatches through
//! `AdapterContext::request`, so wrath-core's Critical-Thing `Ask`/pin machinery
//! applies to every lock and garage-door command. For the same reason the bridge
//! never fabricates or optimistically echoes a confirmed door or lock state: the
//! door/lock extractors return `None` when the owner has not reported the field
//! (they never derive a door state from a position, for example), and
//! characteristic values only ever change from Wrath `Fact` / `Response` events.
//!
//! A correlated `Response` answers the bridge's *own* write, so on a critical projection it
//! can only mean "the accessory accepted the command" — never "the bolt has moved". Two
//! independent guards keep that reply out of a confirmed state:
//!
//! * [`BridgeMapper::apply_wrath_response`] never moves a current-state characteristic of a
//!   [`SafetyClass::Critical`] rule (see [`suppress_critical_response_update`]), so Apple Home
//!   cannot show a lock as secured — and push that to every other controller — before the
//!   mechanism has acted, nor report a lie if it jams;
//! * Confirmed lock Facts may use either canonical `locked` or the detailed bolt state.
//!
//! Sources: Apple HomeKit Accessory Protocol Specification, Non-Commercial
//! Version, Release R2 (2019-07-26), Chapters 6, 8 and 9 —
//! <https://developer.apple.com/homekit/specification/>.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wrath_adapter_sdk::schemas::traits::{
    self, thermostat_fields as thermostat, BrightnessCommand, ColorCommand, ColorTempCommand,
    CoverAction, CoverCommand, CoverState, DisplayUnits, FanCommand, HapSafetyRequirement,
    HueDegrees, HvacAction, LockCommand, LockState, Mireds, Percent, SecurityState, SecurityTarget,
    SwitchCommand, ThermostatCommand, ThermostatMode, ThermostatSetpointC, UnitFloat,
};
use wrath_adapter_sdk::wrath_core::{Path, PathGlob, SafetyClass, SchemaName, ThingId, ThingRecord};

use crate::mdns::BridgeMode;
use crate::store::{PairingStore, PersistedAidEntry};

mod ledger;

/// Reserved AID for the root HomeKit Bridge accessory (HAP R2 Section 6.6).
pub const BRIDGE_ROOT_AID: u64 = 1;

/// Minimum AID for dynamically bridged Wrath Things.
pub const MIN_BRIDGED_AID: u64 = 2;

/// Maximum AID for dynamically bridged Wrath Things (HAP R2 max 150 total accessories).
pub const MAX_BRIDGED_AID: u64 = 149;

/// HAP Characteristic status codes (HAP R2 Table 6-12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum HapStatus {
    Success = 0,
    InsufficientPrivileges = -70401,
    ServiceCommunicationFailure = -70402,
    ResourceBusy = -70403,
    ReadOnlyCharacteristic = -70404,
    WriteOnlyCharacteristic = -70405,
    NotificationNotSupported = -70406,
    OutOfResources = -70407,
    OperationTimedOut = -70408,
    ResourceDoesNotExist = -70409,
    InvalidValueInRequest = -70410,
}

impl HapStatus {
    pub fn as_i32(self) -> i32 {
        self as i32
    }
}

/// Standard HAP service & characteristic short UUIDs (HAP R2 Chapters 8 & 9).
pub mod hap_uuid {
    /// Fixed 128-bit suffix shared by every Apple-defined HAP UUID
    /// (`-0000-1000-8000-0026BB765291`, HAP R2 Section 6.6.1).
    pub const HAP_UUID_SUFFIX: &str = "-0000-1000-8000-0026BB765291";

    /// `HAP_UUID_SUFFIX` without dashes, used when parsing dash-less full UUIDs.
    const HAP_UUID_COMPACT_SUFFIX: &str = "0000100080000026BB765291";

    // Services
    /// `Accessory Information` service (HAP R2 Section 8.1).
    pub const ACCESSORY_INFORMATION: &str = "3E";
    /// `Protocol Information` service (HAP R2 Section 8.2).
    pub const PROTOCOL_INFORMATION: &str = "A2";
    /// `Lightbulb` service (HAP R2 Section 8.10).
    pub const LIGHTBULB: &str = "43";
    /// `Switch` service (HAP R2 Section 8.38).
    pub const SWITCH: &str = "49";
    /// `Temperature Sensor` service (HAP R2 Section 8.40).
    pub const TEMPERATURE_SENSOR: &str = "8A";
    /// `Humidity Sensor` service (HAP R2 Section 8.11).
    pub const HUMIDITY_SENSOR: &str = "82";
    /// `Motion Sensor` service (HAP R2 Section 8.17).
    pub const MOTION_SENSOR: &str = "85";
    /// `Occupancy Sensor` service (HAP R2 Section 8.20).
    pub const OCCUPANCY_SENSOR: &str = "86";
    /// `Contact Sensor` service (HAP R2 Section 8.6).
    pub const CONTACT_SENSOR: &str = "80";
    /// `Lock Mechanism` service (HAP R2 Section 8.15).
    pub const LOCK_MECHANISM: &str = "45";
    /// `Thermostat` service (HAP R2 Section 8.42).
    pub const THERMOSTAT: &str = "4A";
    /// `Garage Door Opener` service (HAP R2 Section 8.9).
    pub const GARAGE_DOOR_OPENER: &str = "41";
    /// `Window Covering` service (HAP R2 Section 8.44).
    pub const WINDOW_COVERING: &str = "8C";
    /// `Fan v2` service (HAP R2 Section 8.8).
    pub const FAN: &str = "B7";
    /// `Outlet` service (HAP R2 Section 8.21).
    pub const OUTLET: &str = "47";
    /// `Smoke Sensor` service (HAP R2 Section 8.35).
    pub const SMOKE_SENSOR: &str = "87";
    /// `Carbon Monoxide Sensor` service (HAP R2 Section 8.5).
    pub const CARBON_MONOXIDE_SENSOR: &str = "7F";
    /// `Leak Sensor` service (HAP R2 Section 8.13).
    pub const LEAK_SENSOR: &str = "83";
    /// `Security System` service (HAP R2 Section 8.33).
    pub const SECURITY_SYSTEM: &str = "7E";
    /// `Battery` service (HAP R2 Section 8.3); always emitted last on an accessory.
    pub const BATTERY_SERVICE: &str = "96";
    /// `Lock Management` service (HAP R2 Section 8.16), paired with `Lock Mechanism`.
    pub const LOCK_MANAGEMENT: &str = "44";
    /// `Door` service (motorized door, HAP R2 Section 8.7).
    pub const DOOR: &str = "81";
    /// `Window` service (motorized window, HAP R2 Section 8.45).
    pub const WINDOW: &str = "8B";
    /// `Valve` service (HAP R2 Section 8.43); a sprinkler valve is a `Valve` with
    /// `ValveType = 1`.
    pub const VALVE: &str = "D0";
    /// `Irrigation System` service (HAP R2 Section 8.12), linked to its `Valve` services.
    pub const IRRIGATION_SYSTEM: &str = "CF";
    /// `Air Purifier` service (HAP R2 Section 8.1).
    pub const AIR_PURIFIER: &str = "BB";
    /// `Filter Maintenance` service (HAP R2 Section 8.8).
    pub const FILTER_MAINTENANCE: &str = "BA";
    /// `Humidifier Dehumidifier` service (HAP R2 Section 8.11).
    pub const HUMIDIFIER_DEHUMIDIFIER: &str = "BD";
    /// `Heater Cooler` service (HAP R2 Section 8.10).
    pub const HEATER_COOLER: &str = "BC";
    /// `Stateless Programmable Switch` service (HAP R2 Section 8.37).
    pub const STATELESS_PROGRAMMABLE_SWITCH: &str = "89";
    /// `Service Label` service (HAP R2 Section 8.34); carries the label index of the
    /// labelled services on the same accessory.
    pub const SERVICE_LABEL: &str = "CC";
    /// `Doorbell` service (HAP R2 Section 8.6).
    pub const DOORBELL: &str = "121";
    /// `Camera RTP Stream Management` service (HAP R2 Section 8.4).
    pub const CAMERA_RTP_STREAM_MANAGEMENT: &str = "110";
    /// `Microphone` service (HAP R2 Section 8.15).
    pub const MICROPHONE: &str = "112";
    /// `Speaker` service (HAP R2 Section 8.36).
    pub const SPEAKER: &str = "113";
    /// `Light Sensor` service (HAP R2 Section 8.14).
    pub const LIGHT_SENSOR: &str = "84";
    /// `Carbon Dioxide Sensor` service (HAP R2 Section 8.5).
    pub const CARBON_DIOXIDE_SENSOR: &str = "97";
    /// `Air Quality Sensor` service (HAP R2 Section 8.2).
    pub const AIR_QUALITY_SENSOR: &str = "8D";
    /// `Television` service (HAP R2 Section 8.41).
    pub const TELEVISION: &str = "D8";
    /// `Input Source` service (HAP R2 Section 8.13), linked to the `Television` service.
    pub const INPUT_SOURCE: &str = "D9";

    // Characteristics
    /// `Identify` characteristic (HAP R2 Section 9.14).
    pub const IDENTIFY: &str = "14";
    /// `Manufacturer` characteristic (HAP R2 Section 9.21).
    pub const MANUFACTURER: &str = "20";
    /// `Model` characteristic (HAP R2 Section 9.22).
    pub const MODEL: &str = "21";
    /// `Name` characteristic (HAP R2 Section 9.62).
    pub const NAME: &str = "23";
    /// `Serial Number` characteristic (HAP R2 Section 9.30).
    pub const SERIAL_NUMBER: &str = "30";
    /// `Firmware Revision` characteristic (HAP R2 Section 9.52).
    pub const FIRMWARE_REVISION: &str = "52";
    /// `Version` characteristic (HAP R2 Section 9.37).
    pub const VERSION: &str = "37";

    /// `On` characteristic (HAP R2 Section 9.25).
    pub const ON: &str = "25";
    /// `Brightness` characteristic, percentage 0..=100 (HAP R2 Section 9.6).
    pub const BRIGHTNESS: &str = "8";
    /// `Hue` characteristic, arcdegrees 0..=360 (HAP R2 Section 9.13).
    pub const HUE: &str = "13";
    /// `Saturation` characteristic, percentage 0..=100 (HAP R2 Section 9.31).
    pub const SATURATION: &str = "2F";
    /// `Color Temperature` characteristic, mireds 140..=500 (HAP R2 Section 9.9).
    pub const COLOR_TEMPERATURE: &str = "CE";
    /// `Current Temperature` characteristic (HAP R2 Section 9.11).
    pub const CURRENT_TEMPERATURE: &str = "11";
    /// `Current Relative Humidity` characteristic (HAP R2 Section 9.10).
    pub const CURRENT_RELATIVE_HUMIDITY: &str = "10";
    /// `Motion Detected` characteristic (HAP R2 Section 9.22).
    pub const MOTION_DETECTED: &str = "22";
    /// `Occupancy Detected` characteristic (HAP R2 Section 9.24).
    pub const OCCUPANCY_DETECTED: &str = "71";
    /// `Contact Sensor State` characteristic (HAP R2 Section 9.8).
    pub const CONTACT_SENSOR_STATE: &str = "6A";
    /// `Lock Current State` characteristic (HAP R2 Section 9.19).
    pub const LOCK_CURRENT_STATE: &str = "1D";
    /// `Lock Target State` characteristic (HAP R2 Section 9.20).
    pub const LOCK_TARGET_STATE: &str = "1E";
    /// `Current Heating Cooling State` characteristic (HAP R2 Section 9.9).
    pub const CURRENT_HEATING_COOLING_STATE: &str = "F";
    /// `Target Heating Cooling State` characteristic (HAP R2 Section 9.33).
    pub const TARGET_HEATING_COOLING_STATE: &str = "33";
    /// `Target Temperature` characteristic (HAP R2 Section 9.35).
    pub const TARGET_TEMPERATURE: &str = "35";
    /// `Temperature Display Units` characteristic (HAP R2 Section 9.36).
    pub const TEMPERATURE_DISPLAY_UNITS: &str = "36";
    /// `Current Door State` characteristic, 0..=4 (HAP R2 Section 9.11).
    pub const CURRENT_DOOR_STATE: &str = "E";
    /// `Target Door State` characteristic, 0 open / 1 closed (HAP R2 Section 9.32).
    pub const TARGET_DOOR_STATE: &str = "32";
    /// `Obstruction Detected` characteristic (HAP R2 Section 9.24).
    pub const OBSTRUCTION_DETECTED: &str = "24";
    /// `Current Position` characteristic, percentage 0..=100 (HAP R2 Section 9.11).
    pub const CURRENT_POSITION: &str = "6D";
    /// `Target Position` characteristic, percentage 0..=100 (HAP R2 Section 9.34).
    pub const TARGET_POSITION: &str = "7C";
    /// `Position State` characteristic, 0 decreasing / 1 increasing / 2 stopped
    /// (HAP R2 Section 9.27).
    pub const POSITION_STATE: &str = "72";
    /// `Active` characteristic, 0 inactive / 1 active (HAP R2 Section 9.2).
    pub const ACTIVE: &str = "B0";
    /// `Rotation Speed` characteristic, percentage 0..=100 (HAP R2 Section 9.29).
    pub const ROTATION_SPEED: &str = "29";
    /// `Outlet In Use` characteristic (HAP R2 Section 9.26).
    pub const OUTLET_IN_USE: &str = "26";
    /// `Smoke Detected` characteristic (HAP R2 Section 9.30).
    pub const SMOKE_DETECTED: &str = "76";
    /// `Carbon Monoxide Detected` characteristic (HAP R2 Section 9.7).
    pub const CARBON_MONOXIDE_DETECTED: &str = "69";
    /// `Leak Detected` characteristic (HAP R2 Section 9.18).
    pub const LEAK_DETECTED: &str = "70";
    /// `Current Security System State` characteristic, 0..=4 (HAP R2 Section 9.12).
    pub const CURRENT_SECURITY_SYSTEM_STATE: &str = "66";
    /// `Target Security System State` characteristic, 0..=3 (HAP R2 Section 9.34).
    pub const TARGET_SECURITY_SYSTEM_STATE: &str = "67";
    /// `Battery Level` characteristic, percentage 0..=100 (HAP R2 Section 9.4).
    pub const BATTERY_LEVEL: &str = "68";
    /// `Charging State` characteristic, 0..=2 (HAP R2 Section 9.8).
    pub const CHARGING_STATE: &str = "8F";
    /// `Status Low Battery` characteristic, 0 normal / 1 low (HAP R2 Section 9.31).
    pub const STATUS_LOW_BATTERY: &str = "79";

    // --- Additional Apple-defined characteristics -------------------------------
    // Short UUIDs below are the Apple-defined HAP types; every name was cross-checked
    // against Apple's published `HAPCharacteristicTypes.c`
    // (<https://github.com/apple/HomeKitADK/blob/master/HAP/HAPCharacteristicTypes.c>) and
    // the HAP R2 specification (<https://developer.apple.com/homekit/specification/>).

    pub const CURRENT_MEDIA_STATE: &str = "E0";
    pub const TARGET_MEDIA_STATE: &str = "137";
    /// `Administrator Only Access` characteristic.
    ///
    /// Apple defines this as `0x01`; `0x05` is `Audio Feedback`, which is **not** part of
    /// `Lock Management`. The `Lock Management` projection therefore uses this type.
    pub const ADMINISTRATOR_ONLY_ACCESS: &str = "1";
    /// `Audio Feedback` characteristic.
    pub const AUDIO_FEEDBACK: &str = "5";
    /// `Lock Control Point` characteristic, TLV8 (write only).
    pub const LOCK_CONTROL_POINT: &str = "19";
    /// `Lock Management Auto Security Timeout` characteristic, seconds.
    pub const LOCK_MGMT_AUTO_SECURITY_TIMEOUT: &str = "1A";
    /// `Lock Last Known Action` characteristic, TLV8.
    pub const LOCK_LAST_KNOWN_ACTION: &str = "1C";
    /// `Cooling Threshold Temperature` characteristic.
    pub const COOLING_THRESHOLD_TEMPERATURE: &str = "D";
    /// `Heating Threshold Temperature` characteristic.
    pub const HEATING_THRESHOLD_TEMPERATURE: &str = "12";
    /// `Target Relative Humidity` characteristic.
    pub const TARGET_RELATIVE_HUMIDITY: &str = "34";
    /// `Hold Position` characteristic (write only).
    pub const HOLD_POSITION: &str = "6F";
    /// `Current Horizontal Tilt Angle` characteristic, arcdegrees -90..=90.
    pub const CURRENT_HORIZONTAL_TILT_ANGLE: &str = "6C";
    /// `Target Horizontal Tilt Angle` characteristic, arcdegrees -90..=90.
    pub const TARGET_HORIZONTAL_TILT_ANGLE: &str = "7B";
    /// `Current Vertical Tilt Angle` characteristic, arcdegrees -90..=90.
    pub const CURRENT_VERTICAL_TILT_ANGLE: &str = "6E";
    /// `Target Vertical Tilt Angle` characteristic, arcdegrees -90..=90.
    pub const TARGET_VERTICAL_TILT_ANGLE: &str = "7D";
    /// `Current Fan State` characteristic, 0 inactive / 1 idle / 2 blowing.
    pub const CURRENT_FAN_STATE: &str = "AF";
    /// `Target Fan State` characteristic, 0 manual / 1 auto.
    pub const TARGET_FAN_STATE: &str = "BF";
    /// `Rotation Direction` characteristic, 0 clockwise / 1 counter-clockwise.
    pub const ROTATION_DIRECTION: &str = "28";
    /// `Swing Mode` characteristic, 0 disabled / 1 enabled.
    pub const SWING_MODE: &str = "B6";
    /// `Lock Physical Controls` characteristic, 0 unlocked / 1 locked.
    pub const LOCK_PHYSICAL_CONTROLS: &str = "A7";
    /// `Security System Alarm Type` characteristic, 0..=1.
    pub const SECURITY_SYSTEM_ALARM_TYPE: &str = "8E";
    /// `Status Fault` characteristic, 0 no fault / 1 general fault.
    pub const STATUS_FAULT: &str = "77";
    /// `Status Tampered` characteristic, 0 not tampered / 1 tampered.
    pub const STATUS_TAMPERED: &str = "7A";
    /// `In Use` characteristic, 0 not in use / 1 in use.
    pub const IN_USE: &str = "D2";
    /// `Valve Type` characteristic, 0 generic / 1 irrigation / 2 shower / 3 faucet.
    pub const VALVE_TYPE: &str = "D5";
    /// `Set Duration` characteristic, seconds.
    pub const SET_DURATION: &str = "D3";
    /// `Remaining Duration` characteristic, seconds.
    pub const REMAINING_DURATION: &str = "D4";
    /// `Program Mode` characteristic, 0 no program / 1 program scheduled / 2 program active.
    pub const PROGRAM_MODE: &str = "D1";
    /// `Current Air Purifier State` characteristic, 0 inactive / 1 idle / 2 purifying.
    pub const CURRENT_AIR_PURIFIER_STATE: &str = "A9";
    /// `Target Air Purifier State` characteristic, 0 manual / 1 auto.
    pub const TARGET_AIR_PURIFIER_STATE: &str = "A8";
    /// `Filter Life Level` characteristic, percentage.
    pub const FILTER_LIFE_LEVEL: &str = "AB";
    /// `Filter Change Indication` characteristic, 0 no change / 1 change needed.
    pub const FILTER_CHANGE_INDICATION: &str = "AC";
    /// `Current Humidifier Dehumidifier State` characteristic, 0..=3.
    pub const CURRENT_HUMIDIFIER_DEHUMIDIFIER_STATE: &str = "B3";
    /// `Target Humidifier Dehumidifier State` characteristic, 0..=2.
    pub const TARGET_HUMIDIFIER_DEHUMIDIFIER_STATE: &str = "B4";
    /// `Relative Humidity Dehumidifier Threshold` characteristic.
    pub const RELATIVE_HUMIDITY_DEHUMIDIFIER_THRESHOLD: &str = "C9";
    /// `Relative Humidity Humidifier Threshold` characteristic.
    pub const RELATIVE_HUMIDITY_HUMIDIFIER_THRESHOLD: &str = "CA";
    /// `Water Level` characteristic, percentage.
    pub const WATER_LEVEL: &str = "B5";
    /// `Current Heater Cooler State` characteristic, 0 inactive / 1 idle / 2 heating / 3 cooling.
    pub const CURRENT_HEATER_COOLER_STATE: &str = "B1";
    /// `Target Heater Cooler State` characteristic, 0 auto / 1 heat / 2 cool.
    pub const TARGET_HEATER_COOLER_STATE: &str = "B2";
    /// `Programmable Switch Event` characteristic, event-only: 0 single / 1 double / 2 long.
    pub const PROGRAMMABLE_SWITCH_EVENT: &str = "73";
    /// `Service Label Index` characteristic.
    pub const SERVICE_LABEL_INDEX: &str = "CB";
    /// `Volume` characteristic, percentage 0..=100.
    pub const VOLUME: &str = "119";
    /// `Mute` characteristic, 0 not muted / 1 muted.
    pub const MUTE: &str = "11A";
    /// `Current Ambient Light Level` characteristic, lux 0.0001..=100000.
    pub const CURRENT_AMBIENT_LIGHT_LEVEL: &str = "6B";
    /// `Carbon Dioxide Detected` characteristic, 0 normal / 1 abnormal.
    pub const CARBON_DIOXIDE_DETECTED: &str = "92";
    /// `Carbon Dioxide Level` characteristic, ppm.
    pub const CARBON_DIOXIDE_LEVEL: &str = "93";
    /// `Carbon Dioxide Peak Level` characteristic, ppm.
    pub const CARBON_DIOXIDE_PEAK_LEVEL: &str = "94";
    /// `Air Quality` characteristic, 0 unknown .. 5 poor.
    pub const AIR_QUALITY: &str = "95";
    /// `Ozone Density` characteristic, µg/m³.
    pub const OZONE_DENSITY: &str = "C3";
    /// `Nitrogen Dioxide Density` characteristic, µg/m³.
    pub const NITROGEN_DIOXIDE_DENSITY: &str = "C4";
    /// `Sulphur Dioxide Density` characteristic, µg/m³.
    pub const SULPHUR_DIOXIDE_DENSITY: &str = "C5";
    /// `PM2.5 Density` characteristic, µg/m³.
    pub const PM2_5_DENSITY: &str = "C6";
    /// `PM10 Density` characteristic, µg/m³.
    pub const PM10_DENSITY: &str = "C7";
    /// `VOC Density` characteristic, µg/m³.
    pub const VOC_DENSITY: &str = "C8";
    /// `Active Identifier` characteristic (Television).
    pub const ACTIVE_IDENTIFIER: &str = "E7";
    /// `Configured Name` characteristic.
    pub const CONFIGURED_NAME: &str = "E3";
    /// `Sleep Discovery Mode` characteristic, 0 not discoverable / 1 always discoverable.
    pub const SLEEP_DISCOVERY_MODE: &str = "E8";
    /// `Remote Key` characteristic (write only).
    pub const REMOTE_KEY: &str = "E1";
    /// `Input Device Type` characteristic, 0..=6.
    pub const INPUT_DEVICE_TYPE: &str = "DC";
    /// `Picture Mode` characteristic, 0..=4.
    pub const PICTURE_MODE: &str = "E2";
    /// `Input Source Type` characteristic, 0..=10.
    pub const INPUT_SOURCE_TYPE: &str = "DB";
    /// `Is Configured` characteristic, 0 not configured / 1 configured.
    pub const IS_CONFIGURED: &str = "D6";
    /// `Identifier` characteristic (Input Source), uint32.
    pub const IDENTIFIER: &str = "E6";
    /// `Supported Video Stream Configuration` characteristic, TLV8.
    pub const SUPPORTED_VIDEO_STREAM_CONFIGURATION: &str = "114";
    /// `Supported Audio Stream Configuration` characteristic, TLV8.
    pub const SUPPORTED_AUDIO_STREAM_CONFIGURATION: &str = "115";
    /// `Supported RTP Configuration` characteristic, TLV8.
    pub const SUPPORTED_RTP_CONFIGURATION: &str = "116";
    /// `Selected RTP Stream Configuration` characteristic, TLV8.
    pub const SELECTED_RTP_STREAM_CONFIGURATION: &str = "117";
    /// `Setup Endpoints` characteristic, TLV8 (write).
    pub const SETUP_ENDPOINTS: &str = "118";
    /// `Streaming Status` characteristic, TLV8.
    pub const STREAMING_STATUS: &str = "120";
    /// `Characteristic Value Transition Control` characteristic, TLV8 (read/write).
    ///
    /// Adaptive Lighting. Apple defines the control characteristic as `0x143` and the
    /// *supported configuration* as `0x144`
    /// (<https://github.com/homebridge/HAP-NodeJS/blob/latest/src/lib/definitions/CharacteristicDefinitions.ts>
    /// lists both with these UUIDs).
    pub const CHARACTERISTIC_VALUE_TRANSITION_CONTROL: &str = "143";
    /// `Supported Characteristic Value Transition Configuration` characteristic, TLV8.
    pub const SUPPORTED_CHARACTERISTIC_VALUE_TRANSITION_CONFIGURATION: &str = "144";
    /// `Characteristic Value Active Transition Count` characteristic, uint8.
    pub const CHARACTERISTIC_VALUE_ACTIVE_TRANSITION_COUNT: &str = "24B";

    /// Builds the full canonical 128-bit HAP UUID for a short hex type.
    ///
    /// `"43"` becomes `"00000043-0000-1000-8000-0026BB765291"` and `"F"` becomes
    /// `"0000000F-0000-1000-8000-0026BB765291"` (HAP R2 Section 6.6.1). Input
    /// that is already a full HAP UUID is normalized and re-emitted canonically;
    /// input that is not a HAP UUID is upper-cased and zero-padded as-is so the
    /// caller still gets a syntactically well-formed string.
    pub fn full_uuid(short: &str) -> String {
        let canonical = normalize_uuid(short).unwrap_or_else(|| short.trim().to_ascii_uppercase());
        let mut out = String::with_capacity(HAP_UUID_SUFFIX.len() + 8);
        for _ in canonical.len()..8 {
            out.push('0');
        }
        out.push_str(&canonical);
        out.push_str(HAP_UUID_SUFFIX);
        out
    }

    /// Normalizes any HAP UUID spelling to the canonical SHORT uppercase hex form
    /// with no leading zeros (`"43"`, `"F"`, `"6A"`).
    ///
    /// Accepts the full 128-bit form in any case, with or without dashes
    /// (`"0000000F-0000-1000-8000-0026BB765291"`, `"0000000f0000100080000026bb765291"`)
    /// and any short hex form of 1..=8 digits. Returns `None` for anything that is
    /// not a HAP UUID: non-hex input, over-long input, an all-zero type, or a full
    /// UUID whose 96-bit suffix is not the Apple HAP suffix.
    pub fn normalize_uuid(raw: &str) -> Option<String> {
        let candidate = raw.trim();
        if candidate.is_empty() {
            return None;
        }

        let short = if candidate.len() == 36 || candidate.len() == 32 {
            // Full 128-bit form, with or without dashes.
            let compact: String = candidate.chars().filter(|c| *c != '-').collect();
            if compact.len() != 32 {
                return None;
            }
            let upper = compact.to_ascii_uppercase();
            if !upper.chars().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            if &upper[8..] != HAP_UUID_COMPACT_SUFFIX {
                return None;
            }
            upper[..8].to_string()
        } else if candidate.len() <= 8 {
            candidate.to_ascii_uppercase()
        } else {
            return None;
        };

        if !short.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let trimmed = short.trim_start_matches('0');
        if trimmed.is_empty() {
            // The all-zero type is not a defined HAP service or characteristic.
            return None;
        }
        Some(trimmed.to_string())
    }
}

/// HAP characteristic data formats (HAP R2 Table 6-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HapFormat {
    Bool,
    Uint8,
    Uint16,
    Uint32,
    Uint64,
    Int,
    Float,
    String,
    /// Opaque bytes, carried as a Base64 string in HAP JSON.
    Data,
    /// HAP TLV8 payload, carried as a Base64 string in HAP JSON.
    Tlv8,
}

/// HAP characteristic value units (HAP R2 Table 6-6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HapUnit {
    Celsius,
    Percentage,
    Arcdegrees,
    Lux,
    Seconds,
}

/// Pure function extracting a HAP characteristic JSON value from a Wrath event payload.
pub type StateExtractor = Arc<dyn Fn(&Value) -> Option<Value> + Send + Sync>;

/// Pure function converting a HAP characteristic write value into a Wrath Request payload.
pub type WriteEncoder = Arc<dyn Fn(&Value) -> Option<Value> + Send + Sync>;

/// Declarative binding for a single HAP characteristic inside a projected service.
#[derive(Clone)]
pub struct CharacteristicRule {
    pub hap_type: String,
    pub format: HapFormat,
    pub perms: Vec<String>,
    pub unit: Option<HapUnit>,
    pub min_value: Option<f64>,
    pub max_value: Option<f64>,
    pub min_step: Option<f64>,
    pub default_value: Value,
    /// Wrath state schema this characteristic observes (e.g. `switch@1`).
    pub state_schema: SchemaName,
    /// Default Wrath request schema emitted on Apple Home write (if writable).
    pub request_schema: Option<SchemaName>,
    /// Pure extractor from Wrath event JSON -> HAP characteristic JSON value.
    pub extract_state: StateExtractor,
    /// Pure encoder from HAP write JSON value -> Wrath Request payload JSON.
    pub encode_write: Option<WriteEncoder>,
}

/// Declarative rule projecting a combination of Wrath schemas onto a HAP Service.
#[derive(Clone)]
pub struct SchemaProjectionRule {
    /// Human-readable rule name (e.g. `"lightbulb"`, `"temperature_sensor"`).
    pub name: String,
    /// HAP Service UUID (e.g. `"43"` for Lightbulb).
    pub service_type: String,
    /// Schemas that MUST be present (in `schemas_emitted` or `schemas_accepted`) for this rule to fire.
    pub required_schemas: Vec<SchemaName>,
    /// If non-empty, at least ONE of these schemas must be present on the Thing for
    /// this rule to fire (`required_schemas` still means ALL of them).
    pub any_of_schemas: Vec<SchemaName>,
    /// If ANY of these schemas is present on the Thing, this rule is suppressed
    /// (for example, `Switch` yields to `Lightbulb` when `brightness@1` is also present).
    pub excluded_if_present: Vec<SchemaName>,
    /// Safety class of the projected capability. `lock@1` and `cover@1` projections
    /// are [`SafetyClass::Critical`]; every other projection is
    /// [`SafetyClass::Standard`]. See [`is_critical_rule`].
    pub safety: SafetyClass,
    /// Characteristics projected onto the HAP Service.
    pub characteristics: Vec<CharacteristicRule>,
}

impl SchemaProjectionRule {
    /// Pure predicate checking whether `thing_schemas` matches this projection rule.
    pub fn matches(&self, thing_schemas: &HashSet<SchemaName>) -> bool {
        self.required_schemas
            .iter()
            .all(|s| thing_schemas.contains(s))
            && (self.any_of_schemas.is_empty()
                || self.any_of_schemas.iter().any(|s| thing_schemas.contains(s)))
            && !self
                .excluded_if_present
                .iter()
                .any(|s| thing_schemas.contains(s))
    }
}

/// Returns `true` when `rule` projects a [`SafetyClass::Critical`] capability
/// (today: the `lock@1` lock mechanism and the `cover@1` garage door opener).
///
/// The bridge itself never bypasses that classification: an Apple Home write on a
/// critical projection only becomes a Wrath Request event dispatched through
/// `AdapterContext::request`, so wrath-core's Critical-Thing `Ask`/pin machinery
/// decides whether the command runs at all. The bridge also never fabricates or
/// optimistically echoes a confirmed door or lock state — critical extractors
/// return `None` when the owning adapter has not reported the field, and
/// [`BridgeMapper::apply_wrath_response`] refuses to move a critical current-state
/// characteristic from a reply to the bridge's own write
/// (see [`suppress_critical_response_update`]).
pub fn is_critical_rule(rule: &SchemaProjectionRule) -> bool {
    rule.safety == SafetyClass::Critical
}

/// HAP characteristics that report an accessory's **confirmed current** physical state
/// rather than the target a controller asked for (HAP R2 Sections 9.11 and 9.19).
const CONFIRMED_CURRENT_STATE_TYPES: &[&str] = &[
    hap_uuid::LOCK_CURRENT_STATE,
    hap_uuid::CURRENT_DOOR_STATE,
    hap_uuid::CURRENT_SECURITY_SYSTEM_STATE,
    hap_uuid::SECURITY_SYSTEM_ALARM_TYPE,
    hap_uuid::CURRENT_POSITION,
    hap_uuid::POSITION_STATE,
    hap_uuid::IN_USE,
    hap_uuid::REMAINING_DURATION,
    hap_uuid::VALVE_TYPE,
    hap_uuid::LOCK_LAST_KNOWN_ACTION,
    hap_uuid::LOCK_MGMT_AUTO_SECURITY_TIMEOUT,
    hap_uuid::ADMINISTRATOR_ONLY_ACCESS,
    hap_uuid::VERSION,
];

/// HAP characteristics a correlated `Response` MAY still move on a
/// [`SafetyClass::Critical`] projection: the target the controller asked for
/// (HAP R2 Sections 9.20 and 9.32) and owner-reported fault flags
/// (HAP R2 Section 9.24).
const CRITICAL_RESPONSE_UPDATABLE_TYPES: &[&str] = &[
    hap_uuid::LOCK_TARGET_STATE,
    hap_uuid::TARGET_DOOR_STATE,
    hap_uuid::OBSTRUCTION_DETECTED,
    hap_uuid::TARGET_SECURITY_SYSTEM_STATE,
    hap_uuid::STATUS_FAULT,
    hap_uuid::STATUS_TAMPERED,
    hap_uuid::TARGET_POSITION,
    hap_uuid::HOLD_POSITION,
    hap_uuid::ACTIVE,
    hap_uuid::SET_DURATION,
    hap_uuid::PROGRAM_MODE,
    hap_uuid::LOCK_CONTROL_POINT,
];

/// Decides whether a correlated Wrath `Response` must leave `hap_type` untouched on a
/// projection rule of safety class `safety`.
///
/// A `Response` answers the bridge's *own* write, so it can only ever say "the accessory
/// accepted the command", never "the bolt has moved". Reporting that as a confirmed current
/// state would let Apple Home show a lock as secured — and broadcast that to every other
/// controller — before the mechanism acted, and would be a lie if it jammed.
///
/// * A non-[`SafetyClass::Critical`] rule is never suppressed.
/// * On a `Critical` rule, a confirmed-current-state characteristic is always suppressed.
/// * Everything else on a `Critical` rule is suppressed **unless** it is listed in
///   [`CRITICAL_RESPONSE_UPDATABLE_TYPES`]: an unclassified `Critical` characteristic fails
///   closed, so a newly added one stays inert on the `Response` path until it is
///   deliberately classified here.
fn suppress_critical_response_update(safety: SafetyClass, hap_type: &str) -> bool {
    if safety != SafetyClass::Critical {
        return false;
    }
    let wanted = norm_hap_type(hap_type);
    if CONFIRMED_CURRENT_STATE_TYPES
        .iter()
        .any(|known| norm_hap_type(known) == wanted)
    {
        return true;
    }
    !CRITICAL_RESPONSE_UPDATABLE_TYPES
        .iter()
        .any(|known| norm_hap_type(known) == wanted)
}

/// Pure, extensible registry of Wrath `Schema -> HAP Service` projection rules.
#[derive(Clone)]
pub struct ProjectionRegistry {
    rules: Vec<SchemaProjectionRule>,
}

impl Default for ProjectionRegistry {
    fn default() -> Self {
        Self::with_builtins()
    }
}

impl ProjectionRegistry {
    /// Creates an empty projection registry.
    pub fn empty() -> Self {
        Self { rules: Vec::new() }
    }

    /// Creates a registry populated with the standard clean-room Wrath schema
    /// projections:
    /// `switch@1`, `brightness@1`, `color@1`, `color_temp@1`, `temperature@1`,
    /// `humidity@1`, `motion@1`, `occupancy@1`, `contact@1`, `lock@1`,
    /// `thermostat@1`, `cover@1`, `blind@1`, `fan@1`, `outlet@1`, `smoke@1`,
    /// `co@1`, `leak@1`, `security_system@1` and `battery@1`.
    ///
    /// Rules targeting the same HAP service type are merged into ONE HAP service
    /// per accessory by [`BridgeMapper`], so a fully featured colour bulb projects
    /// a single `Lightbulb` carrying `On`, `Brightness`, `Hue`, `Saturation` and
    /// `ColorTemperature`.
    pub fn with_builtins() -> Self {
        let mut reg = Self::empty();

        let switch_s = schema("switch@1");
        let switch_req = schema("switch.request@1");
        let brightness_s = schema("brightness@1");
        let brightness_req = schema("brightness.request@1");
        let color_s = schema("color@1");
        let color_req = schema("color.request@1");
        let color_temp_s = schema("color_temp@1");
        let color_temp_req = schema("color_temp.request@1");
        let temp_s = schema("temperature@1");
        let hum_s = schema("humidity@1");
        let motion_s = schema("motion@1");
        let occupancy_s = schema("occupancy@1");
        let contact_s = schema("contact@1");
        let lock_s = schema("lock@1");
        let lock_req = schema("lock.request@1");
        let thermo_s = traits::THERMOSTAT.schema_name();
        let thermo_req = schema("thermostat.request@1");
        let cover_s = schema("cover@1");
        let cover_req = schema("cover.request@1");
        let blind_s = schema("blind@1");
        let blind_req = schema("blind.request@1");
        let fan_s = schema("fan@1");
        let fan_req = schema("fan.request@1");
        let outlet_s = schema("outlet@1");
        let outlet_req = schema("outlet.request@1");
        let smoke_s = schema("smoke@1");
        let co_s = schema("co@1");
        let leak_s = schema("leak@1");
        let security_s = schema("security_system@1");
        let security_req = schema("security_system.request@1");
        let battery_s = schema("battery@1");

        // 1. switch@1 + ANY of brightness@1 / color@1 / color_temp@1 -> Lightbulb (43) `On`.
        //    Registered first so `On` is always the first characteristic of a
        //    Lightbulb service regardless of which light features the Thing speaks.
        reg.register_rule(SchemaProjectionRule {
            name: "lightbulb".to_string(),
            service_type: hap_uuid::LIGHTBULB.to_string(),
            required_schemas: vec![switch_s.clone()],
            any_of_schemas: vec![
                brightness_s.clone(),
                color_s.clone(),
                color_temp_s.clone(),
            ],
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![CharacteristicRule {
                hap_type: hap_uuid::ON.to_string(),
                format: HapFormat::Bool,
                perms: perms_rw_ev(),
                unit: None,
                min_value: None,
                max_value: None,
                min_step: None,
                default_value: json!(false),
                state_schema: switch_s.clone(),
                request_schema: Some(switch_req.clone()),
                extract_state: Arc::new(extract_switch_on),
                encode_write: Some(Arc::new(encode_switch_on)),
            }],
        });

        // 2. brightness@1 (+ optional switch@1) -> Lightbulb (43) `On` + `Brightness`.
        //    Keeps the historical brightness-only behaviour: `On` is bound to
        //    switch@1 even when the Thing does not emit it.
        reg.register_rule(SchemaProjectionRule {
            name: "lightbulb_brightness".to_string(),
            service_type: hap_uuid::LIGHTBULB.to_string(),
            required_schemas: vec![brightness_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![
                CharacteristicRule {
                    hap_type: hap_uuid::ON.to_string(),
                    format: HapFormat::Bool,
                    perms: perms_rw_ev(),
                    unit: None,
                    min_value: None,
                    max_value: None,
                    min_step: None,
                    default_value: json!(false),
                    state_schema: switch_s.clone(),
                    request_schema: Some(switch_req.clone()),
                    extract_state: Arc::new(extract_switch_on),
                    encode_write: Some(Arc::new(encode_switch_on)),
                },
                CharacteristicRule {
                    hap_type: hap_uuid::BRIGHTNESS.to_string(),
                    format: HapFormat::Int,
                    perms: perms_rw_ev(),
                    unit: Some(HapUnit::Percentage),
                    min_value: Some(0.0),
                    max_value: Some(100.0),
                    min_step: Some(1.0),
                    default_value: json!(0),
                    state_schema: brightness_s.clone(),
                    request_schema: Some(brightness_req),
                    extract_state: Arc::new(extract_brightness),
                    encode_write: Some(Arc::new(encode_brightness)),
                },
            ],
        });

        // 3. color@1 -> Lightbulb (43) `Hue` + `Saturation` (merged into the same service).
        reg.register_rule(SchemaProjectionRule {
            name: "lightbulb_color".to_string(),
            service_type: hap_uuid::LIGHTBULB.to_string(),
            required_schemas: vec![color_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![
                CharacteristicRule {
                    hap_type: hap_uuid::HUE.to_string(),
                    format: HapFormat::Float,
                    perms: perms_rw_ev(),
                    unit: Some(HapUnit::Arcdegrees),
                    min_value: Some(0.0),
                    max_value: Some(HueDegrees::BOUNDS.max),
                    min_step: Some(1.0),
                    default_value: json!(0.0),
                    state_schema: color_s.clone(),
                    request_schema: Some(color_req.clone()),
                    extract_state: Arc::new(extract_hue),
                    encode_write: Some(Arc::new(encode_hue)),
                },
                CharacteristicRule {
                    hap_type: hap_uuid::SATURATION.to_string(),
                    format: HapFormat::Float,
                    perms: perms_rw_ev(),
                    unit: Some(HapUnit::Percentage),
                    min_value: Some(0.0),
                    max_value: Some(100.0),
                    min_step: Some(1.0),
                    default_value: json!(0.0),
                    state_schema: color_s.clone(),
                    request_schema: Some(color_req),
                    extract_state: Arc::new(extract_saturation),
                    encode_write: Some(Arc::new(encode_saturation)),
                },
            ],
        });

        // 4. color_temp@1 -> Lightbulb (43) `ColorTemperature` in mireds 140..=500
        //    (HAP R2 Section 9.9), merged into the same Lightbulb service.
        reg.register_rule(SchemaProjectionRule {
            name: "lightbulb_color_temp".to_string(),
            service_type: hap_uuid::LIGHTBULB.to_string(),
            required_schemas: vec![color_temp_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![CharacteristicRule {
                hap_type: hap_uuid::COLOR_TEMPERATURE.to_string(),
                format: HapFormat::Int,
                perms: perms_rw_ev(),
                unit: None,
                min_value: Some(Mireds::HAP_MIN.into()),
                max_value: Some(Mireds::HAP_MAX.into()),
                min_step: Some(1.0),
                default_value: json!(370), // Warm white (about 2700 K) until the bulb reports.
                state_schema: color_temp_s.clone(),
                request_schema: Some(color_temp_req),
                extract_state: Arc::new(extract_color_temperature),
                encode_write: Some(Arc::new(encode_color_temperature)),
            }],
        });

        // 5. switch@1 without any light feature -> Switch (49) unless the label identifies a light.
        reg.register_rule(SchemaProjectionRule {
            name: "switch".to_string(),
            service_type: hap_uuid::SWITCH.to_string(),
            required_schemas: vec![switch_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: vec![brightness_s, color_s, color_temp_s],
            safety: SafetyClass::Standard,
            characteristics: vec![CharacteristicRule {
                hap_type: hap_uuid::ON.to_string(),
                format: HapFormat::Bool,
                perms: perms_rw_ev(),
                unit: None,
                min_value: None,
                max_value: None,
                min_step: None,
                default_value: json!(false),
                state_schema: switch_s,
                request_schema: Some(switch_req),
                extract_state: Arc::new(extract_switch_on),
                encode_write: Some(Arc::new(encode_switch_on)),
            }],
        });

        // 6. temperature@1 -> TemperatureSensor (8A)
        reg.register_rule(SchemaProjectionRule {
            name: "temperature_sensor".to_string(),
            service_type: hap_uuid::TEMPERATURE_SENSOR.to_string(),
            required_schemas: vec![temp_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![CharacteristicRule {
                hap_type: hap_uuid::CURRENT_TEMPERATURE.to_string(),
                format: HapFormat::Float,
                perms: perms_r_ev(),
                unit: Some(HapUnit::Celsius),
                min_value: Some(-100.0),
                max_value: Some(100.0),
                min_step: Some(0.1),
                default_value: json!(20.0),
                state_schema: temp_s,
                request_schema: None,
                extract_state: Arc::new(extract_temperature),
                encode_write: None,
            }],
        });

        // 7. humidity@1 -> HumiditySensor (82)
        reg.register_rule(SchemaProjectionRule {
            name: "humidity_sensor".to_string(),
            service_type: hap_uuid::HUMIDITY_SENSOR.to_string(),
            required_schemas: vec![hum_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![CharacteristicRule {
                hap_type: hap_uuid::CURRENT_RELATIVE_HUMIDITY.to_string(),
                format: HapFormat::Float,
                perms: perms_r_ev(),
                unit: Some(HapUnit::Percentage),
                min_value: Some(0.0),
                max_value: Some(100.0),
                min_step: Some(1.0),
                default_value: json!(50.0),
                state_schema: hum_s,
                request_schema: None,
                extract_state: Arc::new(extract_humidity),
                encode_write: None,
            }],
        });

        // 8. motion@1 -> MotionSensor (85)
        reg.register_rule(SchemaProjectionRule {
            name: "motion_sensor".to_string(),
            service_type: hap_uuid::MOTION_SENSOR.to_string(),
            required_schemas: vec![motion_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![CharacteristicRule {
                hap_type: hap_uuid::MOTION_DETECTED.to_string(),
                format: HapFormat::Bool,
                perms: perms_r_ev(),
                unit: None,
                min_value: None,
                max_value: None,
                min_step: None,
                default_value: json!(false),
                state_schema: motion_s,
                request_schema: None,
                extract_state: Arc::new(extract_motion),
                encode_write: None,
            }],
        });

        // 9. occupancy@1 -> OccupancySensor (86), distinct from MotionSensor (85).
        reg.register_rule(SchemaProjectionRule {
            name: "occupancy_sensor".to_string(),
            service_type: hap_uuid::OCCUPANCY_SENSOR.to_string(),
            required_schemas: vec![occupancy_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![CharacteristicRule {
                hap_type: hap_uuid::OCCUPANCY_DETECTED.to_string(),
                format: HapFormat::Uint8,
                perms: perms_r_ev(),
                unit: None,
                min_value: Some(0.0),
                max_value: Some(1.0),
                min_step: Some(1.0),
                default_value: json!(0),
                state_schema: occupancy_s,
                request_schema: None,
                extract_state: Arc::new(extract_occupancy),
                encode_write: None,
            }],
        });

        // 10. contact@1 -> ContactSensor (80)
        reg.register_rule(SchemaProjectionRule {
            name: "contact_sensor".to_string(),
            service_type: hap_uuid::CONTACT_SENSOR.to_string(),
            required_schemas: vec![contact_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![CharacteristicRule {
                hap_type: hap_uuid::CONTACT_SENSOR_STATE.to_string(),
                format: HapFormat::Uint8,
                perms: perms_r_ev(),
                unit: None,
                min_value: Some(0.0),
                max_value: Some(1.0),
                min_step: Some(1.0),
                default_value: json!(0),
                state_schema: contact_s,
                request_schema: None,
                extract_state: Arc::new(extract_contact),
                encode_write: None,
            }],
        });

        // 11. lock@1 -> LockMechanism (45), SafetyClass::Critical.
        //     Apple Home writes become Wrath Requests through `AdapterContext::request`,
        //     so wrath-core's Critical `Ask`/pin machinery governs every lock command;
        //     the bridge never fabricates a confirmed lock state (see `extract_lock_*`).
        reg.register_rule(SchemaProjectionRule {
            name: "lock_mechanism".to_string(),
            service_type: hap_uuid::LOCK_MECHANISM.to_string(),
            required_schemas: vec![lock_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: traits::LOCK.safety(),
            characteristics: vec![
                CharacteristicRule {
                    hap_type: hap_uuid::LOCK_CURRENT_STATE.to_string(),
                    format: HapFormat::Uint8,
                    perms: perms_r_ev(),
                    unit: None,
                    min_value: Some(0.0),
                    max_value: Some(3.0),
                    min_step: Some(1.0),
                    default_value: json!(3),
                    state_schema: lock_s.clone(),
                    request_schema: None,
                    extract_state: Arc::new(extract_lock_current),
                    encode_write: None,
                },
                CharacteristicRule {
                    hap_type: hap_uuid::LOCK_TARGET_STATE.to_string(),
                    format: HapFormat::Uint8,
                    perms: perms_rw_ev(),
                    unit: None,
                    min_value: Some(0.0),
                    max_value: Some(1.0),
                    min_step: Some(1.0),
                    default_value: json!(1),
                    state_schema: lock_s,
                    request_schema: Some(lock_req),
                    extract_state: Arc::new(extract_lock_target),
                    encode_write: Some(Arc::new(encode_lock_target)),
                },
            ],
        });

        // 12. thermostat@1 -> Thermostat (4A)
        reg.register_rule(SchemaProjectionRule {
            name: "thermostat".to_string(),
            service_type: hap_uuid::THERMOSTAT.to_string(),
            required_schemas: vec![thermo_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![
                CharacteristicRule {
                    hap_type: hap_uuid::CURRENT_HEATING_COOLING_STATE.to_string(),
                    format: HapFormat::Uint8,
                    perms: perms_r_ev(),
                    unit: None,
                    min_value: Some(0.0),
                    max_value: Some(2.0),
                    min_step: Some(1.0),
                    default_value: json!(0),
                    state_schema: thermo_s.clone(),
                    request_schema: None,
                    extract_state: Arc::new(extract_thermo_current_mode),
                    encode_write: None,
                },
                CharacteristicRule {
                    hap_type: hap_uuid::TARGET_HEATING_COOLING_STATE.to_string(),
                    format: HapFormat::Uint8,
                    perms: perms_rw_ev(),
                    unit: None,
                    min_value: Some(0.0),
                    max_value: Some(3.0),
                    min_step: Some(1.0),
                    default_value: json!(0),
                    state_schema: thermo_s.clone(),
                    request_schema: Some(thermo_req.clone()),
                    extract_state: Arc::new(extract_thermo_target_mode),
                    encode_write: Some(Arc::new(encode_thermo_target_mode)),
                },
                CharacteristicRule {
                    hap_type: hap_uuid::CURRENT_TEMPERATURE.to_string(),
                    format: HapFormat::Float,
                    perms: perms_r_ev(),
                    unit: Some(HapUnit::Celsius),
                    min_value: Some(0.0),
                    max_value: Some(100.0),
                    min_step: Some(0.1),
                    default_value: json!(21.0),
                    state_schema: thermo_s.clone(),
                    request_schema: None,
                    extract_state: Arc::new(extract_thermo_current_temp),
                    encode_write: None,
                },
                CharacteristicRule {
                    hap_type: hap_uuid::TARGET_TEMPERATURE.to_string(),
                    format: HapFormat::Float,
                    perms: perms_rw_ev(),
                    unit: Some(HapUnit::Celsius),
                    min_value: Some(HAP_SETPOINT.min),
                    max_value: Some(HAP_SETPOINT.max),
                    min_step: Some(0.1),
                    default_value: json!(21.5),
                    state_schema: thermo_s.clone(),
                    request_schema: Some(thermo_req.clone()),
                    extract_state: Arc::new(extract_thermo_target_temp),
                    encode_write: Some(Arc::new(encode_thermo_target_temp)),
                },
                CharacteristicRule {
                    hap_type: hap_uuid::TEMPERATURE_DISPLAY_UNITS.to_string(),
                    format: HapFormat::Uint8,
                    perms: perms_rw_ev(),
                    unit: None,
                    min_value: Some(0.0),
                    max_value: Some(1.0),
                    min_step: Some(1.0),
                    default_value: json!(0),
                    state_schema: thermo_s,
                    request_schema: Some(thermo_req),
                    extract_state: Arc::new(extract_thermo_units),
                    encode_write: Some(Arc::new(encode_thermo_units)),
                },
            ],
        });

        // 13. cover@1 -> GarageDoorOpener (41), SafetyClass::Critical.
        //     A garage door is a physical barrier: Apple Home writes become Wrath
        //     Requests through `AdapterContext::request`, so wrath-core's Critical
        //     `Ask`/pin machinery governs every open/close command. `CurrentDoorState`
        //     defaults to `4` (Stopped) and is NEVER derived from `position` or from a
        //     pending write, so the bridge cannot fabricate a confirmed door state.
        reg.register_rule(SchemaProjectionRule {
            name: "garage_door_opener".to_string(),
            service_type: hap_uuid::GARAGE_DOOR_OPENER.to_string(),
            required_schemas: vec![cover_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: traits::COVER.safety(),
            characteristics: vec![
                CharacteristicRule {
                    hap_type: hap_uuid::CURRENT_DOOR_STATE.to_string(),
                    format: HapFormat::Uint8,
                    perms: perms_r_ev(),
                    unit: None,
                    min_value: Some(0.0),
                    max_value: Some(4.0),
                    min_step: Some(1.0),
                    default_value: json!(4),
                    state_schema: cover_s.clone(),
                    request_schema: None,
                    extract_state: Arc::new(extract_current_door_state),
                    encode_write: None,
                },
                CharacteristicRule {
                    hap_type: hap_uuid::TARGET_DOOR_STATE.to_string(),
                    format: HapFormat::Uint8,
                    perms: perms_rw_ev(),
                    unit: None,
                    min_value: Some(0.0),
                    max_value: Some(1.0),
                    min_step: Some(1.0),
                    default_value: json!(1),
                    state_schema: cover_s.clone(),
                    request_schema: Some(cover_req.clone()),
                    extract_state: Arc::new(extract_target_door_state),
                    encode_write: Some(Arc::new(encode_target_door_state)),
                },
                CharacteristicRule {
                    hap_type: hap_uuid::OBSTRUCTION_DETECTED.to_string(),
                    format: HapFormat::Bool,
                    perms: perms_r_ev(),
                    unit: None,
                    min_value: None,
                    max_value: None,
                    min_step: None,
                    default_value: json!(false),
                    state_schema: cover_s,
                    request_schema: None,
                    extract_state: Arc::new(extract_obstruction),
                    encode_write: None,
                },
            ],
        });

        // 14. blind@1 -> WindowCovering (8C)
        reg.register_rule(SchemaProjectionRule {
            name: "window_covering".to_string(),
            service_type: hap_uuid::WINDOW_COVERING.to_string(),
            required_schemas: vec![blind_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![
                CharacteristicRule {
                    hap_type: hap_uuid::CURRENT_POSITION.to_string(),
                    format: HapFormat::Uint8,
                    perms: perms_r_ev(),
                    unit: Some(HapUnit::Percentage),
                    min_value: Some(0.0),
                    max_value: Some(100.0),
                    min_step: Some(1.0),
                    default_value: json!(0),
                    state_schema: blind_s.clone(),
                    request_schema: None,
                    extract_state: Arc::new(extract_current_position),
                    encode_write: None,
                },
                CharacteristicRule {
                    hap_type: hap_uuid::TARGET_POSITION.to_string(),
                    format: HapFormat::Uint8,
                    perms: perms_rw_ev(),
                    unit: Some(HapUnit::Percentage),
                    min_value: Some(0.0),
                    max_value: Some(100.0),
                    min_step: Some(1.0),
                    default_value: json!(0),
                    state_schema: blind_s.clone(),
                    request_schema: Some(blind_req.clone()),
                    extract_state: Arc::new(extract_target_position),
                    encode_write: Some(Arc::new(encode_target_position)),
                },
                CharacteristicRule {
                    hap_type: hap_uuid::POSITION_STATE.to_string(),
                    format: HapFormat::Uint8,
                    perms: perms_r_ev(),
                    unit: None,
                    min_value: Some(0.0),
                    max_value: Some(2.0),
                    min_step: Some(1.0),
                    default_value: json!(2),
                    state_schema: blind_s,
                    request_schema: None,
                    extract_state: Arc::new(extract_position_state),
                    encode_write: None,
                },
            ],
        });

        // 15. fan@1 -> Fan v2 (B7): `Active` required, `RotationSpeed` optional.
        reg.register_rule(SchemaProjectionRule {
            name: "fan".to_string(),
            service_type: hap_uuid::FAN.to_string(),
            required_schemas: vec![fan_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![
                CharacteristicRule {
                    hap_type: hap_uuid::ACTIVE.to_string(),
                    format: HapFormat::Uint8,
                    perms: perms_rw_ev(),
                    unit: None,
                    min_value: Some(0.0),
                    max_value: Some(1.0),
                    min_step: Some(1.0),
                    default_value: json!(0),
                    state_schema: fan_s.clone(),
                    request_schema: Some(fan_req.clone()),
                    extract_state: Arc::new(extract_fan_active),
                    encode_write: Some(Arc::new(encode_fan_active)),
                },
                CharacteristicRule {
                    hap_type: hap_uuid::ROTATION_SPEED.to_string(),
                    format: HapFormat::Float,
                    perms: perms_rw_ev(),
                    unit: Some(HapUnit::Percentage),
                    min_value: Some(0.0),
                    max_value: Some(100.0),
                    min_step: Some(1.0),
                    default_value: json!(0.0),
                    state_schema: fan_s,
                    request_schema: Some(fan_req),
                    extract_state: Arc::new(extract_fan_speed),
                    encode_write: Some(Arc::new(encode_fan_speed)),
                },
            ],
        });

        // 16. outlet@1 -> Outlet (47)
        reg.register_rule(SchemaProjectionRule {
            name: "outlet".to_string(),
            service_type: hap_uuid::OUTLET.to_string(),
            required_schemas: vec![outlet_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![
                CharacteristicRule {
                    hap_type: hap_uuid::ON.to_string(),
                    format: HapFormat::Bool,
                    perms: perms_rw_ev(),
                    unit: None,
                    min_value: None,
                    max_value: None,
                    min_step: None,
                    default_value: json!(false),
                    state_schema: outlet_s.clone(),
                    request_schema: Some(outlet_req),
                    extract_state: Arc::new(extract_switch_on),
                    encode_write: Some(Arc::new(encode_switch_on)),
                },
                CharacteristicRule {
                    hap_type: hap_uuid::OUTLET_IN_USE.to_string(),
                    format: HapFormat::Bool,
                    perms: perms_r_ev(),
                    unit: None,
                    min_value: None,
                    max_value: None,
                    min_step: None,
                    default_value: json!(false),
                    state_schema: outlet_s,
                    request_schema: None,
                    extract_state: Arc::new(extract_outlet_in_use),
                    encode_write: None,
                },
            ],
        });

        // 17. smoke@1 -> SmokeSensor (87)
        reg.register_rule(SchemaProjectionRule {
            name: "smoke_sensor".to_string(),
            service_type: hap_uuid::SMOKE_SENSOR.to_string(),
            required_schemas: vec![smoke_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![detected_characteristic(
                hap_uuid::SMOKE_DETECTED,
                smoke_s,
            )],
        });

        // 18. co@1 -> CarbonMonoxideSensor (7F)
        reg.register_rule(SchemaProjectionRule {
            name: "carbon_monoxide_sensor".to_string(),
            service_type: hap_uuid::CARBON_MONOXIDE_SENSOR.to_string(),
            required_schemas: vec![co_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![detected_characteristic(
                hap_uuid::CARBON_MONOXIDE_DETECTED,
                co_s,
            )],
        });

        // 19. leak@1 -> LeakSensor (83)
        reg.register_rule(SchemaProjectionRule {
            name: "leak_sensor".to_string(),
            service_type: hap_uuid::LEAK_SENSOR.to_string(),
            required_schemas: vec![leak_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![detected_characteristic(hap_uuid::LEAK_DETECTED, leak_s)],
        });

        // 20. security_system@1 -> SecuritySystem (7E), SafetyClass::Critical.
        //     Arming or disarming a security system is a safety-critical command: it can
        //     leave a home unprotected, so it goes through wrath-core's Critical
        //     `Ask`/pin machinery exactly like a lock or a garage door, and a HAP write
        //     needs a Timed Write (`PUT /prepare`).
        reg.register_rule(SchemaProjectionRule {
            name: "security_system".to_string(),
            service_type: hap_uuid::SECURITY_SYSTEM.to_string(),
            required_schemas: vec![security_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: traits::SECURITY_SYSTEM.safety(),
            characteristics: vec![
                CharacteristicRule {
                    hap_type: hap_uuid::CURRENT_SECURITY_SYSTEM_STATE.to_string(),
                    format: HapFormat::Uint8,
                    perms: perms_r_ev(),
                    unit: None,
                    min_value: Some(0.0),
                    max_value: Some(4.0),
                    min_step: Some(1.0),
                    default_value: json!(3),
                    state_schema: security_s.clone(),
                    request_schema: None,
                    extract_state: Arc::new(extract_security_current),
                    encode_write: None,
                },
                CharacteristicRule {
                    hap_type: hap_uuid::TARGET_SECURITY_SYSTEM_STATE.to_string(),
                    format: HapFormat::Uint8,
                    perms: perms_rw_ev(),
                    unit: None,
                    min_value: Some(0.0),
                    max_value: Some(3.0),
                    min_step: Some(1.0),
                    default_value: json!(3),
                    state_schema: security_s,
                    request_schema: Some(security_req),
                    extract_state: Arc::new(extract_security_target),
                    encode_write: Some(Arc::new(encode_security_target)),
                },
            ],
        });

        // 21. battery@1 -> Battery (96). Read-only per HAP R2 Section 8.3, and
        //     always emitted LAST on the accessory so it can never become the
        //     primary service (HAP R2 Section 2.3.2.3).
        reg.register_rule(SchemaProjectionRule {
            name: "battery".to_string(),
            service_type: hap_uuid::BATTERY_SERVICE.to_string(),
            required_schemas: vec![battery_s.clone()],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![
                CharacteristicRule {
                    hap_type: hap_uuid::BATTERY_LEVEL.to_string(),
                    format: HapFormat::Uint8,
                    perms: perms_r_ev(),
                    unit: Some(HapUnit::Percentage),
                    min_value: Some(0.0),
                    max_value: Some(100.0),
                    min_step: Some(1.0),
                    default_value: json!(100),
                    state_schema: battery_s.clone(),
                    request_schema: None,
                    extract_state: Arc::new(extract_battery_level),
                    encode_write: None,
                },
                CharacteristicRule {
                    hap_type: hap_uuid::CHARGING_STATE.to_string(),
                    format: HapFormat::Uint8,
                    perms: perms_r_ev(),
                    unit: None,
                    min_value: Some(0.0),
                    max_value: Some(2.0),
                    min_step: Some(1.0),
                    default_value: json!(0),
                    state_schema: battery_s.clone(),
                    request_schema: None,
                    extract_state: Arc::new(extract_charging_state),
                    encode_write: None,
                },
                CharacteristicRule {
                    hap_type: hap_uuid::STATUS_LOW_BATTERY.to_string(),
                    format: HapFormat::Uint8,
                    perms: perms_r_ev(),
                    unit: None,
                    min_value: Some(0.0),
                    max_value: Some(1.0),
                    min_step: Some(1.0),
                    default_value: json!(0),
                    state_schema: battery_s,
                    request_schema: None,
                    extract_state: Arc::new(extract_status_low_battery),
                    encode_write: None,
                },
            ],
        });

        // Every remaining Apple-defined service and characteristic Wrath can project.
        // Registered last so a characteristic declared by both keeps the historical
        // binding (the mapper de-duplicates by HAP characteristic type, first rule wins).
        crate::parity::register_parity_rules(&mut reg);

        reg
    }

    /// Registers an additional schema-to-HAP projection rule dynamically.
    pub fn register_rule(&mut self, mut rule: SchemaProjectionRule) {
        // A custom projection may strengthen a capability's policy, never weaken it.
        if rule.characteristics.iter().any(|ch| {
            ch.request_schema.is_some() && traits::lookup(ch.state_schema.family())
                .is_some_and(|spec| spec.hap_write_policy() == HapSafetyRequirement::TimedWriteRequired)
        }) {
            rule.safety = SafetyClass::Critical;
        }
        self.rules.push(rule);
    }

    /// Returns every registered projection rule in deterministic registration order.
    pub fn rules(&self) -> &[SchemaProjectionRule] {
        &self.rules
    }

    /// Returns all projection rules matching `thing_schemas` in deterministic registration order.
    pub fn project<'a>(&'a self, thing_schemas: &HashSet<SchemaName>) -> Vec<&'a SchemaProjectionRule> {
        self.rules
            .iter()
            .filter(|rule| rule.matches(thing_schemas))
            .collect()
    }

    /// Returns the deduplicated list of Wrath state schemas observed by registered rules.
    pub fn state_schemas(&self) -> Vec<SchemaName> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for rule in &self.rules {
            for ch in &rule.characteristics {
                if seen.insert(ch.state_schema.clone()) {
                    out.push(ch.state_schema.clone());
                }
            }
        }
        out
    }
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static schema name is valid")
}

/// Normalizes any HAP UUID spelling to the canonical short uppercase hex form,
/// falling back to a trimmed uppercase copy for input that is not a HAP UUID.
pub(crate) fn norm_hap_type(raw: &str) -> String {
    hap_uuid::normalize_uuid(raw).unwrap_or_else(|| raw.trim().to_ascii_uppercase())
}

pub(crate) fn perms_rw_ev() -> Vec<String> {
    vec!["pr".to_string(), "pw".to_string(), "ev".to_string()]
}

pub(crate) fn perms_r_ev() -> Vec<String> {
    vec!["pr".to_string(), "ev".to_string()]
}

/// Optional HAP characteristic attributes that are a **pure function of the HAP
/// characteristic type** (HAP R2 Table 6-9: `valid-values`, `valid-values-range`,
/// `maxLen`, `maxDataLen`).
///
/// They are kept out of [`CharacteristicRule`] on purpose: a rule describes what a Wrath
/// Thing projects, while these describe what Apple Home expects of the characteristic
/// itself, so two Things projecting the same characteristic must advertise the same
/// attribute set.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CharacteristicMetadata {
    /// Enumerated values a controller may write or read, when the type is an enum.
    pub valid_values: Option<Vec<Value>>,
    /// Inclusive `[min, max]` sub-range of the advertised `minValue`/`maxValue`.
    pub valid_values_range: Option<[f64; 2]>,
    /// Maximum length in characters of a `string` characteristic.
    pub max_len: Option<u32>,
    /// Maximum length in bytes of a `data` / `tlv8` characteristic.
    pub max_data_len: Option<u32>,
}

/// Returns the HAP attribute metadata for a characteristic type, in any UUID spelling.
pub fn characteristic_metadata(hap_type: &str) -> CharacteristicMetadata {
    let norm = norm_hap_type(hap_type);
    CharacteristicMetadata {
        valid_values: valid_values_for(&norm),
        valid_values_range: valid_values_range_for(&norm),
        max_len: max_len_for(&norm),
        max_data_len: max_data_len_for(&norm),
    }
}

/// Enumerated HAP values per characteristic type.
///
/// Only types whose HAP definition is a closed enum are listed; anything continuous
/// (temperatures, positions, densities) is left to `minValue` / `maxValue`.
fn valid_values_for(norm: &str) -> Option<Vec<Value>> {
    let values: &[u16] = match norm {
        // Active / On-style two-state characteristics.
        "B0" | "28" | "B6" | "A7" | "77" | "7A" | "79" | "92" | "8E" | "A8" | "AC" | "11A"
        | "D2" | "D6" | "E8" | "1E" | "32" | "6A" | "71" | "36" => &[0, 1],
        // Fan / purifier / humidifier / heater-cooler three-state characteristics.
        "AF" | "A9" | "B4" | "B2" | "73" | "8F" | "72" | "F" => &[0, 1, 2],
        // Four-state characteristics.
        "B3" | "B1" | "1D" | "33" | "D5" => &[0, 1, 2, 3],
        // Security system current state includes `AlarmTriggered`.
        "66" => &[0, 1, 2, 3, 4],
        // Garage door current state includes `Stopped`.
        "E" => &[0, 1, 2, 3, 4],
        // Air quality: unknown / excellent / good / fair / inferior / poor.
        "95" => &[0, 1, 2, 3, 4, 5],
        // Program mode: none / scheduled / active.
        "D1" => &[0, 1, 2],
        // Input device type: other / tv / recording / tuner / playback / audio system / none.
        "DC" => &[0, 1, 2, 3, 4, 5, 6],
        // Input source type: other / home screen / tuner / hdmi / composite / s-video /
        // component / dvi / airplay / usb / application.
        "DB" => &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
        "E2" => &[0, 1, 2, 3, 4, 5, 6, 7],
        "E1" => &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 15],
        "E0" | "137" => &[0, 1, 2],
        _ => return None,
    };
    Some(values.iter().map(|value| json!(*value)).collect())
}

/// Inclusive HAP-valid sub-range for continuous characteristics whose valid range is
/// narrower than (or worth restating alongside) the advertised `minValue`/`maxValue`.
fn valid_values_range_for(norm: &str) -> Option<[f64; 2]> {
    match norm {
        // ColorTemperature is defined in mireds 140..=500.
        "CE" => Some([Mireds::HAP_MIN.into(), Mireds::HAP_MAX.into()]),
        // Percentages.
        "8" | "29" | "119" | "6D" | "7C" | "68" | "AB" | "B5" => Some([0.0, 100.0]),
        // Tilt angles are arcdegrees -90..=90.
        "6C" | "7B" | "6E" | "7D" => Some([-90.0, 90.0]),
        _ => None,
    }
}

/// Maximum string length per characteristic type.
fn max_len_for(norm: &str) -> Option<u32> {
    match norm {
        "20" | "21" | "23" | "30" | "37" | "52" | "E3" => Some(64),
        _ => None,
    }
}

/// Maximum encoded payload length, in bytes, for `data` / `tlv8` characteristics.
fn max_data_len_for(norm: &str) -> Option<u32> {
    match norm {
        // Camera RTP stream management and Adaptive Lighting TLV8 payloads.
        "114" | "115" | "116" | "117" | "118" | "120" | "143" | "144" => Some(1024),
        // Lock Management TLV8 payloads.
        "19" | "1C" => Some(256),
        _ => None,
    }
}

/// Services that must be **linked** to each other on the same accessory.
///
/// Apple Home resolves these groups by IID, not by service order: a `Television` is only
/// usable when its `Input Source` services link back to it, an `Irrigation System` only
/// when its `Valve` services link back to it, and a camera's `Doorbell` only when the
/// camera stream service links to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceLinkGroup {
    /// `Television` (`D8`) with every `Input Source` (`D9`).
    TelevisionInputs,
    /// `Irrigation System` (`CF`) with every `Valve` (`D0`).
    IrrigationValves,
    /// `Camera RTP Stream Management` (`110`) with `Doorbell` (`121`).
    CameraDoorbell,
}

/// Service-level HAP attributes that are a pure function of the HAP service type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ServiceAttributes {
    /// `hidden`: the service exists for the controller but is not user-visible.
    pub hidden: Option<bool>,
    /// The link group this service belongs to, when it must link to sibling services.
    pub link_group: Option<ServiceLinkGroup>,
}

/// Returns the HAP service attributes for a service type, in any UUID spelling.
pub fn service_attributes(service_type: &str) -> ServiceAttributes {
    let norm = norm_hap_type(service_type);
    match norm.as_str() {
        hap_uuid::TELEVISION => ServiceAttributes {
            hidden: None,
            link_group: Some(ServiceLinkGroup::TelevisionInputs),
        },
        hap_uuid::INPUT_SOURCE => ServiceAttributes {
            hidden: None,
            link_group: Some(ServiceLinkGroup::TelevisionInputs),
        },
        hap_uuid::IRRIGATION_SYSTEM => ServiceAttributes {
            hidden: None,
            link_group: Some(ServiceLinkGroup::IrrigationValves),
        },
        hap_uuid::VALVE => ServiceAttributes {
            hidden: None,
            link_group: Some(ServiceLinkGroup::IrrigationValves),
        },
        hap_uuid::CAMERA_RTP_STREAM_MANAGEMENT => ServiceAttributes {
            hidden: None,
            link_group: Some(ServiceLinkGroup::CameraDoorbell),
        },
        hap_uuid::DOORBELL => ServiceAttributes {
            hidden: None,
            link_group: Some(ServiceLinkGroup::CameraDoorbell),
        },
        // `Service Label` is an auxiliary service: it only tells the controller which
        // label index the accessory's services use, so it is never user-visible.
        hap_uuid::SERVICE_LABEL => ServiceAttributes {
            hidden: Some(true),
            link_group: None,
        },
        _ => ServiceAttributes::default(),
    }
}

fn is_lighting_schema(schema: &SchemaName) -> bool {
    let family = schema.family();
    matches!(
        family.strip_suffix(".request").unwrap_or(family),
        "switch" | "brightness" | "color_temp" | "color"
    ) || family.starts_with("light.")
}

/// Non-dimming fixtures have the same On binding as switches. Explicit equipment
/// names in either source take precedence over a lighting name in the other.
fn switch_controls_light(rec: &ThingRecord, name: &str) -> bool {
    // The switch rule already excludes brightness, color and color_temp.
    if rec.schemas_emitted.iter().chain(&rec.schemas_accepted).any(|s| {
        matches!(s.as_str(), "color_hs@1" | "cover@1" | "lock@1" | "thermostat@1" | "fan@1" | "outlet@1")
    }) {
        return false;
    }
    let mut fixture = false;
    for text in [name, rec.primary_path.as_str()] {
        let text = text.to_ascii_lowercase();
        let mut previous = "";
        for word in text.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()) {
            match word {
                "outlet" | "plug" | "fan" | "pump" | "heater" | "coffee" | "kettle" | "charger"
                | "tv" | "speaker" => return false,
                "only" if previous == "switch" => return false,
                "light" | "lights" | "lighting" | "lamp" | "lamps" | "chandelier" | "sconce"
                | "overheads" | "overhead" | "pendant" | "lantern" | "floodlight" | "spotlight"
                | "downlight" | "uplight" | "backlight" => fixture = true,
                "cabinet" if previous == "under" => fixture = true,
                _ => {}
            }
            previous = word;
        }
    }
    fixture
}

/// Information and battery services only describe an accessory.
fn can_be_primary(service_type: &str) -> bool {
    !matches!(
        norm_hap_type(service_type).as_str(),
        hap_uuid::ACCESSORY_INFORMATION | hap_uuid::PROTOCOL_INFORMATION | hap_uuid::BATTERY_SERVICE
    )
}

/// Builds a read-only `0 = NotDetected / 1 = Detected` sensor characteristic
/// (HAP R2 Sections 9.7, 9.18 and 9.30).
fn detected_characteristic(hap_type: &str, state_schema: SchemaName) -> CharacteristicRule {
    CharacteristicRule {
        hap_type: hap_type.to_string(),
        format: HapFormat::Uint8,
        perms: perms_r_ev(),
        unit: None,
        min_value: Some(0.0),
        max_value: Some(1.0),
        min_step: Some(1.0),
        default_value: json!(0),
        state_schema,
        request_schema: None,
        extract_state: Arc::new(extract_detected),
        encode_write: None,
    }
}

/// Reads a boolean-ish JSON value: a JSON boolean, or a number (non-zero = true).
pub(crate) fn as_boolish(value: Option<&Value>) -> Option<bool> {
    match value? {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()).map(|f| f != 0.0),
        _ => None,
    }
}

/// Reads a finite JSON number (integer or float).
pub(crate) fn as_number(value: Option<&Value>) -> Option<f64> {
    value?.as_f64().filter(|f| f.is_finite())
}

/// Reads a JSON string.
pub(crate) fn as_text(value: Option<&Value>) -> Option<&str> {
    value?.as_str()
}

/// Rounds and clamps a finite number into an inclusive `u8` range.
pub(crate) fn round_clamp_u8(value: f64, min: f64, max: f64) -> u8 {
    value.clamp(min, max).round() as u8
}

/// Rounds and clamps a finite number into an inclusive `u16` range.
pub(crate) fn round_clamp_u16(value: f64, min: f64, max: f64) -> u16 {
    value.clamp(min, max).round() as u16
}

fn extract_switch_on(v: &Value) -> Option<Value> {
    v.get("on")
        .or_else(|| v.get("value"))
        .or_else(|| v.get("state"))
        .and_then(Value::as_bool)
        .map(Value::Bool)
}

fn encode_switch_on(v: &Value) -> Option<Value> {
    let on = match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_u64()? != 0,
        _ => return None,
    };
    Some(SwitchCommand { on }.to_value())
}

/// The two `brightness@1` level conventions this bridge has to accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrightnessUnit {
    /// `wrath-adapter-sdk`'s canonical `{"level": 0.0..=1.0}` normalized fraction.
    Normalized,
    /// This crate's historical percentage `{"level": 0..=100}`.
    Percent,
}

/// Reads an explicit brightness unit hint, when the payload carries one.
///
/// An explicit percent hint disambiguates one percent from full brightness.
fn brightness_unit_hint(payload: &Value) -> Option<BrightnessUnit> {
    let hint = payload
        .get("scale")
        .or_else(|| payload.get("unit"))
        .or_else(|| payload.get("level_unit"))
        .and_then(Value::as_str)?
        .trim()
        .to_ascii_lowercase();
    match hint.as_str() {
        "normalized" | "normalised" | "fraction" | "0..1" | "0-1" => Some(BrightnessUnit::Normalized),
        "percent" | "percentage" | "0..100" | "0-100" => Some(BrightnessUnit::Percent),
        _ => None,
    }
}

/// Reconciles a `brightness@1` state payload into a HAP `Brightness` percentage.
///
/// Resolution order, first match wins:
///
/// 1. an explicit `level_normalized` field (`0.0..=1.0`) — the canonical SDK spelling;
/// 2. an explicit `scale` / `unit` / `level_unit` hint of `normalized` or `percent`;
/// 3. Any number in 0..=1 denotes a fraction. Larger legacy levels are percentages.
///
/// Total: a payload with no usable numeric level returns `None` and the characteristic
/// keeps its previous value.
pub fn reconcile_brightness_percent(payload: &Value) -> Option<f64> {
    if let Some(normalized) = as_number(payload.get("level_normalized")) {
        return Some((normalized * 100.0).clamp(0.0, 100.0));
    }
    let raw = payload
        .get("level")
        .or_else(|| payload.get("brightness"))
        .or_else(|| payload.get("value"))?;
    let level = as_number(Some(raw))?;
    if !level.is_finite() {
        return None;
    }
    match brightness_unit_hint(payload) {
        Some(BrightnessUnit::Normalized) => return Some((level * 100.0).clamp(0.0, 100.0)),
        Some(BrightnessUnit::Percent) => return Some(level.clamp(0.0, 100.0)),
        None => {}
    }
    let percent = UnitFloat::try_new(level).map_or(level, |v| v.as_f64() * 100.);
    Some(percent)
}

/// Extracts HAP `Brightness` (a PERCENT `0..=100`) from a `brightness@1` state payload.
///
/// See [`reconcile_brightness_percent`] for how the two coexisting `level` conventions are
/// reconciled. So `75 -> 75`, `75.0 -> 75`, `0.75 -> 75`, `1 -> 100`, `1.0 -> 100`.
fn extract_brightness(v: &Value) -> Option<Value> {
    let level = UnitFloat::from_percent(reconcile_brightness_percent(v)?);
    Some(level.to_percent_u8().into())
}

/// Clamps rather than rejects: a percentage level is a continuous quantity, so an
/// out-of-range HAP write is pinned to the nearest valid level.
///
/// HAP uses whole percentages. Wrath brightness commands use a fraction in 0.0..=1.0.
fn encode_brightness(v: &Value) -> Option<Value> {
    Some(BrightnessCommand::from_percent(as_number(Some(v))?).to_value())
}

fn extract_hue(v: &Value) -> Option<Value> {
    let hue = as_number(v.get("hue").or_else(|| v.get("value")))?;
    Some(HueDegrees::BOUNDS.clamp(hue).into())
}

fn encode_hue(v: &Value) -> Option<Value> {
    let hue = HueDegrees::try_new(as_number(Some(v))?)?;
    Some(ColorCommand::Hue(hue).to_value())
}

/// `color@1` `saturation` (0.0..=1.0) -> HAP `Saturation` (percent).
fn extract_saturation(v: &Value) -> Option<Value> {
    let sat = as_number(v.get("saturation").or_else(|| v.get("value")))?;
    Some(f64::from(UnitFloat::clamped(sat).to_percent_u8()).into())
}

/// HAP `Saturation` write (percent) -> `color@1` `{"saturation": 0.0..=1.0}`.
fn encode_saturation(v: &Value) -> Option<Value> {
    let sat = UnitFloat::try_new(as_number(Some(v))? / 100.)?;
    Some(ColorCommand::Saturation(sat).to_value())
}

/// Extracts HAP `ColorTemperature` in mireds (HAP R2 Section 9.9, 140..=500).
///
/// An explicit `mireds` field wins; otherwise kelvin is converted with
/// `mireds = round(1_000_000 / kelvin)` and clamped to the HAP range.
fn extract_color_temperature(v: &Value) -> Option<Value> {
    let mireds = if let Some(mireds) = as_number(v.get("mireds")) {
        mireds
    } else {
        let kelvin = as_number(v.get("kelvin").or_else(|| v.get("value")))?;
        if kelvin <= 0.0 {
            return None;
        }
        1_000_000.0 / kelvin
    };
    Some(round_clamp_u16(mireds, Mireds::HAP_MIN.into(), Mireds::HAP_MAX.into()).into())
}

/// Encodes a HAP `ColorTemperature` write, emitting BOTH `mireds` and `kelvin`
/// so owners that speak either unit can act on the request.
fn encode_color_temperature(v: &Value) -> Option<Value> {
    let mireds = Mireds::try_hap(as_number(Some(v))?.round() as u16)?;
    Some(ColorTempCommand::from(mireds).to_value())
}

fn extract_temperature(v: &Value) -> Option<Value> {
    v.get("celsius")
        .or_else(|| v.get("temperature"))
        .or_else(|| v.get("value"))
        .and_then(Value::as_f64)
        .map(|t| json!(t))
}

fn extract_humidity(v: &Value) -> Option<Value> {
    v.get("percent")
        .or_else(|| v.get("humidity"))
        .or_else(|| v.get("value"))
        .and_then(Value::as_f64)
        .map(|h| traits::HumidityPercent::BOUNDS.clamp(h).into())
}

fn extract_motion(v: &Value) -> Option<Value> {
    v.get("detected")
        .or_else(|| v.get("motion"))
        .or_else(|| v.get("value"))
        .and_then(Value::as_bool)
        .map(Value::Bool)
}

/// `occupancy@1` -> HAP `OccupancyDetected` (0 = NotOccupied, 1 = Occupied,
/// HAP R2 Section 9.24). Distinct from `MotionDetected`, which is a boolean.
fn extract_occupancy(v: &Value) -> Option<Value> {
    as_boolish(
        v.get("occupied")
            .or_else(|| v.get("occupancy"))
            .or_else(|| v.get("value")),
    )
    .map(|occupied| json!(if occupied { 1u8 } else { 0u8 }))
}

/// Shared `0 = NotDetected / 1 = Detected` extractor for `smoke@1`, `co@1` and `leak@1`.
fn extract_detected(v: &Value) -> Option<Value> {
    as_boolish(v.get("detected").or_else(|| v.get("value")))
        .map(|detected| json!(if detected { 1u8 } else { 0u8 }))
}

fn extract_contact(v: &Value) -> Option<Value> {
    if let Some(state) = v.get("state").and_then(Value::as_u64) {
        return Some(json!(state.min(1)));
    }
    if let Some(contact) = v.get("contact").and_then(Value::as_bool) {
        // HAP: 0 = contact detected (closed), 1 = contact not detected (open)
        return Some(json!(if contact { 0 } else { 1 }));
    }
    if let Some(open) = v.get("open").and_then(Value::as_bool) {
        return Some(json!(if open { 1 } else { 0 }));
    }
    None
}

/// Only confirmed Facts reach this extractor. Preserve jammed and unknown
/// states even when the owner also reports a boolean lock flag.
fn extract_lock_current(v: &Value) -> Option<Value> {
    if let Some(code) = v
        .get("current_state")
        .or_else(|| v.get("state"))
        .and_then(Value::as_u64)
    {
        return Some(json!(code.min(3)));
    }
    if let Some(state) = v
        .get("state")
        .and_then(Value::as_str)
        .and_then(LockState::parse)
    {
        return Some(json!(match state {
            LockState::Unlocked => 0,
            LockState::Locked => 1,
            LockState::Jammed => 2,
            LockState::Unknown => 3,
        }));
    }
    Some(json!(u8::from(v.get("locked")?.as_bool()?)))
}

/// `lock@1` -> HAP `LockTargetState` (0 unsecured, 1 secured, HAP R2 Section 9.20).
fn extract_lock_target(v: &Value) -> Option<Value> {
    if let Some(state) = v.get("target_state").and_then(Value::as_u64) {
        return Some(json!(state.min(1)));
    }
    v.get("locked")
        .and_then(Value::as_bool)
        .map(|locked| json!(if locked { 1 } else { 0 }))
}

fn encode_lock_target(v: &Value) -> Option<Value> {
    let target = v.as_u64().filter(|&n| n <= 1)?;
    let mut request = LockCommand { locked: target == 1 }.to_value();
    // Preserve the HAP target for owners that consume the numeric spelling.
    request["target_state"] = target.into();
    Some(request)
}

fn thermo_mode(raw: &Value) -> Option<u64> {
    if let Some(n) = raw.as_u64() {
        return Some(n.min(3));
    }
    let text = raw.as_str()?;
    Some(match ThermostatMode::parse(text) {
        Some(ThermostatMode::Off) => 0,
        Some(ThermostatMode::Heat) => 1,
        Some(ThermostatMode::Cool) => 2,
        Some(ThermostatMode::Auto) => 3,
        None => match HvacAction::parse(text)? {
            HvacAction::Off | HvacAction::Idle => 0,
            HvacAction::Heating => 1,
            HvacAction::Cooling => 2,
        },
    })
}

// The selected mode is a target, not proof the equipment is running.
fn extract_thermo_current_mode(v: &Value) -> Option<Value> {
    if let Some(action) = v.get(thermostat::HVAC_ACTION).and_then(thermo_mode).filter(|n| *n <= 2) {
        return Some(json!(action));
    }
    let heating = v.get("heating").and_then(Value::as_bool);
    let cooling = v.get("cooling").and_then(Value::as_bool);
    match (heating, cooling) {
        (Some(true), _) => Some(json!(1)),
        (_, Some(true)) => Some(json!(2)),
        (None, None) => v.get("current_mode").and_then(thermo_mode).map(|n| json!(n.min(2))),
        _ => Some(json!(0)),
    }
}

/// `thermostat@1` -> HAP `TargetHeatingCoolingState` (0 off, 1 heat, 2 cool, 3 auto).
fn extract_thermo_target_mode(v: &Value) -> Option<Value> {
    traits::THERMOSTAT.field(thermostat::MODE)?
        .read(v, thermo_mode)
        .map(|(_, n)| json!(n))
}

fn encode_thermo_target_mode(v: &Value) -> Option<Value> {
    let mode = match v.as_u64()? {
        0 => ThermostatMode::Off,
        1 => ThermostatMode::Heat,
        2 => ThermostatMode::Cool,
        3 => ThermostatMode::Auto,
        _ => return None,
    };
    Some(ThermostatCommand::SetMode(mode).to_value())
}

fn extract_thermo_current_temp(v: &Value) -> Option<Value> {
    traits::THERMOSTAT.read_f64(v, thermostat::CURRENT_C).map(|t| json!(t))
}

/// Intersection of the HAP setpoint range (10..=38 C) and home safety (5..=35 C).
use crate::parity::HAP_SETPOINT;

fn extract_thermo_target_temp(v: &Value) -> Option<Value> {
    let temp = traits::THERMOSTAT.read_f64(v, thermostat::TARGET_C)?;
    Some(json!(HAP_SETPOINT.clamp(temp)))
}

fn encode_thermo_target_temp(v: &Value) -> Option<Value> {
    let target = ThermostatSetpointC::try_new(HAP_SETPOINT.clamp(v.as_f64()?))?;
    Some(ThermostatCommand::SetTarget(target).to_value())
}

fn extract_thermo_units(v: &Value) -> Option<Value> {
    let units = v.get(thermostat::DISPLAY_UNITS)?;
    if let Some(n) = units.as_u64() {
        return Some(n.min(1).into());
    }
    Some(match DisplayUnits::parse(units.as_str()?)? {
        DisplayUnits::Celsius => 0.into(),
        DisplayUnits::Fahrenheit => 1.into(),
    })
}

fn encode_thermo_units(v: &Value) -> Option<Value> {
    let units = match v.as_u64()? {
        0 => DisplayUnits::Celsius,
        1 => DisplayUnits::Fahrenheit,
        _ => return None,
    };
    Some(ThermostatCommand::SetDisplayUnits(units).to_value())
}

/// Maps a `cover@1` `state` string onto HAP `CurrentDoorState`
/// (0 Open, 1 Closed, 2 Opening, 3 Closing, 4 Stopped; HAP R2 Section 9.11).
fn door_state_from_str(raw: &str) -> Option<u8> {
    match CoverState::parse(raw)? {
        CoverState::Open => Some(0),
        CoverState::Closed => Some(1),
        CoverState::Opening => Some(2),
        CoverState::Closing => Some(3),
        CoverState::Stopped | CoverState::OpenTimeout | CoverState::ClosedTimeout => Some(4),
        CoverState::Unknown => None,
    }
}

/// `cover@1` -> HAP `CurrentDoorState`.
///
/// `SafetyClass::Critical`: the state is NEVER derived from `position` and never
/// echoed from a pending Apple Home write, so the bridge cannot report a door as
/// open or closed that the owning adapter has not confirmed. Returns `None` when
/// no usable `state` field is present.
fn extract_current_door_state(v: &Value) -> Option<Value> {
    if let Some(state) = as_text(v.get("state")) {
        return door_state_from_str(state).map(|n| json!(n));
    }
    // Tolerate an already HAP-encoded numeric state, but nothing else.
    let numeric = as_number(v.get("state").or_else(|| v.get("current_state")))?;
    if !(0.0..=4.0).contains(&numeric) {
        return None;
    }
    Some(json!(numeric.round() as u8))
}

/// `cover@1` -> HAP `TargetDoorState` (0 Open, 1 Closed; HAP R2 Section 9.32).
///
/// A door that reports no `target_state` is going where its `state` says: a door opened from
/// the hub, or by its wall button, reports `opening` then `open`, and that is its target too,
/// so Apple Home never waits for it to reach an older one. A stopped door says nothing about
/// a target.
fn extract_target_door_state(v: &Value) -> Option<Value> {
    let target = v.get("target_state");
    if let Some(state) = as_text(target.or_else(|| v.get("state"))) {
        return match CoverState::parse(state)? {
            CoverState::Open => Some(0.into()),
            CoverState::Closed => Some(1.into()),
            CoverState::Opening if target.is_none() => Some(0.into()),
            CoverState::Closing if target.is_none() => Some(1.into()),
            CoverState::Opening | CoverState::Closing | CoverState::Stopped
            | CoverState::OpenTimeout | CoverState::ClosedTimeout | CoverState::Unknown => None,
        };
    }
    let numeric = as_number(target)?;
    if !(0.0..=1.0).contains(&numeric) {
        return None;
    }
    Some((numeric.round() as u8).into())
}

/// HAP `TargetDoorState` write -> the `cover@1` contract's `{"action": "open"|"close"}`,
/// which every integration with a garage door takes.
///
/// This only produces a Wrath Request; whether the door moves is decided by the
/// owning adapter and wrath-core's Critical `Ask`/pin machinery.
fn encode_target_door_state(v: &Value) -> Option<Value> {
    let numeric = as_number(Some(v))?;
    if !(0.0..=1.0).contains(&numeric) {
        return None;
    }
    let action = if numeric.round() == 0. {
        CoverAction::Open
    } else {
        CoverAction::Close
    };
    Some(CoverCommand::Action(action).to_value())
}

fn extract_obstruction(v: &Value) -> Option<Value> {
    as_boolish(v.get("obstructed").or_else(|| v.get("obstruction"))).map(Value::Bool)
}

/// `blind@1` `position` (`0.0` fully closed to `1.0` fully open) -> HAP `CurrentPosition`
/// (whole percent, 100 fully open).
fn extract_current_position(v: &Value) -> Option<Value> {
    let position = as_number(v.get("position").or_else(|| v.get("value")))?;
    Some(UnitFloat::clamped(position).to_percent_u8().into())
}

/// `blind@1` `target_position` (a fraction) -> HAP `TargetPosition` (whole percent).
///
/// A blind that reports no `target_position` and is not moving is where it was sent: its
/// `position` is its target, so a blind moved from the hub or by hand is not shown as still
/// on its way to an older one.
fn extract_target_position(v: &Value) -> Option<Value> {
    let position = match as_number(v.get("target_position")) {
        Some(target) => target,
        None => {
            let moving = as_text(v.get("state"))
                .is_some_and(|state| !matches!(state.trim().to_ascii_lowercase().as_str(), "stopped" | ""));
            if moving {
                return None;
            }
            as_number(v.get("position"))?
        }
    };
    Some(UnitFloat::clamped(position).to_percent_u8().into())
}

/// `blind@1` `state` -> HAP `PositionState`
/// (0 Decreasing, 1 Increasing, 2 Stopped; HAP R2 Section 9.27).
fn extract_position_state(v: &Value) -> Option<Value> {
    let state = as_text(v.get("state"))?;
    match state.trim().to_ascii_lowercase().as_str() {
        "closing" | "decreasing" => Some(json!(0u8)),
        "opening" | "increasing" => Some(json!(1u8)),
        "stopped" => Some(json!(2u8)),
        _ => None,
    }
}

/// HAP `TargetPosition` write (whole percent) -> `blind@1` `{"target_position": fraction}`.
fn encode_target_position(v: &Value) -> Option<Value> {
    let position = UnitFloat::try_new(as_number(Some(v))?.round() / 100.)?;
    Some(CoverCommand::SetPosition(position).to_blind_value())
}

fn extract_fan_active(v: &Value) -> Option<Value> {
    as_boolish(
        v.get("on")
            .or_else(|| v.get("active"))
            .or_else(|| v.get("value")),
    )
    .map(|on| json!(if on { 1u8 } else { 0u8 }))
}

fn extract_fan_speed(v: &Value) -> Option<Value> {
    let speed = as_number(
        v.get("speed")
            .or_else(|| v.get("rotation_speed"))
            .or_else(|| v.get("value")),
    )?;
    Some(Percent::BOUNDS.clamp(speed).into())
}

fn encode_fan_active(v: &Value) -> Option<Value> {
    let numeric = as_number(Some(v))?;
    if !(0.0..=1.0).contains(&numeric) {
        return None;
    }
    Some(FanCommand::SetOn(numeric.round() == 1.).to_value())
}

fn encode_fan_speed(v: &Value) -> Option<Value> {
    let speed = Percent::try_new(as_number(Some(v))?)?;
    Some(FanCommand::SetSpeed(speed).to_value())
}

fn extract_outlet_in_use(v: &Value) -> Option<Value> {
    as_boolish(v.get("in_use").or_else(|| v.get("inuse"))).map(Value::Bool)
}

/// Maps a `security_system@1` state string onto the HAP encoding
/// (0 StayArm, 1 AwayArm, 2 NightArm, 3 Disarmed, 4 AlarmTriggered;
/// HAP R2 Section 9.12).
fn security_state_from_str(raw: &str) -> Option<u8> {
    Some(match SecurityState::parse(raw)? {
        SecurityState::ArmedHome => 0,
        SecurityState::ArmedAway => 1,
        SecurityState::ArmedNight => 2,
        SecurityState::Disarmed => 3,
        SecurityState::Alarm => 4,
    })
}

fn extract_security_current(v: &Value) -> Option<Value> {
    if let Some(state) = as_text(v.get("state").or_else(|| v.get("current_state"))) {
        return security_state_from_str(state).map(|n| json!(n));
    }
    let numeric = as_number(v.get("state").or_else(|| v.get("current_state")))?;
    if !(0.0..=4.0).contains(&numeric) {
        return None;
    }
    Some(json!(numeric.round() as u8))
}

/// `TargetSecuritySystemState` has no alarm value (HAP R2 Section 9.34), so an
/// `alarm` target is rejected rather than mapped.
///
/// A panel that reports no `target_state` was set to the mode its `state` says: armed or
/// disarmed from the hub or its keypad, that mode is the target too. A triggered alarm says
/// nothing about the target (it stays armed).
fn extract_security_target(v: &Value) -> Option<Value> {
    if let Some(state) = as_text(v.get("target_state")) {
        return security_state_from_str(state)
            .filter(|&n| n <= 3)
            .map(|n| json!(n));
    }
    if v.get("target_state").is_none() {
        return extract_security_current(v)
            .and_then(|current| current.as_u64())
            .filter(|&n| n <= 3)
            .map(|n| json!(n));
    }
    let numeric = as_number(v.get("target_state"))?;
    if !(0.0..=3.0).contains(&numeric) {
        return None;
    }
    Some(json!(numeric.round() as u8))
}

fn encode_security_target(v: &Value) -> Option<Value> {
    let state = as_number(Some(v))?.round();
    if !(0.0..=3.0).contains(&state) {
        return None;
    }
    let target = match state as u8 {
        0 => SecurityTarget::ArmedHome,
        1 => SecurityTarget::ArmedAway,
        2 => SecurityTarget::ArmedNight,
        _ => SecurityTarget::Disarmed,
    };
    Some(target.to_value())
}

fn extract_battery_level(v: &Value) -> Option<Value> {
    let level = as_number(
        v.get("level")
            .or_else(|| v.get("percent"))
            .or_else(|| v.get("value")),
    )?;
    Some(json!(round_clamp_u8(level, 0.0, 100.0)))
}

/// `battery@1` `charging` -> HAP `ChargingState`
/// (0 NotCharging, 1 Charging, 2 NotChargeable; HAP R2 Section 9.8).
fn extract_charging_state(v: &Value) -> Option<Value> {
    as_boolish(v.get("charging")).map(|charging| json!(if charging { 1u8 } else { 0u8 }))
}

/// `battery@1` `low` -> HAP `StatusLowBattery`
/// (0 Normal, 1 Low; HAP R2 Section 9.31). Never inferred from the level.
fn extract_status_low_battery(v: &Value) -> Option<Value> {
    as_boolish(v.get("low")).map(|low| json!(if low { 1u8 } else { 0u8 }))
}

/// Bridge root metadata exposed on `AID = 1` (`Accessory Information` service).
#[derive(Debug, Clone)]
pub struct BridgeMetadata {
    pub name: String,
    pub manufacturer: String,
    pub model: String,
    pub serial_number: String,
    pub firmware_revision: String,
}

impl Default for BridgeMetadata {
    fn default() -> Self {
        Self {
            name: "Wrath Bridge".to_string(),
            manufacturer: "Wrath".to_string(),
            model: "Wrath-Bridge".to_string(),
            serial_number: "WRATH-BRIDGE-0001".to_string(),
            firmware_revision: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

/// Serialized HAP Characteristic object (`GET /accessories`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HapCharacteristicJson {
    pub iid: u64,
    #[serde(rename = "type")]
    pub hap_type: String,
    pub perms: Vec<String>,
    pub format: HapFormat,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<HapUnit>,
    #[serde(rename = "minValue", skip_serializing_if = "Option::is_none")]
    pub min_value: Option<f64>,
    #[serde(rename = "maxValue", skip_serializing_if = "Option::is_none")]
    pub max_value: Option<f64>,
    #[serde(rename = "minStep", skip_serializing_if = "Option::is_none")]
    pub min_step: Option<f64>,
    /// Enumerated values a controller may use (HAP R2 Table 6-9 `valid-values`).
    #[serde(
        rename = "valid-values",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub valid_values: Option<Vec<Value>>,
    /// Inclusive `[min, max]` valid range (HAP R2 Table 6-9 `valid-values-range`).
    #[serde(
        rename = "valid-values-range",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub valid_values_range: Option<[f64; 2]>,
    /// Maximum string length (HAP R2 Table 6-9 `maxLen`).
    #[serde(rename = "maxLen", default, skip_serializing_if = "Option::is_none")]
    pub max_len: Option<u32>,
    /// Maximum `data` / `tlv8` payload length in bytes (HAP R2 Table 6-9 `maxDataLen`).
    #[serde(rename = "maxDataLen", default, skip_serializing_if = "Option::is_none")]
    pub max_data_len: Option<u32>,
}

/// Serialized HAP Service object (`GET /accessories`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HapServiceJson {
    pub iid: u64,
    #[serde(rename = "type")]
    pub hap_type: String,
    pub characteristics: Vec<HapCharacteristicJson>,
    /// Marks this service as the accessory's primary service (HAP R2 Table 6-8).
    ///
    /// HAP treats the first non-`Accessory Information` service as primary; emitting it
    /// explicitly keeps a controller from having to guess after a topology change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary: Option<bool>,
    /// Marks a service that exists for the controller but is not user-visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    /// IIDs of the sibling services this service must be linked to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked: Option<Vec<u64>>,
}

/// Serialized HAP Accessory object (`GET /accessories`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HapAccessoryJson {
    pub aid: u64,
    pub services: Vec<HapServiceJson>,
}

/// Resolved Wrath Request target generated from a HAP `PUT /characteristics` write.
#[derive(Debug, Clone)]
pub struct WrathWriteTarget {
    pub thing_id: ThingId,
    pub path: Path,
    pub request_schema: SchemaName,
    pub payload: Value,
}

/// Outcome of resolving a HAP characteristic write.
#[derive(Debug, Clone)]
pub enum WriteResolution {
    /// Target maps to a Wrath Thing Request that must be dispatched through `wrath-core`.
    WrathRequest(WrathWriteTarget),
    /// Local read of the zone's transition control, with no bus actuation.
    TransitionRead,
    /// Target is an Accessory `Identify` characteristic (handled by bridge identify event).
    Identify { aid: u64, thing_id: Option<ThingId> },
    /// Characteristic is missing, read-only, or value is invalid.
    Error(HapStatus),
}

#[derive(Clone)]
struct LiveCharacteristic {
    iid: u64,
    hap_type: String,
    perms: Vec<String>,
    format: HapFormat,
    unit: Option<HapUnit>,
    min_value: Option<f64>,
    max_value: Option<f64>,
    min_step: Option<f64>,
    value: Option<Value>,
    binding: Option<WrathBinding>,
    /// `true` when a HAP controller must open a Timed Write (`PUT /prepare`) before
    /// writing this characteristic: it belongs to a [`SafetyClass::Critical`] projection
    /// and is writable. See [`BridgeMapper::requires_timed_write`].
    requires_timed_write: bool,
}

#[derive(Clone)]
struct WrathBinding {
    state_schema: SchemaName,
    request_schema: Option<SchemaName>,
    extract_state: StateExtractor,
    encode_write: Option<WriteEncoder>,
    /// `true` when a correlated Wrath `Response` must never move this characteristic:
    /// it belongs to a [`SafetyClass::Critical`] rule and is not explicitly classified as
    /// safe to update from a reply to the bridge's own write. Facts are unaffected.
    /// See [`suppress_critical_response_update`].
    suppress_response_updates: bool,
}

#[derive(Clone)]
struct LiveService {
    iid: u64,
    hap_type: String,
    characteristics: Vec<LiveCharacteristic>,
}

#[derive(Clone)]
struct LiveAccessory {
    aid: u64,
    thing_id: Option<ThingId>,
    sibling_availability: Option<ThingId>,
    primary_path: Option<Path>,
    services: Vec<LiveService>,
}

#[derive(Debug, PartialEq)]
struct CharacteristicSignature {
    iid: u64,
    hap_type: String,
    format: HapFormat,
    min_value: Option<f64>,
    max_value: Option<f64>,
    min_step: Option<f64>,
}

/// Snapshot of the bridged accessory database used to detect topology changes.
///
/// Changes to a characteristic's format or range also require controllers to
/// re-read `GET /accessories` even when every IID stays the same.
///
/// It also carries the `Accessory Information` values (name, maker, model, serial), so renaming a
/// device in Wrath bumps `c#` and Apple Home reads the new name without pairing again.
type TopologySignature = Vec<(
    u64,
    Option<ThingId>,
    Vec<(u64, String, Vec<CharacteristicSignature>)>,
    Vec<Option<Value>>,
)>;

/// Change recorded by [`BridgeMapper::sync_things`] for the owner to persist off-thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingAidWrite {
    /// `thing_id` was newly assigned `aid`; the assignment must be persisted so the AID stays
    /// stable across restarts.
    Assign {
        /// The Wrath Thing that was assigned an AID.
        thing_id: ThingId,
        /// The HAP accessory instance id allocated for `thing_id`.
        aid: u64,
    },
    /// `aid` was retired by explicitly excluding its Thing.
    Remove {
        /// The Thing that previously held `aid`, when it is still known.
        thing_id: Option<ThingId>,
        /// The reclaimed HAP accessory instance id.
        aid: u64,
    },
}

impl PendingAidWrite {
    /// Returns the AID this pending write refers to.
    pub fn aid(&self) -> u64 {
        match self {
            Self::Assign { aid, .. } | Self::Remove { aid, .. } => *aid,
        }
    }
}

type CachedValues = HashMap<(String, String), Value>;

// A name change can move the same switch fact between Switch and Lightbulb.
// Keep its last known On value through either transition.
fn cache_key(service: &str, characteristic: &str, schema: &SchemaName) -> (String, String) {
    let service = match (service, characteristic, schema.as_str()) {
        (hap_uuid::LIGHTBULB, hap_uuid::ON, "switch@1") => hap_uuid::SWITCH,
        _ => service,
    };
    (service.to_owned(), characteristic.to_owned())
}

/// Dynamic stateful mapper synchronizing Wrath `ThingRecord`s and live `Event`s
/// with HAP Bridge accessories (`AID = 1` + `AID = 2..=149`).
#[derive(Clone)]
pub struct BridgeMapper {
    metadata: BridgeMetadata,
    registry: Arc<ProjectionRegistry>,
    /// Include virtual groups as accessories on the next topology sync.
    pub include_groups: bool,
    /// Skip matching primary paths on the next topology sync.
    pub exclude: Arc<[PathGlob]>,
    persist_aids: bool,
    /// How this accessory presents itself: a `ci=2` bridge with bridged accessories, or a
    /// single standalone accessory (camera, doorbell, television).
    mode: BridgeMode,
    ledger: Arc<BTreeMap<ThingId, PersistedAidEntry>>,
    hydrating: HashSet<ThingId>,
    next_aid: u64,
    // A snapshot shares unchanged accessories. Only the device receiving a fact is copied.
    accessories: BTreeMap<u64, Arc<LiveAccessory>>,
    /// Preserves latest known characteristic values per `(ThingId, hap_service_type, hap_char_type)`
    /// across topology refreshes. Both type components are stored as normalized
    /// short HAP UUIDs.
    cached_values: HashMap<ThingId, Arc<CachedValues>>,
    /// Things without a reachability report are readable by default.
    unavailable: HashSet<ThingId>,
    /// `ThingId -> AID` persistence changes recorded by [`BridgeMapper::sync_things`] and not
    /// yet taken by [`BridgeMapper::take_pending_aid_writes`].
    ///
    /// Only populated when the mapper was built with [`BridgeMapper::with_store`]: a mapper
    /// without a store has nothing to persist, exactly as before.
    pending_aid_writes: Vec<PendingAidWrite>,
    /// Number of projectable Things the last [`BridgeMapper::sync_things`] could not bridge
    /// because every HAP accessory slot was taken. Read with
    /// [`BridgeMapper::dropped_thing_count`].
    dropped_things: usize,
    /// Names, makers and models of the devices, from the facts that carry them.
    labels: Arc<crate::labels::DeviceLabels>,
}

impl BridgeMapper {
    pub fn new(metadata: BridgeMetadata, registry: ProjectionRegistry) -> Self {
        Self::new_with_mode(metadata, registry, BridgeMode::Bridge)
    }

    /// Creates a `BridgeMapper` in an explicit [`BridgeMode`].
    ///
    /// [`BridgeMode::Standalone`] projects exactly one Wrath Thing as the accessory itself
    /// at `AID = 1` (no `ci=2` bridge root), which is what Apple Home requires for
    /// cameras, doorbells and televisions.
    pub fn new_with_mode(
        metadata: BridgeMetadata,
        registry: ProjectionRegistry,
        mode: BridgeMode,
    ) -> Self {
        let mut mapper = Self {
            metadata,
            registry: Arc::new(registry),
            include_groups: false,
            exclude: Arc::default(),
            persist_aids: false,
            mode,
            ledger: Arc::default(),
            hydrating: HashSet::new(),
            next_aid: MIN_BRIDGED_AID,
            accessories: BTreeMap::new(),
            cached_values: HashMap::new(),
            unavailable: HashSet::new(),
            pending_aid_writes: Vec::new(),
            dropped_things: 0,
            labels: Arc::default(),
        };
        mapper.insert_root_for_mode();
        mapper
    }

    /// Creates a `BridgeMapper` backed by `store` so `ThingId -> AID` assignments
    /// persist across restarts even when the mounted Thing set changes.
    ///
    /// The ledger is read once at construction. After discovery the owner commits
    /// [`BridgeMapper::ledger`] and the topology fingerprint together off-thread.
    pub fn with_store(
        metadata: BridgeMetadata,
        registry: ProjectionRegistry,
        store: Arc<dyn PairingStore>,
    ) -> Self {
        Self::with_store_and_mode(metadata, registry, store, BridgeMode::Bridge)
    }

    /// [`BridgeMapper::with_store`] in an explicit [`BridgeMode`].
    pub fn with_store_and_mode(
        metadata: BridgeMetadata,
        registry: ProjectionRegistry,
        store: Arc<dyn PairingStore>,
        mode: BridgeMode,
    ) -> Self {
        let mut labels = crate::labels::DeviceLabels::default();
        let ledger: BTreeMap<_, _> = store
            .load_ledger()
            .into_iter()
            .map(|entry| {
                if let Some(label) = &entry.label {
                    labels.restore(entry.thing_id, label);
                }
                (entry.thing_id, entry)
            })
            .collect();
        let next_aid = ledger
            .values()
            .map(|entry| entry.aid)
            .filter(|&a| (MIN_BRIDGED_AID..=MAX_BRIDGED_AID).contains(&a))
            .max()
            .map(|m| (m + 1).min(MAX_BRIDGED_AID + 1))
            .unwrap_or(MIN_BRIDGED_AID);

        Self {
            persist_aids: true,
            ledger: Arc::new(ledger),
            labels: Arc::new(labels),
            next_aid,
            ..Self::new_with_mode(metadata, registry, mode)
        }
    }

    /// Returns the mode this mapper was built with.
    pub fn mode(&self) -> BridgeMode {
        self.mode
    }

    /// Inserts the `ci=2` bridge root at `AID = 1` when this is a bridge.
    ///
    /// A standalone accessory has no bridge root: the projected Thing *is* the accessory
    /// and takes `AID = 1` itself, so an empty accessory table is the correct initial state.
    fn insert_root_for_mode(&mut self) {
        if self.mode.is_bridge() {
            self.accessories
                .insert(BRIDGE_ROOT_AID, Arc::new(self.build_root_accessory()));
        }
    }

    /// Takes in a fact that says what a device is called or who made it (see
    /// [`crate::labels::LABEL_SCHEMAS`]). Returns `true` when what Apple Home shows may have
    /// changed; the caller then refreshes the accessories, which bumps `c#` if it did.
    pub fn apply_label_fact(&mut self, thing_id: ThingId, schema: &SchemaName, payload: &Value) -> bool {
        Arc::make_mut(&mut self.labels).apply(thing_id, schema.as_str(), payload)
    }

    /// Takes every [`PendingAidWrite`] recorded since the last call, leaving the queue empty.
    ///
    /// The caller is responsible for applying the returned changes to its [`PairingStore`]
    /// on a blocking worker.
    pub fn take_pending_aid_writes(&mut self) -> Vec<PendingAidWrite> {
        std::mem::take(&mut self.pending_aid_writes)
    }

    fn build_root_accessory(&self) -> LiveAccessory {
        let info = LiveService {
            iid: 1,
            hap_type: hap_uuid::ACCESSORY_INFORMATION.to_string(),
            characteristics: vec![
                static_write_only(2, hap_uuid::IDENTIFY, HapFormat::Bool),
                static_read_only(3, hap_uuid::MANUFACTURER, json!(self.metadata.manufacturer)),
                static_read_only(4, hap_uuid::MODEL, json!(self.metadata.model)),
                static_read_only(5, hap_uuid::NAME, json!(self.metadata.name)),
                static_read_only(6, hap_uuid::SERIAL_NUMBER, json!(self.metadata.serial_number)),
                static_read_only(
                    7,
                    hap_uuid::FIRMWARE_REVISION,
                    json!(self.metadata.firmware_revision),
                ),
            ],
        };
        let proto = LiveService {
            iid: 8,
            hap_type: hap_uuid::PROTOCOL_INFORMATION.to_string(),
            characteristics: vec![static_read_only(9, hap_uuid::VERSION, json!("1.1.0"))],
        };
        LiveAccessory {
            aid: BRIDGE_ROOT_AID,
            thing_id: None,
            sibling_availability: None,
            primary_path: None,
            services: vec![info, proto],
        }
    }

    /// Synchronizes the bridged accessory table against a live snapshot of visible Wrath `ThingRecord`s.
    ///
    /// Returns `true` if the accessory topology changed (caller should bump mDNS `c#`).
    ///
    /// Things that cannot be bridged because the HAP accessory cap (`AID = 2..=149`) is
    /// exhausted are **not** silently lost: their number is recorded for
    /// [`BridgeMapper::dropped_thing_count`] and logged with `tracing::warn!`.
    ///
    /// Performs no I/O. A persistent bridge keeps absent devices unreachable until
    /// remount. Only explicit exclusion retires their reserved slots. Commit the
    /// complete ledger even when the only change is new projection metadata.
    pub fn sync_things(&mut self, records: &[ThingRecord]) -> bool {
        let missing = self.placeholders(records);
        let mut sorted: Vec<&ThingRecord> = records.iter().chain(&missing).collect();
        sorted.sort_by(|a, b| a.primary_path.cmp(&b.primary_path));

        let prev_signature = self.topology_signature();

        let mut new_accessories = BTreeMap::new();
        if self.mode.is_bridge() {
            new_accessories.insert(BRIDGE_ROOT_AID, Arc::new(self.build_root_accessory()));
        }

        let paths: HashSet<_> = records.iter().map(|r| r.primary_path.as_str()).collect();
        let parents: HashSet<_> = paths
            .iter()
            .filter_map(|path| path.rsplit_once('/').map(|(parent, _)| parent))
            .collect();
        let mut availability_by_parent = HashMap::new();
        let registry = Arc::clone(&self.registry);
        let mut eligible = Vec::new();
        let mut removed_excluded = false;
        for rec in sorted {
            if self.exclude.iter().any(|glob| glob.matches(&rec.primary_path)) {
                // After a restart the old AID may be the only evidence of a removal.
                // Retire it once so even an empty bridge announces the new c#.
                if let Some(entry) = Arc::make_mut(&mut self.ledger).remove(&rec.thing_id) {
                    let aid = entry.aid;
                    self.hydrating.remove(&rec.thing_id);
                    removed_excluded = true;
                    self.cached_values.remove(&rec.thing_id);
                    if self.persist_aids {
                        self.pending_aid_writes.push(PendingAidWrite::Remove {
                            thing_id: Some(rec.thing_id),
                            aid,
                        });
                    }
                }
                continue;
            }
            // The system and adapter namespaces describe the hub, not its devices.
            let path = rec.primary_path.as_str();
            if path.starts_with("/system/") || path.starts_with("/adapters/") {
                continue;
            }

            // Zigbee reports reachability on a sibling of the device's channels.
            if let Some(parent) = path.strip_suffix("/availability") {
                if rec.schemas_emitted.iter().any(|s| s.as_str() == "availability@1") {
                    availability_by_parent.insert(parent, rec);
                }
            }

            let mut all_schemas: HashSet<SchemaName> = HashSet::new();
            all_schemas.extend(rec.schemas_emitted.iter().cloned());
            all_schemas.extend(rec.schemas_accepted.iter().cloned());

            // Live hierarchy filters depend on which siblings have mounted so far.
            // The stored device has already passed them.
            if self.is_placeholder(rec.thing_id) {
                eligible.push((rec, registry.project(&all_schemas)));
                continue;
            }

            // A scene, environment feed or integration status is not an accessory.
            // A real device can also report these facts or be named "status".
            let status_path = path.ends_with("/status");
            let mut device_schemas = all_schemas.iter().filter(|schema| {
                !matches!(schema.family(), "availability" | "name" | "identify" | "identify.request")
            });
            let device = device_schemas.clone().any(|schema| match schema.family() {
                "scene" | "sun" | "weather" => false,
                family if status_path => !matches!(
                    family.rsplit('.').next(),
                    Some("status" | "health" | "availability")
                ),
                _ => true,
            });
            if !device {
                continue;
            }
            if !self.include_groups {
                let explicit_group = device_schemas.clone().any(|schema| {
                    let family = schema.family();
                    family.starts_with("group.") || family == "speaker.group"
                });
                // Some groups speak only their members' lighting schemas. A path
                // alone is not enough: a sprinkler valve also lives under zones.
                let container = matches!(path.rsplit('/').nth(1), Some("rooms" | "zones" | "groups"))
                    || parents.contains(path);
                if explicit_group || (container && device_schemas.clone().all(is_lighting_schema)) {
                    continue;
                }
            }
            let rules = registry.project(&all_schemas);
            if rules.is_empty() {
                continue;
            }
            if !rules.iter().any(|r| can_be_primary(&r.service_type)) {
                // A dedicated battery monitor is a device. A channel below another
                // Thing or named for its battery is only a part of that device.
                let monitor = !status_path
                    && device_schemas.all(|s| s.as_str() == "battery@1")
                    && path.rsplit_once('/').is_some_and(|(parent, leaf)| {
                        !paths.contains(parent)
                            && !leaf.split(['-', '_']).any(|part| part == "battery")
                    });
                if !monitor {
                    continue;
                }
            }
            eligible.push((rec, rules));
        }

        // Collect all currently active ThingIds BEFORE allocating so slot reclamation
        // can never steal a persisted AID from another active Thing later in the list.
        let mut active_thing_ids: HashSet<ThingId> =
            eligible.iter().map(|(rec, _)| rec.thing_id).collect();

        let mut dropped_at_cap = 0usize;

        if self.mode.is_standalone() {
            // A standalone accessory IS the Thing: exactly one projectable Thing becomes
            // the accessory at `AID = 1`. Everything else is counted as dropped so an
            // operator learns about it instead of losing it silently.
            if let Some((rec, rules)) = eligible.first() {
                let mut entry = PersistedAidEntry::new(rec.thing_id, BRIDGE_ROOT_AID);
                let mut acc = self.build_bridged_accessory(
                    &mut entry, rec, rules, &availability_by_parent,
                );
                // A standalone accessory is a complete HAP accessory, so it carries its own
                // `Protocol Information` service in addition to `Accessory Information`.
                let next_iid = acc
                    .services
                    .iter()
                    .flat_map(|svc| svc.characteristics.iter().map(|ch| ch.iid))
                    .max()
                    .unwrap_or(0)
                    + 1;
                acc.services.push(LiveService {
                    iid: next_iid,
                    hap_type: hap_uuid::PROTOCOL_INFORMATION.to_string(),
                    characteristics: vec![static_read_only(
                        next_iid + 1,
                        hap_uuid::VERSION,
                        json!("1.1.0"),
                    )],
                });

                let previous = self.ledger.get(&rec.thing_id).map(|e| e.aid);
                let ledger = Arc::make_mut(&mut self.ledger);
                ledger.clear();
                ledger.insert(rec.thing_id, entry);
                if self.persist_aids && previous != Some(BRIDGE_ROOT_AID) {
                    self.pending_aid_writes.push(PendingAidWrite::Assign {
                        thing_id: rec.thing_id,
                        aid: BRIDGE_ROOT_AID,
                    });
                }
                new_accessories.insert(BRIDGE_ROOT_AID, Arc::new(acc));
            }
            dropped_at_cap = eligible.len().saturating_sub(1);
        } else {
            for (rec, rules) in &eligible {
                let mut entry = match Arc::make_mut(&mut self.ledger).remove(&rec.thing_id) {
                    Some(saved) if self.persist_aids => saved,
                    Some(saved) => PersistedAidEntry::new(rec.thing_id, saved.aid),
                    None => {
                        let Some(aid) = self.allocate_aid(&active_thing_ids) else {
                            // Later records may already own a slot.
                            dropped_at_cap += 1;
                            continue;
                        };
                        if self.persist_aids {
                            self.pending_aid_writes.push(PendingAidWrite::Assign {
                                thing_id: rec.thing_id,
                                aid,
                            });
                        }
                        PersistedAidEntry::new(rec.thing_id, aid)
                    }
                };
                let aid = entry.aid;
                let acc =
                    self.build_bridged_accessory(&mut entry, rec, rules, &availability_by_parent);
                Arc::make_mut(&mut self.ledger).insert(rec.thing_id, entry);
                new_accessories.insert(aid, Arc::new(acc));
            }
        }

        // Reachability sources need no accessory slot, but their facts survive a refresh.
        active_thing_ids.extend(availability_by_parent.into_values().map(|rec| rec.thing_id));
        self.unavailable.retain(|id| active_thing_ids.contains(id));
        self.dropped_things = dropped_at_cap;
        if dropped_at_cap > 0 {
            tracing::warn!(
                dropped_things = dropped_at_cap,
                bridged_capacity = MAX_BRIDGED_AID - MIN_BRIDGED_AID + 1,
                "Apple Home takes no more accessories, so some devices are not shown there"
            );
        }

        self.accessories = new_accessories;
        removed_excluded || self.topology_signature() != prev_signature
    }

    /// Number of projectable Wrath Things the last [`BridgeMapper::sync_things`] could not
    /// bridge because every HAP accessory slot (`AID = 2..=149`) was already taken.
    ///
    /// `0` when everything projected; `0` as well before the first sync. A non-zero value
    /// is also reported through `tracing::warn!`, so an operator learns about the overflow
    /// instead of silently losing Things.
    pub fn dropped_thing_count(&self) -> usize {
        self.dropped_things
    }

    fn build_bridged_accessory(
        &self,
        entry: &mut PersistedAidEntry,
        rec: &ThingRecord,
        rules: &[&SchemaProjectionRule],
        availability_by_parent: &HashMap<&str, &ThingRecord>,
    ) -> LiveAccessory {
        // The primary service determines the device kind.
        let kind = rules
            .iter()
            .find(|r| can_be_primary(&r.service_type))
            .map_or_else(|| "Device".to_string(), |r| crate::labels::kind_words(&r.name));
        let label = entry.label.as_ref().filter(|_| self.is_placeholder(rec.thing_id))
            .map(|saved| saved.accessory_label(rec.thing_id))
            .unwrap_or_else(|| self.labels.label(rec.thing_id, rec.primary_path.as_str(), &kind));

        if self.persist_aids && self.mode.is_bridge() && !self.is_placeholder(rec.thing_id) {
            entry.record(rec, &label);
        }
        let mut services = Vec::with_capacity(1 + rules.len());
        services.push(LiveService {
            iid: 1,
            hap_type: hap_uuid::ACCESSORY_INFORMATION.to_string(),
            characteristics: vec![
                static_write_only(2, hap_uuid::IDENTIFY, HapFormat::Bool),
                static_read_only(3, hap_uuid::MANUFACTURER, json!(label.manufacturer)),
                static_read_only(4, hap_uuid::MODEL, json!(label.model)),
                static_read_only(5, hap_uuid::NAME, json!(label.name)),
                static_read_only(6, hap_uuid::SERIAL_NUMBER, json!(label.serial_number)),
                static_read_only(
                    7,
                    hap_uuid::FIRMWARE_REVISION,
                    json!(self.metadata.firmware_revision),
                ),
            ],
        });

        // Characteristics of SafetyClass::Critical rules that a correlated Response must
        // never move. Collected from EVERY matched rule (not only the first one contributing
        // a characteristic to a merged service) so a critical current state cannot be
        // smuggled in behind a Standard rule that happens to declare the same type.
        let mut response_suppressed: HashSet<(String, String)> = HashSet::new();
        for rule in rules {
            if !is_critical_rule(rule) {
                continue;
            }
            let rule_service = norm_hap_type(&rule.service_type);
            for ch in &rule.characteristics {
                if suppress_critical_response_update(rule.safety, &ch.hap_type) {
                    response_suppressed.insert((
                        rule_service.clone(),
                        norm_hap_type(&ch.hap_type),
                    ));
                }
            }
        }

        // Merge every matched rule into ONE HAP service per service type
        // (first-seen order), concatenating characteristics and de-duplicating by
        // normalized HAP characteristic type (first rule wins). Real iOS
        // controllers reject an accessory exposing two instances of the same
        // service, so a colour bulb must not get several `Lightbulb` services.
        let mut grouped: Vec<(String, Vec<&CharacteristicRule>)> = Vec::new();
        for rule in rules {
            let service_type = entry.service_type(rule, rec, &label.name);
            let index = match grouped.iter().position(|(t, _)| *t == service_type) {
                Some(existing) => existing,
                None => {
                    grouped.push((service_type.clone(), Vec::new()));
                    grouped.len() - 1
                }
            };
            let chars = &mut grouped[index].1;
            for ch in &rule.characteristics {
                let char_type = norm_hap_type(&ch.hap_type);
                if chars.iter().any(|c| norm_hap_type(&c.hap_type) == char_type) {
                    continue;
                }
                chars.push(ch);
            }
        }

        entry.keep_switch(&mut grouped);

        // HAP treats the first non-`Accessory Information` service as the
        // accessory's primary service (HAP R2 Section 2.3.2.3), so the Battery
        // service is always emitted last.
        let battery_type = norm_hap_type(hap_uuid::BATTERY_SERVICE);
        if let Some(index) = grouped.iter().position(|(t, _)| *t == battery_type) {
            let battery = grouped.remove(index);
            grouped.push(battery);
        }

        if entry.pinned_service.is_none() {
            entry.pinned_service = grouped
                .iter()
                .find(|(kind, _)| can_be_primary(kind))
                .map(|(kind, _)| kind.clone());
        }
        for (service_type, char_rules) in grouped {
            let service_iid = entry.iid(format!("svc:{service_type}"));
            // Adaptive lighting TLVs need all characteristic IIDs up front.
            let char_iids: Vec<u64> = char_rules
                .iter()
                .map(|ch| entry.iid(format!("ch:{service_type}:{}", norm_hap_type(&ch.hap_type))))
                .collect();
            let service_char_iids: Vec<(String, u64)> = char_rules
                .iter()
                .zip(char_iids.iter())
                .map(|(ch, iid)| (norm_hap_type(&ch.hap_type), *iid))
                .collect();

            let mut chars = Vec::with_capacity(char_rules.len());
            for (ch, char_iid) in char_rules.iter().zip(char_iids.iter()) {
                let char_iid = *char_iid;

                let char_type = norm_hap_type(&ch.hap_type);
                let request_schema = resolve_request_schema(rec, ch);
                let current_val = self
                    .cached_values
                    .get(&rec.thing_id)
                    .and_then(|values| values.get(&cache_key(&service_type, &char_type, &ch.state_schema)))
                    .cloned()
                    .or_else(|| dynamic_characteristic_value(&char_type, &service_char_iids))
                    .unwrap_or_else(|| ch.default_value.clone());

                // A writable characteristic of a Critical rule requires a HAP Timed Write.
                let on_critical_rule = rules.iter().any(|rule| {
                    is_critical_rule(rule)
                        && norm_hap_type(&rule.service_type) == service_type
                        && rule
                            .characteristics
                            .iter()
                            .any(|c| norm_hap_type(&c.hap_type) == char_type)
                });

                chars.push(LiveCharacteristic {
                    iid: char_iid,
                    hap_type: char_type.clone(),
                    perms: ch.perms.clone(),
                    format: ch.format,
                    unit: ch.unit,
                    min_value: ch.min_value,
                    max_value: ch.max_value,
                    min_step: ch.min_step,
                    value: Some(current_val),
                    binding: Some(WrathBinding {
                        state_schema: ch.state_schema.clone(),
                        request_schema,
                        extract_state: Arc::clone(&ch.extract_state),
                        encode_write: ch.encode_write.clone(),
                        suppress_response_updates: response_suppressed
                            .contains(&(service_type.clone(), char_type.clone())),
                    }),
                    requires_timed_write: on_critical_rule
                        && ch.perms.iter().any(|p| p == "pw"),
                });
            }

            chars.sort_by_key(|ch| ch.iid);
            services.push(LiveService {
                iid: service_iid,
                hap_type: service_type,
                characteristics: chars,
            });
        }

        // Canonical wire order keeps a registry reorder out of the fingerprint.
        services[1..].sort_by_key(|svc| {
            (
                entry.pinned_service.as_ref() != Some(&svc.hap_type),
                svc.hap_type == hap_uuid::BATTERY_SERVICE,
                svc.iid,
            )
        });
        LiveAccessory {
            aid: entry.aid,
            thing_id: Some(rec.thing_id),
            sibling_availability: rec
                .primary_path
                .as_str()
                .rsplit_once('/')
                .and_then(|(parent, _)| availability_by_parent.get(parent))
                .filter(|source| source.owner == rec.owner)
                .map(|source| source.thing_id),
            primary_path: Some(rec.primary_path.clone()),
            services,
        }
    }

    fn topology_signature(&self) -> TopologySignature {
        self.accessories
            .values()
            .map(|a| {
                let svcs = a
                    .services
                    .iter()
                    .map(|s| {
                        let chars = s
                            .characteristics
                            .iter()
                            .map(|c| CharacteristicSignature {
                                iid: c.iid,
                                hap_type: c.hap_type.clone(),
                                format: c.format,
                                min_value: c.min_value,
                                max_value: c.max_value,
                                min_step: c.min_step,
                            })
                            .collect();
                        (s.iid, s.hap_type.clone(), chars)
                    })
                    .collect();
                let info = a
                    .services
                    .iter()
                    .filter(|s| {
                        norm_hap_type(&s.hap_type) == norm_hap_type(hap_uuid::ACCESSORY_INFORMATION)
                    })
                    .flat_map(|s| s.characteristics.iter().map(|c| c.value.clone()))
                    .collect();
                (a.aid, a.thing_id, svcs, info)
            })
            .collect()
    }

    /// Returns the live HAP `GET /accessories` JSON payload.
    ///
    /// Every service and characteristic `type` is emitted as the FULL canonical
    /// HAP UUID (HAP R2 Section 6.6.1), because Apple controllers match
    /// attributes by UUID and do not resolve the short hex form.
    pub fn accessories_json(&self) -> Value {
        let list: Vec<HapAccessoryJson> = self
            .accessories
            .values()
            .map(|acc| {
                // The primary service is the first non-metadata service (HAP R2 Section
                // 2.3.2.3); it is emitted explicitly so a controller never has to guess.
                let primary_iid = acc
                    .services
                    .iter()
                    .find(|svc| can_be_primary(&svc.hap_type))
                    .map(|svc| svc.iid);

                let services = acc
                    .services
                    .iter()
                    .map(|svc| {
                        let attrs = service_attributes(&svc.hap_type);
                        let linked: Option<Vec<u64>> = attrs.link_group.and_then(|group| {
                            let siblings: Vec<u64> = acc
                                .services
                                .iter()
                                .filter(|other| other.iid != svc.iid)
                                .filter(|other| {
                                    service_attributes(&other.hap_type).link_group == Some(group)
                                })
                                .map(|other| other.iid)
                                .collect();
                            if siblings.is_empty() {
                                None
                            } else {
                                Some(siblings)
                            }
                        });

                        HapServiceJson {
                            iid: svc.iid,
                            hap_type: hap_uuid::full_uuid(&svc.hap_type),
                            characteristics: svc
                                .characteristics
                                .iter()
                                .map(|ch| {
                                    let meta = characteristic_metadata(&ch.hap_type);
                                    HapCharacteristicJson {
                                        iid: ch.iid,
                                        hap_type: hap_uuid::full_uuid(&ch.hap_type),
                                        perms: ch.perms.clone(),
                                        format: ch.format,
                                        value: if ch.perms.iter().any(|p| p == "pr") {
                                            ch.value.clone()
                                        } else {
                                            None
                                        },
                                        unit: ch.unit,
                                        min_value: ch.min_value,
                                        max_value: ch.max_value,
                                        min_step: ch.min_step,
                                        valid_values: meta.valid_values,
                                        valid_values_range: meta.valid_values_range,
                                        max_len: meta.max_len,
                                        max_data_len: meta.max_data_len,
                                    }
                                })
                                .collect(),
                            primary: if primary_iid == Some(svc.iid) {
                                Some(true)
                            } else {
                                None
                            },
                            hidden: attrs.hidden,
                            linked,
                        }
                    })
                    .collect();

                HapAccessoryJson {
                    aid: acc.aid,
                    services,
                }
            })
            .collect();
        json!({ "accessories": list })
    }

    fn characteristic(
        &self,
        aid: u64,
        iid: u64,
    ) -> Result<(&LiveAccessory, &LiveService, &LiveCharacteristic), HapStatus> {
        let acc = self.accessories.get(&aid).ok_or(HapStatus::ResourceDoesNotExist)?;
        acc.services
            .iter()
            .find_map(|service| {
                service.characteristics.iter().find(|ch| ch.iid == iid)
                    .map(|ch| (acc.as_ref(), service, ch))
            })
            .ok_or(HapStatus::ResourceDoesNotExist)
    }

    pub(crate) fn characteristic_type(&self, aid: u64, iid: u64) -> Option<&str> {
        self.characteristic(aid, iid)
            .ok()
            .map(|(_, _, ch)| ch.hap_type.as_str())
    }

    /// Returns whether a HAP controller must open a Timed Write (`PUT /prepare`) before
    /// writing `(aid, iid)`.
    ///
    /// HAP R2 Timed Writes exist so a controller can prove it is physically present before
    /// a security-critical accessory acts. This bridge requires one for every **writable**
    /// characteristic of a [`SafetyClass::Critical`] projection (locks, garage doors,
    /// motorized doors, security systems, valves), which is exactly the set whose writes
    /// are dispatched through wrath-core's Critical `Ask`/pin machinery.
    pub fn requires_timed_write(&self, aid: u64, iid: u64) -> Result<bool, HapStatus> {
        let (_, _, ch) = self.characteristic(aid, iid)?;
        Ok(ch.requires_timed_write)
    }

    /// Reads a single `(aid, iid)` characteristic value for `GET /characteristics`.
    ///
    /// Addressing is by IID, so full and short UUID spellings are irrelevant here;
    /// any type comparison in this mapper runs on normalized short forms.
    pub fn read_characteristic(&self, aid: u64, iid: u64) -> Result<Value, HapStatus> {
        let (acc, service, ch) = self.characteristic(aid, iid)?;
        if service.hap_type != hap_uuid::ACCESSORY_INFORMATION
            && [acc.thing_id, acc.sibling_availability]
                .into_iter()
                .flatten()
                .any(|id| self.hydrating.contains(&id) || self.unavailable.contains(&id))
        {
            return Err(HapStatus::ServiceCommunicationFailure);
        }
        if !ch.perms.iter().any(|p| p == "pr") {
            return Err(HapStatus::WriteOnlyCharacteristic);
        }
        Ok(ch.value.clone().unwrap_or(Value::Null))
    }

    /// Returns whether `(aid, iid)` supports `ev` notifications.
    ///
    /// Addressing is by IID, so full and short UUID spellings are irrelevant here;
    /// any type comparison in this mapper runs on normalized short forms.
    pub fn supports_events(&self, aid: u64, iid: u64) -> Result<bool, HapStatus> {
        let (_, _, ch) = self.characteristic(aid, iid)?;
        Ok(ch.perms.iter().any(|p| p == "ev"))
    }

    /// Resolves a HAP `PUT /characteristics` write into a Wrath Request or Identify action.
    ///
    /// This never changes any characteristic value: the write only becomes a Wrath
    /// Request event, so for [`SafetyClass::Critical`] projections (locks, garage
    /// doors) wrath-core's `Ask`/pin machinery decides whether it runs, and the
    /// bridge can never fabricate or optimistically echo a confirmed state.
    pub fn resolve_write(&self, aid: u64, iid: u64, value: &Value) -> WriteResolution {
        let Some(acc) = self.accessories.get(&aid) else {
            return WriteResolution::Error(HapStatus::ResourceDoesNotExist);
        };
        if self.is_hydrating(aid) {
            return WriteResolution::Error(HapStatus::ServiceCommunicationFailure);
        }
        let identify_type = norm_hap_type(hap_uuid::IDENTIFY);
        for svc in &acc.services {
            for ch in &svc.characteristics {
                if ch.iid != iid {
                    continue;
                }
                if !ch.perms.iter().any(|p| p == "pw") {
                    return WriteResolution::Error(HapStatus::ReadOnlyCharacteristic);
                }
                if norm_hap_type(&ch.hap_type) == identify_type {
                    return WriteResolution::Identify {
                        aid,
                        thing_id: acc.thing_id,
                    };
                }
                let Some(binding) = &ch.binding else {
                    return WriteResolution::Error(HapStatus::ReadOnlyCharacteristic);
                };
                if let Some(request) = binding
                    .request_schema
                    .as_ref()
                    .filter(|schema| schema.as_str() == "adaptive_lighting.request@1")
                {
                    return resolve_zone_write(acc, svc, &ch.hap_type, request, value);
                }
                let (Some(req_schema), Some(encoder)) =
                    (&binding.request_schema, &binding.encode_write)
                else {
                    return WriteResolution::Error(HapStatus::ReadOnlyCharacteristic);
                };
                let Some(payload) = encode_request(encoder, req_schema, value) else {
                    return WriteResolution::Error(HapStatus::InvalidValueInRequest);
                };
                let (Some(thing_id), Some(path)) = (acc.thing_id, acc.primary_path.clone()) else {
                    return WriteResolution::Error(HapStatus::ResourceDoesNotExist);
                };
                return WriteResolution::WrathRequest(WrathWriteTarget {
                    thing_id,
                    path,
                    request_schema: req_schema.clone(),
                    payload,
                });
            }
        }
        WriteResolution::Error(HapStatus::ResourceDoesNotExist)
    }

    /// Applies an incoming Wrath state `Fact` to matching HAP characteristics.
    ///
    /// Returns the list of `(aid, iid, new_value)` tuples that were updated so the
    /// HAP server can push `EVENT/1.0` frames to subscribed controllers.
    ///
    /// A `Fact` is the owning adapter reporting what its accessory actually did, so it may
    /// move every characteristic its extractor understands — including the confirmed
    /// current state of a [`SafetyClass::Critical`] projection. Callers handling a
    /// correlated `Response` (a reply to the bridge's *own* write) must use
    /// [`BridgeMapper::apply_wrath_response`] instead.
    pub fn apply_wrath_event(
        &mut self,
        thing_id: ThingId,
        schema: &SchemaName,
        payload: &Value,
    ) -> Vec<(u64, u64, Value)> {
        if schema.as_str() == "availability@1" {
            let available = match payload.get("status").and_then(Value::as_str) {
                Some("down" | "offline" | "stale") => Some(false),
                Some("up" | "online") => Some(true),
                _ => payload.get("available").and_then(Value::as_bool),
            };
            match available {
                Some(false) => { self.unavailable.insert(thing_id); }
                Some(true) => { self.unavailable.remove(&thing_id); }
                None => {}
            }
            return Vec::new();
        }
        self.apply_wrath_payload(thing_id, schema, payload, false)
    }

    /// Applies a correlated Wrath `Response` — the owner's reply to a Request this bridge
    /// itself emitted — to matching HAP characteristics.
    ///
    /// Identical to [`BridgeMapper::apply_wrath_event`] **except** for this invariant:
    ///
    /// > A `Response` never updates a current-state characteristic belonging to a rule
    /// > whose `safety` is [`SafetyClass::Critical`].
    ///
    /// Today that means HAP `LockCurrentState` and `CurrentDoorState`: a reply can only say
    /// "the accessory accepted the command", never "the bolt has moved". Echoing it as a
    /// confirmed state would let Apple Home show a lock as secured — and broadcast that to
    /// every other controller — before the mechanism acted, and would be a lie if it jammed.
    /// Suppressed characteristics are left completely untouched: no value change, no cache
    /// update and no broadcast. Target-state characteristics (`LockTargetState`,
    /// `TargetDoorState`) and owner-reported fault flags (`ObstructionDetected`) may still
    /// be updated, and rules that are not `Critical` are unaffected — see
    /// [`suppress_critical_response_update`], which fails closed for an unclassified
    /// `Critical` characteristic.
    ///
    /// Returns the list of `(aid, iid, new_value)` tuples that were updated so the
    /// HAP server can push `EVENT/1.0` frames to subscribed controllers.
    pub fn apply_wrath_response(
        &mut self,
        thing_id: ThingId,
        schema: &SchemaName,
        payload: &Value,
    ) -> Vec<(u64, u64, Value)> {
        self.apply_wrath_payload(thing_id, schema, payload, true)
    }

    /// Shared implementation of [`BridgeMapper::apply_wrath_event`] and
    /// [`BridgeMapper::apply_wrath_response`].
    ///
    /// `from_response` selects the correlated-Response policy: a characteristic whose
    /// binding carries `suppress_response_updates` is skipped entirely.
    fn apply_wrath_payload(
        &mut self,
        thing_id: ThingId,
        schema: &SchemaName,
        payload: &Value,
        from_response: bool,
    ) -> Vec<(u64, u64, Value)> {
        let Some(aid) = self.aid_for_thing(thing_id) else {
            return Vec::new();
        };
        let Some(acc) = self.accessories.get_mut(&aid) else {
            return Vec::new();
        };

        let mut updates = Vec::new();
        for svc in &mut Arc::make_mut(acc).services {
            let service_type = norm_hap_type(&svc.hap_type);
            for ch in &mut svc.characteristics {
                let Some(binding) = &ch.binding else {
                    continue;
                };
                if &binding.state_schema != schema {
                    continue;
                }
                if from_response && binding.suppress_response_updates {
                    continue;
                }
                if let Some(new_val) = (binding.extract_state)(payload) {
                    // An event-only characteristic (a button's `ProgrammableSwitchEvent`)
                    // reports a moment, not a level: a second single press is as new as the
                    // first, so it is always pushed.
                    let event_only = ch.perms.iter().all(|perm| perm == "ev");
                    let changed = event_only || ch.value.as_ref() != Some(&new_val);
                    ch.value = Some(new_val.clone());
                    Arc::make_mut(self.cached_values.entry(thing_id).or_default()).insert(
                        cache_key(&service_type, &ch.hap_type, &binding.state_schema),
                        new_val.clone(),
                    );
                    if changed {
                        updates.push((aid, ch.iid, new_val));
                    }
                }
            }
        }
        updates
    }

    /// Returns the AID assigned to `thing_id`, if currently bridged.
    pub fn aid_for_thing(&self, thing_id: ThingId) -> Option<u64> {
        // A saved assignment reserves a slot even before its device mounts.
        let aid = self.ledger.get(&thing_id)?.aid;
        (self.accessories.get(&aid)?.thing_id == Some(thing_id)).then_some(aid)
    }

    /// Finds `(aid, iid)` for a bridged `thing_id` and HAP characteristic type.
    ///
    /// `hap_char_type` may be the short hex form (`"25"`) or the full canonical
    /// HAP UUID (`"00000025-0000-1000-8000-0026BB765291"`), in any case.
    pub fn find_characteristic(&self, thing_id: ThingId, hap_char_type: &str) -> Option<(u64, u64)> {
        let aid = self.aid_for_thing(thing_id)?;
        let acc = self.accessories.get(&aid)?;
        let wanted = norm_hap_type(hap_char_type);
        for svc in &acc.services {
            for ch in &svc.characteristics {
                if norm_hap_type(&ch.hap_type) == wanted {
                    return Some((aid, ch.iid));
                }
            }
        }
        None
    }
}

/// Zone paths are mounted as <prefix>/<zone>. The adaptive adapter owns
/// the solar curve. A HAP update starts or stops that zone's schedule.
fn resolve_zone_write(
    acc: &LiveAccessory,
    service: &LiveService,
    kind: &str,
    request: &SchemaName,
    value: &Value,
) -> WriteResolution {
    use crate::adaptive_lighting::{decode_control_write, TransitionControl};
    let invalid = WriteResolution::Error(HapStatus::InvalidValueInRequest);
    let (Some(thing_id), Some(path)) = (acc.thing_id, acc.primary_path.clone()) else {
        return WriteResolution::Error(HapStatus::ResourceDoesNotExist);
    };
    let enabled = match kind {
        hap_uuid::ON => match value.as_bool() {
            Some(enabled) => enabled,
            None => return invalid,
        },
        hap_uuid::CHARACTERISTIC_VALUE_TRANSITION_CONTROL => {
            let Some(target) = service
                .characteristics
                .iter()
                .find(|ch| ch.hap_type == hap_uuid::COLOR_TEMPERATURE)
            else {
                return invalid;
            };
            match decode_control_write(value) {
                Some(TransitionControl::ReadCurrent { characteristic_iid })
                    if characteristic_iid == target.iid =>
                {
                    return WriteResolution::TransitionRead
                }
                Some(TransitionControl::Update(config))
                    if config.characteristic_iid == target.iid =>
                {
                    match &config.curve {
                        Some(curve) if !curve.entries.is_empty() => true,
                        None if config.transition_parameters.is_none() => false,
                        _ => return invalid,
                    }
                }
                _ => return invalid,
            }
        }
        _ => return invalid,
    };
    let Some((_, zone)) = path.as_str().rsplit_once('/') else {
        return invalid;
    };
    let payload = json!({"action":"set_zone_enabled", "zone":zone, "enabled":enabled});
    WriteResolution::WrathRequest(WrathWriteTarget {
        thing_id,
        path,
        request_schema: request.clone(),
        payload,
    })
}

/// Native brightness is a fraction. An owner that only accepts the original
/// brightness.request@1 schema expects the level in whole percent.
fn encode_request(encoder: &WriteEncoder, request: &SchemaName, value: &Value) -> Option<Value> {
    let mut payload = encoder(value)?;
    if request.as_str() == "brightness.request@1" {
        if let Some(level) = payload.get_mut("level").filter(|v| v.is_f64()) {
            let fraction = level.as_f64()?;
            if (0.0..=1.0).contains(&fraction) {
                *level = json!((fraction * 100.0).round() as u8);
            }
        }
    }
    Some(payload)
}

fn resolve_request_schema(rec: &ThingRecord, ch: &CharacteristicRule) -> Option<SchemaName> {
    let default_req = ch.request_schema.as_ref()?;
    if default_req.as_str() == "brightness.request@1"
        && rec.schemas_accepted.contains(&ch.state_schema)
    {
        return Some(ch.state_schema.clone());
    }
    if rec.schemas_accepted.contains(default_req) {
        return Some(default_req.clone());
    }
    if rec.schemas_accepted.contains(&ch.state_schema) {
        return Some(ch.state_schema.clone());
    }
    Some(default_req.clone())
}

/// Computes the value of a characteristic whose HAP payload depends on the IIDs of its
/// sibling characteristics on the same service.
///
/// Today that is exactly the Adaptive Lighting trio on a `Lightbulb`: the supported
/// transition configuration names the `ColorTemperature` characteristic **by IID**, so it
/// cannot be a static rule default. The function is pure: the same `(type, IIDs)` always
/// produce the same value.
fn dynamic_characteristic_value(
    norm_char_type: &str,
    service_chars: &[(String, u64)],
) -> Option<Value> {
    let iid_of = |wanted: &str| -> Option<u64> {
        service_chars
            .iter()
            .find(|(char_type, _)| char_type == wanted)
            .map(|(_, iid)| *iid)
    };
    if norm_char_type
        == norm_hap_type(hap_uuid::SUPPORTED_CHARACTERISTIC_VALUE_TRANSITION_CONFIGURATION)
    {
        let color_temp_iid = iid_of(&norm_hap_type(hap_uuid::COLOR_TEMPERATURE))?;
        return Some(crate::adaptive_lighting::supported_configuration_value(
            color_temp_iid,
        ));
    }
    if norm_char_type == norm_hap_type(hap_uuid::CHARACTERISTIC_VALUE_TRANSITION_CONTROL) {
        return Some(crate::adaptive_lighting::idle_control_value());
    }
    if norm_char_type == norm_hap_type(hap_uuid::CHARACTERISTIC_VALUE_ACTIVE_TRANSITION_COUNT) {
        return Some(crate::adaptive_lighting::idle_active_transition_count());
    }
    None
}

fn static_read_only(iid: u64, hap_type: &str, value: Value) -> LiveCharacteristic {
    LiveCharacteristic {
        iid,
        hap_type: hap_type.to_string(),
        perms: vec!["pr".to_string()],
        format: HapFormat::String,
        unit: None,
        min_value: None,
        max_value: None,
        min_step: None,
        value: Some(value),
        binding: None,
        requires_timed_write: false,
    }
}

fn static_write_only(iid: u64, hap_type: &str, format: HapFormat) -> LiveCharacteristic {
    LiveCharacteristic {
        iid,
        hap_type: hap_type.to_string(),
        perms: vec!["pw".to_string()],
        format,
        unit: None,
        min_value: None,
        max_value: None,
        min_step: None,
        value: None,
        binding: None,
        requires_timed_write: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrath_adapter_sdk::wrath_core::PathTree;

    fn short_type(raw: &str) -> String {
        hap_uuid::normalize_uuid(raw).unwrap_or_else(|| raw.to_string())
    }

    fn accessory_services(mapper: &BridgeMapper, aid: u64) -> Vec<Value> {
        let payload = mapper.accessories_json();
        payload["accessories"]
            .as_array()
            .expect("accessories array")
            .iter()
            .find(|acc| acc["aid"].as_u64() == Some(aid))
            .and_then(|acc| acc["services"].as_array())
            .cloned()
            .expect("accessory services")
    }

    fn service_types(services: &[Value]) -> Vec<String> {
        services
            .iter()
            .filter_map(|svc| svc["type"].as_str())
            .map(short_type)
            .collect()
    }

    fn characteristic_types(service: &Value) -> Vec<String> {
        service["characteristics"]
            .as_array()
            .expect("characteristics array")
            .iter()
            .filter_map(|ch| ch["type"].as_str())
            .map(short_type)
            .collect()
    }

    fn service_of(services: &[Value], short: &str) -> Value {
        services
            .iter()
            .find(|svc| svc["type"].as_str().map(short_type).as_deref() == Some(short))
            .cloned()
            .expect("service present")
    }

    fn write_payload(mapper: &BridgeMapper, thing: ThingId, char: &str, value: Value) -> Value {
        let (aid, iid) = mapper
            .find_characteristic(thing, char)
            .expect("characteristic present");
        match mapper.resolve_write(aid, iid, &value) {
            WriteResolution::WrathRequest(target) => target.payload,
            other => panic!("expected WrathRequest, got {other:?}"),
        }
    }

    fn info_value(mapper: &BridgeMapper, aid: u64, char_type: &str) -> Value {
        let services = accessory_services(mapper, aid);
        let info = service_of(&services, &short_type(hap_uuid::ACCESSORY_INFORMATION));
        info["characteristics"]
            .as_array()
            .expect("characteristics")
            .iter()
            .find(|ch| ch["type"].as_str().map(short_type) == Some(short_type(char_type)))
            .map(|ch| ch["value"].clone())
            .expect("info characteristic")
    }

    #[test]
    fn canonical_thermostat_state_and_writes_take_precedence_over_legacy_fields() {
        let tree = PathTree::new();
        let id = tree.register(
            Path::new("/rooms/hall/thermostat").unwrap(),
            vec![schema("thermostat@1")],
            vec![schema("thermostat@1")],
        ).unwrap();
        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());
        mapper.apply_wrath_event(id, &schema("thermostat@1"), &json!({
            "current_celsius": 20.5, "target_celsius": 22.0, "mode": "heat", "hvac_action": "idle",
            "current_temp": 10, "target_temp": 11, "current_mode": 2, "target_mode": 3,
            "heat_setpoint_celsius": 18.5, "cool_setpoint_celsius": 25.0,
            "heating_threshold": 16.0, "cooling_threshold": 27.0,
            "target_humidity_percent": 45.0,
            "display_units": "fahrenheit"
        }));
        for (kind, expected) in [
            (hap_uuid::CURRENT_TEMPERATURE, json!(20.5)),
            (hap_uuid::TARGET_TEMPERATURE, json!(22.0)),
            (hap_uuid::CURRENT_HEATING_COOLING_STATE, json!(0)),
            (hap_uuid::TARGET_HEATING_COOLING_STATE, json!(1)),
            (hap_uuid::TEMPERATURE_DISPLAY_UNITS, json!(1)),
            (hap_uuid::HEATING_THRESHOLD_TEMPERATURE, json!(18.5)),
            (hap_uuid::COOLING_THRESHOLD_TEMPERATURE, json!(25.0)),
            (hap_uuid::TARGET_RELATIVE_HUMIDITY, json!(45.0)),
        ] {
            let (aid, iid) = mapper.find_characteristic(id, kind).unwrap();
            assert_eq!(mapper.read_characteristic(aid, iid), Ok(expected), "{kind}");
        }
        assert_eq!(
            write_payload(&mapper, id, hap_uuid::TARGET_RELATIVE_HUMIDITY, json!(23.0)),
            json!({"target_humidity_percent": 23.0})
        );
        for (kind, key) in [
            (hap_uuid::TARGET_TEMPERATURE, "target_celsius"),
            (hap_uuid::HEATING_THRESHOLD_TEMPERATURE, "heat_setpoint_celsius"),
            (hap_uuid::COOLING_THRESHOLD_TEMPERATURE, "cool_setpoint_celsius"),
        ] {
            let (aid, iid) = mapper.find_characteristic(id, kind).unwrap();
            let (_, _, ch) = mapper.characteristic(aid, iid).unwrap();
            assert_eq!((ch.min_value, ch.max_value, ch.min_step), (Some(10.), Some(35.), Some(0.1)));
            for (input, expected) in [(-1., 10.), (32.7, 32.7), (38., 35.), (60., 35.)] {
                assert_eq!(write_payload(&mapper, id, kind, json!(input)), json!({key: expected}));
            }
        }
        assert_eq!(
            write_payload(&mapper, id, hap_uuid::TEMPERATURE_DISPLAY_UNITS, json!(0)),
            json!({"display_units": "celsius"})
        );
        for (n, mode) in ["off", "heat", "cool", "auto"].iter().enumerate() {
            let kind = hap_uuid::TARGET_HEATING_COOLING_STATE;
            assert_eq!(write_payload(&mapper, id, kind, json!(n)), json!({"mode": mode}));
        }
        for (fact, expected) in [
            (json!({"hvac_action": "heating"}), 1),
            (json!({"hvac_action": "cooling"}), 2),
            (json!({"heating": true}), 1),
            (json!({"heating": false, "cooling": true}), 2),
            (json!({"cooling": false}), 0),
            (json!({"current_mode": 1}), 1),
        ] {
            assert_eq!(extract_thermo_current_mode(&fact), Some(json!(expected)));
        }
    }

    #[test]
    fn availability_blocks_only_device_reads_and_survives_topology_refreshes() {
        let tree = PathTree::new();
        let id = tree.register(
            Path::new("/rooms/hall/light").unwrap(),
            vec![schema("switch@1"), schema("availability@1")],
            vec![],
        ).unwrap();
        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());
        let (aid, on) = mapper.find_characteristic(id, hap_uuid::ON).unwrap();
        let (_, name) = mapper.find_characteristic(id, hap_uuid::NAME).unwrap();
        mapper.apply_wrath_event(id, &schema("switch@1"), &json!({"on": true}));
        assert_eq!(mapper.read_characteristic(aid, on), Ok(json!(true)));
        for (down, up) in [
            (json!({"status": "down"}), json!({"status": "up"})),
            (json!({"status": "offline"}), json!({"status": "online"})),
            (json!({"status": "stale"}), json!({"available": true})),
            (json!({"available": false}), json!({"status": "up"})),
        ] {
            mapper.apply_wrath_event(id, &schema("availability@1"), &down);
            assert!(!mapper.sync_things(&tree.list()));
            assert_eq!(mapper.read_characteristic(aid, on), Err(HapStatus::ServiceCommunicationFailure));
            assert!(mapper.read_characteristic(aid, name).is_ok());
            mapper.apply_wrath_event(id, &schema("availability@1"), &up);
            assert_eq!(mapper.read_characteristic(aid, on), Ok(json!(true)));
        }
    }

    #[test]
    fn sibling_availability_follows_device_channels_across_refreshes() {
        let tree = PathTree::new();
        let register = |path, kind| {
            tree.register(Path::new(path).unwrap(), vec![schema(kind)], vec![]).unwrap()
        };
        let source = register("/zigbee/plug/availability", "availability@1");
        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());
        assert!(mapper.aid_for_thing(source).is_none());
        let availability = schema("availability@1");
        mapper.apply_wrath_event(source, &availability, &json!({"status": "down"}));
        assert!(!mapper.sync_things(&tree.list()));

        // The device can report reachability before its first capability appears.
        let switch = register("/zigbee/plug/switch", "switch@1");
        let temp = register("/zigbee/plug/temperature", "temperature@1");
        let other = register("/zigbee/plug-2/switch", "switch@1");
        mapper.sync_things(&tree.list());
        let channels = [
            mapper.find_characteristic(switch, hap_uuid::ON).unwrap(),
            mapper.find_characteristic(temp, hap_uuid::CURRENT_TEMPERATURE).unwrap(),
        ];
        for (aid, iid) in channels {
            assert_eq!(mapper.read_characteristic(aid, iid), Err(HapStatus::ServiceCommunicationFailure));
        }
        let (aid, iid) = mapper.find_characteristic(other, hap_uuid::ON).unwrap();
        assert!(mapper.read_characteristic(aid, iid).is_ok());
        mapper.apply_wrath_event(source, &availability, &json!({"status": "up"}));
        for (aid, iid) in channels {
            assert!(mapper.read_characteristic(aid, iid).is_ok());
        }
    }

    #[test]
    fn non_devices_do_not_consume_accessory_ids() {
        let tree = PathTree::new();
        for (path, kind) in [
            ("/rooms/entry/battery", "battery@1"),
            ("/rooms/hall/sensor/power", "battery@1"),
            ("/rooms/entry/evening", "scene@1"),
            ("/rooms/entry/sun", "sun@1"),
            ("/rooms/entry/weather", "weather@1"),
            ("/adapters/demo/status", "switch@1"),
        ] {
            tree.register(Path::new(path).unwrap(), vec![schema(kind)], vec![]).unwrap();
        }
        let sensor = tree.register(
            Path::new("/rooms/hall/sensor").unwrap(),
            vec![schema("contact@1"), schema("battery@1")],
            vec![],
        ).unwrap();
        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());
        assert_eq!(mapper.aid_for_thing(sensor), Some(MIN_BRIDGED_AID));
        assert_eq!(mapper.accessories.len(), 2);
        assert!(mapper.find_characteristic(sensor, hap_uuid::BATTERY_LEVEL).is_some());
    }

    fn mount_lighting_groups(tree: &PathTree) {
        for path in [
            "/home/hue/rooms/bedroom",
            "/home/hue/zones/upstairs",
            "/home/hue/rooms/bedroom/zones/bedside",
        ] {
            tree.register(
                Path::new(path).unwrap(),
                vec![schema("switch@1"), schema("brightness@1"), schema("availability@1")],
                vec![schema("switch.request@1"), schema("brightness.request@1")],
            ).unwrap();
        }
    }

    #[test]
    fn homekit_excludes_subtrees_and_individual_devices() {
        let tree = PathTree::new();
        let devices = [
            ("/home/hue/desk-lamp", false),
            ("/home/hue/bedroom/floor-lamp", false),
            ("/home/insteon/hall-switch", false),
            ("/home/insteon/hall-switch-2", true),
            ("/home/matter/plug", true),
        ];
        let ids = devices.map(|(path, visible)| {
            let id = tree.register(
                Path::new(path).unwrap(),
                vec![schema("switch@1")],
                vec![schema("switch.request@1")],
            ).unwrap();
            (id, path, visible)
        });
        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.exclude = Arc::new([
            PathGlob::new("/home/hue/**").unwrap(),
            PathGlob::new("/home/insteon/hall-switch").unwrap(),
        ]);
        mapper.sync_things(&tree.list());
        for (id, path, visible) in ids {
            assert_eq!(mapper.aid_for_thing(id).is_some(), visible, "{path}");
        }
        assert_eq!(mapper.dropped_thing_count(), 0);
    }

    #[test]
    fn homekit_excluding_a_bridged_device_changes_topology_once() {
        let tree = PathTree::new();
        let id = tree.register(
            Path::new("/home/insteon/hall-switch").unwrap(),
            vec![schema("switch@1")],
            vec![schema("switch.request@1")],
        ).unwrap();
        let records = tree.list();
        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&records);
        assert!(mapper.find_characteristic(id, hap_uuid::ON).is_some());

        mapper.exclude = Arc::new([PathGlob::new("/home/insteon/hall-switch").unwrap()]);
        assert!(mapper.sync_things(&records), "removal must bump c#");
        assert_eq!(mapper.aid_for_thing(id), None);
        assert!(mapper.find_characteristic(id, hap_uuid::ON).is_none());
        assert_eq!(mapper.accessories_json()["accessories"].as_array().unwrap().len(), 1);
        assert!(!mapper.sync_things(&records), "no second c# bump");
    }

    #[test]
    fn virtual_groups_are_hidden_by_default_but_devices_still_bridge() {
        let tree = PathTree::new();
        mount_lighting_groups(&tree);
        for (path, kind) in [
            ("/hue/groups/downstairs", "name@1"),
            ("/lighting/all", "light.effect@1"),
            ("/helpers/lamps", "group.light@1"),
            ("/helpers/sensors", "group.binary_sensor@1"),
            ("/helpers/audio", "speaker.group@1"),
        ] {
            tree.register(
                Path::new(path).unwrap(),
                vec![schema("switch@1"), schema(kind)],
                vec![],
            ).unwrap();
        }
        tree.register(
            Path::new("/helpers/switches").unwrap(),
            vec![schema("switch@1")],
            vec![schema("group.switch@1")],
        ).unwrap();

        let groups = tree.list();

        for (path, kind) in [
            ("/home/hue/rooms/bedroom/desk-lamp", "brightness@1"),
            ("/home/hue/rooms/bedroom/floor-lamp", "switch@1"),
            ("/rooms/living/lamp", "switch@1"),
            ("/lighting/all/lamp", "switch@1"),
            ("/lighting/all-lamps", "switch@1"),
            ("/irrigation/yard/zones/1", "valve@1"),
            ("/rooms/office/thermostat", "thermostat@1"),
            ("/zones/climate", "thermostat@1"),
            ("/rooms/entry", "lock@1"),
            ("/groups/garage", "cover@1"),
            ("/zones/hall", "motion@1"),
        ] {
            tree.register(Path::new(path).unwrap(), vec![schema(kind)], vec![]).unwrap();
        }
        tree.register(
            Path::new("/zones/porch").unwrap(),
            vec![schema("switch@1"), schema("motion@1")],
            vec![],
        ).unwrap();
        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        let records = tree.list();
        mapper.sync_things(&records);
        for rec in records {
            let path = rec.primary_path.as_str();
            assert_eq!(
                mapper.aid_for_thing(rec.thing_id).is_some(),
                !groups.iter().any(|group| group.thing_id == rec.thing_id),
                "{path}",
            );
        }
    }

    #[test]
    fn virtual_groups_can_be_included_as_lights() {
        let tree = PathTree::new();
        mount_lighting_groups(&tree);
        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.include_groups = true;
        let records = tree.list();
        mapper.sync_things(&records);
        for rec in records {
            assert!(mapper.find_characteristic(rec.thing_id, hap_uuid::ON).is_some(), "{}", rec.primary_path);
        }
    }

    #[test]
    fn numeric_slots_use_the_device_name_until_a_label_arrives() {
        let tree = PathTree::new();
        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        for (slot, expected) in [(0, "Thermostat"), (1, "Thermostat 2")] {
            let id = tree.register(
                Path::new(format!("/home/nest/thermostat/{slot}")).unwrap(),
                vec![schema("thermostat@1"), schema("name@1")],
                vec![],
            ).unwrap();
            mapper.sync_things(&tree.list());
            let aid = mapper.aid_for_thing(id).unwrap();
            assert_eq!(info_value(&mapper, aid, hap_uuid::NAME), json!(expected));

            mapper.apply_label_fact(id, &schema("name@1"), &json!({"name": "Hallway Thermostat"}));
            assert!(mapper.sync_things(&tree.list()));
            assert_eq!(info_value(&mapper, aid, hap_uuid::NAME), json!("Hallway Thermostat"));
        }
    }

    /// Apple Home shows the name the person sees in Wrath and plain maker, model and serial,
    /// never the path slug, a schema name or the internal id; a rename in Wrath changes the
    /// accessory database (so `c#` moves) without changing the accessory's AID.
    #[test]
    fn bridged_accessories_carry_the_persons_name_and_plain_information() {
        let tree = PathTree::new();
        let porch = tree
            .register(
                Path::new("/helpers/porch-light").unwrap(),
                vec![schema("switch@1"), schema("name@1")],
                vec![schema("switch.request@1")],
            )
            .unwrap();
        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        assert!(mapper.apply_label_fact(porch, &schema("name@1"), &json!({ "name": "Porch light" })));
        mapper.sync_things(&tree.list());
        let aid = mapper.aid_for_thing(porch).expect("bridged");

        assert_eq!(info_value(&mapper, aid, hap_uuid::NAME), json!("Porch light"));
        assert_eq!(info_value(&mapper, aid, hap_uuid::MANUFACTURER), json!("Wrath"));
        assert_eq!(info_value(&mapper, aid, hap_uuid::MODEL), json!("Switch"));
        let serial = info_value(&mapper, aid, hap_uuid::SERIAL_NUMBER);
        let serial = serial.as_str().expect("serial text");
        assert!(!serial.contains(&porch.id.to_string()) && !serial.contains('#'), "{serial}");

        // Nothing changed: no c# bump.
        assert!(!mapper.sync_things(&tree.list()));

        // The person renames the device in Wrath: the name moves and c# must move with it.
        let layout = json!({ "device_names": { "/helpers/porch-light": "Front porch" } });
        assert!(mapper.apply_label_fact(porch, &schema("home.layout@1"), &layout));
        assert!(mapper.sync_things(&tree.list()), "a rename must bump c#");
        assert_eq!(mapper.aid_for_thing(porch), Some(aid));
        assert_eq!(info_value(&mapper, aid, hap_uuid::NAME), json!("Front porch"));
        assert_eq!(
            info_value(&mapper, aid, hap_uuid::SERIAL_NUMBER).as_str(),
            Some(serial),
            "the serial survives a rename"
        );
    }

    #[test]
    fn projects_all_builtin_schemas_and_keeps_stable_aid_on_rename() {
        let tree = PathTree::new();
        let lamp_id = tree
            .register(
                Path::new("/rooms/living/lamp").unwrap(),
                vec![schema("switch@1"), schema("brightness@1")],
                vec![schema("switch.request@1"), schema("brightness.request@1")],
            )
            .unwrap();
        let sensor_id = tree
            .register(
                Path::new("/rooms/living/climate").unwrap(),
                vec![schema("temperature@1"), schema("humidity@1")],
                vec![],
            )
            .unwrap();
        let lock_id = tree
            .register(
                Path::new("/rooms/entry/front-lock").unwrap(),
                vec![schema("lock@1")],
                vec![schema("lock.request@1")],
            )
            .unwrap();

        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        assert!(mapper.sync_things(&tree.list()));

        let lamp_aid = mapper.aid_for_thing(lamp_id).unwrap();
        assert!(lamp_aid >= MIN_BRIDGED_AID);
        assert!(mapper.find_characteristic(lamp_id, hap_uuid::ON).is_some());
        assert!(mapper.find_characteristic(lamp_id, hap_uuid::BRIGHTNESS).is_some());
        assert!(mapper.find_characteristic(sensor_id, hap_uuid::CURRENT_TEMPERATURE).is_some());
        assert!(mapper.find_characteristic(sensor_id, hap_uuid::CURRENT_RELATIVE_HUMIDITY).is_some());
        assert!(mapper.find_characteristic(lock_id, hap_uuid::LOCK_TARGET_STATE).is_some());

        // Rename path -> ThingId stays identical -> AID must remain stable (Wrath Invariant 1).
        tree.rename(
            &Path::new("/rooms/living/lamp").unwrap(),
            Path::new("/rooms/bedroom/lamp").unwrap(),
        )
        .unwrap();
        mapper.sync_things(&tree.list());
        assert_eq!(mapper.aid_for_thing(lamp_id), Some(lamp_aid));
    }

    #[test]
    fn supports_custom_extensible_projection_rules() {
        let mut reg = ProjectionRegistry::with_builtins();
        reg.register_rule(SchemaProjectionRule {
            name: "custom_outlet".to_string(),
            service_type: "47".to_string(), // Outlet
            required_schemas: vec![schema("outlet@1")],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![CharacteristicRule {
                hap_type: hap_uuid::ON.to_string(),
                format: HapFormat::Bool,
                perms: perms_rw_ev(),
                unit: None,
                min_value: None,
                max_value: None,
                min_step: None,
                default_value: json!(false),
                state_schema: schema("outlet@1"),
                request_schema: Some(schema("outlet.request@1")),
                extract_state: Arc::new(extract_switch_on),
                encode_write: Some(Arc::new(encode_switch_on)),
            }],
        });

        let tree = PathTree::new();
        let outlet_id = tree
            .register(
                Path::new("/rooms/office/desk-outlet").unwrap(),
                vec![schema("outlet@1")],
                vec![schema("outlet.request@1")],
            )
            .unwrap();

        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), reg);
        mapper.sync_things(&tree.list());
        assert!(mapper.find_characteristic(outlet_id, hap_uuid::ON).is_some());
    }

    #[test]
    fn projects_every_new_service_from_its_schema() {
        let tree = PathTree::new();
        let garage_id = tree
            .register(
                Path::new("/rooms/garage/door").unwrap(),
                vec![schema("cover@1")],
                vec![schema("cover.request@1")],
            )
            .unwrap();
        let occupancy_id = tree
            .register(
                Path::new("/rooms/living/presence").unwrap(),
                vec![schema("occupancy@1")],
                vec![],
            )
            .unwrap();
        let blind_id = tree
            .register(
                Path::new("/rooms/bedroom/blind").unwrap(),
                vec![schema("blind@1")],
                vec![schema("blind.request@1")],
            )
            .unwrap();
        let fan_id = tree
            .register(
                Path::new("/rooms/living/fan").unwrap(),
                vec![schema("fan@1")],
                vec![schema("fan.request@1")],
            )
            .unwrap();
        let outlet_id = tree
            .register(
                Path::new("/rooms/kitchen/outlet").unwrap(),
                vec![schema("outlet@1")],
                vec![schema("outlet.request@1")],
            )
            .unwrap();
        let smoke_id = tree
            .register(
                Path::new("/rooms/kitchen/smoke").unwrap(),
                vec![schema("smoke@1")],
                vec![],
            )
            .unwrap();
        let co_id = tree
            .register(
                Path::new("/rooms/garage/co").unwrap(),
                vec![schema("co@1")],
                vec![],
            )
            .unwrap();
        let leak_id = tree
            .register(
                Path::new("/rooms/kitchen/leak").unwrap(),
                vec![schema("leak@1")],
                vec![],
            )
            .unwrap();
        let security_id = tree
            .register(
                Path::new("/rooms/entry/alarm").unwrap(),
                vec![schema("security_system@1")],
                vec![schema("security_system.request@1")],
            )
            .unwrap();
        let battery_id = tree
            .register(
                Path::new("/rooms/entry/monitor").unwrap(),
                vec![schema("battery@1"), schema("availability@1"), schema("name@1")],
                vec![schema("identify@1")],
            )
            .unwrap();

        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());

        // Garage Door Opener (41) from cover@1.
        for ch in [
            hap_uuid::CURRENT_DOOR_STATE,
            hap_uuid::TARGET_DOOR_STATE,
            hap_uuid::OBSTRUCTION_DETECTED,
        ] {
            assert!(
                mapper.find_characteristic(garage_id, ch).is_some(),
                "garage door missing {ch}"
            );
        }
        let garage_services = accessory_services(&mapper, mapper.aid_for_thing(garage_id).unwrap());
        assert!(service_types(&garage_services).contains(&hap_uuid::GARAGE_DOOR_OPENER.to_string()));

        // Occupancy Sensor (86), distinct from Motion Sensor (85).
        assert!(mapper
            .find_characteristic(occupancy_id, hap_uuid::OCCUPANCY_DETECTED)
            .is_some());
        let occupancy_services =
            accessory_services(&mapper, mapper.aid_for_thing(occupancy_id).unwrap());
        assert_eq!(
            service_types(&occupancy_services),
            vec![
                hap_uuid::ACCESSORY_INFORMATION.to_string(),
                hap_uuid::OCCUPANCY_SENSOR.to_string()
            ]
        );

        // Window Covering (8C) from blind@1.
        for ch in [
            hap_uuid::CURRENT_POSITION,
            hap_uuid::TARGET_POSITION,
            hap_uuid::POSITION_STATE,
        ] {
            assert!(
                mapper.find_characteristic(blind_id, ch).is_some(),
                "blind missing {ch}"
            );
        }

        // Fan v2 (B7) from fan@1.
        assert!(mapper.find_characteristic(fan_id, hap_uuid::ACTIVE).is_some());
        assert!(mapper
            .find_characteristic(fan_id, hap_uuid::ROTATION_SPEED)
            .is_some());

        // Outlet (47) from outlet@1.
        assert!(mapper.find_characteristic(outlet_id, hap_uuid::ON).is_some());
        assert!(mapper
            .find_characteristic(outlet_id, hap_uuid::OUTLET_IN_USE)
            .is_some());

        // Smoke (87), Carbon Monoxide (7F), Leak (83).
        assert!(mapper
            .find_characteristic(smoke_id, hap_uuid::SMOKE_DETECTED)
            .is_some());
        assert!(mapper
            .find_characteristic(co_id, hap_uuid::CARBON_MONOXIDE_DETECTED)
            .is_some());
        assert!(mapper
            .find_characteristic(leak_id, hap_uuid::LEAK_DETECTED)
            .is_some());

        // Security System (7E).
        assert!(mapper
            .find_characteristic(security_id, hap_uuid::CURRENT_SECURITY_SYSTEM_STATE)
            .is_some());
        assert!(mapper
            .find_characteristic(security_id, hap_uuid::TARGET_SECURITY_SYSTEM_STATE)
            .is_some());

        // Battery Service (96).
        for ch in [
            hap_uuid::BATTERY_LEVEL,
            hap_uuid::CHARGING_STATE,
            hap_uuid::STATUS_LOW_BATTERY,
        ] {
            assert!(
                mapper.find_characteristic(battery_id, ch).is_some(),
                "battery missing {ch}"
            );
        }

        // Every characteristic on every bridged accessory carries a unique IID.
        let payload = mapper.accessories_json();
        for acc in payload["accessories"].as_array().unwrap() {
            let mut iids = HashSet::new();
            for svc in acc["services"].as_array().unwrap() {
                for ch in svc["characteristics"].as_array().unwrap() {
                    let iid = ch["iid"].as_u64().unwrap();
                    assert!(iids.insert(iid), "duplicate IID {iid} on accessory");
                }
            }
        }
    }

    #[test]
    fn fully_featured_colour_bulb_projects_one_lightbulb_service() {
        let tree = PathTree::new();
        let bulb_id = tree
            .register(
                Path::new("/rooms/living/bulb").unwrap(),
                vec![
                    schema("switch@1"),
                    schema("brightness@1"),
                    schema("color@1"),
                    schema("color_temp@1"),
                ],
                vec![
                    schema("switch.request@1"),
                    schema("brightness.request@1"),
                    schema("color.request@1"),
                    schema("color_temp.request@1"),
                ],
            )
            .unwrap();

        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());

        let services = accessory_services(&mapper, mapper.aid_for_thing(bulb_id).unwrap());
        let types = service_types(&services);
        assert_eq!(
            types.iter().filter(|t| *t == hap_uuid::LIGHTBULB).count(),
            1,
            "exactly one Lightbulb service, got {types:?}"
        );
        assert!(!types.contains(&hap_uuid::SWITCH.to_string()));
        assert_eq!(types[0], hap_uuid::ACCESSORY_INFORMATION);

        let lightbulb = service_of(&services, hap_uuid::LIGHTBULB);
        let chars = characteristic_types(&lightbulb);
        for expected in [
            hap_uuid::ON,
            hap_uuid::BRIGHTNESS,
            hap_uuid::HUE,
            hap_uuid::SATURATION,
            hap_uuid::COLOR_TEMPERATURE,
        ] {
            assert!(chars.contains(&expected.to_string()), "missing {expected} in {chars:?}");
        }

        // ColorTemperature is advertised in mireds with the HAP range.
        let color_temp = lightbulb["characteristics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|ch| ch["type"].as_str().map(short_type).as_deref() == Some(hap_uuid::COLOR_TEMPERATURE))
            .unwrap();
        assert_eq!(color_temp["format"], "int");
        assert_eq!(color_temp["minValue"], json!(140.0));
        assert_eq!(color_temp["maxValue"], json!(500.0));
        assert_eq!(color_temp["minStep"], json!(1.0));

        // A color_temp@1 write emits BOTH mireds and kelvin.
        let payload = write_payload(&mapper, bulb_id, hap_uuid::COLOR_TEMPERATURE, json!(200));
        assert_eq!(payload["mireds"], json!(200));
        assert_eq!(payload["kelvin"], json!(5000));
    }

    #[test]
    fn topology_signature_tracks_characteristic_format_and_range() {
        let tree = PathTree::new();
        let bulb = tree
            .register(
                Path::new("/rooms/living/bulb").unwrap(),
                vec![schema("color_temp@1")],
                vec![],
            )
            .unwrap();
        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());
        let (aid, iid) = mapper.find_characteristic(bulb, hap_uuid::COLOR_TEMPERATURE).unwrap();
        let original = mapper.topology_signature();
        let check = |edit: fn(&mut LiveCharacteristic)| {
            let mut changed = mapper.clone();
            let accessory = Arc::make_mut(changed.accessories.get_mut(&aid).unwrap());
            let ch = accessory.services.iter_mut()
                .flat_map(|service| &mut service.characteristics)
                .find(|ch| ch.iid == iid)
                .unwrap();
            edit(ch);
            assert_ne!(original, changed.topology_signature());
        };
        check(|ch| ch.format = HapFormat::Float);
        check(|ch| ch.min_value = Some(150.0));
        check(|ch| ch.max_value = Some(450.0));
        check(|ch| ch.min_step = Some(2.0));
    }

    #[test]
    fn switch_only_fixtures_expose_lightbulb_on() {
        for (path, name, expected) in [
            ("/devices/one", "Kitchen Sink Light", hap_uuid::LIGHTBULB),
            ("/devices/two", "Garage Overheads", hap_uuid::LIGHTBULB),
            ("/devices/three", "Landscape Lighting", hap_uuid::LIGHTBULB),
            ("/devices/under_cabinet/switch", "Kitchen", hap_uuid::LIGHTBULB),
            ("/devices/desk", "Desk Outlet", hap_uuid::SWITCH),
            ("/devices/counter", "Coffee Maker", hap_uuid::SWITCH),
            ("/devices/ceiling", "Ceiling Fan Switch", hap_uuid::SWITCH),
            ("/devices/smart", "Smart Plug", hap_uuid::SWITCH),
            ("/lighting/desk", "Desk Outlet", hap_uuid::SWITCH),
            ("/devices/switch_only", "Porch Light", hap_uuid::SWITCH),
            ("/devices/relay", "Daylight", hap_uuid::SWITCH),
        ] {
            let tree = PathTree::new();
            let id = tree.register(
                Path::new(path).unwrap(),
                vec![schema("switch@1"), schema("name@1")],
                vec![schema("switch.request@1")],
            ).unwrap();
            let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
            mapper.apply_label_fact(id, &schema("name@1"), &json!({ "name": name }));
            mapper.sync_things(&tree.list());
            let services = accessory_services(&mapper, mapper.aid_for_thing(id).unwrap());
            assert_eq!(service_types(&services), [hap_uuid::ACCESSORY_INFORMATION, expected], "{name}");
            assert_eq!(characteristic_types(&services[1]), [hap_uuid::ON]);
            assert_eq!(write_payload(&mapper, id, hap_uuid::ON, json!(true)), json!({"on": true}));
        }
    }

    #[test]
    fn naming_a_switch_as_a_light_keeps_its_identity_and_on_value() {
        let tree = PathTree::new();
        let id = tree.register(
            Path::new("/devices/relay").unwrap(),
            vec![schema("switch@1")],
            vec![schema("switch.request@1")],
        ).unwrap();
        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());
        let (aid, iid) = mapper.find_characteristic(id, hap_uuid::ON).unwrap();
        mapper.apply_wrath_event(id, &schema("switch@1"), &json!({"on": true}));
        let layout = json!({"device_names": {"/devices/relay": "Hall Lamp"}});
        mapper.apply_label_fact(id, &schema("home.layout@1"), &layout);
        assert!(mapper.sync_things(&tree.list()));
        assert_eq!(service_types(&accessory_services(&mapper, aid))[1], hap_uuid::LIGHTBULB);
        assert_eq!(mapper.read_characteristic(aid, iid).unwrap(), json!(true));
        assert!(!mapper.sync_things(&tree.list()));
    }

    #[test]
    fn switch_only_thing_projects_switch_and_not_lightbulb() {
        let tree = PathTree::new();
        let switch_id = tree
            .register(
                Path::new("/rooms/kitchen/pump").unwrap(),
                vec![schema("switch@1")],
                vec![schema("switch.request@1")],
            )
            .unwrap();

        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());

        let services = accessory_services(&mapper, mapper.aid_for_thing(switch_id).unwrap());
        let types = service_types(&services);
        assert_eq!(
            types,
            vec![
                hap_uuid::ACCESSORY_INFORMATION.to_string(),
                hap_uuid::SWITCH.to_string()
            ]
        );
        assert!(!types.contains(&hap_uuid::LIGHTBULB.to_string()));
    }

    #[test]
    fn switch_plus_colour_projects_lightbulb_with_on_hue_and_saturation() {
        let tree = PathTree::new();
        let bulb_id = tree
            .register(
                Path::new("/rooms/bedroom/colour-bulb").unwrap(),
                vec![schema("switch@1"), schema("color@1")],
                vec![schema("switch.request@1"), schema("color.request@1")],
            )
            .unwrap();

        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());

        let services = accessory_services(&mapper, mapper.aid_for_thing(bulb_id).unwrap());
        let types = service_types(&services);
        assert_eq!(types.iter().filter(|t| *t == hap_uuid::LIGHTBULB).count(), 1);
        assert!(!types.contains(&hap_uuid::SWITCH.to_string()));

        let chars = characteristic_types(&service_of(&services, hap_uuid::LIGHTBULB));
        assert!(chars.contains(&hap_uuid::ON.to_string()));
        assert!(chars.contains(&hap_uuid::HUE.to_string()));
        assert!(chars.contains(&hap_uuid::SATURATION.to_string()));
        assert!(!chars.contains(&hap_uuid::BRIGHTNESS.to_string()));
    }

    #[test]
    fn brightness_prefers_native_units_and_preserves_legacy_request_only_owners() {
        let native = schema("brightness@1");
        let legacy = schema("brightness.request@1");
        for (accepted, expected, level) in [
            (vec![legacy.clone()], &legacy, json!(50)),
            (vec![legacy.clone(), native.clone()], &native, json!(0.5)),
        ] {
            let tree = PathTree::new();
            let id = tree
                .register(
                    Path::new("/rooms/test/lamp").unwrap(),
                    vec![native.clone()],
                    accepted,
                )
                .unwrap();
            let mut mapper = BridgeMapper::new(
                BridgeMetadata::default(),
                ProjectionRegistry::with_builtins(),
            );
            mapper.sync_things(&tree.list());
            let (aid, iid) = mapper
                .find_characteristic(id, hap_uuid::BRIGHTNESS)
                .unwrap();
            let WriteResolution::WrathRequest(write) = mapper.resolve_write(aid, iid, &json!(50))
            else {
                panic!("brightness write must reach its owner");
            };
            assert_eq!(&write.request_schema, expected);
            assert_eq!(write.payload, json!({"level": level}));
        }
    }

    #[test]
    fn brightness_only_thing_keeps_lightbulb_with_on_bound_to_switch() {
        let tree = PathTree::new();
        let dimmer_id = tree
            .register(
                Path::new("/rooms/living/dimmer").unwrap(),
                vec![schema("brightness@1")],
                vec![schema("brightness.request@1")],
            )
            .unwrap();

        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());

        let services = accessory_services(&mapper, mapper.aid_for_thing(dimmer_id).unwrap());
        let chars = characteristic_types(&service_of(&services, hap_uuid::LIGHTBULB));
        assert_eq!(chars, vec![hap_uuid::ON.to_string(), hap_uuid::BRIGHTNESS.to_string()]);
    }

    #[test]
    fn a_timed_out_door_is_stopped_without_a_confirmed_target() {
        for state in ["open_timeout", "closed_timeout"] {
            let fact = json!({ "state": state });
            assert_eq!(extract_current_door_state(&fact), Some(json!(4)));
            assert_eq!(extract_target_door_state(&fact), None);
        }
    }

    #[test]
    fn garage_door_and_lock_rules_are_safety_critical() {
        let registry = ProjectionRegistry::with_builtins();
        let critical: Vec<&str> = registry
            .rules()
            .iter()
            .filter(|rule| is_critical_rule(rule))
            .map(|rule| rule.name.as_str())
            .collect();
        // Every projection that can leave a home unprotected or actuate a physical barrier
        // is Critical: locks, garage doors, motorized doors, security
        // systems and valves. A motorized *window* deliberately is not.
        for expected in [
            "lock_mechanism",
            "garage_door_opener",
            "security_system",
            "security_system_extras",
            "motorized_door",
            "valve",
            "irrigation_system",
        ] {
            assert!(
                critical.contains(&expected),
                "{expected} must be SafetyClass::Critical, got {critical:?}"
            );
        }
        assert!(
            !critical.contains(&"motorized_window"),
            "a motorized window is not a barrier a person can be locked out of: {critical:?}"
        );

        let cover_rule = registry
            .rules()
            .iter()
            .find(|rule| rule.service_type == hap_uuid::GARAGE_DOOR_OPENER)
            .expect("garage door rule registered");
        assert_eq!(cover_rule.safety, SafetyClass::Critical);
        assert!(is_critical_rule(cover_rule));

        let mut cover_schemas = HashSet::new();
        cover_schemas.insert(schema("cover@1"));
        assert!(registry
            .project(&cover_schemas)
            .iter()
            .any(|rule| is_critical_rule(rule)));

        // A security system is Critical too, so an Apple Home arm/disarm write goes through
        // wrath-core's `Ask`/pin machinery instead of acting directly.
        let mut security_schemas = HashSet::new();
        security_schemas.insert(schema("security_system@1"));
        assert!(registry
            .project(&security_schemas)
            .iter()
            .any(|rule| is_critical_rule(rule)));
    }

    #[test]
    fn emits_full_canonical_hap_uuids() {
        let tree = PathTree::new();
        let bulb_id = tree
            .register(
                Path::new("/rooms/living/lamp").unwrap(),
                vec![schema("switch@1"), schema("brightness@1")],
                vec![schema("switch.request@1"), schema("brightness.request@1")],
            )
            .unwrap();

        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());

        let payload = mapper.accessories_json();
        let mut seen_lightbulb = false;
        let mut seen_on = false;
        for acc in payload["accessories"].as_array().unwrap() {
            for svc in acc["services"].as_array().unwrap() {
                let svc_type = svc["type"].as_str().unwrap();
                assert_eq!(svc_type.len(), 36, "service type must be a full HAP UUID: {svc_type}");
                assert!(svc_type.ends_with(hap_uuid::HAP_UUID_SUFFIX));
                assert!(svc_type.chars().take(8).all(|c| c.is_ascii_hexdigit()));
                assert!(svc_type.chars().skip(8).all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-'));
                if svc_type == "00000043-0000-1000-8000-0026BB765291" {
                    seen_lightbulb = true;
                }
                for ch in svc["characteristics"].as_array().unwrap() {
                    let ch_type = ch["type"].as_str().unwrap();
                    assert_eq!(ch_type.len(), 36);
                    assert!(ch_type.ends_with(hap_uuid::HAP_UUID_SUFFIX));
                    if ch_type == "00000025-0000-1000-8000-0026BB765291" {
                        seen_on = true;
                    }
                }
            }
        }
        assert!(seen_lightbulb, "Lightbulb must be emitted as a full HAP UUID");
        assert!(seen_on, "On must be emitted as a full HAP UUID");

        // Internal lookups accept both spellings.
        assert!(mapper.find_characteristic(bulb_id, hap_uuid::ON).is_some());
        assert!(mapper
            .find_characteristic(bulb_id, "00000025-0000-1000-8000-0026BB765291")
            .is_some());
        assert!(mapper
            .find_characteristic(bulb_id, "00000025-0000-1000-8000-0026bb765291")
            .is_some());
    }

    #[test]
    fn normalize_uuid_round_trips_full_and_short_forms() {
        assert_eq!(
            hap_uuid::normalize_uuid("0000000F-0000-1000-8000-0026BB765291").as_deref(),
            Some("F")
        );
        assert_eq!(hap_uuid::normalize_uuid("f").as_deref(), Some("F"));
        assert_eq!(hap_uuid::normalize_uuid("43").as_deref(), Some("43"));
        assert_eq!(hap_uuid::normalize_uuid("6A").as_deref(), Some("6A"));
        assert_eq!(hap_uuid::normalize_uuid("043").as_deref(), Some("43"));
        assert_eq!(
            hap_uuid::normalize_uuid("00000043-0000-1000-8000-0026bb765291").as_deref(),
            Some("43")
        );
        assert_eq!(
            hap_uuid::normalize_uuid("000000430000100080000026BB765291").as_deref(),
            Some("43")
        );
        assert_eq!(hap_uuid::normalize_uuid("  43  ").as_deref(), Some("43"));

        assert_eq!(hap_uuid::normalize_uuid(""), None);
        assert_eq!(hap_uuid::normalize_uuid("not-a-uuid"), None);
        assert_eq!(hap_uuid::normalize_uuid("00000000-0000-1000-8000-0026BB765291"), None);
        assert_eq!(hap_uuid::normalize_uuid("00000043-0000-1000-8000-0026BB765292"), None);
        assert_eq!(hap_uuid::normalize_uuid("123456789"), None);

        assert_eq!(
            hap_uuid::full_uuid("F"),
            "0000000F-0000-1000-8000-0026BB765291"
        );
        assert_eq!(
            hap_uuid::full_uuid("43"),
            "00000043-0000-1000-8000-0026BB765291"
        );
        assert_eq!(
            hap_uuid::full_uuid("00000043-0000-1000-8000-0026bb765291"),
            "00000043-0000-1000-8000-0026BB765291"
        );
        assert_eq!(
            hap_uuid::normalize_uuid(&hap_uuid::full_uuid("6A")).as_deref(),
            Some("6A")
        );
    }

    fn write_samples(ch: &CharacteristicRule) -> Vec<Value> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        match ch.format {
            HapFormat::Bool => vec![json!(false), json!(true)],
            HapFormat::Tlv8 => {
                let bytes = match ch.hap_type.as_str() {
                    hap_uuid::LOCK_CONTROL_POINT => vec![1, 1, 0],
                    hap_uuid::SETUP_ENDPOINTS => crate::tlv8::camera::SetupEndpointsRequest {
                        session_id: [1; 16],
                        controller_address: None,
                        video_srtp: None,
                        audio_srtp: None,
                    }
                    .encode(),
                    hap_uuid::CHARACTERISTIC_VALUE_TRANSITION_CONTROL => {
                        crate::adaptive_lighting::TransitionControl::ReadCurrent {
                            characteristic_iid: 9,
                        }
                        .encode()
                    }
                    other => panic!("missing TLV8 sample for {other}"),
                };
                vec![json!(STANDARD.encode(bytes))]
            }
            _ => {
                let min = ch.min_value.expect("numeric write minimum");
                let max = ch.max_value.expect("numeric write maximum");
                [min, min.midpoint(max), max]
                    .into_iter()
                    .map(|n| match ch.format {
                        HapFormat::Float => json!(n),
                        _ => json!(n.round() as i64),
                    })
                    .collect()
            }
        }
    }

    fn assert_safe_write(
        safety: &wrath_core::safety::SafetyState,
        name: &SchemaName,
        payload: &Value,
    ) {
        use wrath_core::safety::{ActionGate, ActuationInputs, HazardClass};
        use wrath_core::{Event, GrantDecision, Origin, PrincipalId, PrincipalKind, Schema};

        let schema = if let Some(spec) = traits::lookup(name.family()) {
            for field in spec.fields {
                if let (Some(bounds), Some(value)) = (field.bounds(), payload.get(field.canonical))
                {
                    assert!(
                        value
                            .as_f64()
                            .is_some_and(|n| (bounds.min..=bounds.max).contains(&n)),
                        "{name}: {payload} violates {field:?}"
                    );
                }
            }
            spec.to_schema()
        } else {
            Schema::new(name.clone(), json!({"type": "object"}))
        };
        let event = Event::request(
            ThingId::mint(),
            Path::new("/rooms/test/device").unwrap(),
            name.clone(),
            payload.clone(),
            1000,
            PrincipalId::root(),
            Origin::Adapter,
        );
        let plan = safety.plan_actuation(
            ActuationInputs {
                schema: &schema,
                intrinsic: HazardClass::Normal,
                kind: PrincipalKind::Adapter,
                rule: None,
                grant: &GrantDecision::Allow {
                    grant_id: uuid::Uuid::nil(),
                    constraints: Default::default(),
                },
                policy_active: false,
                budget: Ok(None),
                now_ms: 0,
                expected: None,
            },
            &event,
        );
        assert_eq!(plan.gate, ActionGate::Allow, "{name}: {payload}");
    }

    #[test]
    fn builtin_writes_respect_trait_bounds_and_home_safety_clamps() {
        let mut safety = wrath_core::safety::SafetyState::default();
        safety.install(
            wrath_adapter_sdk::schemas::home_safety::COMMAND_RANGES,
            &[],
            &[],
        );
        for rule in ProjectionRegistry::with_builtins().rules() {
            for ch in &rule.characteristics {
                let Some(encode) = &ch.encode_write else {
                    continue;
                };
                let request = ch.request_schema.as_ref().expect("writable schema");
                // Check every schema this rule can bind. Some extensions use
                // different units and only apply to a separate request schema.
                let schemas: &[&SchemaName] = if rule.required_schemas.contains(request) {
                    &[request]
                } else if rule.excluded_if_present.contains(request) {
                    &[&ch.state_schema]
                } else {
                    &[&ch.state_schema, request]
                };
                for name in schemas {
                    for sample in write_samples(ch) {
                        let payload = encode_request(encode, name, &sample).unwrap_or_else(|| {
                            panic!("{} {} rejected {sample}", rule.name, ch.hap_type)
                        });
                        assert_safe_write(&safety, name, &payload);
                    }
                }
            }
        }
    }

    #[test]
    fn hap_writes_use_trait_units_and_preserve_fractional_percentages() {
        let halfway = json!(50);
        assert_eq!(encode_brightness(&halfway), Some(json!({"level":0.5})));
        assert_eq!(encode_target_position(&halfway), Some(json!({"target_position":0.5})));
        assert_eq!(encode_saturation(&json!(50.5)), Some(json!({"saturation":0.505})));
        assert_eq!(encode_fan_speed(&json!(50.5)), Some(json!({"speed":50.5})));
        assert_eq!(encode_color_temperature(&json!(250)), Some(json!({"kelvin":4000,"mireds":250})));
        assert_eq!(encode_lock_target(&json!(1)), Some(json!({"locked":true,"target_state":1})));
        assert_eq!(extract_current_door_state(&json!({"state":"unknown"})), None);
        assert_eq!(extract_target_door_state(&json!({"state":"unknown"})), None);
    }

    #[test]
    fn encoders_reject_out_of_range_hap_values() {
        // Strict enum / range encoders: out-of-range HAP values must be rejected so
        // the server answers InvalidValueInRequest (-70410, HAP R2 Table 6-12).
        assert_eq!(encode_switch_on(&json!("nope")), None);
        assert_eq!(encode_hue(&json!(360.5)), None);
        assert_eq!(encode_hue(&json!(-1.0)), None);
        assert_eq!(encode_saturation(&json!(100.5)), None);
        assert_eq!(encode_saturation(&json!(-0.5)), None);
        assert_eq!(encode_color_temperature(&json!(139)), None);
        assert_eq!(encode_color_temperature(&json!(501)), None);
        assert_eq!(encode_target_door_state(&json!(2)), None);
        assert_eq!(encode_target_position(&json!(101)), None);
        assert_eq!(encode_target_position(&json!(-1)), None);
        assert_eq!(encode_fan_active(&json!(2)), None);
        assert_eq!(encode_fan_speed(&json!(100.5)), None);
        assert_eq!(encode_security_target(&json!(4)), None);
        assert_eq!(encode_lock_target(&json!(2)), None);
        assert_eq!(encode_thermo_target_mode(&json!(4)), None);
        assert_eq!(encode_thermo_units(&json!(2)), None);

        // Brightness and thermostat setpoint clamp instead: both are continuous
        // quantities where pinning to the nearest valid value is the correct
        // semantic (see `encode_brightness` / `encode_thermo_target_temp`).
        assert_eq!(encode_brightness(&json!(150)), Some(json!({ "level": 1.0 })));
        assert_eq!(encode_brightness(&json!(-5)), Some(json!({ "level": 0.0 })));
        assert_eq!(encode_brightness(&json!("nope")), None);
        assert_eq!(
            encode_thermo_target_temp(&json!(100.0)),
            Some(json!({ "target_celsius": 35.0 }))
        );
        assert_eq!(encode_thermo_target_temp(&json!("nope")), None);

        // In-range values still encode.
        assert_eq!(encode_hue(&json!(180.0)), Some(json!({ "hue": 180.0 })));
        assert_eq!(encode_target_door_state(&json!(0)), Some(json!({ "action": "open" })));
        assert_eq!(encode_target_door_state(&json!(1)), Some(json!({ "action": "close" })));
        assert_eq!(
            encode_security_target(&json!(1)),
            Some(json!({ "target_state": "armed_away" }))
        );
    }

    #[test]
    fn battery_service_is_emitted_last() {
        let tree = PathTree::new();
        let thing_id = tree
            .register(
                Path::new("/rooms/entry/door-sensor").unwrap(),
                vec![schema("switch@1"), schema("battery@1")],
                vec![schema("switch.request@1")],
            )
            .unwrap();

        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());

        let services = accessory_services(&mapper, mapper.aid_for_thing(thing_id).unwrap());
        let types = service_types(&services);
        assert_eq!(
            types,
            vec![
                hap_uuid::ACCESSORY_INFORMATION.to_string(),
                hap_uuid::SWITCH.to_string(),
                hap_uuid::BATTERY_SERVICE.to_string()
            ],
            "Battery must be last so it never becomes the primary service"
        );
    }

    #[test]
    fn extractors_are_total_and_map_state_payloads() {
        // Odd / missing fields never panic; unusable payloads return None.
        assert_eq!(extract_current_door_state(&json!({})), None);
        assert_eq!(extract_current_door_state(&json!(null)), None);
        assert_eq!(extract_current_door_state(&json!({ "state": 42 })), None);
        assert_eq!(
            extract_current_door_state(&json!({ "state": "opening" })),
            Some(json!(2))
        );
        assert_eq!(
            extract_current_door_state(&json!({ "state": "CLOSED" })),
            Some(json!(1))
        );
        // Never fabricated from position: a Critical door state must be reported.
        assert_eq!(extract_current_door_state(&json!({ "position": 1.0 })), None);
        assert_eq!(extract_target_door_state(&json!({ "position": 0.0 })), None);
        assert_eq!(
            extract_target_door_state(&json!({ "target_state": "open" })),
            Some(json!(0))
        );
        assert_eq!(
            extract_obstruction(&json!({ "obstructed": true })),
            Some(json!(true))
        );

        assert_eq!(extract_occupancy(&json!({ "occupied": true })), Some(json!(1)));
        assert_eq!(extract_occupancy(&json!({})), None);
        assert_eq!(extract_detected(&json!({ "detected": false })), Some(json!(0)));

        // Legacy percentage reports are rounded and clamped.
        assert_eq!(extract_brightness(&json!({ "level": 42.6 })), Some(json!(43)));
        assert_eq!(extract_brightness(&json!({ "level": 250 })), Some(json!(100)));
        assert_eq!(extract_brightness(&json!({ "level": -3.2 })), Some(json!(0)));
        assert_eq!(extract_brightness(&json!({})), None);

        // color_temp@1 prefers an explicit mireds field, otherwise converts kelvin.
        assert_eq!(
            extract_color_temperature(&json!({ "mireds": 300, "kelvin": 6500 })),
            Some(json!(300))
        );
        assert_eq!(
            extract_color_temperature(&json!({ "kelvin": 2700 })),
            Some(json!(370))
        );
        assert_eq!(
            extract_color_temperature(&json!({ "kelvin": 100 })),
            Some(json!(500))
        );
        assert_eq!(extract_color_temperature(&json!({ "kelvin": 0 })), None);
        assert_eq!(extract_color_temperature(&json!({})), None);

        assert_eq!(extract_hue(&json!({ "hue": 400.0 })), Some(json!(360.0)));
        assert_eq!(extract_saturation(&json!({ "saturation": -1.0 })), Some(json!(0.0)));
        assert_eq!(extract_saturation(&json!({ "saturation": 0.25 })), Some(json!(25.0)));
        assert_eq!(encode_saturation(&json!(25)), Some(json!({ "saturation": 0.25 })));

        assert_eq!(
            extract_position_state(&json!({ "state": "opening" })),
            Some(json!(1))
        );
        assert_eq!(extract_position_state(&json!({ "state": "jammed" })), None);
        assert_eq!(
            extract_current_position(&json!({ "position": 0.334 })),
            Some(json!(33))
        );
        assert_eq!(
            encode_target_position(&json!(40)),
            Some(json!({ "target_position": 0.4 }))
        );

        assert_eq!(extract_fan_active(&json!({ "on": true })), Some(json!(1)));
        assert_eq!(extract_fan_speed(&json!({ "speed": 150 })), Some(json!(100.0)));
        assert_eq!(extract_outlet_in_use(&json!({ "in_use": true })), Some(json!(true)));

        assert_eq!(
            extract_security_current(&json!({ "state": "alarm" })),
            Some(json!(4))
        );
        assert_eq!(
            extract_security_current(&json!({ "state": "armed_night" })),
            Some(json!(2))
        );
        // TargetSecuritySystemState has no alarm value.
        assert_eq!(extract_security_target(&json!({ "target_state": "alarm" })), None);
        assert_eq!(
            extract_security_target(&json!({ "target_state": "disarmed" })),
            Some(json!(3))
        );

        assert_eq!(extract_battery_level(&json!({ "level": 55.6 })), Some(json!(56)));
        assert_eq!(extract_charging_state(&json!({ "charging": true })), Some(json!(1)));
        // StatusLowBattery is never inferred from the level.
        assert_eq!(extract_status_low_battery(&json!({ "level": 3 })), None);
        assert_eq!(extract_status_low_battery(&json!({ "low": true })), Some(json!(1)));
    }

    #[test]
    fn apply_wrath_event_updates_merged_lightbulb_and_critical_door() {
        let tree = PathTree::new();
        let bulb_id = tree
            .register(
                Path::new("/rooms/living/bulb").unwrap(),
                vec![schema("switch@1"), schema("color@1"), schema("color_temp@1")],
                vec![
                    schema("switch.request@1"),
                    schema("color.request@1"),
                    schema("color_temp.request@1"),
                ],
            )
            .unwrap();
        let garage_id = tree
            .register(
                Path::new("/rooms/garage/door").unwrap(),
                vec![schema("cover@1")],
                vec![schema("cover.request@1")],
            )
            .unwrap();

        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());

        let updates = mapper.apply_wrath_event(bulb_id, &schema("color@1"), &json!({ "hue": 120.0, "saturation": 0.5 }));
        assert!(!updates.is_empty());
        let (_, saturation_iid) = mapper.find_characteristic(bulb_id, hap_uuid::SATURATION).unwrap();
        assert!(
            updates.iter().any(|(_, iid, value)| *iid == saturation_iid && *value == json!(50.0)),
            "the shared 0.5 is Apple Home's 50 percent: {updates:?}"
        );
        let (_, hue_iid) = mapper.find_characteristic(bulb_id, hap_uuid::HUE).unwrap();
        assert!(updates.iter().any(|(aid, iid, value)| *aid
            == mapper.aid_for_thing(bulb_id).unwrap()
            && *iid == hue_iid
            && *value == json!(120.0)));

        mapper.apply_wrath_event(bulb_id, &schema("color_temp@1"), &json!({ "kelvin": 2700 }));
        let (aid, ct_iid) = mapper
            .find_characteristic(bulb_id, hap_uuid::COLOR_TEMPERATURE)
            .unwrap();
        assert_eq!(mapper.read_characteristic(aid, ct_iid).unwrap(), json!(370));

        // A pending garage-door write never changes CurrentDoorState on its own.
        let (_, door_iid) = mapper
            .find_characteristic(garage_id, hap_uuid::CURRENT_DOOR_STATE)
            .unwrap();
        let garage_aid = mapper.aid_for_thing(garage_id).unwrap();
        assert_eq!(
            mapper.read_characteristic(garage_aid, door_iid).unwrap(),
            json!(4),
            "CurrentDoorState defaults to Stopped until the owner confirms"
        );
        assert!(matches!(
            mapper.resolve_write(garage_aid, door_iid, &json!(0)),
            WriteResolution::Error(HapStatus::ReadOnlyCharacteristic)
        ));

        // Only an owner Fact moves the door state.
        mapper.apply_wrath_event(garage_id, &schema("cover@1"), &json!({ "state": "open" }));
        assert_eq!(
            mapper.read_characteristic(garage_aid, door_iid).unwrap(),
            json!(0)
        );
    }

    #[test]
    fn brightness_extractor_accepts_both_percent_and_normalized_levels() {
        // Legacy percentages above 1.0.
        assert_eq!(extract_brightness(&json!({ "level": 75 })), Some(json!(75)));
        assert_eq!(
            extract_brightness(&json!({ "level": 75.0 })),
            Some(json!(75))
        );
        assert_eq!(extract_brightness(&json!({ "level": 1 })), Some(json!(100)));

        // Normalized convention (`wrath-adapter-sdk`'s `0.0..=1.0`): any JSON number in [0.0, 1.0].
        assert_eq!(
            extract_brightness(&json!({ "level": 0.75 })),
            Some(json!(75))
        );
        assert_eq!(
            extract_brightness(&json!({ "level": 1.0 })),
            Some(json!(100))
        );
        assert_eq!(extract_brightness(&json!({ "level": 0.0 })), Some(json!(0)));

        // The alternate field spellings go through the same rule.
        assert_eq!(extract_brightness(&json!({ "brightness": 0.5 })), Some(json!(50)));
        assert_eq!(extract_brightness(&json!({ "value": 50 })), Some(json!(50)));

        // Out of range is clamped, never rejected.
        assert_eq!(extract_brightness(&json!({ "level": 250 })), Some(json!(100)));
        assert_eq!(extract_brightness(&json!({ "level": -3.2 })), Some(json!(0)));
        assert_eq!(extract_brightness(&json!({ "level": 1.5 })), Some(json!(2)));
        assert_eq!(extract_brightness(&json!({ "level": 0.999 })), Some(json!(100)));

        // Non-numeric and missing inputs stay `None` (no panic, no fabrication).
        assert_eq!(extract_brightness(&json!({ "level": "nope" })), None);
        assert_eq!(extract_brightness(&json!({ "level": true })), None);
        assert_eq!(extract_brightness(&json!({ "level": null })), None);
        assert_eq!(extract_brightness(&json!({})), None);
    }

    #[test]
    fn brightness_writes_round_whole_percent_then_normalize() {
        for (percent, level) in [
            (0.0_f64, 0.),
            (0.75, 0.01),
            (10., 0.1),
            (50., 0.5),
            (75., 0.75),
            (100., 1.),
        ] {
            let payload = encode_brightness(&json!(percent)).expect("valid HAP percent");
            assert_eq!(payload, json!({ "level": level }));
            assert_eq!(
                extract_brightness(&payload),
                Some(json!(percent.round() as u8))
            );
        }
    }

    #[test]
    fn brightness_reconciliation_honours_explicit_unit_hints() {
        // 1. `level_normalized` is the canonical SDK spelling and wins outright.
        assert_eq!(
            extract_brightness(&json!({ "level_normalized": 0.25 })),
            Some(json!(25))
        );
        assert_eq!(
            extract_brightness(&json!({ "level": 75, "level_normalized": 0.5 })),
            Some(json!(50)),
            "an explicit normalized field beats the ambiguous level"
        );

        // 2. An explicit scale hint removes the ambiguity of `1` and `0`.
        assert_eq!(
            extract_brightness(&json!({ "level": 1, "scale": "normalized" })),
            Some(json!(100))
        );
        assert_eq!(
            extract_brightness(&json!({ "level": 1, "unit": "percent" })),
            Some(json!(1))
        );
        assert_eq!(
            extract_brightness(&json!({ "level": 1.0, "level_unit": "percent" })),
            Some(json!(1)),
            "an explicit percentage hint pins even a float to the percentage convention"
        );
        assert_eq!(
            extract_brightness(&json!({ "level": 50, "scale": "normalized" })),
            Some(json!(100)),
            "out-of-range normalized values clamp"
        );

        // 3. An unknown hint falls back to the numeric range.
        assert_eq!(
            extract_brightness(&json!({ "level": 1, "scale": "nonsense" })),
            Some(json!(100))
        );
        assert_eq!(
            extract_brightness(&json!({ "level": 0.5, "scale": 7 })),
            Some(json!(50))
        );

        // Total: unusable payloads stay `None`.
        assert_eq!(reconcile_brightness_percent(&json!({})), None);
        assert_eq!(reconcile_brightness_percent(&json!(null)), None);
        assert_eq!(
            reconcile_brightness_percent(&json!({ "level": "nope", "scale": "percent" })),
            None
        );
        assert_eq!(reconcile_brightness_percent(&json!({ "level": null })), None);
    }

    #[test]
    fn sync_things_records_pending_aid_writes_and_second_drain_is_empty() {
        use crate::store::InMemoryPairingStore;

        let tree = PathTree::new();
        let lamp_id = tree
            .register(
                Path::new("/rooms/a/lamp").unwrap(),
                vec![schema("switch@1")],
                vec![schema("switch.request@1")],
            )
            .unwrap();
        let sensor_id = tree
            .register(
                Path::new("/rooms/b/climate").unwrap(),
                vec![schema("temperature@1")],
                vec![],
            )
            .unwrap();

        let store = Arc::new(
            InMemoryPairingStore::new("02:11:22:33:44:55", "314-15-926").expect("valid setup code"),
        );
        let mut mapper = BridgeMapper::with_store(
            BridgeMetadata::default(),
            ProjectionRegistry::with_builtins(),
            Arc::clone(&store) as Arc<dyn PairingStore>,
        );

        assert!(
            mapper.take_pending_aid_writes().is_empty(),
            "a freshly built mapper has nothing pending"
        );

        mapper.sync_things(&tree.list());

        // The drain returns exactly the pending changes: one Assign per newly bridged Thing.
        let pending = mapper.take_pending_aid_writes();
        assert_eq!(
            pending,
            vec![
                PendingAidWrite::Assign {
                    thing_id: lamp_id,
                    aid: mapper.aid_for_thing(lamp_id).expect("lamp bridged"),
                },
                PendingAidWrite::Assign {
                    thing_id: sensor_id,
                    aid: mapper.aid_for_thing(sensor_id).expect("sensor bridged"),
                },
            ]
        );
        assert!(
            mapper.take_pending_aid_writes().is_empty(),
            "a second drain must be empty"
        );

        // `sync_things` itself performs no store I/O: persisting is the caller's job.
        assert!(
            store.load_aid_assignments().is_empty(),
            "sync_things must only record changes, never write to the store"
        );

        // A no-op re-sync records nothing new.
        mapper.sync_things(&tree.list());
        assert!(mapper.take_pending_aid_writes().is_empty());

        // Applying the drained writes yields exactly the AIDs the mapper assigned, so AID
        // stability across restarts is preserved.
        for write in &pending {
            if let PendingAidWrite::Assign { thing_id, aid } = *write {
                store
                    .save_aid_assignment(thing_id, aid)
                    .expect("persist assignment");
            }
        }
        let persisted = store.load_aid_assignments();
        assert_eq!(
            persisted.get(&lamp_id),
            mapper.aid_for_thing(lamp_id).as_ref()
        );
        assert_eq!(
            persisted.get(&sensor_id),
            mapper.aid_for_thing(sensor_id).as_ref()
        );
    }

    #[test]
    fn ledger_pins_the_service_and_preserves_iids_through_schema_and_rule_changes() {
        let tree = PathTree::new();
        let id = tree
            .register(
                Path::new("/rooms/hall/relay").unwrap(),
                vec![schema("switch@1"), schema("battery@1")],
                vec![],
            )
            .unwrap();
        let code = crate::format_setup_code(0).unwrap();
        let store = Arc::new(crate::store::InMemoryPairingStore::with_random_id(code).unwrap());
        let mut registry = ProjectionRegistry::with_builtins();
        let mut mapper =
            BridgeMapper::with_store(BridgeMetadata::default(), registry.clone(), store.clone());
        let mut records = tree.list();
        mapper.sync_things(&records);
        let original = mapper.ledger().pop().unwrap();
        mapper.apply_label_fact(id, &schema("name@1"), &json!({"name": "Hall Lamp"}));
        mapper.sync_things(&records);
        assert_eq!(
            service_types(&accessory_services(&mapper, original.aid))[1],
            hap_uuid::SWITCH
        );
        records[0].schemas_emitted.push(schema("brightness@1"));
        mapper.sync_things(&records);
        let expanded = mapper.ledger();
        assert!(expanded[0].next_iid > original.next_iid);
        for (key, iid) in original.iid_map {
            assert_eq!(expanded[0].iid_map[&key], iid);
        }
        store.commit_topology(&expanded, [1; 32], true).unwrap();
        registry.rules.reverse();
        let mut restarted = BridgeMapper::with_store(BridgeMetadata::default(), registry, store);
        restarted.sync_things(&[]);
        assert_eq!(restarted.accessories_json(), mapper.accessories_json());
        restarted.apply_wrath_event(id, &schema("availability@1"), &json!({"status":"down"}));
        assert!(!restarted.sync_things(&records));
        let (aid, iid) = restarted.find_characteristic(id, hap_uuid::ON).unwrap();
        assert_eq!(
            restarted.read_characteristic(aid, iid),
            Err(HapStatus::ServiceCommunicationFailure)
        );
        restarted.apply_wrath_event(id, &schema("availability@1"), &json!({"status":"up"}));
        assert_eq!(restarted.read_characteristic(aid, iid), Ok(json!(false)));
        restarted.exclude = Arc::from([PathGlob::new("/rooms/hall/**").unwrap()]);
        assert!(restarted.sync_things(&[]));
        assert!(restarted.ledger().is_empty());
    }

    #[test]
    fn a_full_ledger_reserves_absent_slots_until_exclusion() {
        let code = crate::format_setup_code(0).unwrap();
        let store = Arc::new(crate::store::InMemoryPairingStore::with_random_id(code).unwrap());
        let mut ledger: Vec<_> = (MIN_BRIDGED_AID..=MAX_BRIDGED_AID)
            .map(|aid| {
                let mut entry = PersistedAidEntry::new(ThingId::mint(), aid);
                entry.primary_path = Some(format!("/rooms/a/kept-{aid}"));
                entry.schemas_emitted.push("switch@1".to_owned());
                entry
            })
            .collect();
        ledger[0].primary_path = Some("/rooms/a/old".to_owned());
        store.commit_topology(&ledger, [1; 32], true).unwrap();
        let tree = PathTree::new();
        let new = tree.register(Path::new("/rooms/a/new").unwrap(), vec![schema("switch@1")], vec![]).unwrap();
        let mut mapper = BridgeMapper::with_store(
            BridgeMetadata::default(), ProjectionRegistry::with_builtins(), store,
        );
        mapper.sync_things(&tree.list());
        assert_eq!(mapper.dropped_thing_count(), 1);
        assert_eq!(mapper.aid_for_thing(new), None);
        assert_eq!(mapper.aid_for_thing(ledger[0].thing_id), Some(MIN_BRIDGED_AID));
        mapper.exclude = Arc::from([PathGlob::new("/rooms/a/old").unwrap()]);
        mapper.sync_things(&tree.list());
        assert_eq!(mapper.aid_for_thing(new), Some(MIN_BRIDGED_AID));
    }

    #[test]
    fn a_full_ledger_reclaims_unprojectable_slots_only() {
        let code = crate::format_setup_code(0).unwrap();
        let store = Arc::new(crate::store::InMemoryPairingStore::with_random_id(code).unwrap());
        let mut ledger: Vec<_> = (MIN_BRIDGED_AID..=MAX_BRIDGED_AID)
            .map(|aid| {
                let mut entry = PersistedAidEntry::new(ThingId::mint(), aid);
                entry.primary_path = Some(format!("/rooms/a/kept-{aid}"));
                entry.schemas_emitted.push("switch@1".to_owned());
                entry
            })
            .collect();
        let legacy_aid = ledger[1].aid;
        ledger[1].primary_path = None;
        let bad_schema_aid = ledger[2].aid;
        ledger[2].schemas_emitted = vec!["not a valid schema".to_owned()];
        store.commit_topology(&ledger, [1; 32], true).unwrap();
        let tree = PathTree::new();
        let a = tree.register(Path::new("/rooms/a/new-a").unwrap(), vec![schema("switch@1")], vec![]).unwrap();
        let b = tree.register(Path::new("/rooms/a/new-b").unwrap(), vec![schema("switch@1")], vec![]).unwrap();
        let c = tree.register(Path::new("/rooms/a/new-c").unwrap(), vec![schema("switch@1")], vec![]).unwrap();
        let mut mapper = BridgeMapper::with_store(
            BridgeMetadata::default(), ProjectionRegistry::with_builtins(), store,
        );
        mapper.sync_things(&tree.list());
        assert_eq!(mapper.aid_for_thing(a), Some(legacy_aid));
        assert_eq!(mapper.aid_for_thing(b), Some(bad_schema_aid));
        assert_eq!(mapper.aid_for_thing(c), None);
        assert_eq!(mapper.dropped_thing_count(), 1);
        assert_eq!(mapper.aid_for_thing(ledger[0].thing_id), Some(MIN_BRIDGED_AID));
    }

    #[test]
    fn mapper_without_a_store_records_no_pending_aid_writes() {
        let tree = PathTree::new();
        tree.register(
            Path::new("/rooms/a/lamp").unwrap(),
            vec![schema("switch@1")],
            vec![schema("switch.request@1")],
        )
        .unwrap();

        let mut mapper = BridgeMapper::new(
            BridgeMetadata::default(),
            ProjectionRegistry::with_builtins(),
        );
        mapper.sync_things(&tree.list());
        assert!(
            mapper.take_pending_aid_writes().is_empty(),
            "a store-less mapper has nothing to persist"
        );
    }

    /// Builds a mapper bridging one `lock@1` Thing and one `cover@1` Thing.
    fn critical_mapper() -> (BridgeMapper, ThingId, ThingId) {
        let tree = PathTree::new();
        let lock_id = tree
            .register(
                Path::new("/rooms/entry/front-lock").unwrap(),
                vec![schema("lock@1")],
                vec![schema("lock.request@1")],
            )
            .unwrap();
        let garage_id = tree
            .register(
                Path::new("/rooms/garage/door").unwrap(),
                vec![schema("cover@1")],
                vec![schema("cover.request@1")],
            )
            .unwrap();

        let mut mapper = BridgeMapper::new(
            BridgeMetadata::default(),
            ProjectionRegistry::with_builtins(),
        );
        mapper.sync_things(&tree.list());
        (mapper, lock_id, garage_id)
    }

    /// F-02: a correlated `Response` must never move a confirmed current state on a
    /// `SafetyClass::Critical` projection, while target state and fault flags still move.
    #[test]
    fn response_never_moves_a_critical_current_state() {
        let (mut mapper, lock_id, garage_id) = critical_mapper();

        let lock_aid = mapper.aid_for_thing(lock_id).unwrap();
        let (_, lock_current_iid) = mapper
            .find_characteristic(lock_id, hap_uuid::LOCK_CURRENT_STATE)
            .unwrap();
        let (_, lock_target_iid) = mapper
            .find_characteristic(lock_id, hap_uuid::LOCK_TARGET_STATE)
            .unwrap();
        let garage_aid = mapper.aid_for_thing(garage_id).unwrap();
        let (_, door_current_iid) = mapper
            .find_characteristic(garage_id, hap_uuid::CURRENT_DOOR_STATE)
            .unwrap();
        let (_, door_target_iid) = mapper
            .find_characteristic(garage_id, hap_uuid::TARGET_DOOR_STATE)
            .unwrap();
        let (_, door_obstruction_iid) = mapper
            .find_characteristic(garage_id, hap_uuid::OBSTRUCTION_DETECTED)
            .unwrap();

        // 1. The exact reply a controller adapter sends when it accepts a `lock@1`
        //    Request, with no Fact in sight: `LockCurrentState` must not move and must
        //    not be broadcast.
        let updates =
            mapper.apply_wrath_response(lock_id, &schema("lock@1"), &json!({ "locked": true, "state": 1 }));
        assert!(
            updates.iter().all(|(_, iid, _)| *iid != lock_current_iid),
            "a lock Response must never broadcast LockCurrentState, got {updates:?}"
        );
        assert_eq!(
            mapper
                .read_characteristic(lock_aid, lock_current_iid)
                .unwrap(),
            json!(3),
            "LockCurrentState keeps its previous value until the owner reports one"
        );

        // 2. Even an explicit `current_state` in the Response is refused: the reply only
        //    proves the accessory accepted the command, not that the bolt moved.
        let updates = mapper.apply_wrath_response(
            lock_id,
            &schema("lock@1"),
            &json!({ "locked": true, "state": 1, "current_state": 3 }),
        );
        assert!(updates.iter().all(|(_, iid, _)| *iid != lock_current_iid));
        assert_eq!(
            mapper
                .read_characteristic(lock_aid, lock_current_iid)
                .unwrap(),
            json!(3)
        );

        // 3. The target the controller asked for is still echoed back from a Response.
        let updates = mapper.apply_wrath_response(
            lock_id,
            &schema("lock@1"),
            &json!({ "locked": false, "target_state": 0 }),
        );
        assert!(
            updates
                .iter()
                .any(|(_, iid, value)| *iid == lock_target_iid && *value == json!(0)),
            "LockTargetState may still be updated from a Response, got {updates:?}"
        );
        assert_eq!(
            mapper.read_characteristic(lock_aid, lock_target_iid).unwrap(),
            json!(0)
        );
        assert_eq!(
            mapper.read_characteristic(lock_aid, lock_current_iid).unwrap(),
            json!(3)
        );

        // 4. The same class of bug one refactor away: a Critical cover Response carrying
        //    `state` must not move `CurrentDoorState`.
        let updates =
            mapper.apply_wrath_response(garage_id, &schema("cover@1"), &json!({ "state": "open" }));
        assert!(
            updates.iter().all(|(_, iid, _)| *iid != door_current_iid),
            "a cover Response must never broadcast CurrentDoorState, got {updates:?}"
        );
        assert_eq!(
            mapper.read_characteristic(garage_aid, door_current_iid).unwrap(),
            json!(4),
            "CurrentDoorState stays Stopped until the owner reports a state"
        );

        // ... while `TargetDoorState` and `ObstructionDetected` remain updatable.
        let updates = mapper.apply_wrath_response(
            garage_id,
            &schema("cover@1"),
            &json!({ "state": "open", "target_state": "open", "obstructed": true }),
        );
        // The first answer already said where the door is going (`state` open, no target),
        // so the target reads open either way.
        assert_eq!(mapper.read_characteristic(garage_aid, door_target_iid).unwrap(), json!(0));
        assert!(updates
            .iter()
            .any(|(_, iid, value)| *iid == door_obstruction_iid && *value == json!(true)));
        assert!(updates.iter().all(|(_, iid, _)| *iid != door_current_iid));
        assert_eq!(
            mapper.read_characteristic(garage_aid, door_current_iid).unwrap(),
            json!(4)
        );
    }

    /// F-02: an owner `Fact` is a report of what the accessory actually did, so it still
    /// moves both the current and the target state of a Critical projection.
    #[test]
    fn fact_still_updates_critical_current_state() {
        let (mut mapper, lock_id, garage_id) = critical_mapper();

        let lock_aid = mapper.aid_for_thing(lock_id).unwrap();
        let (_, lock_current_iid) = mapper
            .find_characteristic(lock_id, hap_uuid::LOCK_CURRENT_STATE)
            .unwrap();
        let (_, lock_target_iid) = mapper
            .find_characteristic(lock_id, hap_uuid::LOCK_TARGET_STATE)
            .unwrap();
        let garage_aid = mapper.aid_for_thing(garage_id).unwrap();
        let (_, door_current_iid) = mapper
            .find_characteristic(garage_id, hap_uuid::CURRENT_DOOR_STATE)
            .unwrap();

        let updates = mapper.apply_wrath_event(
            lock_id,
            &schema("lock@1"),
            &json!({ "current_state": 0, "locked": false }),
        );
        assert!(updates
            .iter()
            .any(|(_, iid, value)| *iid == lock_current_iid && *value == json!(0)));
        assert!(updates
            .iter()
            .any(|(_, iid, value)| *iid == lock_target_iid && *value == json!(0)));
        assert_eq!(
            mapper.read_characteristic(lock_aid, lock_current_iid).unwrap(),
            json!(0)
        );
        assert_eq!(
            mapper.read_characteristic(lock_aid, lock_target_iid).unwrap(),
            json!(0)
        );

        let updates =
            mapper.apply_wrath_event(garage_id, &schema("cover@1"), &json!({ "state": "closed" }));
        assert!(updates
            .iter()
            .any(|(_, iid, value)| *iid == door_current_iid && *value == json!(1)));
        assert_eq!(
            mapper.read_characteristic(garage_aid, door_current_iid).unwrap(),
            json!(1)
        );
    }

    /// F-02: suppression follows the rule's `SafetyClass`, not the HAP characteristic type,
    /// so a non-Critical rule keeps updating from a `Response` exactly as before.
    #[test]
    fn response_updates_a_non_critical_rule_normally() {
        let mut registry = ProjectionRegistry::with_builtins();
        // A Standard rule projecting `CurrentDoorState` on its own service type, so it does
        // not merge with the Critical `cover@1` GarageDoorOpener service.
        registry.register_rule(SchemaProjectionRule {
            name: "standard_door_mirror".to_string(),
            service_type: "40".to_string(),
            required_schemas: vec![schema("cover@1")],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics: vec![CharacteristicRule {
                hap_type: hap_uuid::CURRENT_DOOR_STATE.to_string(),
                format: HapFormat::Uint8,
                perms: perms_r_ev(),
                unit: None,
                min_value: Some(0.0),
                max_value: Some(4.0),
                min_step: Some(1.0),
                default_value: json!(4),
                state_schema: schema("cover@1"),
                request_schema: None,
                extract_state: Arc::new(extract_current_door_state),
                encode_write: None,
            }],
        });

        let tree = PathTree::new();
        let door_id = tree
            .register(
                Path::new("/rooms/garage/mirror").unwrap(),
                vec![schema("cover@1")],
                vec![schema("cover.request@1")],
            )
            .unwrap();
        let lamp_id = tree
            .register(
                Path::new("/rooms/living/lamp").unwrap(),
                vec![schema("switch@1")],
                vec![schema("switch.request@1")],
            )
            .unwrap();

        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), registry);
        mapper.sync_things(&tree.list());

        // The Standard mirror updates from a Response; the Critical garage door on the same
        // Thing does not.
        let updates =
            mapper.apply_wrath_response(door_id, &schema("cover@1"), &json!({ "state": "open" }));
        let aid = mapper.aid_for_thing(door_id).unwrap();
        let services = accessory_services(&mapper, aid);
        let mirror_current = service_of(&services, "40")["characteristics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|ch| ch["type"].as_str().map(short_type).as_deref() == Some(hap_uuid::CURRENT_DOOR_STATE))
            .unwrap()["iid"]
            .as_u64()
            .unwrap();
        let critical_current = service_of(&services, hap_uuid::GARAGE_DOOR_OPENER)["characteristics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|ch| ch["type"].as_str().map(short_type).as_deref() == Some(hap_uuid::CURRENT_DOOR_STATE))
            .unwrap()["iid"]
            .as_u64()
            .unwrap();

        assert!(updates
            .iter()
            .any(|(_, iid, value)| *iid == mirror_current && *value == json!(0)));
        assert!(updates.iter().all(|(_, iid, _)| *iid != critical_current));
        assert_eq!(
            mapper.read_characteristic(aid, mirror_current).unwrap(),
            json!(0)
        );
        assert_eq!(
            mapper.read_characteristic(aid, critical_current).unwrap(),
            json!(4)
        );

        // A plain non-Critical projection is untouched by the invariant.
        let updates =
            mapper.apply_wrath_response(lamp_id, &schema("switch@1"), &json!({ "on": true }));
        let (lamp_aid, on_iid) = mapper.find_characteristic(lamp_id, hap_uuid::ON).unwrap();
        assert!(updates
            .iter()
            .any(|(aid, iid, value)| *aid == lamp_aid && *iid == on_iid && *value == json!(true)));
        assert_eq!(mapper.read_characteristic(lamp_aid, on_iid).unwrap(), json!(true));
    }

    #[test]
    fn extract_lock_current_preserves_bolt_details_from_facts() {
        for state in 0..=3 {
            assert_eq!(
                extract_lock_current(&json!({"state":state, "locked":state==1})),
                Some(json!(state))
            );
        }
        assert_eq!(
            extract_lock_current(&json!({"current_state":9})),
            Some(json!(3))
        );
        assert_eq!(
            extract_lock_current(&json!({"state":"jammed", "locked":false})),
            Some(json!(2))
        );
        assert_eq!(
            extract_lock_current(&json!({"locked":true})),
            Some(json!(1))
        );
        assert_eq!(
            extract_lock_current(&json!({"locked":false})),
            Some(json!(0))
        );

        // Total: nothing here may panic.
        assert_eq!(extract_lock_current(&json!({})), None);
        assert_eq!(extract_lock_current(&json!(null)), None);
        assert_eq!(extract_lock_current(&json!("current_state")), None);
        assert_eq!(extract_lock_current(&json!([1, 2, 3])), None);
        assert_eq!(extract_lock_current(&json!({ "current_state": "1" })), None);
        assert_eq!(extract_lock_current(&json!({ "current_state": null })), None);
        assert_eq!(extract_lock_current(&json!({ "current_state": -1 })), None);
        assert_eq!(extract_lock_current(&json!({ "current_state": 1.5 })), None);
        assert_eq!(extract_lock_current(&json!({ "current_state": true })), None);

        // `locked` still drives the *target*, which may be echoed from a write.
        assert_eq!(
            extract_lock_target(&json!({ "locked": true })),
            Some(json!(1))
        );
        assert_eq!(
            extract_lock_target(&json!({ "locked": false, "state": 1 })),
            Some(json!(0))
        );
        assert_eq!(
            extract_lock_target(&json!({ "target_state": 1 })),
            Some(json!(1))
        );
        assert_eq!(extract_lock_target(&json!({ "state": 1 })), None);
    }

    /// F-02: the correlated-Response classifier fails closed for an unclassified Critical
    /// characteristic, and every built-in Critical characteristic is classified.
    #[test]
    fn critical_response_classification_is_explicit_and_fails_closed() {
        // Non-Critical rules are never suppressed, whatever the characteristic type.
        assert!(!suppress_critical_response_update(
            SafetyClass::Standard,
            hap_uuid::LOCK_CURRENT_STATE
        ));
        assert!(!suppress_critical_response_update(
            SafetyClass::Standard,
            hap_uuid::CURRENT_DOOR_STATE
        ));
        assert!(!suppress_critical_response_update(SafetyClass::Standard, "6B"));

        // Confirmed current states are suppressed on a Critical rule.
        assert!(suppress_critical_response_update(
            SafetyClass::Critical,
            hap_uuid::LOCK_CURRENT_STATE
        ));
        assert!(suppress_critical_response_update(
            SafetyClass::Critical,
            hap_uuid::CURRENT_DOOR_STATE
        ));

        // Targets and owner-reported fault flags are not.
        assert!(!suppress_critical_response_update(
            SafetyClass::Critical,
            hap_uuid::LOCK_TARGET_STATE
        ));
        assert!(!suppress_critical_response_update(
            SafetyClass::Critical,
            hap_uuid::TARGET_DOOR_STATE
        ));
        assert!(!suppress_critical_response_update(
            SafetyClass::Critical,
            hap_uuid::OBSTRUCTION_DETECTED
        ));

        // An unclassified Critical characteristic fails closed, in either UUID spelling.
        assert!(suppress_critical_response_update(SafetyClass::Critical, "6B"));
        assert!(suppress_critical_response_update(
            SafetyClass::Critical,
            "0000001D-0000-1000-8000-0026BB765291"
        ));

        // Every built-in Critical characteristic is deliberately classified, so adding one
        // without classifying it is caught here rather than in production.
        let registry = ProjectionRegistry::with_builtins();
        for rule in registry.rules().iter().filter(|rule| is_critical_rule(rule)) {
            for ch in &rule.characteristics {
                let normalized = norm_hap_type(&ch.hap_type);
                let classified = CONFIRMED_CURRENT_STATE_TYPES
                    .iter()
                    .chain(CRITICAL_RESPONSE_UPDATABLE_TYPES.iter())
                    .any(|known| norm_hap_type(known) == normalized);
                assert!(
                    classified,
                    "Critical rule '{}' characteristic {normalized} must be classified for the \
                     correlated-Response path",
                    rule.name
                );
                assert_eq!(
                    suppress_critical_response_update(rule.safety, &ch.hap_type),
                    CONFIRMED_CURRENT_STATE_TYPES
                        .iter()
                        .any(|known| norm_hap_type(known) == normalized),
                    "rule '{}' characteristic {normalized} disagrees with the classification",
                    rule.name
                );
            }
        }
    }

    // -- parity: service attributes, metadata, timed writes, standalone mode ----------

    fn service_json(mapper: &BridgeMapper, aid: u64, short_service: &str) -> Value {
        let services = accessory_services(mapper, aid);
        service_of(&services, short_service)
    }

    #[test]
    fn services_declare_primary_hidden_and_linked_iids() {
        let tree = PathTree::new();
        let tv_id = tree
            .register(
                Path::new("/rooms/living/tv").unwrap(),
                vec![schema("tv@1"), schema("media_player@1")],
                vec![schema("tv@1"), schema("media_player@1")],
            )
            .unwrap();

        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());
        let aid = mapper.aid_for_thing(tv_id).unwrap();

        let television = service_json(&mapper, aid, hap_uuid::TELEVISION);
        assert_eq!(television["primary"], json!(true));
        assert!(television.get("linked").is_none());
        assert!(television.get("hidden").is_none());
        assert!(mapper
            .find_characteristic(tv_id, hap_uuid::ACTIVE_IDENTIFIER)
            .is_some());
        assert!(mapper
            .find_characteristic(tv_id, hap_uuid::VOLUME)
            .is_some());

        // A button Thing carries a hidden Service Label.
        let button_id = tree
            .register(
                Path::new("/rooms/hall/button").unwrap(),
                vec![schema("button@1")],
                vec![],
            )
            .unwrap();
        mapper.sync_things(&tree.list());
        let button_aid = mapper.aid_for_thing(button_id).unwrap();
        let label = service_json(&mapper, button_aid, hap_uuid::SERVICE_LABEL);
        assert_eq!(label["hidden"], json!(true));

        // The event-only Programmable Switch Event carries no value and no `pr` permission.
        let switch = service_json(&mapper, button_aid, hap_uuid::STATELESS_PROGRAMMABLE_SWITCH);
        let event = switch["characteristics"][0].clone();
        assert_eq!(event["perms"], json!(["ev"]));
        assert!(event.get("value").is_none());

        // A press from any integration reaches Apple Home: the shared words become HAP codes.
        let (_, event_iid) = mapper
            .find_characteristic(button_id, hap_uuid::PROGRAMMABLE_SWITCH_EVENT)
            .unwrap();
        for (action, code) in [("press", 0), ("double_press", 1), ("long_press", 2)] {
            let updates =
                mapper.apply_wrath_event(button_id, &schema("button@1"), &json!({ "action": action }));
            assert!(
                updates.iter().any(|(_, iid, value)| *iid == event_iid && *value == json!(code)),
                "{action}: {updates:?}"
            );
        }
        let again =
            mapper.apply_wrath_event(button_id, &schema("button@1"), &json!({ "action": "long_press" }));
        assert!(
            again.iter().any(|(_, iid, _)| *iid == event_iid),
            "a second press of the same kind is a new press"
        );
        let own_word = mapper.apply_wrath_event(
            button_id,
            &schema("button@1"),
            &json!({ "action": "brightness_up" }),
        );
        assert!(!own_word.iter().any(|(_, iid, _)| *iid == event_iid));
    }

    #[test]
    fn doorbell_ring_does_not_add_camera_or_chime_controls() {
        let tree = PathTree::new();
        let camera_id = tree
            .register(
                Path::new("/rooms/entry/camera").unwrap(),
                vec![schema("camera@1"), schema("doorbell.ring@1")],
                vec![schema("camera.request@1")],
            )
            .unwrap();

        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());
        let aid = mapper.aid_for_thing(camera_id).unwrap();

        let doorbell = service_json(&mapper, aid, hap_uuid::DOORBELL);
        assert_eq!(doorbell["characteristics"].as_array().unwrap().len(), 1);
        assert!(doorbell.get("linked").is_none());

        let (_, iid) = mapper
            .find_characteristic(camera_id, hap_uuid::PROGRAMMABLE_SWITCH_EVENT)
            .unwrap();
        for (payload, code) in [
            (json!({"ring_id": "ring-1"}), 0),
            (json!({"pressed_at": "2026-01-01T00:00:00Z"}), 0),
            (json!({"button": "front"}), 0),
            (json!({"event": 1}), 1),
            (json!({"ring": 2}), 2),
            (json!({"value": 0}), 0),
        ] {
            let updates = mapper.apply_wrath_event(camera_id, &schema("doorbell.ring@1"), &payload);
            assert!(
                updates.contains(&(aid, iid, json!(code))),
                "{payload}: {updates:?}"
            );
        }
    }

    #[test]
    fn characteristic_metadata_emits_valid_values_ranges_and_lengths() {
        // Enumerated characteristics advertise their closed value set.
        let active = characteristic_metadata(hap_uuid::ACTIVE);
        assert_eq!(active.valid_values, Some(vec![json!(0), json!(1)]));
        let event = characteristic_metadata(hap_uuid::PROGRAMMABLE_SWITCH_EVENT);
        assert_eq!(event.valid_values, Some(vec![json!(0), json!(1), json!(2)]));

        // Continuous characteristics advertise a valid range.
        let color_temp = characteristic_metadata(hap_uuid::COLOR_TEMPERATURE);
        assert_eq!(color_temp.valid_values_range, Some([140.0, 500.0]));
        let tilt = characteristic_metadata(hap_uuid::CURRENT_HORIZONTAL_TILT_ANGLE);
        assert_eq!(tilt.valid_values_range, Some([-90.0, 90.0]));

        // Strings and TLV8 payloads advertise their maximum lengths.
        assert_eq!(characteristic_metadata(hap_uuid::NAME).max_len, Some(64));
        assert_eq!(
            characteristic_metadata(hap_uuid::SETUP_ENDPOINTS).max_data_len,
            Some(1024)
        );

        // Unknown types advertise nothing rather than guessing.
        let unknown = characteristic_metadata("1FF");
        assert_eq!(unknown, CharacteristicMetadata::default());
    }

    #[test]
    fn critical_writable_characteristics_require_a_timed_write() {
        let tree = PathTree::new();
        let lock_id = tree
            .register(
                Path::new("/rooms/entry/front-lock").unwrap(),
                vec![schema("lock@1")],
                vec![schema("lock.request@1")],
            )
            .unwrap();
        let lamp_id = tree
            .register(
                Path::new("/rooms/living/lamp").unwrap(),
                vec![schema("switch@1")],
                vec![schema("switch.request@1")],
            )
            .unwrap();

        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());

        let (lock_aid, lock_target) = mapper
            .find_characteristic(lock_id, hap_uuid::LOCK_TARGET_STATE)
            .unwrap();
        let (_, lock_current) = mapper
            .find_characteristic(lock_id, hap_uuid::LOCK_CURRENT_STATE)
            .unwrap();
        let (lamp_aid, lamp_on) = mapper.find_characteristic(lamp_id, hap_uuid::ON).unwrap();

        assert!(
            mapper.requires_timed_write(lock_aid, lock_target).unwrap(),
            "a writable lock characteristic must require a HAP Timed Write"
        );
        assert!(
            !mapper.requires_timed_write(lock_aid, lock_current).unwrap(),
            "a read-only characteristic never requires one"
        );
        assert!(
            !mapper.requires_timed_write(lamp_aid, lamp_on).unwrap(),
            "a Standard projection never requires one"
        );
        assert_eq!(
            mapper.requires_timed_write(9_999, 1),
            Err(HapStatus::ResourceDoesNotExist)
        );
    }

    #[test]
    fn adaptive_lighting_characteristics_are_built_from_the_accessory_iids() {
        let tree = PathTree::new();
        let bulb_id = tree
            .register(
                Path::new("/rooms/living/circadian").unwrap(),
                vec![schema("adaptive_lighting.zone@1")],
                vec![schema("adaptive_lighting.request@1")],
            )
            .unwrap();

        let mut mapper = BridgeMapper::new(BridgeMetadata::default(), ProjectionRegistry::with_builtins());
        mapper.sync_things(&tree.list());
        let aid = mapper.aid_for_thing(bulb_id).unwrap();

        let lightbulb = service_json(&mapper, aid, hap_uuid::LIGHTBULB);
        let chars = lightbulb["characteristics"].as_array().unwrap();
        let find = |wanted: &str| {
            chars
                .iter()
                .find(|ch| ch["type"].as_str().map(short_type).as_deref() == Some(wanted))
                .unwrap_or_else(|| panic!("{wanted} must be advertised"))
        };

        let color_temp = find(hap_uuid::COLOR_TEMPERATURE);
        let color_temp_iid = color_temp["iid"].as_u64().unwrap();

        // 144 names the ColorTemperature characteristic by IID, so it cannot be a static
        // rule default.
        let supported = find(hap_uuid::SUPPORTED_CHARACTERISTIC_VALUE_TRANSITION_CONFIGURATION);
        assert_eq!(supported["format"], json!("tlv8"));
        let encoded = supported["value"].as_str().expect("base64 value");
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("valid base64");
        let decoded = crate::adaptive_lighting::SupportedTransitionConfiguration::decode(&bytes)
            .expect("valid TLV8");
        assert_eq!(decoded.characteristic_iid, color_temp_iid);

        // 143 is idle and 24B counts no active transition.
        let control = find(hap_uuid::CHARACTERISTIC_VALUE_TRANSITION_CONTROL);
        assert_eq!(control["value"], json!(""));
        let count = find(hap_uuid::CHARACTERISTIC_VALUE_ACTIVE_TRANSITION_COUNT);
        assert_eq!(count["value"], json!(0));
        use crate::adaptive_lighting::{
            TransitionControl, TransitionCurveConfiguration, TransitionCurveEntry,
            ValueTransitionConfiguration,
        };
        let iid = control["iid"].as_u64().unwrap();
        let resolve = |control: TransitionControl| {
            mapper.resolve_write(
                aid,
                iid,
                &json!(base64::engine::general_purpose::STANDARD.encode(control.encode())),
            )
        };
        assert!(matches!(
            resolve(TransitionControl::ReadCurrent {
                characteristic_iid: color_temp_iid
            }),
            WriteResolution::TransitionRead
        ));
        assert!(matches!(
            resolve(TransitionControl::ReadCurrent {
                characteristic_iid: iid
            }),
            WriteResolution::Error(_)
        ));
        for enabled in [true, false] {
            let config = ValueTransitionConfiguration {
                characteristic_iid: color_temp_iid,
                transition_parameters: None,
                curve: enabled.then(|| TransitionCurveConfiguration {
                    entries: vec![TransitionCurveEntry {
                        adjustment_factor: 0.,
                        value: 300.,
                        transition_offset_ms: 0,
                        duration_ms: None,
                    }],
                    adjustment_characteristic_iid: None,
                    adjustment_multiplier_range: None,
                }),
                update_interval_ms: None,
                notify_interval_threshold_ms: None,
            };
            let WriteResolution::WrathRequest(target) =
                resolve(TransitionControl::Update(Box::new(config)))
            else {
                panic!("zone command")
            };
            assert_eq!(
                target.request_schema.as_str(),
                "adaptive_lighting.request@1"
            );
            assert_eq!(
                target.payload,
                json!({"action":"set_zone_enabled","zone":"circadian","enabled":enabled})
            );
        }
        mapper.apply_wrath_event(
            bulb_id,
            &schema("adaptive_lighting.zone@1"),
            &json!({"enabled":true,"target_kelvin":4000}),
        );
        assert_eq!(
            mapper
                .read_characteristic(aid, count["iid"].as_u64().unwrap())
                .unwrap(),
            json!(1)
        );
        assert_eq!(
            mapper.read_characteristic(aid, color_temp_iid).unwrap(),
            json!(250)
        );
    }

    #[test]
    fn standalone_mode_projects_one_thing_as_the_accessory_at_aid_1() {
        let tree = PathTree::new();
        let fan_id = tree
            .register(
                Path::new("/rooms/entry/fan").unwrap(),
                vec![schema("fan@1")],
                vec![schema("fan.request@1")],
            )
            .unwrap();
        let lamp_id = tree
            .register(
                Path::new("/rooms/living/lamp").unwrap(),
                vec![schema("switch@1")],
                vec![schema("switch.request@1")],
            )
            .unwrap();

        let mut mapper = BridgeMapper::new_with_mode(
            BridgeMetadata::default(),
            ProjectionRegistry::with_builtins(),
            BridgeMode::Standalone {
                category: crate::mdns::HAP_CATEGORY_OTHER,
            },
        );
        assert_eq!(mapper.mode().category_id(), crate::mdns::HAP_CATEGORY_OTHER);
        assert!(mapper.sync_things(&tree.list()));

        let payload = mapper.accessories_json();
        let accessories = payload["accessories"].as_array().unwrap();
        assert_eq!(accessories.len(), 1, "a standalone server exposes one accessory");
        assert_eq!(accessories[0]["aid"], json!(BRIDGE_ROOT_AID));

        let services = accessory_services(&mapper, BRIDGE_ROOT_AID);
        let types = service_types(&services);
        assert!(types.contains(&hap_uuid::ACCESSORY_INFORMATION.to_string()));
        assert!(
            types.contains(&hap_uuid::PROTOCOL_INFORMATION.to_string()),
            "a standalone accessory carries its own Protocol Information: {types:?}"
        );
        assert!(types.contains(&hap_uuid::FAN.to_string()));

        // Only the first projectable Thing (sorted by path) is exposed; the rest are counted.
        assert_eq!(mapper.aid_for_thing(fan_id), Some(BRIDGE_ROOT_AID));
        assert_eq!(mapper.aid_for_thing(lamp_id), None);
        assert_eq!(mapper.dropped_thing_count(), 1);

        // The accessory still resolves writes and reads at AID 1.
        let (aid, active_iid) = mapper
            .find_characteristic(fan_id, hap_uuid::ACTIVE)
            .expect("fan Active characteristic");
        assert_eq!(aid, BRIDGE_ROOT_AID);
        assert!(mapper.read_characteristic(aid, active_iid).is_ok());
    }

    #[test]
    fn standalone_mode_with_no_projectable_thing_exposes_nothing() {
        let tree = PathTree::new();
        tree.register(
            Path::new("/rooms/living/unknown").unwrap(),
            vec![schema("not.a.hap.schema@1")],
            vec![],
        )
        .unwrap();

        let mut mapper = BridgeMapper::new_with_mode(
            BridgeMetadata::default(),
            ProjectionRegistry::with_builtins(),
            BridgeMode::Standalone {
                category: crate::mdns::HAP_CATEGORY_DOORBELL,
            },
        );
        mapper.sync_things(&tree.list());
        assert_eq!(
            mapper.accessories_json()["accessories"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        assert_eq!(mapper.dropped_thing_count(), 0);
    }

    /// F-07b: exceeding the HAP accessory cap must report the overflow instead of silently
    /// dropping Things.
    #[test]
    fn exceeding_the_accessory_cap_reports_dropped_things() {
        let capacity = (MAX_BRIDGED_AID - MIN_BRIDGED_AID + 1) as usize;
        let overflow = 2usize;
        let total = capacity + overflow;

        let tree = PathTree::new();
        let mut ids = Vec::with_capacity(total);
        for index in 0..total {
            ids.push(
                tree.register(
                    Path::new(format!("/rooms/cap/thing-{index:03}")).unwrap(),
                    vec![schema("switch@1")],
                    vec![schema("switch.request@1")],
                )
                .unwrap(),
            );
        }

        let mut mapper = BridgeMapper::new(
            BridgeMetadata::default(),
            ProjectionRegistry::with_builtins(),
        );
        assert_eq!(
            mapper.dropped_thing_count(),
            0,
            "nothing has been synchronized yet"
        );

        mapper.sync_things(&tree.list());

        assert_eq!(
            mapper.dropped_thing_count(),
            overflow,
            "every Thing past the cap must be counted, not silently dropped"
        );
        assert_eq!(
            mapper.accessories_json()["accessories"]
                .as_array()
                .unwrap()
                .len(),
            capacity + 1,
            "the bridge root plus exactly the capped number of bridged Things"
        );
        for id in &ids[..capacity] {
            let aid = mapper.aid_for_thing(*id).expect("bridged Thing");
            assert!((MIN_BRIDGED_AID..=MAX_BRIDGED_AID).contains(&aid));
        }
        for id in &ids[capacity..] {
            assert_eq!(
                mapper.aid_for_thing(*id),
                None,
                "a Thing past the cap must not be bridged"
            );
        }

        // Re-synchronizing the same over-full snapshot keeps reporting the same overflow.
        mapper.sync_things(&tree.list());
        assert_eq!(mapper.dropped_thing_count(), overflow);

        // A snapshot that fits reports no overflow.
        let small = PathTree::new();
        for index in 0..capacity {
            small
                .register(
                    Path::new(format!("/rooms/cap/thing-{index:03}")).unwrap(),
                    vec![schema("switch@1")],
                    vec![schema("switch.request@1")],
                )
                .unwrap();
        }
        let mut fitting = BridgeMapper::new(
            BridgeMetadata::default(),
            ProjectionRegistry::with_builtins(),
        );
        fitting.sync_things(&small.list());
        assert_eq!(fitting.dropped_thing_count(), 0);
    }
}
