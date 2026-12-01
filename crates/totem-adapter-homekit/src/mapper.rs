//! Dynamic Totem Thing <-> Apple HomeKit HAP Bridge Mapper.
//!
//! Projects Totem Things dynamically onto HAP accessories (Bridge root `AID = 1`,
//! bridged Things `AID = 2..=149`) strictly from the `Schema`s each Thing speaks,
//! using a pure, extensible `ProjectionRegistry` with zero hardcoded vendor hacks.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use totem_core::{Path, SchemaName, ThingId, ThingRecord};

use crate::store::PairingStore;

/// Reserved AID for the root HomeKit Bridge accessory (HAP R2 Section 6.6).
pub const BRIDGE_ROOT_AID: u64 = 1;

/// Minimum AID for dynamically bridged Totem Things.
pub const MIN_BRIDGED_AID: u64 = 2;

/// Maximum AID for dynamically bridged Totem Things (HAP R2 max 150 total accessories).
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
    // Services
    pub const ACCESSORY_INFORMATION: &str = "3E";
    pub const PROTOCOL_INFORMATION: &str = "A2";
    pub const LIGHTBULB: &str = "43";
    pub const SWITCH: &str = "49";
    pub const TEMPERATURE_SENSOR: &str = "8A";
    pub const HUMIDITY_SENSOR: &str = "82";
    pub const MOTION_SENSOR: &str = "85";
    pub const CONTACT_SENSOR: &str = "80";
    pub const LOCK_MECHANISM: &str = "45";
    pub const THERMOSTAT: &str = "4A";

    // Characteristics
    pub const IDENTIFY: &str = "14";
    pub const MANUFACTURER: &str = "20";
    pub const MODEL: &str = "21";
    pub const NAME: &str = "23";
    pub const SERIAL_NUMBER: &str = "30";
    pub const FIRMWARE_REVISION: &str = "52";
    pub const VERSION: &str = "37";

    pub const ON: &str = "25";
    pub const BRIGHTNESS: &str = "8";
    pub const CURRENT_TEMPERATURE: &str = "11";
    pub const CURRENT_RELATIVE_HUMIDITY: &str = "10";
    pub const MOTION_DETECTED: &str = "22";
    pub const CONTACT_SENSOR_STATE: &str = "6A";
    pub const LOCK_CURRENT_STATE: &str = "1D";
    pub const LOCK_TARGET_STATE: &str = "1E";
    pub const CURRENT_HEATING_COOLING_STATE: &str = "F";
    pub const TARGET_HEATING_COOLING_STATE: &str = "33";
    pub const TARGET_TEMPERATURE: &str = "35";
    pub const TEMPERATURE_DISPLAY_UNITS: &str = "36";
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

/// Pure function extracting a HAP characteristic JSON value from a Totem event payload.
pub type StateExtractor = Arc<dyn Fn(&Value) -> Option<Value> + Send + Sync>;

/// Pure function converting a HAP characteristic write value into a Totem Request payload.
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
    /// Totem state schema this characteristic observes (e.g. `switch@1`).
    pub state_schema: SchemaName,
    /// Default Totem request schema emitted on Apple Home write (if writable).
    pub request_schema: Option<SchemaName>,
    /// Pure extractor from Totem event JSON -> HAP characteristic JSON value.
    pub extract_state: StateExtractor,
    /// Pure encoder from HAP write JSON value -> Totem Request payload JSON.
    pub encode_write: Option<WriteEncoder>,
}

/// Declarative rule projecting a combination of Totem schemas onto a HAP Service.
#[derive(Clone)]
pub struct SchemaProjectionRule {
    /// Human-readable rule name (e.g. `"lightbulb"`, `"temperature_sensor"`).
    pub name: String,
    /// HAP Service UUID (e.g. `"43"` for Lightbulb).
    pub service_type: String,
    /// Schemas that MUST be present (in `schemas_emitted` or `schemas_accepted`) for this rule to fire.
    pub required_schemas: Vec<SchemaName>,
    /// If ANY of these schemas is present on the Thing, this rule is suppressed
    /// (for example, `Switch` yields to `Lightbulb` when `brightness@1` is also present).
    pub excluded_if_present: Vec<SchemaName>,
    /// Characteristics projected onto the HAP Service.
    pub characteristics: Vec<CharacteristicRule>,
}

impl SchemaProjectionRule {
    /// Pure predicate checking whether `thing_schemas` matches this projection rule.
    pub fn matches(&self, thing_schemas: &HashSet<SchemaName>) -> bool {
        self.required_schemas
            .iter()
            .all(|s| thing_schemas.contains(s))
            && !self
                .excluded_if_present
                .iter()
                .any(|s| thing_schemas.contains(s))
    }
}

/// Pure, extensible registry of Totem `Schema -> HAP Service` projection rules.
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

    /// Creates a registry populated with standard clean-room Totem schema projections:
    /// `switch@1`, `brightness@1`, `temperature@1`, `humidity@1`, `motion@1`,
    /// `contact@1`, `lock@1`, and `thermostat@1`.
    pub fn with_builtins() -> Self {
        let mut reg = Self::empty();

        let switch_s = schema("switch@1");
        let switch_req = schema("switch.request@1");
        let brightness_s = schema("brightness@1");
        let brightness_req = schema("brightness.request@1");
        let temp_s = schema("temperature@1");
        let hum_s = schema("humidity@1");
        let motion_s = schema("motion@1");
        let contact_s = schema("contact@1");
        let lock_s = schema("lock@1");
        let lock_req = schema("lock.request@1");
        let thermo_s = schema("thermostat@1");
        let thermo_req = schema("thermostat.request@1");

        // 1. brightness@1 (+ optional switch@1) -> Lightbulb (43)
        reg.register_rule(SchemaProjectionRule {
            name: "lightbulb".to_string(),
            service_type: hap_uuid::LIGHTBULB.to_string(),
            required_schemas: vec![brightness_s.clone()],
            excluded_if_present: Vec::new(),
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

        // 2. switch@1 (without brightness@1) -> Switch (49)
        reg.register_rule(SchemaProjectionRule {
            name: "switch".to_string(),
            service_type: hap_uuid::SWITCH.to_string(),
            required_schemas: vec![switch_s.clone()],
            excluded_if_present: vec![brightness_s],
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

        // 3. temperature@1 -> TemperatureSensor (8A)
        reg.register_rule(SchemaProjectionRule {
            name: "temperature_sensor".to_string(),
            service_type: hap_uuid::TEMPERATURE_SENSOR.to_string(),
            required_schemas: vec![temp_s.clone()],
            excluded_if_present: Vec::new(),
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

        // 4. humidity@1 -> HumiditySensor (82)
        reg.register_rule(SchemaProjectionRule {
            name: "humidity_sensor".to_string(),
            service_type: hap_uuid::HUMIDITY_SENSOR.to_string(),
            required_schemas: vec![hum_s.clone()],
            excluded_if_present: Vec::new(),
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

        // 5. motion@1 -> MotionSensor (85)
        reg.register_rule(SchemaProjectionRule {
            name: "motion_sensor".to_string(),
            service_type: hap_uuid::MOTION_SENSOR.to_string(),
            required_schemas: vec![motion_s.clone()],
            excluded_if_present: Vec::new(),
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

        // 6. contact@1 -> ContactSensor (80)
        reg.register_rule(SchemaProjectionRule {
            name: "contact_sensor".to_string(),
            service_type: hap_uuid::CONTACT_SENSOR.to_string(),
            required_schemas: vec![contact_s.clone()],
            excluded_if_present: Vec::new(),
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

        // 7. lock@1 -> LockMechanism (45)
        reg.register_rule(SchemaProjectionRule {
            name: "lock_mechanism".to_string(),
            service_type: hap_uuid::LOCK_MECHANISM.to_string(),
            required_schemas: vec![lock_s.clone()],
            excluded_if_present: Vec::new(),
            characteristics: vec![
                CharacteristicRule {
                    hap_type: hap_uuid::LOCK_CURRENT_STATE.to_string(),
                    format: HapFormat::Uint8,
                    perms: perms_r_ev(),
                    unit: None,
                    min_value: Some(0.0),
                    max_value: Some(3.0),
                    min_step: Some(1.0),
                    default_value: json!(1),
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

        // 8. thermostat@1 -> Thermostat (4A)
        reg.register_rule(SchemaProjectionRule {
            name: "thermostat".to_string(),
            service_type: hap_uuid::THERMOSTAT.to_string(),
            required_schemas: vec![thermo_s.clone()],
            excluded_if_present: Vec::new(),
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
                    min_value: Some(10.0),
                    max_value: Some(38.0),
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

        reg
    }

    /// Registers an additional schema-to-HAP projection rule dynamically.
    pub fn register_rule(&mut self, rule: SchemaProjectionRule) {
        self.rules.push(rule);
    }

    /// Returns all projection rules matching `thing_schemas` in deterministic registration order.
    pub fn project<'a>(&'a self, thing_schemas: &HashSet<SchemaName>) -> Vec<&'a SchemaProjectionRule> {
        self.rules
            .iter()
            .filter(|rule| rule.matches(thing_schemas))
            .collect()
    }

    /// Returns the deduplicated list of Totem state schemas observed by registered rules.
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

fn perms_rw_ev() -> Vec<String> {
    vec!["pr".to_string(), "pw".to_string(), "ev".to_string()]
}

fn perms_r_ev() -> Vec<String> {
    vec!["pr".to_string(), "ev".to_string()]
}

fn extract_switch_on(v: &Value) -> Option<Value> {
    v.get("on")
        .or_else(|| v.get("value"))
        .or_else(|| v.get("state"))
        .and_then(Value::as_bool)
        .map(Value::Bool)
}

fn encode_switch_on(v: &Value) -> Option<Value> {
    let b = match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_u64()? != 0,
        _ => return None,
    };
    Some(json!({ "on": b }))
}

fn extract_brightness(v: &Value) -> Option<Value> {
    v.get("level")
        .or_else(|| v.get("brightness"))
        .or_else(|| v.get("value"))
        .and_then(Value::as_u64)
        .map(|n| json!(n.min(100)))
}

fn encode_brightness(v: &Value) -> Option<Value> {
    let n = v.as_u64().or_else(|| v.as_f64().map(|f| f.round() as u64))?;
    Some(json!({ "level": n.min(100) }))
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
        .map(|h| json!(h.clamp(0.0, 100.0)))
}

fn extract_motion(v: &Value) -> Option<Value> {
    v.get("detected")
        .or_else(|| v.get("motion"))
        .or_else(|| v.get("value"))
        .and_then(Value::as_bool)
        .map(Value::Bool)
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

fn extract_lock_current(v: &Value) -> Option<Value> {
    if let Some(state) = v
        .get("current_state")
        .or_else(|| v.get("state"))
        .and_then(Value::as_u64)
    {
        return Some(json!(state.min(3)));
    }
    v.get("locked")
        .and_then(Value::as_bool)
        .map(|locked| json!(if locked { 1 } else { 0 }))
}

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
    Some(json!({ "locked": target == 1, "target_state": target }))
}

fn extract_thermo_current_mode(v: &Value) -> Option<Value> {
    v.get("current_mode")
        .and_then(Value::as_u64)
        .map(|n| json!(n.min(2)))
}

fn extract_thermo_target_mode(v: &Value) -> Option<Value> {
    v.get("target_mode")
        .and_then(Value::as_u64)
        .map(|n| json!(n.min(3)))
}

fn encode_thermo_target_mode(v: &Value) -> Option<Value> {
    let mode = v.as_u64().filter(|&n| n <= 3)?;
    Some(json!({ "target_mode": mode }))
}

fn extract_thermo_current_temp(v: &Value) -> Option<Value> {
    v.get("current_temp")
        .or_else(|| v.get("celsius"))
        .and_then(Value::as_f64)
        .map(|t| json!(t))
}

fn extract_thermo_target_temp(v: &Value) -> Option<Value> {
    v.get("target_temp")
        .and_then(Value::as_f64)
        .map(|t| json!(t.clamp(10.0, 38.0)))
}

fn encode_thermo_target_temp(v: &Value) -> Option<Value> {
    let temp = v.as_f64()?;
    Some(json!({ "target_temp": temp.clamp(10.0, 38.0) }))
}

fn extract_thermo_units(v: &Value) -> Option<Value> {
    v.get("display_units")
        .and_then(Value::as_u64)
        .map(|n| json!(n.min(1)))
}

fn encode_thermo_units(v: &Value) -> Option<Value> {
    let units = v.as_u64().filter(|&n| n <= 1)?;
    Some(json!({ "display_units": units }))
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
            name: "Totem Bridge".to_string(),
            manufacturer: "Totem".to_string(),
            model: "Totem-Bridge".to_string(),
            serial_number: "TOTEM-BRIDGE-0001".to_string(),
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
}

/// Serialized HAP Service object (`GET /accessories`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HapServiceJson {
    pub iid: u64,
    #[serde(rename = "type")]
    pub hap_type: String,
    pub characteristics: Vec<HapCharacteristicJson>,
}

/// Serialized HAP Accessory object (`GET /accessories`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HapAccessoryJson {
    pub aid: u64,
    pub services: Vec<HapServiceJson>,
}

/// Resolved Totem Request target generated from a HAP `PUT /characteristics` write.
#[derive(Debug, Clone)]
pub struct TotemWriteTarget {
    pub thing_id: ThingId,
    pub path: Path,
    pub request_schema: SchemaName,
    pub payload: Value,
}

/// Outcome of resolving a HAP characteristic write.
#[derive(Debug, Clone)]
pub enum WriteResolution {
    /// Target maps to a Totem Thing Request that must be dispatched through `totem-core`.
    TotemRequest(TotemWriteTarget),
    /// Target is an Accessory `Identify` characteristic (handled by bridge identify event).
    Identify { aid: u64, thing_id: Option<ThingId> },
    /// Characteristic is missing, read-only, or value is invalid.
    Error(HapStatus),
}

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
    binding: Option<TotemBinding>,
}

struct TotemBinding {
    state_schema: SchemaName,
    request_schema: Option<SchemaName>,
    extract_state: StateExtractor,
    encode_write: Option<WriteEncoder>,
}

struct LiveService {
    iid: u64,
    hap_type: String,
    characteristics: Vec<LiveCharacteristic>,
}

struct LiveAccessory {
    aid: u64,
    thing_id: Option<ThingId>,
    primary_path: Option<Path>,
    services: Vec<LiveService>,
}

type TopologySignature = Vec<(u64, Option<ThingId>, Vec<(u64, String)>)>;

/// Dynamic stateful mapper synchronizing Totem `ThingRecord`s and live `Event`s
/// with HAP Bridge accessories (`AID = 1` + `AID = 2..=149`).
pub struct BridgeMapper {
    metadata: BridgeMetadata,
    registry: ProjectionRegistry,
    store: Option<Arc<dyn PairingStore>>,
    thing_to_aid: HashMap<ThingId, u64>,
    next_aid: u64,
    accessories: BTreeMap<u64, LiveAccessory>,
    /// Preserves latest known characteristic values per `(ThingId, hap_service_type, hap_char_type)`
    /// across topology refreshes.
    cached_values: HashMap<(ThingId, String, String), Value>,
}

impl BridgeMapper {
    pub fn new(metadata: BridgeMetadata, registry: ProjectionRegistry) -> Self {
        let mut mapper = Self {
            metadata,
            registry,
            store: None,
            thing_to_aid: HashMap::new(),
            next_aid: MIN_BRIDGED_AID,
            accessories: BTreeMap::new(),
            cached_values: HashMap::new(),
        };
        mapper.accessories.insert(BRIDGE_ROOT_AID, mapper.build_root_accessory());
        mapper
    }

    /// Creates a `BridgeMapper` backed by `store` so `ThingId -> AID` assignments
    /// persist across restarts even when the mounted Thing set changes.
    pub fn with_store(
        metadata: BridgeMetadata,
        registry: ProjectionRegistry,
        store: Arc<dyn PairingStore>,
    ) -> Self {
        let persisted = store.load_aid_assignments();
        let next_aid = persisted
            .values()
            .copied()
            .filter(|&a| (MIN_BRIDGED_AID..=MAX_BRIDGED_AID).contains(&a))
            .max()
            .map(|m| (m + 1).min(MAX_BRIDGED_AID + 1))
            .unwrap_or(MIN_BRIDGED_AID);

        let mut mapper = Self {
            metadata,
            registry,
            store: Some(store),
            thing_to_aid: persisted,
            next_aid,
            accessories: BTreeMap::new(),
            cached_values: HashMap::new(),
        };
        mapper.accessories.insert(BRIDGE_ROOT_AID, mapper.build_root_accessory());
        mapper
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
            primary_path: None,
            services: vec![info, proto],
        }
    }

    /// Synchronizes the bridged accessory table against a live snapshot of visible Totem `ThingRecord`s.
    ///
    /// Returns `true` if the accessory topology changed (caller should bump mDNS `c#`).
    pub fn sync_things(&mut self, records: &[ThingRecord]) -> bool {
        let mut sorted: Vec<&ThingRecord> = records.iter().collect();
        sorted.sort_by(|a, b| a.primary_path.cmp(&b.primary_path));

        let prev_signature = self.topology_signature();

        let mut new_accessories = BTreeMap::new();
        new_accessories.insert(BRIDGE_ROOT_AID, self.build_root_accessory());

        let mut eligible: Vec<(&ThingRecord, HashSet<SchemaName>)> = Vec::new();
        for rec in sorted {
            // Never bridge internal system bus Things or the bridge itself.
            if rec.primary_path.as_str().starts_with("/system/")
                || rec.primary_path.as_str().starts_with("/adapters/homekit")
            {
                continue;
            }

            let mut all_schemas: HashSet<SchemaName> = HashSet::new();
            all_schemas.extend(rec.schemas_emitted.iter().cloned());
            all_schemas.extend(rec.schemas_accepted.iter().cloned());

            if self.registry.project(&all_schemas).is_empty() {
                continue;
            }
            eligible.push((rec, all_schemas));
        }

        // Collect all currently active ThingIds BEFORE allocating so slot reclamation
        // can never steal a persisted AID from another active Thing later in the list.
        let active_thing_ids: HashSet<ThingId> =
            eligible.iter().map(|(rec, _)| rec.thing_id).collect();

        for (rec, all_schemas) in eligible {
            let aid = match self.thing_to_aid.get(&rec.thing_id).copied() {
                Some(existing) => existing,
                None => {
                    let Some(fresh) = self.allocate_aid(&active_thing_ids) else {
                        break; // Reached HAP 149-accessory cap
                    };
                    self.thing_to_aid.insert(rec.thing_id, fresh);
                    if let Some(store) = &self.store {
                        let _ = store.save_aid_assignment(rec.thing_id, fresh);
                    }
                    fresh
                }
            };

            let matched_rules = self.registry.project(&all_schemas);
            let acc = self.build_bridged_accessory(aid, rec, &matched_rules);
            new_accessories.insert(aid, acc);
        }

        self.accessories = new_accessories;
        self.topology_signature() != prev_signature
    }

    fn allocate_aid(&mut self, active_things: &HashSet<ThingId>) -> Option<u64> {
        let active_aids: HashSet<u64> = self
            .thing_to_aid
            .iter()
            .filter(|(tid, _)| active_things.contains(tid))
            .map(|(_, aid)| *aid)
            .collect();

        // 1. Prefer strictly unused AIDs (never colliding with any persisted ThingId -> AID).
        for candidate in self.next_aid..=MAX_BRIDGED_AID {
            if !active_aids.contains(&candidate)
                && !self.thing_to_aid.values().any(|&a| a == candidate)
            {
                self.next_aid = (candidate + 1).min(MAX_BRIDGED_AID + 1);
                return Some(candidate);
            }
        }
        for candidate in MIN_BRIDGED_AID..self.next_aid.min(MAX_BRIDGED_AID + 1) {
            if !active_aids.contains(&candidate)
                && !self.thing_to_aid.values().any(|&a| a == candidate)
            {
                return Some(candidate);
            }
        }
        // 2. Reclaim freed AIDs from unmounted Things only when all 148 slots are exhausted.
        for candidate in MIN_BRIDGED_AID..=MAX_BRIDGED_AID {
            if !active_aids.contains(&candidate) {
                self.thing_to_aid.retain(|_, a| *a != candidate);
                if let Some(store) = &self.store {
                    let _ = store.remove_aid_assignment(candidate);
                }
                return Some(candidate);
            }
        }
        None
    }

    fn build_bridged_accessory(
        &self,
        aid: u64,
        rec: &ThingRecord,
        rules: &[&SchemaProjectionRule],
    ) -> LiveAccessory {
        let display_name = rec
            .primary_path
            .segments()
            .last()
            .copied()
            .unwrap_or("Thing")
            .to_string();
        let serial = rec.thing_id.to_string();
        let model = rules
            .first()
            .map(|r| format!("Totem-{}", r.name))
            .unwrap_or_else(|| "Totem-Thing".to_string());

        let mut services = Vec::with_capacity(1 + rules.len());
        services.push(LiveService {
            iid: 1,
            hap_type: hap_uuid::ACCESSORY_INFORMATION.to_string(),
            characteristics: vec![
                static_write_only(2, hap_uuid::IDENTIFY, HapFormat::Bool),
                static_read_only(3, hap_uuid::MANUFACTURER, json!(self.metadata.manufacturer)),
                static_read_only(4, hap_uuid::MODEL, json!(model)),
                static_read_only(5, hap_uuid::NAME, json!(display_name)),
                static_read_only(6, hap_uuid::SERIAL_NUMBER, json!(serial)),
                static_read_only(
                    7,
                    hap_uuid::FIRMWARE_REVISION,
                    json!(self.metadata.firmware_revision),
                ),
            ],
        });

        let mut next_iid = 8u64;
        for rule in rules {
            let service_iid = next_iid;
            next_iid += 1;

            let mut chars = Vec::with_capacity(rule.characteristics.len());
            for ch in &rule.characteristics {
                let char_iid = next_iid;
                next_iid += 1;

                let request_schema = resolve_request_schema(rec, ch);
                let current_val = self
                    .cached_values
                    .get(&(rec.thing_id, rule.service_type.clone(), ch.hap_type.clone()))
                    .cloned()
                    .unwrap_or_else(|| ch.default_value.clone());

                chars.push(LiveCharacteristic {
                    iid: char_iid,
                    hap_type: ch.hap_type.clone(),
                    perms: ch.perms.clone(),
                    format: ch.format,
                    unit: ch.unit,
                    min_value: ch.min_value,
                    max_value: ch.max_value,
                    min_step: ch.min_step,
                    value: Some(current_val),
                    binding: Some(TotemBinding {
                        state_schema: ch.state_schema.clone(),
                        request_schema,
                        extract_state: Arc::clone(&ch.extract_state),
                        encode_write: ch.encode_write.clone(),
                    }),
                });
            }

            services.push(LiveService {
                iid: service_iid,
                hap_type: rule.service_type.clone(),
                characteristics: chars,
            });
        }

        LiveAccessory {
            aid,
            thing_id: Some(rec.thing_id),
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
                    .map(|s| (s.iid, s.hap_type.clone()))
                    .collect();
                (a.aid, a.thing_id, svcs)
            })
            .collect()
    }

    /// Returns the live HAP `GET /accessories` JSON payload.
    pub fn accessories_json(&self) -> Value {
        let list: Vec<HapAccessoryJson> = self
            .accessories
            .values()
            .map(|acc| HapAccessoryJson {
                aid: acc.aid,
                services: acc
                    .services
                    .iter()
                    .map(|svc| HapServiceJson {
                        iid: svc.iid,
                        hap_type: svc.hap_type.clone(),
                        characteristics: svc
                            .characteristics
                            .iter()
                            .map(|ch| HapCharacteristicJson {
                                iid: ch.iid,
                                hap_type: ch.hap_type.clone(),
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
                            })
                            .collect(),
                    })
                    .collect(),
            })
            .collect();
        json!({ "accessories": list })
    }

    /// Reads a single `(aid, iid)` characteristic value for `GET /characteristics`.
    pub fn read_characteristic(&self, aid: u64, iid: u64) -> Result<Value, HapStatus> {
        let Some(acc) = self.accessories.get(&aid) else {
            return Err(HapStatus::ResourceDoesNotExist);
        };
        for svc in &acc.services {
            for ch in &svc.characteristics {
                if ch.iid == iid {
                    if !ch.perms.iter().any(|p| p == "pr") {
                        return Err(HapStatus::WriteOnlyCharacteristic);
                    }
                    return Ok(ch.value.clone().unwrap_or(Value::Null));
                }
            }
        }
        Err(HapStatus::ResourceDoesNotExist)
    }

    /// Returns whether `(aid, iid)` supports `ev` notifications.
    pub fn supports_events(&self, aid: u64, iid: u64) -> Result<bool, HapStatus> {
        let Some(acc) = self.accessories.get(&aid) else {
            return Err(HapStatus::ResourceDoesNotExist);
        };
        for svc in &acc.services {
            for ch in &svc.characteristics {
                if ch.iid == iid {
                    return Ok(ch.perms.iter().any(|p| p == "ev"));
                }
            }
        }
        Err(HapStatus::ResourceDoesNotExist)
    }

    /// Resolves a HAP `PUT /characteristics` write into a Totem Request or Identify action.
    pub fn resolve_write(&self, aid: u64, iid: u64, value: &Value) -> WriteResolution {
        let Some(acc) = self.accessories.get(&aid) else {
            return WriteResolution::Error(HapStatus::ResourceDoesNotExist);
        };
        for svc in &acc.services {
            for ch in &svc.characteristics {
                if ch.iid != iid {
                    continue;
                }
                if !ch.perms.iter().any(|p| p == "pw") {
                    return WriteResolution::Error(HapStatus::ReadOnlyCharacteristic);
                }
                if ch.hap_type == hap_uuid::IDENTIFY {
                    return WriteResolution::Identify {
                        aid,
                        thing_id: acc.thing_id,
                    };
                }
                let Some(binding) = &ch.binding else {
                    return WriteResolution::Error(HapStatus::ReadOnlyCharacteristic);
                };
                let (Some(req_schema), Some(encoder)) =
                    (&binding.request_schema, &binding.encode_write)
                else {
                    return WriteResolution::Error(HapStatus::ReadOnlyCharacteristic);
                };
                let Some(payload) = encoder(value) else {
                    return WriteResolution::Error(HapStatus::InvalidValueInRequest);
                };
                let (Some(thing_id), Some(path)) = (acc.thing_id, acc.primary_path.clone()) else {
                    return WriteResolution::Error(HapStatus::ResourceDoesNotExist);
                };
                return WriteResolution::TotemRequest(TotemWriteTarget {
                    thing_id,
                    path,
                    request_schema: req_schema.clone(),
                    payload,
                });
            }
        }
        WriteResolution::Error(HapStatus::ResourceDoesNotExist)
    }

    /// Applies an incoming Totem state `Event` to matching HAP characteristics.
    ///
    /// Returns the list of `(aid, iid, new_value)` tuples that were updated so the
    /// HAP server can push `EVENT/1.0` frames to subscribed controllers.
    pub fn apply_totem_event(
        &mut self,
        thing_id: ThingId,
        schema: &SchemaName,
        payload: &Value,
    ) -> Vec<(u64, u64, Value)> {
        let Some(&aid) = self.thing_to_aid.get(&thing_id) else {
            return Vec::new();
        };
        let Some(acc) = self.accessories.get_mut(&aid) else {
            return Vec::new();
        };

        let mut updates = Vec::new();
        for svc in &mut acc.services {
            for ch in &mut svc.characteristics {
                let Some(binding) = &ch.binding else {
                    continue;
                };
                if &binding.state_schema != schema {
                    continue;
                }
                if let Some(new_val) = (binding.extract_state)(payload) {
                    let changed = ch.value.as_ref() != Some(&new_val);
                    ch.value = Some(new_val.clone());
                    self.cached_values.insert(
                        (thing_id, svc.hap_type.clone(), ch.hap_type.clone()),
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
        self.thing_to_aid.get(&thing_id).copied()
    }

    /// Finds `(aid, iid)` for a bridged `thing_id` and HAP characteristic short UUID.
    pub fn find_characteristic(&self, thing_id: ThingId, hap_char_type: &str) -> Option<(u64, u64)> {
        let aid = *self.thing_to_aid.get(&thing_id)?;
        let acc = self.accessories.get(&aid)?;
        for svc in &acc.services {
            for ch in &svc.characteristics {
                if ch.hap_type == hap_char_type {
                    return Some((aid, ch.iid));
                }
            }
        }
        None
    }
}

fn resolve_request_schema(rec: &ThingRecord, ch: &CharacteristicRule) -> Option<SchemaName> {
    let default_req = ch.request_schema.as_ref()?;
    if rec.schemas_accepted.contains(default_req) {
        return Some(default_req.clone());
    }
    if rec.schemas_accepted.contains(&ch.state_schema) {
        return Some(ch.state_schema.clone());
    }
    Some(default_req.clone())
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_core::PathTree;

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

        // Rename path -> ThingId stays identical -> AID must remain stable (Totem Invariant 1).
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
            excluded_if_present: Vec::new(),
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
}
