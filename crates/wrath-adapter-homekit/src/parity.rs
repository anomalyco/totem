//! Full HAP service and characteristic parity: every Apple-defined service Wrath can
//! project, as pure projection rules.
//!
//! This module registers **additional** [`SchemaProjectionRule`]s on top of the historical
//! built-ins in [`crate::mapper`]. [`BridgeMapper`](crate::mapper::BridgeMapper) merges all
//! matched rules by HAP service type, so a second rule targeting `Thermostat` (`4A`) simply
//! contributes the characteristics the first rule does not declare — no existing rule has to
//! be rewritten, and no rule has to be edited to add a capability.
//!
//! Every rule here is pure data plus pure extractor / encoder closures:
//!
//! * an extractor turns a Wrath state payload into a HAP characteristic value and is
//!   **total** — an unusable payload returns `None` and the characteristic keeps its
//!   previous value rather than being fabricated;
//! * an encoder turns a HAP write into a Wrath Request payload and **rejects** (returns
//!   `None`, which the server answers with `-70410 InvalidValueInRequest`) anything outside
//!   the HAP range, so a malformed write can never actuate anything.
//!
//! # Sources
//!
//! Service and characteristic short UUIDs, formats, units and value ranges come from the
//! Apple HomeKit Accessory Protocol Specification, Non-Commercial Version, Release R2
//! (<https://developer.apple.com/homekit/specification/>), cross-checked against Apple's
//! published `HAPCharacteristicTypes.c`
//! (<https://github.com/apple/HomeKitADK/blob/master/HAP/HAPCharacteristicTypes.c>).
//!
use std::sync::Arc;

use serde_json::{json, Value};
use wrath_adapter_sdk::schemas::traits::thermostat_fields as thermostat;
use wrath_adapter_sdk::wrath_core::{SafetyClass, SchemaName};

use crate::mapper::{
    as_boolish, as_number, as_text, hap_uuid, norm_hap_type, perms_r_ev, perms_rw_ev,
    round_clamp_u8, CharacteristicRule, HapFormat, HapUnit, ProjectionRegistry,
    SchemaProjectionRule,
};
mod setting;
pub use setting::{Setting, HAP_SETPOINT};
use wrath_adapter_sdk::traits::ValveCommand;

/// Registers every parity projection rule on `reg`.
///
/// Called by [`ProjectionRegistry::with_builtins`] after the historical rules, so a
/// characteristic declared by both keeps the historical binding (first rule wins).
pub fn register_parity_rules(reg: &mut ProjectionRegistry) {
    register_motorized_door(reg);
    register_motorized_window(reg);
    register_valve_and_irrigation(reg);
    register_appliances(reg);
    register_stateless_switch(reg);
    register_doorbell(reg);
    register_environmental_sensors(reg);
    register_television(reg);
    register_thermostat_extras(reg);
    register_window_covering_extras(reg);
    register_fan_extras(reg);
    register_security_system_extras(reg);
    register_adaptive_lighting(reg);
}

// ---------------------------------------------------------------------------
// Schema names
// ---------------------------------------------------------------------------

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static schema name is valid")
}

// ---------------------------------------------------------------------------
// Pure payload readers
// ---------------------------------------------------------------------------

/// First finite number found under any of `keys`.
fn first_number(payload: &Value, keys: &[&str]) -> Option<f64> {
    keys.iter()
        .find_map(|key| as_number(payload.get(*key)))
        .filter(|value| value.is_finite())
}

/// First boolean-ish value found under any of `keys`.
fn first_boolish(payload: &Value, keys: &[&str]) -> Option<bool> {
    keys.iter().find_map(|key| as_boolish(payload.get(*key)))
}

/// First string found under any of `keys`.
fn first_text<'a>(payload: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| as_text(payload.get(*key)))
}

/// Reads an enumerated state written as a number **or** as a lower-case name.
///
/// Names are matched against `names`, whose index is the HAP value, so
/// `["inactive", "idle", "blowing"]` maps `"idle"` to `1`.
fn enum_value(payload: &Value, keys: &[&str], names: &[&str], max: f64) -> Option<u8> {
    if let Some(text) = first_text(payload, keys) {
        let wanted = text.trim().to_ascii_lowercase();
        let wanted = match wanted.as_str() {
            "closing" => "decreasing",
            "opening" => "increasing",
            "shower" => "shower_head",
            "faucet" => "water_faucet",
            other => other,
        };
        if let Some(index) = names.iter().position(|name| *name == wanted) {
            return Some(index as u8);
        }
        return None;
    }
    first_number(payload, keys).map(|value| round_clamp_u8(value, 0.0, max))
}

// ---------------------------------------------------------------------------
// Characteristic builders
// ---------------------------------------------------------------------------

/// Read-only `uint8` characteristic.
fn ro_uint8(
    hap_type: &str,
    state: &SchemaName,
    keys: &'static [&'static str],
    min: f64,
    max: f64,
    default: u8,
) -> CharacteristicRule {
    CharacteristicRule {
        hap_type: hap_type.to_string(),
        format: HapFormat::Uint8,
        perms: perms_r_ev(),
        unit: None,
        min_value: Some(min),
        max_value: Some(max),
        min_step: Some(1.0),
        default_value: json!(default),
        state_schema: state.clone(),
        request_schema: None,
        extract_state: Arc::new(move |payload| {
            first_number(payload, keys).map(|value| json!(round_clamp_u8(value, min, max)))
        }),
        encode_write: None,
    }
}

/// Read-only `uint8` characteristic whose state may arrive as a number or as a name.
fn ro_enum_uint8(
    hap_type: &str,
    state: &SchemaName,
    keys: &'static [&'static str],
    names: &'static [&'static str],
    max: f64,
    default: u8,
) -> CharacteristicRule {
    CharacteristicRule {
        hap_type: hap_type.to_string(),
        format: HapFormat::Uint8,
        perms: perms_r_ev(),
        unit: None,
        min_value: Some(0.0),
        max_value: Some(max),
        min_step: Some(1.0),
        default_value: json!(default),
        state_schema: state.clone(),
        request_schema: None,
        extract_state: Arc::new(move |payload| {
            enum_value(payload, keys, names, max).map(|value| json!(value))
        }),
        encode_write: None,
    }
}

/// Read/write `uint8` characteristic emitting `{"<write_field>": <u8>}` on write.
#[allow(clippy::too_many_arguments)]
fn rw_uint8(
    hap_type: &str,
    state: &SchemaName,
    request: &SchemaName,
    read_keys: &'static [&'static str],
    write_field: &'static str,
    min: f64,
    max: f64,
    default: u8,
) -> CharacteristicRule {
    CharacteristicRule {
        hap_type: hap_type.to_string(),
        format: HapFormat::Uint8,
        perms: perms_rw_ev(),
        unit: None,
        min_value: Some(min),
        max_value: Some(max),
        min_step: Some(1.0),
        default_value: json!(default),
        state_schema: state.clone(),
        request_schema: Some(request.clone()),
        extract_state: Arc::new(move |payload| {
            first_number(payload, read_keys).map(|value| json!(round_clamp_u8(value, min, max)))
        }),
        encode_write: Some(Arc::new(move |value| {
            let numeric = as_number(Some(value))?.round();
            if !(min..=max).contains(&numeric) {
                return None;
            }
            Some(json!({ write_field: numeric as u8 }))
        })),
    }
}

/// Read-only `bool` characteristic.
fn ro_bool(
    hap_type: &str,
    state: &SchemaName,
    keys: &'static [&'static str],
    default: bool,
) -> CharacteristicRule {
    CharacteristicRule {
        hap_type: hap_type.to_string(),
        format: HapFormat::Bool,
        perms: perms_r_ev(),
        unit: None,
        min_value: None,
        max_value: None,
        min_step: None,
        default_value: json!(default),
        state_schema: state.clone(),
        request_schema: None,
        extract_state: Arc::new(move |payload| first_boolish(payload, keys).map(Value::Bool)),
        encode_write: None,
    }
}

/// Read-only `float` characteristic.
fn ro_float(
    hap_type: &str,
    state: &SchemaName,
    keys: &'static [&'static str],
    min: f64,
    max: f64,
    unit: Option<HapUnit>,
    default: f64,
) -> CharacteristicRule {
    CharacteristicRule {
        hap_type: hap_type.to_string(),
        format: HapFormat::Float,
        perms: perms_r_ev(),
        unit,
        min_value: Some(min),
        max_value: Some(max),
        min_step: Some(0.1),
        default_value: json!(default),
        state_schema: state.clone(),
        request_schema: None,
        extract_state: Arc::new(move |payload| {
            first_number(payload, keys).map(|value| json!(value.clamp(min, max)))
        }),
        encode_write: None,
    }
}

/// Read/write `float` characteristic; out-of-range writes are clamped, because a setpoint
/// is a continuous quantity where pinning to the nearest valid value is the correct
/// semantic (the same rule the historical thermostat setpoint uses).
#[allow(clippy::too_many_arguments)]
fn rw_float(
    hap_type: &str,
    state: &SchemaName,
    request: &SchemaName,
    read: impl Fn(&Value) -> Option<f64> + Send + Sync + 'static,
    write_field: &'static str,
    min: f64,
    max: f64,
    unit: Option<HapUnit>,
    default: f64,
) -> CharacteristicRule {
    CharacteristicRule {
        hap_type: hap_type.to_string(),
        format: HapFormat::Float,
        perms: perms_rw_ev(),
        unit,
        min_value: Some(min),
        max_value: Some(max),
        min_step: Some(0.1),
        default_value: json!(default),
        state_schema: state.clone(),
        request_schema: Some(request.clone()),
        extract_state: Arc::new(move |payload| {
            read(payload).map(|value| json!(value.clamp(min, max)))
        }),
        encode_write: Some(Arc::new(move |value| {
            let numeric = as_number(Some(value))?;
            Some(json!({ write_field: numeric.clamp(min, max) }))
        })),
    }
}

/// Read-only `uint32` characteristic.
fn ro_uint32(
    hap_type: &str,
    state: &SchemaName,
    keys: &'static [&'static str],
    default: u32,
) -> CharacteristicRule {
    CharacteristicRule {
        hap_type: hap_type.to_string(),
        format: HapFormat::Uint32,
        perms: perms_r_ev(),
        unit: None,
        min_value: Some(0.0),
        max_value: Some(u32::MAX as f64),
        min_step: Some(1.0),
        default_value: json!(default),
        state_schema: state.clone(),
        request_schema: None,
        extract_state: Arc::new(move |payload| {
            first_number(payload, keys)
                .filter(|value| *value >= 0.0)
                .map(|value| json!(value.round() as u32))
        }),
        encode_write: None,
    }
}

/// Read/write `uint32` characteristic emitting `{"<write_field>": <u32>}` on write.
#[allow(clippy::too_many_arguments)]
fn rw_uint32(
    hap_type: &str,
    state: &SchemaName,
    request: &SchemaName,
    read_keys: &'static [&'static str],
    write_field: &'static str,
    min: f64,
    max: f64,
    default: u32,
) -> CharacteristicRule {
    CharacteristicRule {
        hap_type: hap_type.to_string(),
        format: HapFormat::Uint32,
        perms: perms_rw_ev(),
        unit: None,
        min_value: Some(min),
        max_value: Some(max),
        min_step: Some(1.0),
        default_value: json!(default),
        state_schema: state.clone(),
        request_schema: Some(request.clone()),
        extract_state: Arc::new(move |payload| {
            first_number(payload, read_keys)
                .map(|value| json!(value.clamp(min, max).round() as u32))
        }),
        encode_write: Some(Arc::new(move |value| {
            let numeric = as_number(Some(value))?.round();
            if !(min..=max).contains(&numeric) {
                return None;
            }
            Some(json!({ write_field: numeric as u32 }))
        })),
    }
}

/// Read-only `string` characteristic.
fn ro_string(
    hap_type: &str,
    state: &SchemaName,
    keys: &'static [&'static str],
    default: &str,
) -> CharacteristicRule {
    CharacteristicRule {
        hap_type: hap_type.to_string(),
        format: HapFormat::String,
        perms: perms_r_ev(),
        unit: None,
        min_value: None,
        max_value: None,
        min_step: None,
        default_value: json!(default),
        state_schema: state.clone(),
        request_schema: None,
        extract_state: Arc::new(move |payload| {
            first_text(payload, keys).map(|text| json!(text))
        }),
        encode_write: None,
    }
}

/// Event-only `uint8` characteristic (`ev` without `pr`), as HAP requires for
/// `Programmable Switch Event`: a controller can only be told about it, never read it.
fn switch_event(
    state: &SchemaName,
    extract_state: crate::mapper::StateExtractor,
) -> CharacteristicRule {
    CharacteristicRule {
        hap_type: hap_uuid::PROGRAMMABLE_SWITCH_EVENT.to_string(),
        format: HapFormat::Uint8,
        perms: vec!["ev".to_string()],
        unit: None,
        min_value: Some(0.0),
        max_value: Some(2.0),
        min_step: Some(1.0),
        default_value: json!(0),
        state_schema: state.clone(),
        request_schema: None,
        extract_state,
        encode_write: None,
    }
}

/// Write-only characteristic (`pw` without `pr`).
fn write_only(
    hap_type: &str,
    state: &SchemaName,
    request: &SchemaName,
    format: HapFormat,
    min: Option<f64>,
    max: Option<f64>,
    encoder: crate::mapper::WriteEncoder,
) -> CharacteristicRule {
    CharacteristicRule {
        hap_type: hap_type.to_string(),
        format,
        perms: vec!["pw".to_string()],
        unit: None,
        min_value: min,
        max_value: max,
        min_step: min.and(max).map(|_| 1.0),
        default_value: Value::Null,
        state_schema: state.clone(),
        request_schema: Some(request.clone()),
        // A write-only characteristic is never driven by state.
        extract_state: Arc::new(|_payload| None),
        encode_write: Some(encoder),
    }
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/// `door@1` -> `Door` (`81`), [`SafetyClass::Critical`].
///
/// A motorized door is a physical barrier, exactly like a garage door: Apple Home writes
/// only become Wrath Requests, and the confirmed position is never derived from a target.
fn register_motorized_door(reg: &mut ProjectionRegistry) {
    reg.register_rule(SchemaProjectionRule {
        name: "motorized_door".to_string(),
        service_type: hap_uuid::DOOR.to_string(),
        required_schemas: vec![schema("door@1")],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Critical,
        characteristics: position_characteristics("door@1", "door.request@1"),
    });
}

/// `window@1` -> `Window` (`8B`).
///
/// A motorized window is not a security barrier, so it stays [`SafetyClass::Standard`]:
/// the Critical classification is reserved for things a person can be locked out of or
/// locked in by.
fn register_motorized_window(reg: &mut ProjectionRegistry) {
    reg.register_rule(SchemaProjectionRule {
        name: "motorized_window".to_string(),
        service_type: hap_uuid::WINDOW.to_string(),
        required_schemas: vec![schema("window@1")],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: position_characteristics("window@1", "window.request@1"),
    });
}

/// The four position characteristics shared by `Door` and `Window`, plus
/// `Obstruction Detected` and the write-only `Hold Position`.
fn position_characteristics(state_schema: &str, request_schema: &str) -> Vec<CharacteristicRule> {
    let state = schema(state_schema);
    let request = schema(request_schema);
    vec![
        ro_uint8(
            hap_uuid::CURRENT_POSITION,
            &state,
            &["position", "current_position", "value"],
            0.0,
            100.0,
            0,
        ),
        rw_uint8(
            hap_uuid::TARGET_POSITION,
            &state,
            &request,
            &["target_position"],
            "target_position",
            0.0,
            100.0,
            0,
        ),
        ro_enum_uint8(
            hap_uuid::POSITION_STATE,
            &state,
            &["state", "position_state"],
            &["decreasing", "increasing", "stopped"],
            2.0,
            2,
        ),
        write_only(
            hap_uuid::HOLD_POSITION,
            &state,
            &request,
            HapFormat::Bool,
            None,
            None,
            Arc::new(|value| {
                let hold = match value {
                    Value::Bool(b) => *b,
                    Value::Number(n) => n.as_u64()? != 0,
                    _ => return None,
                };
                Some(json!({ "hold_position": hold }))
            }),
        ),
        ro_bool(
            hap_uuid::OBSTRUCTION_DETECTED,
            &state,
            &["obstructed", "obstruction"],
            false,
        ),
    ]
}

fn flag_characteristic(
    hap_type: &str,
    state: &SchemaName,
    keys: &'static [&'static str],
    request: Option<&SchemaName>,
) -> CharacteristicRule {
    fn flag(value: &Value) -> Option<bool> {
        match value {
            Value::Bool(active) => Some(*active),
            _ => match as_number(Some(value))? {
                0.0 => Some(false),
                1.0 => Some(true),
                _ => None,
            },
        }
    }

    let mut rule = ro_uint8(hap_type, state, keys, 0.0, 1.0, 0);
    rule.extract_state = Arc::new(move |payload| {
        keys.iter()
            .find_map(|key| flag(payload.get(*key)?))
            .map(|v| json!(u8::from(v)))
    });
    if let Some(request) = request {
        rule.perms = perms_rw_ev();
        rule.request_schema = Some(request.clone());
        rule.encode_write = Some(Arc::new(|value| {
            Some(ValveCommand::SetActive(flag(value)?).to_value())
        }));
    }
    rule
}

/// `valve@1` -> `Valve` (`D0`) plus the linked `Irrigation System` (`CF`).
///
/// Both services are projected from one Thing because Apple Home expects an irrigation
/// controller to expose an `Irrigation System` service **linked** to one `Valve` service
/// per zone; the mapper links them by IID.
fn register_valve_and_irrigation(reg: &mut ProjectionRegistry) {
    let state = schema("valve@1");
    let request = schema("valve.request@1");

    reg.register_rule(SchemaProjectionRule {
        name: "valve".to_string(),
        service_type: hap_uuid::VALVE.to_string(),
        required_schemas: vec![state.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Critical,
        characteristics: vec![
            flag_characteristic(
                hap_uuid::ACTIVE,
                &state,
                &["active", "on", "value"],
                Some(&request),
            ),
            flag_characteristic(hap_uuid::IN_USE, &state, &["in_use"], None),
            ro_enum_uint8(
                hap_uuid::VALVE_TYPE,
                &state,
                &["valve_type", "kind", "type"],
                &["generic", "irrigation", "shower_head", "water_faucet"],
                3.0,
                1,
            ),
            rw_uint32(
                hap_uuid::SET_DURATION,
                &state,
                &request,
                &["set_duration_secs", "set_duration", "duration"],
                "set_duration_secs",
                0.0,
                3600.0,
                600,
            ),
            ro_uint32(
                hap_uuid::REMAINING_DURATION,
                &state,
                &["remaining_duration_secs", "remaining_duration"],
                0,
            ),
        ],
    });

    reg.register_rule(SchemaProjectionRule {
        name: "irrigation_system".to_string(),
        service_type: hap_uuid::IRRIGATION_SYSTEM.to_string(),
        required_schemas: vec![state.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Critical,
        characteristics: vec![
            flag_characteristic(
                hap_uuid::ACTIVE,
                &state,
                &["system_active", "active", "on"],
                Some(&request),
            ),
            ro_enum_uint8(
                hap_uuid::PROGRAM_MODE,
                &state,
                &["program_mode"],
                &["none", "scheduled", "active"],
                2.0,
                0,
            ),
            flag_characteristic(hap_uuid::IN_USE, &state, &["system_in_use", "in_use"], None),
            ro_uint32(
                hap_uuid::REMAINING_DURATION,
                &state,
                &[
                    "system_remaining_duration",
                    "remaining_duration_secs",
                    "remaining_duration",
                ],
                0,
            ),
        ],
    });
}

/// The controller uses the same setting for its inverse projection.
fn setting(kind: &str, state: &SchemaName, field: Setting) -> CharacteristicRule {
    let (format, unit, min, max, default) = match field {
        Setting::Speed | Setting::Humidify | Setting::Dehumidify => (
            HapFormat::Float,
            Some(HapUnit::Percentage),
            0.,
            100.,
            json!(0.),
        ),
        Setting::Heat | Setting::Cool | Setting::Target => (
            HapFormat::Float,
            Some(HapUnit::Celsius),
            HAP_SETPOINT.min,
            HAP_SETPOINT.max,
            json!(20.),
        ),
        Setting::Input => (HapFormat::Uint32, None, 0., u32::MAX as f64, json!(0)),
        Setting::Volume => (
            HapFormat::Uint8,
            Some(HapUnit::Percentage),
            0.,
            100.,
            json!(0),
        ),
        Setting::Mute => (HapFormat::Bool, None, 0., 1., json!(false)),
        Setting::RemoteKey => {
            return write_only(
                kind,
                state,
                state,
                HapFormat::Uint8,
                Some(0.),
                Some(15.),
                Arc::new(move |v| field.request(v)),
            )
        }
        _ => (
            HapFormat::Uint8,
            None,
            0.,
            f64::from(field.max_code()),
            json!(0),
        ),
    };
    let numeric = !matches!(format, HapFormat::Bool);
    CharacteristicRule {
        hap_type: kind.into(),
        unit,
        min_value: numeric.then_some(min),
        max_value: numeric.then_some(max),
        min_step: numeric.then_some(if matches!(format, HapFormat::Float) {
            0.1
        } else {
            1.
        }),
        format,
        default_value: default,
        perms: perms_rw_ev(),
        state_schema: state.clone(),
        request_schema: Some(state.clone()),
        extract_state: Arc::new(move |v| field.extract(v)),
        encode_write: Some(Arc::new(move |v| field.request(v))),
    }
}

fn register_appliances(reg: &mut ProjectionRegistry) {
    use hap_uuid::*;
    for (name, service, tag, current, labels, target, mode) in [
        (
            "air_purifier",
            AIR_PURIFIER,
            "air_purifier@1",
            CURRENT_AIR_PURIFIER_STATE,
            &["inactive", "idle", "purifying"][..],
            TARGET_AIR_PURIFIER_STATE,
            Setting::ManualAuto,
        ),
        (
            "humidifier_dehumidifier",
            HUMIDIFIER_DEHUMIDIFIER,
            "humidifier@1",
            CURRENT_HUMIDIFIER_DEHUMIDIFIER_STATE,
            &["inactive", "idle", "humidifying", "dehumidifying"][..],
            TARGET_HUMIDIFIER_DEHUMIDIFIER_STATE,
            Setting::HumidifierMode,
        ),
        (
            "heater_cooler",
            HEATER_COOLER,
            "heater_cooler@1",
            CURRENT_HEATER_COOLER_STATE,
            &["inactive", "idle", "heating", "cooling"][..],
            TARGET_HEATER_COOLER_STATE,
            Setting::HeaterMode,
        ),
    ] {
        let state = schema(tag);
        let mut characteristics = vec![
            setting(ACTIVE, &state, Setting::On),
            ro_enum_uint8(
                current,
                &state,
                &["state"],
                labels,
                (labels.len() - 1) as f64,
                0,
            ),
            setting(target, &state, mode),
            setting(ROTATION_SPEED, &state, Setting::Speed),
            setting(SWING_MODE, &state, Setting::Swing),
        ];
        match service {
            AIR_PURIFIER => {
                characteristics.push(setting(LOCK_PHYSICAL_CONTROLS, &state, Setting::Locked))
            }
            HUMIDIFIER_DEHUMIDIFIER => characteristics.extend([
                ro_float(
                    CURRENT_RELATIVE_HUMIDITY,
                    &state,
                    &["humidity_percent"],
                    0.,
                    100.,
                    Some(HapUnit::Percentage),
                    50.,
                ),
                setting(
                    RELATIVE_HUMIDITY_DEHUMIDIFIER_THRESHOLD,
                    &state,
                    Setting::Dehumidify,
                ),
                setting(
                    RELATIVE_HUMIDITY_HUMIDIFIER_THRESHOLD,
                    &state,
                    Setting::Humidify,
                ),
                ro_float(
                    WATER_LEVEL,
                    &state,
                    &["water_level_percent"],
                    0.,
                    100.,
                    Some(HapUnit::Percentage),
                    0.,
                ),
            ]),
            HEATER_COOLER => characteristics.extend([
                ro_float(
                    CURRENT_TEMPERATURE,
                    &state,
                    &["current_celsius"],
                    -100.,
                    100.,
                    Some(HapUnit::Celsius),
                    21.,
                ),
                setting(TARGET_TEMPERATURE, &state, Setting::Target),
                setting(COOLING_THRESHOLD_TEMPERATURE, &state, Setting::Cool),
                setting(HEATING_THRESHOLD_TEMPERATURE, &state, Setting::Heat),
                setting(TEMPERATURE_DISPLAY_UNITS, &state, Setting::DisplayUnits),
            ]),
            _ => unreachable!(),
        }
        reg.register_rule(SchemaProjectionRule {
            name: name.into(),
            service_type: service.into(),
            required_schemas: vec![state],
            any_of_schemas: Vec::new(),
            excluded_if_present: Vec::new(),
            safety: SafetyClass::Standard,
            characteristics,
        });
    }
}

/// `button@1` -> `Stateless Programmable Switch` (`89`) plus `Service Label` (`CC`).
///
/// `Programmable Switch Event` is **event-only**: HAP defines it with the `ev` permission
/// and no `pr`, so Apple Home can be told a button was pressed but can never read one.
/// `0` = single press, `1` = double press, `2` = long press.
fn register_stateless_switch(reg: &mut ProjectionRegistry) {
    let state = schema("button@1");
    reg.register_rule(SchemaProjectionRule {
        name: "stateless_programmable_switch".to_string(),
        service_type: hap_uuid::STATELESS_PROGRAMMABLE_SWITCH.to_string(),
        required_schemas: Vec::new(),
        any_of_schemas: vec![state.clone()],
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![switch_event(
            &state,
            Arc::new(|payload| {
                payload
                    .get("action")
                    .and_then(Value::as_str)
                    .and_then(switch_event_code)
                    .map(|code| json!(code))
            }),
        )],
    });

    reg.register_rule(SchemaProjectionRule {
        name: "service_label".to_string(),
        service_type: hap_uuid::SERVICE_LABEL.to_string(),
        required_schemas: Vec::new(),
        any_of_schemas: vec![state.clone()],
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![ro_uint8(
            hap_uuid::SERVICE_LABEL_INDEX,
            &state,
            &["button"],
            0.0,
            255.0,
            1,
        )],
    });
}

/// The HAP `ProgrammableSwitchEvent` code of a shared `button@1` word: `0` single, `1`
/// double, `2` long. A remote's own word (`brightness_up`) has no HAP code.
fn switch_event_code(action: &str) -> Option<u8> {
    match action {
        "press" => Some(0),
        "double_press" => Some(1),
        "long_press" => Some(2),
        _ => None,
    }
}

/// `doorbell.ring@1` -> `Doorbell` (`121`).
///
/// The ring is an event. No chime settings are exposed by this schema.
fn register_doorbell(reg: &mut ProjectionRegistry) {
    let state = schema("doorbell.ring@1");
    reg.register_rule(SchemaProjectionRule {
        name: "doorbell".to_string(),
        service_type: hap_uuid::DOORBELL.to_string(),
        required_schemas: vec![state.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![switch_event(
            &state,
            Arc::new(|payload| {
                if ["ring_id", "pressed_at", "button"]
                    .iter()
                    .any(|key| payload.get(*key).is_some_and(|v| !v.is_null()))
                {
                    return Some(json!(0));
                }
                first_number(payload, &["event", "ring", "value"])
                    .map(|value| json!(round_clamp_u8(value, 0.0, 2.0)))
            }),
        )],
    });
}

/// `illuminance@1`, `co2@1` and `air_quality@1` -> the three environmental sensors.
fn register_environmental_sensors(reg: &mut ProjectionRegistry) {
    let illuminance = schema("illuminance@1");
    reg.register_rule(SchemaProjectionRule {
        name: "light_sensor".to_string(),
        service_type: hap_uuid::LIGHT_SENSOR.to_string(),
        required_schemas: vec![illuminance.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![ro_float(
            hap_uuid::CURRENT_AMBIENT_LIGHT_LEVEL,
            &illuminance,
            &["lux", "illuminance", "value"],
            0.0001,
            100_000.0,
            Some(HapUnit::Lux),
            1.0,
        )],
    });

    let co2 = schema("co2@1");
    reg.register_rule(SchemaProjectionRule {
        name: "carbon_dioxide_sensor".to_string(),
        service_type: hap_uuid::CARBON_DIOXIDE_SENSOR.to_string(),
        required_schemas: vec![co2.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![
            flag_characteristic(
                hap_uuid::CARBON_DIOXIDE_DETECTED,
                &co2,
                &["detected", "abnormal"],
                None,
            ),
            ro_float(
                hap_uuid::CARBON_DIOXIDE_LEVEL,
                &co2,
                &["ppm", "level", "value"],
                0.0,
                100_000.0,
                None,
                0.0,
            ),
            ro_float(
                hap_uuid::CARBON_DIOXIDE_PEAK_LEVEL,
                &co2,
                &["peak_level", "peak_ppm", "peak"],
                0.0,
                100_000.0,
                None,
                0.0,
            ),
        ],
    });

    let air = schema("air_quality@1");
    reg.register_rule(SchemaProjectionRule {
        name: "air_quality_sensor".to_string(),
        service_type: hap_uuid::AIR_QUALITY_SENSOR.to_string(),
        required_schemas: vec![air.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![ro_enum_uint8(
            hap_uuid::AIR_QUALITY,
            &air,
            &["quality", "air_quality"],
            &["unknown", "excellent", "good", "fair", "inferior", "poor"],
            5.0,
            0,
        )],
    });
}

/// The television and transport bindings can share a service on the same Thing.
/// A selected input is identified by ActiveIdentifier. The owner does not
/// advertise a catalogue of Input Source services.
fn register_television(reg: &mut ProjectionRegistry) {
    use hap_uuid::*;
    let tv = schema("tv@1");
    reg.register_rule(SchemaProjectionRule {
        name: "television".into(),
        service_type: TELEVISION.into(),
        required_schemas: vec![tv.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![
            setting(ACTIVE, &tv, Setting::On),
            setting(ACTIVE_IDENTIFIER, &tv, Setting::Input),
            ro_string(CONFIGURED_NAME, &tv, &["configured_name"], "Television"),
            ro_enum_uint8(
                SLEEP_DISCOVERY_MODE,
                &tv,
                &["sleep_discovery_mode"],
                &["not_discoverable", "always_discoverable"],
                1.,
                0,
            ),
            setting(REMOTE_KEY, &tv, Setting::RemoteKey),
            ro_enum_uint8(
                PICTURE_MODE,
                &tv,
                &["picture_mode"],
                &[
                    "other",
                    "standard",
                    "calibrated",
                    "calibrated_dark",
                    "vivid",
                    "game",
                    "computer",
                    "custom",
                ],
                7.,
                0,
            ),
        ],
    });

    let media = schema("media_player@1");
    let mut current = setting(CURRENT_MEDIA_STATE, &media, Setting::Playback);
    current.request_schema = None;
    current.encode_write = None;
    current.perms = perms_r_ev();
    reg.register_rule(SchemaProjectionRule {
        name: "media_player".into(),
        service_type: TELEVISION.into(),
        required_schemas: vec![media.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![
            current,
            setting(TARGET_MEDIA_STATE, &media, Setting::Playback),
            setting(VOLUME, &media, Setting::Volume),
            setting(MUTE, &media, Setting::Mute),
        ],
    });
}

/// Extra `Thermostat` (`4A`) characteristics: the two threshold temperatures and the two
/// relative-humidity characteristics.
fn register_thermostat_extras(reg: &mut ProjectionRegistry) {
    let state = schema("thermostat@1");
    let request = schema("thermostat.request@1");
    // Native setpoint writes use the fields checked by the shared home safety ranges.
    // The separate request schema keeps its original extension keys.
    for (name, required, excluded, cooling, heating, humidity) in [
        (
            "thermostat_thresholds",
            vec![state.clone()],
            vec![request.clone()],
            thermostat::COOL_SETPOINT_C,
            thermostat::HEAT_SETPOINT_C,
            "target_humidity_percent",
        ),
        (
            "thermostat_request_thresholds",
            vec![state.clone(), request.clone()],
            vec![],
            "cooling_threshold",
            "heating_threshold",
            "target_humidity",
        ),
    ] {
        reg.register_rule(SchemaProjectionRule {
            name: name.to_string(),
            service_type: hap_uuid::THERMOSTAT.to_string(),
            required_schemas: required,
            any_of_schemas: Vec::new(),
            excluded_if_present: excluded,
            safety: SafetyClass::Standard,
            characteristics: vec![
                rw_float(
                    hap_uuid::COOLING_THRESHOLD_TEMPERATURE,
                    &state,
                    &request,
                    |v| thermostat::COOL.read_f64(v),
                    cooling,
                    HAP_SETPOINT.min,
                    HAP_SETPOINT.max,
                    Some(HapUnit::Celsius),
                    24.0,
                ),
                rw_float(
                    hap_uuid::HEATING_THRESHOLD_TEMPERATURE,
                    &state,
                    &request,
                    |v| thermostat::HEAT.read_f64(v),
                    heating,
                    HAP_SETPOINT.min,
                    HAP_SETPOINT.max,
                    Some(HapUnit::Celsius),
                    20.0,
                ),
                ro_float(
                    hap_uuid::CURRENT_RELATIVE_HUMIDITY,
                    &state,
                    &["humidity_percent", "humidity", "current_humidity"],
                    0.0,
                    100.0,
                    Some(HapUnit::Percentage),
                    50.0,
                ),
                rw_float(
                    hap_uuid::TARGET_RELATIVE_HUMIDITY,
                    &state,
                    &request,
                    |v| first_number(v, &["target_humidity_percent", "target_humidity"]),
                    humidity,
                    0.0,
                    100.0,
                    Some(HapUnit::Percentage),
                    50.0,
                ),
            ],
        });
    }
}

/// Wrath stores both tilt axes as fractions; HAP uses -90 to 90 degrees.
fn tilt_angle(
    native: bool,
    hap_type: &str,
    state: &SchemaName,
    request: Option<&SchemaName>,
    field: &'static str,
    legacy_degrees: &'static [&'static str],
) -> CharacteristicRule {
    CharacteristicRule {
        hap_type: hap_type.to_string(),
        format: HapFormat::Float,
        perms: if request.is_some() {
            perms_rw_ev()
        } else {
            perms_r_ev()
        },
        unit: Some(HapUnit::Arcdegrees),
        min_value: Some(-90.0),
        max_value: Some(90.0),
        min_step: Some(0.1),
        default_value: json!(0.0),
        state_schema: state.clone(),
        request_schema: request.cloned(),
        extract_state: Arc::new(move |payload| {
            let degrees = if native {
                as_number(payload.get(field))?.clamp(0.0, 1.0) * 180.0 - 90.0
            } else {
                first_number(payload, legacy_degrees)?
            };
            Some(json!(degrees.clamp(-90.0, 90.0)))
        }),
        encode_write: request.map(|_| -> crate::mapper::WriteEncoder {
            Arc::new(move |value| {
                let degrees = as_number(Some(value))?.clamp(-90.0, 90.0);
                Some(if native {
                    json!({ field: (degrees + 90.0) / 180.0 })
                } else {
                    json!({ (legacy_degrees[0]): degrees })
                })
            })
        }),
    }
}

/// Extra `Window Covering` (`8C`) characteristics: hold position, both tilt axes and
/// obstruction.
fn register_window_covering_extras(reg: &mut ProjectionRegistry) {
    let state = schema("blind@1");
    let request = schema("blind.request@1");
    // The extension schema predates the fractional blind trait. It uses
    // degrees on both axes and names the horizontal axis explicitly.
    for (name, native, required, excluded) in [
        (
            "window_covering_extras",
            true,
            vec![state.clone()],
            vec![request.clone()],
        ),
        (
            "window_covering_request_extras",
            false,
            vec![state.clone(), request.clone()],
            vec![],
        ),
    ] {
        reg.register_rule(SchemaProjectionRule {
            name: name.to_string(),
            service_type: hap_uuid::WINDOW_COVERING.to_string(),
            required_schemas: required,
            any_of_schemas: Vec::new(),
            excluded_if_present: excluded,
            safety: SafetyClass::Standard,
            characteristics: vec![
                write_only(
                    hap_uuid::HOLD_POSITION,
                    &state,
                    &request,
                    HapFormat::Bool,
                    None,
                    None,
                    Arc::new(|value| {
                        let hold = match value {
                            Value::Bool(b) => *b,
                            Value::Number(n) => n.as_u64()? != 0,
                            _ => return None,
                        };
                        Some(json!({ "hold_position": hold }))
                    }),
                ),
                tilt_angle(
                    native,
                    hap_uuid::CURRENT_HORIZONTAL_TILT_ANGLE,
                    &state,
                    None,
                    "tilt",
                    &["horizontal_tilt", "current_horizontal_tilt"],
                ),
                tilt_angle(
                    native,
                    hap_uuid::TARGET_HORIZONTAL_TILT_ANGLE,
                    &state,
                    Some(&request),
                    "target_tilt",
                    &["target_horizontal_tilt"],
                ),
                tilt_angle(
                    native,
                    hap_uuid::CURRENT_VERTICAL_TILT_ANGLE,
                    &state,
                    None,
                    "vertical_tilt",
                    &["vertical_tilt", "current_vertical_tilt"],
                ),
                tilt_angle(
                    native,
                    hap_uuid::TARGET_VERTICAL_TILT_ANGLE,
                    &state,
                    Some(&request),
                    "target_vertical_tilt",
                    &["target_vertical_tilt"],
                ),
                ro_bool(
                    hap_uuid::OBSTRUCTION_DETECTED,
                    &state,
                    &["obstructed", "obstruction"],
                    false,
                ),
            ],
        });
    }
}

/// Extra `Fan v2` (`B7`) characteristics.
fn register_fan_extras(reg: &mut ProjectionRegistry) {
    use hap_uuid::*;
    let state = schema("fan@1");
    let request = schema("fan.request@1");
    // Owners advertising the separate request schema use numeric settings.
    for (name, required, excluded, legacy) in [
        (
            "fan_v2_extras",
            vec![state.clone()],
            vec![request.clone()],
            false,
        ),
        (
            "fan_request_extras",
            vec![state.clone(), request.clone()],
            vec![],
            true,
        ),
    ] {
        let mut characteristics = vec![ro_enum_uint8(
            CURRENT_FAN_STATE,
            &state,
            &["state", "current_state"],
            &["inactive", "idle", "blowing"],
            2.,
            0,
        )];
        for (kind, field, key) in [
            (TARGET_FAN_STATE, Setting::ManualAuto, "target_state"),
            (ROTATION_DIRECTION, Setting::Direction, "rotation_direction"),
            (SWING_MODE, Setting::Swing, "swing_mode"),
        ] {
            let mut ch = setting(kind, &state, field);
            if legacy {
                ch.request_schema = Some(request.clone());
                ch.extract_state = Arc::new(move |payload| {
                    field.extract(payload).or_else(|| {
                        let code = payload.get(key)?.as_u64()?;
                        (code <= 1).then(|| json!(code))
                    })
                });
                ch.encode_write = Some(Arc::new(move |value| {
                    let code = value.as_u64()?;
                    (code <= 1).then(|| json!({key: code}))
                }));
            }
            characteristics.push(ch);
        }
        reg.register_rule(SchemaProjectionRule {
            name: name.into(),
            service_type: FAN.into(),
            required_schemas: required,
            any_of_schemas: Vec::new(),
            excluded_if_present: excluded,
            safety: SafetyClass::Standard,
            characteristics,
        });
    }
}

/// Extra `Security System` (`7E`) characteristics: alarm type and the two fault flags.
///
/// The whole `security_system@1` projection is [`SafetyClass::Critical`] (the historical
/// rule is Critical too): arming or disarming a security system is a safety-critical
/// command, so it goes through wrath-core's `Ask`/pin machinery and requires a HAP Timed
/// Write.
fn register_security_system_extras(reg: &mut ProjectionRegistry) {
    let state = schema("security_system@1");
    reg.register_rule(SchemaProjectionRule {
        name: "security_system_extras".to_string(),
        service_type: hap_uuid::SECURITY_SYSTEM.to_string(),
        required_schemas: vec![state.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Critical,
        characteristics: vec![
            ro_uint8(
                hap_uuid::SECURITY_SYSTEM_ALARM_TYPE,
                &state,
                &["alarm_type"],
                0.0,
                1.0,
                0,
            ),
            ro_uint8(hap_uuid::STATUS_FAULT, &state, &["fault"], 0.0, 1.0, 0),
            ro_uint8(hap_uuid::STATUS_TAMPERED, &state, &["tampered"], 0.0, 1.0, 0),
        ],
    });
}

/// The adaptive adapter owns the schedule. Only a mounted zone can
/// accept a zone command, and its target temperature is read-only.
fn register_adaptive_lighting(reg: &mut ProjectionRegistry) {
    let state = schema("adaptive_lighting.zone@1");
    let request = schema("adaptive_lighting.request@1");
    let mut on = ro_bool(hap_uuid::ON, &state, &["enabled"], false);
    on.perms = perms_rw_ev();
    on.request_schema = Some(request.clone());
    let mut temperature = ro_uint32(hap_uuid::COLOR_TEMPERATURE, &state, &[], 250);
    temperature.min_value = Some(140.);
    temperature.max_value = Some(500.);
    temperature.extract_state = Arc::new(|v| {
        let kelvin = v.get("target_kelvin")?.as_f64()?;
        (kelvin > 0.).then(|| json!(crate::adaptive_lighting::kelvin_to_mireds(kelvin)))
    });
    reg.register_rule(SchemaProjectionRule {
        name: "lightbulb_adaptive_lighting".into(),
        service_type: hap_uuid::LIGHTBULB.into(),
        required_schemas: vec![state.clone(), request.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![
            on,
            temperature,
            CharacteristicRule {
                hap_type: hap_uuid::SUPPORTED_CHARACTERISTIC_VALUE_TRANSITION_CONFIGURATION
                    .to_string(),
                format: HapFormat::Tlv8,
                perms: perms_r_ev(),
                unit: None,
                min_value: None,
                max_value: None,
                min_step: None,
                // Replaced at build time by `dynamic_characteristic_value`.
                default_value: json!(""),
                state_schema: state.clone(),
                request_schema: None,
                // Adaptive Lighting is driven by the controller, never by Thing state.
                extract_state: Arc::new(|_payload| None),
                encode_write: None,
            },
            CharacteristicRule {
                hap_type: hap_uuid::CHARACTERISTIC_VALUE_TRANSITION_CONTROL.to_string(),
                format: HapFormat::Tlv8,
                perms: perms_rw_ev(),
                unit: None,
                min_value: None,
                max_value: None,
                min_step: None,
                default_value: json!(""),
                state_schema: state.clone(),
                request_schema: Some(request),
                extract_state: Arc::new(|_payload| None),
                // Resolved with the sibling IID and mounted zone in resolve_write.
                encode_write: None,
            },
            flag_characteristic(
                hap_uuid::CHARACTERISTIC_VALUE_ACTIVE_TRANSITION_COUNT,
                &state,
                &["enabled"],
                None,
            ),
        ],
    });
}

/// Normalizes a HAP type for the mapper's internal comparisons; re-exported here so the
/// rules above can assert on it in tests.
#[allow(dead_code)]
pub(crate) fn normalized(hap_type: &str) -> String {
    norm_hap_type(hap_type)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn registry() -> ProjectionRegistry {
        ProjectionRegistry::with_builtins()
    }

    fn rule<'a>(reg: &'a ProjectionRegistry, name: &str) -> &'a SchemaProjectionRule {
        reg.rules()
            .iter()
            .find(|rule| rule.name == name)
            .unwrap_or_else(|| panic!("rule {name} is registered"))
    }

    fn char_types(rule: &SchemaProjectionRule) -> Vec<String> {
        rule.characteristics
            .iter()
            .map(|ch| norm_hap_type(&ch.hap_type))
            .collect()
    }

    fn schemas(names: &[&str]) -> HashSet<SchemaName> {
        names.iter().map(|name| schema(name)).collect()
    }

    #[test]
    fn every_parity_service_is_registered() {
        let reg = registry();
        for service in [
            hap_uuid::DOOR,
            hap_uuid::WINDOW,
            hap_uuid::VALVE,
            hap_uuid::IRRIGATION_SYSTEM,
            hap_uuid::AIR_PURIFIER,
            hap_uuid::HUMIDIFIER_DEHUMIDIFIER,
            hap_uuid::HEATER_COOLER,
            hap_uuid::STATELESS_PROGRAMMABLE_SWITCH,
            hap_uuid::SERVICE_LABEL,
            hap_uuid::DOORBELL,
            hap_uuid::LIGHT_SENSOR,
            hap_uuid::CARBON_DIOXIDE_SENSOR,
            hap_uuid::AIR_QUALITY_SENSOR,
            hap_uuid::TELEVISION,
        ] {
            assert!(
                reg.rules()
                    .iter()
                    .any(|rule| norm_hap_type(&rule.service_type) == norm_hap_type(service)),
                "no rule projects HAP service {service}"
            );
        }
    }

    #[test]
    fn motorized_door_and_valve_and_security_system_are_critical() {
        let reg = registry();
        for name in [
            "motorized_door",
            "valve",
            "irrigation_system",
            "security_system",
            "security_system_extras",
        ] {
            assert_eq!(
                rule(&reg, name).safety,
                SafetyClass::Critical,
                "{name} must be Critical"
            );
        }
        // A motorized window is not a barrier a person can be locked out of.
        assert_eq!(rule(&reg, "motorized_window").safety, SafetyClass::Standard);
    }

    #[test]
    fn motorized_door_carries_the_full_position_set() {
        let reg = registry();
        let door = rule(&reg, "motorized_door");
        for expected in [
            hap_uuid::CURRENT_POSITION,
            hap_uuid::TARGET_POSITION,
            hap_uuid::POSITION_STATE,
            hap_uuid::HOLD_POSITION,
            hap_uuid::OBSTRUCTION_DETECTED,
        ] {
            assert!(
                char_types(door).contains(&norm_hap_type(expected)),
                "door missing {expected}"
            );
        }
    }

    #[test]
    fn stateless_switch_event_is_event_only() {
        let reg = registry();
        let switch = rule(&reg, "stateless_programmable_switch");
        let event = &switch.characteristics[0];
        assert_eq!(norm_hap_type(&event.hap_type), norm_hap_type(hap_uuid::PROGRAMMABLE_SWITCH_EVENT));
        assert_eq!(event.perms, vec!["ev".to_string()]);
        assert!(event.encode_write.is_none());

        // The shared `button@1` words: 0 = single, 1 = double, 2 = long.
        let extract = Arc::clone(&event.extract_state);
        assert_eq!(extract(&json!({ "action": "press" })), Some(json!(0)));
        assert_eq!(extract(&json!({ "action": "double_press" })), Some(json!(1)));
        assert_eq!(extract(&json!({ "action": "long_press" })), Some(json!(2)));
        assert_eq!(extract(&json!({ "action": "brightness_up" })), None);
        assert_eq!(extract(&json!({})), None);
    }

    #[test]
    fn unsupported_services_and_writes_are_absent() {
        let reg = registry();
        for kind in [
            hap_uuid::LOCK_MANAGEMENT,
            hap_uuid::FILTER_MAINTENANCE,
            hap_uuid::CAMERA_RTP_STREAM_MANAGEMENT,
            hap_uuid::MICROPHONE,
            hap_uuid::INPUT_SOURCE,
        ] {
            assert!(!reg.rules().iter().any(|r| r.service_type == kind));
        }
        assert_eq!(
            char_types(rule(&reg, "doorbell")),
            [norm_hap_type(hap_uuid::PROGRAMMABLE_SWITCH_EVENT)]
        );
        assert_eq!(
            char_types(rule(&reg, "air_quality_sensor")),
            [norm_hap_type(hap_uuid::AIR_QUALITY)]
        );
        assert!(!char_types(rule(&reg, "fan_v2_extras"))
            .contains(&norm_hap_type(hap_uuid::LOCK_PHYSICAL_CONTROLS)));
    }

    #[test]
    fn television_does_not_emit_an_unverifiable_d7_characteristic() {
        let reg = registry();
        for name in ["television", "media_player"] {
            let types = char_types(rule(&reg, name));
            assert!(
                !types.iter().any(|t| t == "D7"),
                "{name} must not advertise D7 (the Faucet service UUID)"
            );
        }
        let tv = char_types(rule(&reg, "television"));
        for expected in [
            hap_uuid::ACTIVE,
            hap_uuid::ACTIVE_IDENTIFIER,
            hap_uuid::CONFIGURED_NAME,
            hap_uuid::SLEEP_DISCOVERY_MODE,
            hap_uuid::REMOTE_KEY,
            hap_uuid::PICTURE_MODE,
        ] {
            assert!(tv.contains(&norm_hap_type(expected)), "tv missing {expected}");
        }
    }

    #[test]
    fn encoders_reject_out_of_range_hap_values() {
        let reg = registry();
        let door = rule(&reg, "motorized_door");
        let target = door
            .characteristics
            .iter()
            .find(|ch| norm_hap_type(&ch.hap_type) == norm_hap_type(hap_uuid::TARGET_POSITION))
            .expect("target position");
        let encode = target.encode_write.as_ref().expect("writable");
        assert_eq!(encode(&json!(50)), Some(json!({ "target_position": 50 })));
        assert_eq!(encode(&json!(101)), None);
        assert_eq!(encode(&json!(-1)), None);
        assert_eq!(encode(&json!("nope")), None);

        let hold = door
            .characteristics
            .iter()
            .find(|ch| norm_hap_type(&ch.hap_type) == norm_hap_type(hap_uuid::HOLD_POSITION))
            .expect("hold position");
        assert_eq!(hold.perms, vec!["pw".to_string()]);
        let encode_hold = hold.encode_write.as_ref().expect("writable");
        assert_eq!(encode_hold(&json!(true)), Some(json!({ "hold_position": true })));
        assert_eq!(encode_hold(&json!("nope")), None);
    }

    #[test]
    fn numeric_fan_settings_require_the_separate_request_schema() {
        let reg = registry();
        let legacy = rule(&reg, "fan_request_extras");
        let native = rule(&reg, "fan_v2_extras");
        let separate = schemas(&["fan@1", "fan.request@1"]);
        assert!(legacy.matches(&separate));
        assert!(!native.matches(&separate));
        assert!(!legacy.matches(&schemas(&["fan@1"])));
        for (kind, key) in [
            (hap_uuid::TARGET_FAN_STATE, "target_state"),
            (hap_uuid::ROTATION_DIRECTION, "rotation_direction"),
            (hap_uuid::SWING_MODE, "swing_mode"),
        ] {
            let ch = characteristic(legacy, kind);
            let write = ch.encode_write.as_ref().unwrap();
            assert_eq!(write(&json!(1)), Some(json!({key:1})));
            assert_eq!((ch.extract_state)(&json!({key:1})), Some(json!(1)));
            assert_eq!(write(&json!(2)), None);
        }
    }

    #[test]
    fn enum_extractors_accept_names_and_numbers() {
        let reg = registry();
        let fan = rule(&reg, "fan_v2_extras");
        let current = fan
            .characteristics
            .iter()
            .find(|ch| norm_hap_type(&ch.hap_type) == norm_hap_type(hap_uuid::CURRENT_FAN_STATE))
            .expect("current fan state");
        let extract = Arc::clone(&current.extract_state);
        assert_eq!(extract(&json!({ "current_state": "blowing" })), Some(json!(2)));
        assert_eq!(extract(&json!({ "current_state": "idle" })), Some(json!(1)));
        assert_eq!(extract(&json!({ "current_state": 2 })), Some(json!(2)));
        assert_eq!(extract(&json!({ "current_state": 9 })), Some(json!(2)));
        assert_eq!(extract(&json!({ "current_state": "nonsense" })), None);
        assert_eq!(extract(&json!({})), None);
    }

    #[test]
    fn adaptive_lighting_requires_a_writable_zone() {
        let reg = registry();
        let rule = rule(&reg, "lightbulb_adaptive_lighting");
        assert!(rule.matches(&schemas(&[
            "adaptive_lighting.zone@1",
            "adaptive_lighting.request@1"
        ])));
        assert!(!rule.matches(&schemas(&["color_temp@1", "sun@1"])));
        assert!(!rule.matches(&schemas(&["color_temp@1"])));
        assert!(!rule.matches(&schemas(&["sun@1"])));

        let types = char_types(rule);
        for expected in [
            hap_uuid::SUPPORTED_CHARACTERISTIC_VALUE_TRANSITION_CONFIGURATION,
            hap_uuid::CHARACTERISTIC_VALUE_TRANSITION_CONTROL,
            hap_uuid::CHARACTERISTIC_VALUE_ACTIVE_TRANSITION_COUNT,
        ] {
            assert!(types.contains(&norm_hap_type(expected)), "missing {expected}");
        }
    }

    fn characteristic<'a>(rule: &'a SchemaProjectionRule, kind: &str) -> &'a CharacteristicRule {
        rule.characteristics
            .iter()
            .find(|ch| ch.hap_type == kind)
            .unwrap()
    }

    #[test]
    fn position_state_accepts_both_motion_vocabularies() {
        let reg = registry();
        for name in ["motorized_door", "motorized_window"] {
            let ch = characteristic(rule(&reg, name), hap_uuid::POSITION_STATE);
            for (word, code) in [
                ("closing", 0),
                ("opening", 1),
                ("stopped", 2),
                ("decreasing", 0),
                ("increasing", 1),
            ] {
                assert_eq!(
                    (ch.extract_state)(&json!({"state": word})),
                    Some(json!(code))
                );
            }
        }
    }

    #[test]
    fn valve_flags_read_boolean_or_numeric_and_write_boolean() {
        let reg = registry();
        for name in ["valve", "irrigation_system"] {
            let service = rule(&reg, name);
            let active = characteristic(service, hap_uuid::ACTIVE);
            let in_use = characteristic(service, hap_uuid::IN_USE);
            for (value, code) in [
                (json!(true), 1),
                (json!(false), 0),
                (json!(1), 1),
                (json!(0), 0),
            ] {
                let fact = json!({"active": value, "in_use": value});
                assert_eq!((active.extract_state)(&fact), Some(json!(code)));
                assert_eq!((in_use.extract_state)(&fact), Some(json!(code)));
                assert_eq!(
                    active.encode_write.as_ref().unwrap()(&json!(code)),
                    Some(json!({"active": code == 1}))
                );
            }
            assert_eq!(active.encode_write.as_ref().unwrap()(&json!(2)), None);
        }
    }

    #[test]
    fn valve_type_and_duration_use_the_shared_fields() {
        let reg = registry();
        let valve = rule(&reg, "valve");
        let kind = characteristic(valve, hap_uuid::VALVE_TYPE);
        for (code, name) in ["generic", "irrigation", "shower_head", "water_faucet"]
            .iter()
            .enumerate()
        {
            assert_eq!(
                (kind.extract_state)(&json!({"valve_type":name})),
                Some(json!(code))
            );
        }
        let duration = characteristic(valve, hap_uuid::SET_DURATION);
        let fact = json!({"set_duration_secs":120});
        assert_eq!((duration.extract_state)(&fact), Some(json!(120)));
        assert_eq!(
            duration.encode_write.as_ref().unwrap()(&json!(120)),
            Some(fact)
        );
    }

    #[test]
    fn blind_tilt_round_trips_both_axes_in_native_units() {
        let reg = registry();
        let extras = rule(&reg, "window_covering_extras");
        for (kind, field) in [
            (hap_uuid::CURRENT_HORIZONTAL_TILT_ANGLE, "tilt"),
            (hap_uuid::CURRENT_VERTICAL_TILT_ANGLE, "vertical_tilt"),
        ] {
            let ch = characteristic(extras, kind);
            for (fraction, degrees) in [(0., -90.), (0.25, -45.), (0.5, 0.), (1., 90.)] {
                assert_eq!(
                    (ch.extract_state)(&json!({field: fraction})),
                    Some(json!(degrees))
                );
            }
        }
        for (kind, field) in [
            (hap_uuid::TARGET_HORIZONTAL_TILT_ANGLE, "target_tilt"),
            (hap_uuid::TARGET_VERTICAL_TILT_ANGLE, "target_vertical_tilt"),
        ] {
            let ch = extras
                .characteristics
                .iter()
                .find(|ch| ch.hap_type == kind)
                .unwrap();
            let encode = ch.encode_write.as_ref().unwrap();
            for (degrees, fraction) in [(-90., 0.), (0., 0.5), (90., 1.)] {
                let payload = encode(&json!(degrees)).unwrap();
                assert_eq!(payload, json!({ field: fraction }));
                assert_eq!((ch.extract_state)(&payload), Some(json!(degrees)));
            }
        }
    }

    #[test]
    fn television_and_media_match_only_their_own_schemas() {
        let reg = registry();
        let tv = rule(&reg, "television");
        assert!(!tv.matches(&schemas(&["media_player@1"])));
        assert!(rule(&reg, "media_player").matches(&schemas(&["media_player@1"])));
        assert!(tv.matches(&schemas(&["tv@1"])));
        assert!(!tv.matches(&schemas(&["switch@1"])));
    }

    #[test]
    fn stateless_switch_matches_button_schema_only() {
        let reg = registry();
        let switch = rule(&reg, "stateless_programmable_switch");
        assert!(switch.matches(&schemas(&["button@1"])));
        assert!(!switch.matches(&schemas(&["switch@1"])));
        assert!(rule(&reg, "service_label").matches(&schemas(&["button@1"])));
    }
}
