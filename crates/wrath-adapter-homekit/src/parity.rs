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
//! Two requested types could **not** be verified as HAP characteristics and are therefore
//! not projected:
//!
//! * `05` is `Audio Feedback`, not a `Lock Management` characteristic — `Lock Management`
//!   uses `01` `Administrator Only Access`, which is what this module projects;
//! * `D7` is the `Faucet` **service**, not a `Television` / `Input Source` characteristic,
//!   so no `D7` characteristic is emitted.
//!
//! The Adaptive Lighting pair is also swapped relative to some descriptions: Apple defines
//! `143` as `Characteristic Value Transition Control` and `144` as
//! `Supported Characteristic Value Transition Configuration`.

use std::sync::Arc;

use serde_json::{json, Value};
use wrath_adapter_sdk::schemas::traits::thermostat_fields as thermostat;
use wrath_adapter_sdk::wrath_core::{SafetyClass, SchemaName};

use crate::mapper::{
    as_boolish, as_number, as_text, hap_uuid, norm_hap_type, perms_r_ev, perms_rw_ev,
    round_clamp_u8, round_clamp_u16, CharacteristicRule, HapFormat, HapUnit, ProjectionRegistry,
    SchemaProjectionRule, HAP_SETPOINT,
};
use crate::tlv8::camera;

/// Registers every parity projection rule on `reg`.
///
/// Called by [`ProjectionRegistry::with_builtins`] after the historical rules, so a
/// characteristic declared by both keeps the historical binding (first rule wins).
pub fn register_parity_rules(reg: &mut ProjectionRegistry) {
    register_lock_management(reg);
    register_motorized_door(reg);
    register_motorized_window(reg);
    register_valve_and_irrigation(reg);
    register_air_purifier(reg);
    register_humidifier_dehumidifier(reg);
    register_heater_cooler(reg);
    register_stateless_switch(reg);
    register_doorbell(reg);
    register_camera(reg);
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

/// Read-only `uint16` characteristic.
fn ro_uint16(
    hap_type: &str,
    state: &SchemaName,
    keys: &'static [&'static str],
    min: f64,
    max: f64,
    default: u16,
) -> CharacteristicRule {
    CharacteristicRule {
        hap_type: hap_type.to_string(),
        format: HapFormat::Uint16,
        perms: perms_r_ev(),
        unit: None,
        min_value: Some(min),
        max_value: Some(max),
        min_step: Some(1.0),
        default_value: json!(default),
        state_schema: state.clone(),
        request_schema: None,
        extract_state: Arc::new(move |payload| {
            first_number(payload, keys).map(|value| json!(round_clamp_u16(value, min, max)))
        }),
        encode_write: None,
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

/// Read-only `tlv8` characteristic whose payload is a pure function of the projection, not
/// of Thing state: the extractor always answers the same value, so no `EVENT/1.0` frame is
/// ever produced for it.
fn ro_static_tlv8(hap_type: &str, state: &SchemaName, value: Value) -> CharacteristicRule {
    CharacteristicRule {
        hap_type: hap_type.to_string(),
        format: HapFormat::Tlv8,
        perms: perms_r_ev(),
        unit: None,
        min_value: None,
        max_value: None,
        min_step: None,
        default_value: value.clone(),
        state_schema: state.clone(),
        request_schema: None,
        extract_state: Arc::new(move |_payload| Some(value.clone())),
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

/// `lock@1` -> `Lock Management` (`44`), [`SafetyClass::Critical`].
///
/// `Lock Control Point` is a TLV8 command characteristic: it is write-only, and the bridge
/// forwards the raw command bytes to the owner instead of interpreting them, because the
/// command set is accessory-defined.
fn register_lock_management(reg: &mut ProjectionRegistry) {
    let state = schema("lock@1");
    let request = schema("lock.request@1");
    reg.register_rule(SchemaProjectionRule {
        name: "lock_management".to_string(),
        service_type: hap_uuid::LOCK_MANAGEMENT.to_string(),
        required_schemas: vec![state.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Critical,
        characteristics: vec![
            write_only(
                hap_uuid::LOCK_CONTROL_POINT,
                &state,
                &request,
                HapFormat::Tlv8,
                None,
                None,
                Arc::new(encode_lock_control_point),
            ),
            ro_uint16(
                hap_uuid::LOCK_MGMT_AUTO_SECURITY_TIMEOUT,
                &state,
                &["auto_security_timeout", "timeout"],
                0.0,
                65535.0,
                0,
            ),
            ro_static_tlv8(
                hap_uuid::LOCK_LAST_KNOWN_ACTION,
                &state,
                json!(base64_encode(&[])),
            ),
            ro_string(hap_uuid::VERSION, &state, &["version"], "1.0"),
            ro_bool(
                hap_uuid::ADMINISTRATOR_ONLY_ACCESS,
                &state,
                &["administrator_only_access", "admin_only"],
                false,
            ),
        ],
    });
}

/// Encodes a `Lock Control Point` write: the Base64 TLV8 command is forwarded verbatim.
fn encode_lock_control_point(value: &Value) -> Option<Value> {
    let encoded = value.as_str()?;
    let bytes = base64_decode(encoded)?;
    Some(json!({ "control_point": base64_encode(&bytes) }))
}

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

fn valve_flag(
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
        rule.encode_write = Some(Arc::new(|value| Some(json!({ "active": flag(value)? }))));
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
            valve_flag(
                hap_uuid::ACTIVE,
                &state,
                &["active", "on", "value"],
                Some(&request),
            ),
            valve_flag(hap_uuid::IN_USE, &state, &["in_use"], None),
            ro_enum_uint8(
                hap_uuid::VALVE_TYPE,
                &state,
                &["valve_type", "type"],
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
            ro_uint32(hap_uuid::REMAINING_DURATION, &state, &["remaining_duration"], 0),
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
            valve_flag(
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
            valve_flag(hap_uuid::IN_USE, &state, &["system_in_use", "in_use"], None),
            ro_uint32(
                hap_uuid::REMAINING_DURATION,
                &state,
                &["system_remaining_duration"],
                0,
            ),
        ],
    });
}

/// `air_purifier@1` -> `Air Purifier` (`BB`) plus `Filter Maintenance` (`BA`).
fn register_air_purifier(reg: &mut ProjectionRegistry) {
    let state = schema("air_purifier@1");
    let request = schema("air_purifier.request@1");

    reg.register_rule(SchemaProjectionRule {
        name: "air_purifier".to_string(),
        service_type: hap_uuid::AIR_PURIFIER.to_string(),
        required_schemas: vec![state.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![
            rw_uint8(
                hap_uuid::ACTIVE,
                &state,
                &request,
                &["active", "on", "value"],
                "active",
                0.0,
                1.0,
                0,
            ),
            ro_enum_uint8(
                hap_uuid::CURRENT_AIR_PURIFIER_STATE,
                &state,
                &["current_state"],
                &["inactive", "idle", "purifying"],
                2.0,
                0,
            ),
            rw_uint8(
                hap_uuid::TARGET_AIR_PURIFIER_STATE,
                &state,
                &request,
                &["target_state"],
                "target_state",
                0.0,
                1.0,
                0,
            ),
            rw_float(
                hap_uuid::ROTATION_SPEED,
                &state,
                &request,
                |v| first_number(v, &["speed", "rotation_speed"]),
                "speed",
                0.0,
                100.0,
                Some(HapUnit::Percentage),
                0.0,
            ),
            rw_uint8(
                hap_uuid::SWING_MODE,
                &state,
                &request,
                &["swing_mode", "swing"],
                "swing_mode",
                0.0,
                1.0,
                0,
            ),
            rw_uint8(
                hap_uuid::LOCK_PHYSICAL_CONTROLS,
                &state,
                &request,
                &["lock_physical_controls", "child_lock"],
                "lock_physical_controls",
                0.0,
                1.0,
                0,
            ),
        ],
    });

    reg.register_rule(SchemaProjectionRule {
        name: "filter_maintenance".to_string(),
        service_type: hap_uuid::FILTER_MAINTENANCE.to_string(),
        required_schemas: vec![state.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![
            ro_uint8(
                hap_uuid::FILTER_CHANGE_INDICATION,
                &state,
                &["filter_change_needed", "filter_change"],
                0.0,
                1.0,
                0,
            ),
            ro_float(
                hap_uuid::FILTER_LIFE_LEVEL,
                &state,
                &["filter_life", "filter_life_level"],
                0.0,
                100.0,
                Some(HapUnit::Percentage),
                100.0,
            ),
        ],
    });
}

/// `humidifier@1` -> `Humidifier Dehumidifier` (`BD`).
fn register_humidifier_dehumidifier(reg: &mut ProjectionRegistry) {
    let state = schema("humidifier@1");
    let request = schema("humidifier.request@1");
    reg.register_rule(SchemaProjectionRule {
        name: "humidifier_dehumidifier".to_string(),
        service_type: hap_uuid::HUMIDIFIER_DEHUMIDIFIER.to_string(),
        required_schemas: vec![state.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![
            rw_uint8(
                hap_uuid::ACTIVE,
                &state,
                &request,
                &["active", "on", "value"],
                "active",
                0.0,
                1.0,
                0,
            ),
            ro_float(
                hap_uuid::CURRENT_RELATIVE_HUMIDITY,
                &state,
                &["humidity", "current_humidity"],
                0.0,
                100.0,
                Some(HapUnit::Percentage),
                50.0,
            ),
            ro_enum_uint8(
                hap_uuid::CURRENT_HUMIDIFIER_DEHUMIDIFIER_STATE,
                &state,
                &["current_state"],
                &["inactive", "idle", "humidifying", "dehumidifying"],
                3.0,
                0,
            ),
            rw_uint8(
                hap_uuid::TARGET_HUMIDIFIER_DEHUMIDIFIER_STATE,
                &state,
                &request,
                &["target_state"],
                "target_state",
                0.0,
                2.0,
                0,
            ),
            rw_float(
                hap_uuid::RELATIVE_HUMIDITY_DEHUMIDIFIER_THRESHOLD,
                &state,
                &request,
                |v| first_number(v, &["dehumidifier_threshold"]),
                "dehumidifier_threshold",
                0.0,
                100.0,
                Some(HapUnit::Percentage),
                60.0,
            ),
            rw_float(
                hap_uuid::RELATIVE_HUMIDITY_HUMIDIFIER_THRESHOLD,
                &state,
                &request,
                |v| first_number(v, &["humidifier_threshold"]),
                "humidifier_threshold",
                0.0,
                100.0,
                Some(HapUnit::Percentage),
                40.0,
            ),
            ro_float(
                hap_uuid::WATER_LEVEL,
                &state,
                &["water_level"],
                0.0,
                100.0,
                Some(HapUnit::Percentage),
                100.0,
            ),
        ],
    });
}

/// `heater_cooler@1` -> `Heater Cooler` (`BC`).
fn register_heater_cooler(reg: &mut ProjectionRegistry) {
    let state = schema("heater_cooler@1");
    let request = schema("heater_cooler.request@1");
    reg.register_rule(SchemaProjectionRule {
        name: "heater_cooler".to_string(),
        service_type: hap_uuid::HEATER_COOLER.to_string(),
        required_schemas: vec![state.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![
            rw_uint8(
                hap_uuid::ACTIVE,
                &state,
                &request,
                &["active", "on", "value"],
                "active",
                0.0,
                1.0,
                0,
            ),
            ro_float(
                hap_uuid::CURRENT_TEMPERATURE,
                &state,
                &["current_temp", "celsius", "temperature"],
                -100.0,
                100.0,
                Some(HapUnit::Celsius),
                21.0,
            ),
            ro_enum_uint8(
                hap_uuid::CURRENT_HEATER_COOLER_STATE,
                &state,
                &["current_state"],
                &["inactive", "idle", "heating", "cooling"],
                3.0,
                0,
            ),
            rw_uint8(
                hap_uuid::TARGET_HEATER_COOLER_STATE,
                &state,
                &request,
                &["target_state"],
                "target_state",
                0.0,
                2.0,
                0,
            ),
            rw_float(
                hap_uuid::COOLING_THRESHOLD_TEMPERATURE,
                &state,
                &request,
                |v| first_number(v, &["cooling_threshold"]),
                "cooling_threshold",
                10.0,
                38.0,
                Some(HapUnit::Celsius),
                24.0,
            ),
            rw_float(
                hap_uuid::HEATING_THRESHOLD_TEMPERATURE,
                &state,
                &request,
                |v| first_number(v, &["heating_threshold"]),
                "heating_threshold",
                10.0,
                38.0,
                Some(HapUnit::Celsius),
                20.0,
            ),
            rw_float(
                hap_uuid::ROTATION_SPEED,
                &state,
                &request,
                |v| first_number(v, &["speed", "rotation_speed"]),
                "speed",
                0.0,
                100.0,
                Some(HapUnit::Percentage),
                0.0,
            ),
            rw_uint8(
                hap_uuid::TEMPERATURE_DISPLAY_UNITS,
                &state,
                &request,
                &["display_units"],
                "display_units",
                0.0,
                1.0,
                0,
            ),
        ],
    });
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
/// The ring itself is a `Programmable Switch Event`; `Brightness` drives the illuminated
/// button and `Volume` the chime, exactly as HAP defines the service's optional
/// characteristics.
fn register_doorbell(reg: &mut ProjectionRegistry) {
    let state = schema("doorbell.ring@1");
    let request = schema("doorbell.ring.request@1");
    reg.register_rule(SchemaProjectionRule {
        name: "doorbell".to_string(),
        service_type: hap_uuid::DOORBELL.to_string(),
        required_schemas: vec![state.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![
            switch_event(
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
            ),
            rw_uint8(
                hap_uuid::BRIGHTNESS,
                &state,
                &request,
                &["brightness"],
                "brightness",
                0.0,
                100.0,
                100,
            ),
            rw_uint8(
                hap_uuid::VOLUME,
                &state,
                &request,
                &["volume"],
                "volume",
                0.0,
                100.0,
                50,
            ),
        ],
    });
}

/// `camera@1` -> `Camera RTP Stream Management` (`110`), `Microphone` (`112`) and
/// `Speaker` (`113`).
///
/// The TLV8 characteristics carry the stream configuration this bridge advertises; they
/// are pure functions of the projection, so no Wrath state can move them. `Setup Endpoints`
/// is writable and is forwarded to the owner as a decoded request.
fn register_camera(reg: &mut ProjectionRegistry) {
    let state = schema("camera@1");
    let request = schema("camera.request@1");

    reg.register_rule(SchemaProjectionRule {
        name: "camera_rtp_stream_management".to_string(),
        service_type: hap_uuid::CAMERA_RTP_STREAM_MANAGEMENT.to_string(),
        required_schemas: vec![state.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![
            ro_uint8(
                hap_uuid::ACTIVE,
                &state,
                &["active", "streaming_enabled"],
                0.0,
                1.0,
                1,
            ),
            ro_static_tlv8(
                hap_uuid::SUPPORTED_VIDEO_STREAM_CONFIGURATION,
                &state,
                json!(base64_encode(
                    &camera::default_supported_video_stream_configuration().encode()
                )),
            ),
            ro_static_tlv8(
                hap_uuid::SUPPORTED_AUDIO_STREAM_CONFIGURATION,
                &state,
                json!(base64_encode(
                    &camera::SupportedAudioStreamConfiguration {
                        codecs: vec![camera::AudioCodecConfiguration {
                            codec_type: camera::AUDIO_CODEC_AAC_ELD,
                            parameters: camera::AudioCodecParameters {
                                channels: 1,
                                bit_rate: 0,
                                sample_rate: 16,
                                packet_time: None,
                            },
                        }],
                        comfort_noise_support: Some(0),
                    }
                    .encode()
                )),
            ),
            ro_static_tlv8(
                hap_uuid::SUPPORTED_RTP_CONFIGURATION,
                &state,
                json!(base64_encode(
                    &camera::SupportedRtpConfiguration {
                        srtp_crypto_suite: camera::SRTP_AES_CM_128_HMAC_SHA1_80,
                    }
                    .encode()
                )),
            ),
            ro_static_tlv8(
                hap_uuid::SELECTED_RTP_STREAM_CONFIGURATION,
                &state,
                json!(base64_encode(
                    &camera::SelectedRtpStreamConfiguration::default().encode()
                )),
            ),
            ro_static_tlv8(
                hap_uuid::STREAMING_STATUS,
                &state,
                json!(base64_encode(
                    &camera::StreamingStatus {
                        status: camera::STREAMING_AVAILABLE,
                    }
                    .encode()
                )),
            ),
            CharacteristicRule {
                hap_type: hap_uuid::SETUP_ENDPOINTS.to_string(),
                format: HapFormat::Tlv8,
                perms: vec!["pr".to_string(), "pw".to_string(), "ev".to_string()],
                unit: None,
                min_value: None,
                max_value: None,
                min_step: None,
                default_value: json!(base64_encode(&[])),
                state_schema: state.clone(),
                request_schema: Some(request.clone()),
                extract_state: Arc::new(|_payload| None),
                encode_write: Some(Arc::new(encode_setup_endpoints)),
            },
        ],
    });

    reg.register_rule(SchemaProjectionRule {
        name: "camera_microphone".to_string(),
        service_type: hap_uuid::MICROPHONE.to_string(),
        required_schemas: vec![state.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![
            rw_uint8(
                hap_uuid::MUTE,
                &state,
                &request,
                &["mic_mute", "mute"],
                "mic_mute",
                0.0,
                1.0,
                0,
            ),
            rw_uint8(
                hap_uuid::VOLUME,
                &state,
                &request,
                &["mic_volume", "volume"],
                "mic_volume",
                0.0,
                100.0,
                50,
            ),
        ],
    });

    reg.register_rule(SchemaProjectionRule {
        name: "camera_speaker".to_string(),
        service_type: hap_uuid::SPEAKER.to_string(),
        required_schemas: vec![state.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![
            rw_uint8(
                hap_uuid::MUTE,
                &state,
                &request,
                &["speaker_mute", "mute"],
                "speaker_mute",
                0.0,
                1.0,
                0,
            ),
            rw_uint8(
                hap_uuid::VOLUME,
                &state,
                &request,
                &["speaker_volume", "volume"],
                "speaker_volume",
                0.0,
                100.0,
                50,
            ),
        ],
    });
}

/// Decodes a `Setup Endpoints` TLV8 write into a Wrath Request payload.
///
/// A payload that is not valid Base64, or not a well-formed `Setup Endpoints` request, is
/// rejected so the server answers `-70410` instead of handing an owner adapter garbage.
fn encode_setup_endpoints(value: &Value) -> Option<Value> {
    let encoded = value.as_str()?;
    let bytes = base64_decode(encoded)?;
    let request = camera::SetupEndpointsRequest::decode(&bytes)?;
    let mut payload = json!({
        "setup_endpoints": {
            "session_id": hex_encode(&request.session_id),
        }
    });
    if let Some(address) = &request.controller_address {
        payload["setup_endpoints"]["address"] = json!(address.address);
        payload["setup_endpoints"]["address_version"] = json!(address.version);
        payload["setup_endpoints"]["video_port"] = json!(address.video_port);
        payload["setup_endpoints"]["audio_port"] = json!(address.audio_port);
    }
    Some(payload)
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
            ro_uint8(
                hap_uuid::CARBON_DIOXIDE_DETECTED,
                &co2,
                &["detected", "abnormal"],
                0.0,
                1.0,
                0,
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
                &["peak_ppm", "peak"],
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
        characteristics: vec![
            ro_enum_uint8(
                hap_uuid::AIR_QUALITY,
                &air,
                &["quality", "air_quality"],
                &["unknown", "excellent", "good", "fair", "inferior", "poor"],
                5.0,
                0,
            ),
            ro_float(
                hap_uuid::OZONE_DENSITY,
                &air,
                &["ozone"],
                0.0,
                1000.0,
                None,
                0.0,
            ),
            ro_float(
                hap_uuid::NITROGEN_DIOXIDE_DENSITY,
                &air,
                &["no2", "nitrogen_dioxide"],
                0.0,
                1000.0,
                None,
                0.0,
            ),
            ro_float(
                hap_uuid::SULPHUR_DIOXIDE_DENSITY,
                &air,
                &["so2", "sulphur_dioxide"],
                0.0,
                1000.0,
                None,
                0.0,
            ),
            ro_float(hap_uuid::PM2_5_DENSITY, &air, &["pm25", "pm2_5"], 0.0, 1000.0, None, 0.0),
            ro_float(hap_uuid::PM10_DENSITY, &air, &["pm10"], 0.0, 1000.0, None, 0.0),
            ro_float(hap_uuid::VOC_DENSITY, &air, &["voc"], 0.0, 1000.0, None, 0.0),
        ],
    });
}

/// `media_player@1` / `tv@1` -> `Television` (`D8`) plus the linked `Input Source` (`D9`).
///
/// `Active Identifier` writes select an input: the encoder emits the identifier the
/// controller chose, and the owner decides what that input means.
fn register_television(reg: &mut ProjectionRegistry) {
    let state = schema("media_player@1");
    let request = schema("media_player.request@1");
    let tv_state = schema("tv@1");
    let tv_request = schema("tv.request@1");

    reg.register_rule(SchemaProjectionRule {
        name: "television".to_string(),
        service_type: hap_uuid::TELEVISION.to_string(),
        required_schemas: Vec::new(),
        any_of_schemas: vec![state.clone(), tv_state.clone()],
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![
            rw_uint8(
                hap_uuid::ACTIVE,
                &state,
                &request,
                &["active", "on", "value"],
                "active",
                0.0,
                1.0,
                0,
            ),
            rw_uint8(
                hap_uuid::ACTIVE_IDENTIFIER,
                &state,
                &request,
                &["active_identifier", "input"],
                "active_identifier",
                0.0,
                255.0,
                0,
            ),
            ro_string(
                hap_uuid::CONFIGURED_NAME,
                &state,
                &["name", "configured_name"],
                "Television",
            ),
            ro_enum_uint8(
                hap_uuid::SLEEP_DISCOVERY_MODE,
                &state,
                &["sleep_discovery_mode"],
                &["not_discoverable", "always_discoverable"],
                1.0,
                1,
            ),
            write_only(
                hap_uuid::REMOTE_KEY,
                &state,
                &request,
                HapFormat::Uint8,
                Some(0.0),
                Some(16.0),
                Arc::new(|value| {
                    let key = as_number(Some(value))?.round();
                    if !(0.0..=16.0).contains(&key) {
                        return None;
                    }
                    Some(json!({ "remote_key": key as u8 }))
                }),
            ),
            ro_enum_uint8(
                hap_uuid::PICTURE_MODE,
                &state,
                &["picture_mode"],
                &["standard", "calibrated", "calibrated_dark", "vivid", "game"],
                4.0,
                0,
            ),
        ],
    });

    reg.register_rule(SchemaProjectionRule {
        name: "input_source".to_string(),
        service_type: hap_uuid::INPUT_SOURCE.to_string(),
        required_schemas: Vec::new(),
        any_of_schemas: vec![state, tv_state.clone()],
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![
            ro_enum_uint8(
                hap_uuid::INPUT_SOURCE_TYPE,
                &tv_state,
                &["input_source_type"],
                &[
                    "other",
                    "home_screen",
                    "tuner",
                    "hdmi",
                    "composite_video",
                    "s_video",
                    "component_video",
                    "dvi",
                    "airplay",
                    "usb",
                    "application",
                ],
                10.0,
                3,
            ),
            ro_enum_uint8(
                hap_uuid::INPUT_DEVICE_TYPE,
                &tv_state,
                &["input_device_type"],
                &["other", "tv", "recording", "tuner", "playback", "audio_system", "none"],
                6.0,
                1,
            ),
            ro_uint8(hap_uuid::IS_CONFIGURED, &tv_state, &["is_configured"], 0.0, 1.0, 1),
            ro_uint32(hap_uuid::IDENTIFIER, &tv_state, &["identifier", "input_id"], 1),
            ro_string(
                hap_uuid::CONFIGURED_NAME,
                &tv_state,
                &["input_name", "name"],
                "Input",
            ),
        ],
    });

    // `tv@1` Things may also be commanded through their own request schema; registering a
    // second rule for the same service type is how the mapper keeps both bindings.
    reg.register_rule(SchemaProjectionRule {
        name: "television_tv_schema".to_string(),
        service_type: hap_uuid::TELEVISION.to_string(),
        required_schemas: vec![tv_state.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![rw_uint8(
            hap_uuid::ACTIVE,
            &tv_state,
            &tv_request,
            &["active", "on", "value"],
            "active",
            0.0,
            1.0,
            0,
        )],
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
    let state = schema("fan@1");
    let request = schema("fan.request@1");
    reg.register_rule(SchemaProjectionRule {
        name: "fan_v2_extras".to_string(),
        service_type: hap_uuid::FAN.to_string(),
        required_schemas: vec![state.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![
            ro_enum_uint8(
                hap_uuid::CURRENT_FAN_STATE,
                &state,
                &["current_state"],
                &["inactive", "idle", "blowing"],
                2.0,
                0,
            ),
            rw_uint8(
                hap_uuid::TARGET_FAN_STATE,
                &state,
                &request,
                &["target_state"],
                "target_state",
                0.0,
                1.0,
                0,
            ),
            rw_uint8(
                hap_uuid::ROTATION_DIRECTION,
                &state,
                &request,
                &["rotation_direction", "direction"],
                "rotation_direction",
                0.0,
                1.0,
                0,
            ),
            rw_uint8(
                hap_uuid::SWING_MODE,
                &state,
                &request,
                &["swing_mode", "swing"],
                "swing_mode",
                0.0,
                1.0,
                0,
            ),
            rw_uint8(
                hap_uuid::LOCK_PHYSICAL_CONTROLS,
                &state,
                &request,
                &["lock_physical_controls", "child_lock"],
                "lock_physical_controls",
                0.0,
                1.0,
                0,
            ),
        ],
    });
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

/// `color_temp@1` + `sun@1` -> the three Adaptive Lighting characteristics on the same
/// `Lightbulb` (`43`) service.
///
/// The values are computed by [`crate::adaptive_lighting`] from the accessory's own
/// characteristic IIDs (the supported configuration names the `ColorTemperature`
/// characteristic by IID), so they cannot be static rule defaults.
fn register_adaptive_lighting(reg: &mut ProjectionRegistry) {
    let state = schema("sun@1");
    let request = schema("color_temp.request@1");
    reg.register_rule(SchemaProjectionRule {
        name: "lightbulb_adaptive_lighting".to_string(),
        service_type: hap_uuid::LIGHTBULB.to_string(),
        required_schemas: vec![schema("color_temp@1"), state.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![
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
                encode_write: Some(Arc::new(encode_transition_control)),
            },
            CharacteristicRule {
                hap_type: hap_uuid::CHARACTERISTIC_VALUE_ACTIVE_TRANSITION_COUNT.to_string(),
                format: HapFormat::Uint8,
                perms: perms_r_ev(),
                unit: None,
                min_value: Some(0.0),
                max_value: Some(255.0),
                min_step: Some(1.0),
                default_value: json!(0),
                state_schema: state,
                request_schema: None,
                extract_state: Arc::new(|_payload| None),
                encode_write: None,
            },
        ],
    });
}

/// Decodes a `Characteristic Value Transition Control` write into a Wrath Request.
///
/// The bridge does not negotiate the curve itself: it forwards the decoded control so the
/// owning adapter decides whether it can honour the transition, and an undecodable payload
/// is rejected rather than guessed.
fn encode_transition_control(value: &Value) -> Option<Value> {
    let control = crate::adaptive_lighting::decode_control_write(value)?;
    match control {
        crate::adaptive_lighting::TransitionControl::ReadCurrent { characteristic_iid } => {
            Some(json!({ "adaptive_lighting": { "control": "read", "characteristic_iid": characteristic_iid } }))
        }
        crate::adaptive_lighting::TransitionControl::Update(configuration) => {
            let mut payload = json!({
                "adaptive_lighting": {
                    "control": "update",
                    "characteristic_iid": configuration.characteristic_iid,
                }
            });
            if let Some(params) = &configuration.transition_parameters {
                payload["adaptive_lighting"]["transition_id"] =
                    json!(hex_encode(&params.transition_id));
            }
            if let Some(curve) = &configuration.curve {
                payload["adaptive_lighting"]["curve_entries"] = json!(curve.entries.len());
            }
            if let Some(interval) = configuration.update_interval_ms {
                payload["adaptive_lighting"]["update_interval_ms"] = json!(interval);
            }
            if let Some(threshold) = configuration.notify_interval_threshold_ms {
                payload["adaptive_lighting"]["notify_interval_threshold_ms"] = json!(threshold);
            }
            Some(payload)
        }
    }
}

// ---------------------------------------------------------------------------
// Base64 / hex helpers (HAP carries `tlv8` and `data` values as Base64 strings)
// ---------------------------------------------------------------------------

fn base64_encode(bytes: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    STANDARD.encode(bytes)
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    STANDARD.decode(text.trim()).ok()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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
            hap_uuid::LOCK_MANAGEMENT,
            hap_uuid::DOOR,
            hap_uuid::WINDOW,
            hap_uuid::VALVE,
            hap_uuid::IRRIGATION_SYSTEM,
            hap_uuid::AIR_PURIFIER,
            hap_uuid::FILTER_MAINTENANCE,
            hap_uuid::HUMIDIFIER_DEHUMIDIFIER,
            hap_uuid::HEATER_COOLER,
            hap_uuid::STATELESS_PROGRAMMABLE_SWITCH,
            hap_uuid::SERVICE_LABEL,
            hap_uuid::DOORBELL,
            hap_uuid::CAMERA_RTP_STREAM_MANAGEMENT,
            hap_uuid::MICROPHONE,
            hap_uuid::SPEAKER,
            hap_uuid::LIGHT_SENSOR,
            hap_uuid::CARBON_DIOXIDE_SENSOR,
            hap_uuid::AIR_QUALITY_SENSOR,
            hap_uuid::TELEVISION,
            hap_uuid::INPUT_SOURCE,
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
            "lock_management",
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
    fn lock_management_uses_administrator_only_access_not_audio_feedback() {
        let reg = registry();
        let types = char_types(rule(&reg, "lock_management"));
        assert!(types.contains(&norm_hap_type(hap_uuid::ADMINISTRATOR_ONLY_ACCESS)));
        assert!(
            !types.contains(&norm_hap_type(hap_uuid::AUDIO_FEEDBACK)),
            "Audio Feedback (05) is not a Lock Management characteristic"
        );
        for expected in [
            hap_uuid::LOCK_CONTROL_POINT,
            hap_uuid::LOCK_MGMT_AUTO_SECURITY_TIMEOUT,
            hap_uuid::LOCK_LAST_KNOWN_ACTION,
            hap_uuid::VERSION,
        ] {
            assert!(types.contains(&norm_hap_type(expected)), "missing {expected}");
        }
    }

    #[test]
    fn television_does_not_emit_an_unverifiable_d7_characteristic() {
        let reg = registry();
        for name in ["television", "input_source"] {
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
        let input = char_types(rule(&reg, "input_source"));
        for expected in [
            hap_uuid::INPUT_SOURCE_TYPE,
            hap_uuid::INPUT_DEVICE_TYPE,
            hap_uuid::IS_CONFIGURED,
            hap_uuid::IDENTIFIER,
        ] {
            assert!(input.contains(&norm_hap_type(expected)), "input missing {expected}");
        }
    }

    #[test]
    fn camera_projects_three_services_with_tlv8_configuration() {
        let reg = registry();
        let camera_rule = rule(&reg, "camera_rtp_stream_management");
        let types = char_types(camera_rule);
        for expected in [
            hap_uuid::ACTIVE,
            hap_uuid::SUPPORTED_VIDEO_STREAM_CONFIGURATION,
            hap_uuid::SUPPORTED_AUDIO_STREAM_CONFIGURATION,
            hap_uuid::SUPPORTED_RTP_CONFIGURATION,
            hap_uuid::SELECTED_RTP_STREAM_CONFIGURATION,
            hap_uuid::SETUP_ENDPOINTS,
            hap_uuid::STREAMING_STATUS,
        ] {
            assert!(types.contains(&norm_hap_type(expected)), "camera missing {expected}");
        }

        // The advertised supported video configuration decodes back to the codec table.
        let video = camera_rule
            .characteristics
            .iter()
            .find(|ch| {
                norm_hap_type(&ch.hap_type)
                    == norm_hap_type(hap_uuid::SUPPORTED_VIDEO_STREAM_CONFIGURATION)
            })
            .expect("supported video configuration");
        let encoded = video.default_value.as_str().expect("base64 value");
        let bytes = base64_decode(encoded).expect("valid base64");
        let decoded = camera::SupportedVideoStreamConfiguration::decode(&bytes)
            .expect("valid TLV8");
        assert_eq!(decoded.codecs[0].attributes.len(), 3);

        assert!(reg
            .rules()
            .iter()
            .any(|rule| norm_hap_type(&rule.service_type) == norm_hap_type(hap_uuid::MICROPHONE)));
        assert!(reg
            .rules()
            .iter()
            .any(|rule| norm_hap_type(&rule.service_type) == norm_hap_type(hap_uuid::SPEAKER)));
    }

    #[test]
    fn setup_endpoints_encoder_decodes_a_controller_write() {
        let request = camera::SetupEndpointsRequest {
            session_id: [1u8; 16],
            controller_address: Some(camera::RtpAddress {
                version: camera::ADDRESS_IPV4,
                address: "192.0.2.5".to_string(),
                video_port: 5_000,
                audio_port: 5_002,
            }),
            video_srtp: None,
            audio_srtp: None,
        };
        let encoded = base64_encode(&request.encode());
        let payload = encode_setup_endpoints(&json!(encoded)).expect("decodes");
        assert_eq!(payload["setup_endpoints"]["session_id"], json!(hex_encode(&[1u8; 16])));
        assert_eq!(payload["setup_endpoints"]["address"], json!("192.0.2.5"));
        assert_eq!(payload["setup_endpoints"]["video_port"], json!(5_000));

        // Garbage is rejected, never forwarded.
        assert_eq!(encode_setup_endpoints(&json!("not base64!!")), None);
        assert_eq!(encode_setup_endpoints(&json!(7)), None);
        assert_eq!(encode_setup_endpoints(&json!("")), None);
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
    fn adaptive_lighting_requires_both_color_temp_and_sun() {
        let reg = registry();
        let rule = rule(&reg, "lightbulb_adaptive_lighting");
        assert!(rule.matches(&schemas(&["color_temp@1", "sun@1"])));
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
    fn transition_control_encoder_forwards_the_decoded_control() {
        let control = crate::adaptive_lighting::TransitionControl::ReadCurrent {
            characteristic_iid: 9,
        };
        let encoded = base64_encode(&control.encode());
        let payload = encode_transition_control(&json!(encoded)).expect("decodes");
        assert_eq!(payload["adaptive_lighting"]["control"], json!("read"));
        assert_eq!(payload["adaptive_lighting"]["characteristic_iid"], json!(9));

        assert_eq!(encode_transition_control(&json!("not base64!!")), None);
        assert_eq!(encode_transition_control(&json!(3)), None);
    }

    #[test]
    fn television_matches_either_media_player_or_tv_schema() {
        let reg = registry();
        let tv = rule(&reg, "television");
        assert!(tv.matches(&schemas(&["media_player@1"])));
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

    #[test]
    fn lock_control_point_forwards_the_command_bytes() {
        let encoded = base64_encode(&[0x01, 0x02, 0x03]);
        let payload = encode_lock_control_point(&json!(encoded)).expect("decodes");
        assert_eq!(payload["control_point"], json!(encoded));
        assert_eq!(encode_lock_control_point(&json!("!!")), None);
        assert_eq!(encode_lock_control_point(&json!(1)), None);
    }
}
