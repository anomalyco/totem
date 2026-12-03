//! Totem schema descriptors this adapter registers and speaks.
//!
//! Schemas Totem already ships canonically come from [`totem_adapter_sdk::schemas`], so a
//! Flow written against any other adapter keeps working and registration stays idempotent.
//! Three more descriptors — `lock@1`, `motion@1` and `availability@1` — are rebuilt here
//! field for field as the other adapters in this workspace build them, for the same reason.
//!
//! # Safety classes
//!
//! `lock@1`, `cover@1` and `blind@1` are [`SafetyClass::Critical`]: they actuate a physical
//! barrier, so the core downgrades an unpinned path-glob `Allow` on a newly mounted thing to
//! `Ask`. A host that wants a lock, cover or blind to be able to emit must declare the device
//! up front (see `crate::adapter::ZigbeeConfig::with_declared_devices`) and pin it.
//!
//! The alarm *sensors* — `smoke@1`, `co@1` and `leak@1` — stay
//! [`SafetyClass::Standard`] on purpose. They only report; classifying them as critical would
//! stop a newly discovered smoke or leak sensor from publishing anything until a host pinned
//! it, which would hide exactly the information a household needs most. There is no valve
//! capability in this adapter's set, so no valve schema is declared.

use totem_adapter_sdk::schemas as canonical;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

use crate::codec::{
    ZigbeeCapability, AVAILABILITY_SCHEMA_TAG, BATTERY_SCHEMA_TAG, BLIND_SCHEMA_TAG,
    BUTTON_SCHEMA_TAG, COLOR_SCHEMA_TAG, CONTACT_SCHEMA_TAG, CO_SCHEMA_TAG, ENERGY_SCHEMA_TAG,
    ILLUMINANCE_SCHEMA_TAG, LEAK_SCHEMA_TAG, LOCK_SCHEMA_TAG, MOTION_SCHEMA_TAG, OUTLET_SCHEMA_TAG,
    POWER_SCHEMA_TAG, SMOKE_SCHEMA_TAG,
};

/// Parses one of this crate's static schema tags.
fn name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static zigbee schema tag is valid")
}

/// Canonical schema name for `switch@1`.
#[must_use]
pub fn switch() -> SchemaName {
    canonical::switch()
}

/// Canonical schema name for `brightness@1`.
#[must_use]
pub fn brightness() -> SchemaName {
    canonical::brightness()
}

/// Canonical schema name for `color_temp@1`.
#[must_use]
pub fn color_temp() -> SchemaName {
    canonical::color_temp()
}

/// Canonical schema name for `temperature@1`.
#[must_use]
pub fn temperature() -> SchemaName {
    canonical::temperature()
}

/// Canonical schema name for `humidity@1`.
#[must_use]
pub fn humidity() -> SchemaName {
    canonical::humidity()
}

/// Canonical schema name for `occupancy@1`.
#[must_use]
pub fn occupancy() -> SchemaName {
    canonical::occupancy()
}

/// Canonical schema name for `cover@1` ([`SafetyClass::Critical`]).
#[must_use]
pub fn cover() -> SchemaName {
    canonical::cover()
}

/// Canonical schema name for `thermostat@1`.
#[must_use]
pub fn thermostat() -> SchemaName {
    canonical::thermostat()
}

/// Schema name for `color@1`.
#[must_use]
pub fn color() -> SchemaName {
    name(COLOR_SCHEMA_TAG)
}

/// Schema name for `outlet@1`.
#[must_use]
pub fn outlet() -> SchemaName {
    name(OUTLET_SCHEMA_TAG)
}

/// Schema name for `power@1`.
#[must_use]
pub fn power() -> SchemaName {
    name(POWER_SCHEMA_TAG)
}

/// Schema name for `energy@1`.
#[must_use]
pub fn energy() -> SchemaName {
    name(ENERGY_SCHEMA_TAG)
}

/// Schema name for `lock@1` ([`SafetyClass::Critical`]).
#[must_use]
pub fn lock() -> SchemaName {
    name(LOCK_SCHEMA_TAG)
}

/// Schema name for `blind@1` ([`SafetyClass::Critical`]).
#[must_use]
pub fn blind() -> SchemaName {
    name(BLIND_SCHEMA_TAG)
}

/// Schema name for `contact@1`.
#[must_use]
pub fn contact() -> SchemaName {
    name(CONTACT_SCHEMA_TAG)
}

/// Schema name for `motion@1`.
#[must_use]
pub fn motion() -> SchemaName {
    name(MOTION_SCHEMA_TAG)
}

/// Schema name for `illuminance@1`.
#[must_use]
pub fn illuminance() -> SchemaName {
    name(ILLUMINANCE_SCHEMA_TAG)
}

/// Schema name for `leak@1`.
#[must_use]
pub fn leak() -> SchemaName {
    name(LEAK_SCHEMA_TAG)
}

/// Schema name for `smoke@1`.
#[must_use]
pub fn smoke() -> SchemaName {
    name(SMOKE_SCHEMA_TAG)
}

/// Schema name for `co@1`.
#[must_use]
pub fn co() -> SchemaName {
    name(CO_SCHEMA_TAG)
}

/// Schema name for `battery@1`.
#[must_use]
pub fn battery() -> SchemaName {
    name(BATTERY_SCHEMA_TAG)
}

/// Schema name for `button@1`.
#[must_use]
pub fn button() -> SchemaName {
    name(BUTTON_SCHEMA_TAG)
}

/// Schema name for `availability@1`.
#[must_use]
pub fn availability() -> SchemaName {
    name(AVAILABILITY_SCHEMA_TAG)
}

/// Descriptor for `color@1` (retained, [`SafetyClass::Standard`]).
///
/// The payload is `{"hue": 0..=360, "saturation": 0..=100}`: the hue/saturation pair every
/// other colour consumer in this workspace reads.
#[must_use]
pub fn color_schema() -> Schema {
    Schema::new(
        color(),
        serde_json::json!({
            "type": "object",
            "properties": {
                "hue": { "type": "number", "minimum": 0.0, "maximum": 360.0 },
                "saturation": { "type": "number", "minimum": 0.0, "maximum": 100.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized hue and saturation colour state and control")
}

/// Descriptor for `outlet@1` (retained, [`SafetyClass::Standard`]).
#[must_use]
pub fn outlet_schema() -> Schema {
    Schema::new(
        outlet(),
        serde_json::json!({
            "type": "object",
            "required": ["on"],
            "properties": {
                "on": { "type": "boolean" },
                "in_use": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Metered outlet state, control and load detection")
}

/// Descriptor for `power@1` (retained, [`SafetyClass::Standard`]).
#[must_use]
pub fn power_schema() -> Schema {
    Schema::new(
        power(),
        serde_json::json!({
            "type": "object",
            "required": ["watts"],
            "properties": {
                "watts": { "type": "number" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Instantaneous active power in watts")
}

/// Descriptor for `energy@1` (retained, [`SafetyClass::Standard`]).
///
/// The counter is cumulative but resettable: a bridge that loses its metering state can
/// report a lower total, which a consumer must read as a counter reset rather than an error.
#[must_use]
pub fn energy_schema() -> Schema {
    Schema::new(
        energy(),
        serde_json::json!({
            "type": "object",
            "required": ["kwh"],
            "properties": {
                "kwh": { "type": "number", "minimum": 0.0 },
                "cumulative": { "type": "boolean", "default": true }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Accumulated energy in kilowatt-hours")
}

/// Descriptor for `lock@1` (retained, **`SafetyClass::Critical`**).
///
/// Rebuilt exactly as the Z-Wave and Home Assistant bridge adapters build it, so a host that
/// already registered it sees an idempotent registration rather than a conflict.
#[must_use]
pub fn lock_schema() -> Schema {
    Schema::new(
        lock(),
        serde_json::json!({
            "type": "object",
            "required": ["locked"],
            "properties": {
                "locked": { "type": "boolean" },
                "state": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Critical)
    .with_description("Physical lock state and actuation (SafetyClass::Critical)")
}

/// Descriptor for `blind@1` (retained, **`SafetyClass::Critical`**).
///
/// Position and tilt are normalized to `0.0..=1.0`, matching `cover@1`, with `0.0` fully
/// closed and `1.0` fully open.
#[must_use]
pub fn blind_schema() -> Schema {
    Schema::new(
        blind(),
        serde_json::json!({
            "type": "object",
            "properties": {
                "position": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "tilt": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "state": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Critical)
    .with_description("Normalized blind position, tilt and actuation (SafetyClass::Critical)")
}

/// Descriptor for `contact@1` (retained, [`SafetyClass::Standard`]).
#[must_use]
pub fn contact_schema() -> Schema {
    Schema::new(
        contact(),
        serde_json::json!({
            "type": "object",
            "required": ["open"],
            "properties": {
                "open": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Door or window contact state")
}

/// Descriptor for `motion@1` (retained, [`SafetyClass::Standard`]).
///
/// Rebuilt exactly as the camera and Home Assistant bridge adapters build it.
#[must_use]
pub fn motion_schema() -> Schema {
    Schema::new(
        motion(),
        serde_json::json!({
            "type": "object",
            "required": ["detected"],
            "properties": {
                "detected": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Motion, occupancy, or presence detection reading")
}

/// Descriptor for `illuminance@1` (retained, [`SafetyClass::Standard`]).
#[must_use]
pub fn illuminance_schema() -> Schema {
    Schema::new(
        illuminance(),
        serde_json::json!({
            "type": "object",
            "required": ["lux"],
            "properties": {
                "lux": { "type": "number", "minimum": 0.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Illuminance reading in lux")
}

/// Descriptor for `leak@1` (retained, [`SafetyClass::Standard`]).
#[must_use]
pub fn leak_schema() -> Schema {
    Schema::new(
        leak(),
        serde_json::json!({
            "type": "object",
            "required": ["detected"],
            "properties": {
                "detected": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Water leak detection reading")
}

/// Descriptor for `smoke@1` (retained, [`SafetyClass::Standard`]).
#[must_use]
pub fn smoke_schema() -> Schema {
    Schema::new(
        smoke(),
        serde_json::json!({
            "type": "object",
            "required": ["detected"],
            "properties": {
                "detected": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Smoke detection reading")
}

/// Descriptor for `co@1` (retained, [`SafetyClass::Standard`]).
#[must_use]
pub fn co_schema() -> Schema {
    Schema::new(
        co(),
        serde_json::json!({
            "type": "object",
            "required": ["detected"],
            "properties": {
                "detected": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Carbon monoxide detection reading")
}

/// Descriptor for `battery@1` (retained, [`SafetyClass::Standard`]).
#[must_use]
pub fn battery_schema() -> Schema {
    Schema::new(
        battery(),
        serde_json::json!({
            "type": "object",
            "required": ["level"],
            "properties": {
                "level": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "low": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Battery level in percent with its low-battery flag")
}

/// Descriptor for `button@1` (non-retained, [`SafetyClass::Standard`]).
///
/// A press is a momentary action, not durable state, so it is neither retained nor upserted:
/// this adapter emits it as an event.
#[must_use]
pub fn button_schema() -> Schema {
    Schema::new(
        button(),
        serde_json::json!({
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": { "type": "string" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Momentary button action reported by a stateless remote")
}

/// Descriptor for `availability@1` (retained, [`SafetyClass::Standard`]).
///
/// Rebuilt exactly as the HTTP and camera adapters build it.
#[must_use]
pub fn availability_schema() -> Schema {
    Schema::new(
        availability(),
        serde_json::json!({ "type": "object", "required": ["status"] }),
    )
    .with_retained(true)
    .with_description("Adapter-owned source availability state (up, down, stale)")
}

/// The descriptor one capability's thing advertises.
#[must_use]
pub fn capability_schema(capability: ZigbeeCapability) -> Schema {
    match capability {
        ZigbeeCapability::Switch => canonical::switch_schema(),
        ZigbeeCapability::Brightness => canonical::brightness_schema(),
        ZigbeeCapability::Color => color_schema(),
        ZigbeeCapability::ColorTemp => canonical::color_temp_schema(),
        ZigbeeCapability::Outlet => outlet_schema(),
        ZigbeeCapability::Power => power_schema(),
        ZigbeeCapability::Energy => energy_schema(),
        ZigbeeCapability::Lock => lock_schema(),
        ZigbeeCapability::Blind => blind_schema(),
        ZigbeeCapability::Cover => canonical::cover_schema(),
        ZigbeeCapability::Thermostat => canonical::thermostat_schema(),
        ZigbeeCapability::Contact => contact_schema(),
        ZigbeeCapability::Motion => motion_schema(),
        ZigbeeCapability::Occupancy => canonical::occupancy_schema(),
        ZigbeeCapability::Temperature => canonical::temperature_schema(),
        ZigbeeCapability::Humidity => canonical::humidity_schema(),
        ZigbeeCapability::Illuminance => illuminance_schema(),
        ZigbeeCapability::Leak => leak_schema(),
        ZigbeeCapability::Smoke => smoke_schema(),
        ZigbeeCapability::Co => co_schema(),
        ZigbeeCapability::Battery => battery_schema(),
        ZigbeeCapability::Button => button_schema(),
    }
}

/// Every descriptor this adapter registers, in a stable order.
#[must_use]
pub fn zigbee_schemas() -> Vec<Schema> {
    let mut out: Vec<Schema> = ZigbeeCapability::ALL
        .into_iter()
        .map(capability_schema)
        .collect();
    out.push(availability_schema());
    out
}

/// Every schema name this adapter may emit.
#[must_use]
pub fn emitted_schema_names() -> Vec<SchemaName> {
    let mut out: Vec<SchemaName> = ZigbeeCapability::ALL
        .into_iter()
        .map(|capability| name(capability.schema_tag()))
        .collect();
    out.push(availability());
    out
}

/// Every schema name this adapter accepts a command on.
#[must_use]
pub fn command_schema_names() -> Vec<SchemaName> {
    ZigbeeCapability::ALL
        .into_iter()
        .filter(|capability| capability.is_commandable())
        .map(|capability| name(capability.schema_tag()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_capability_has_a_descriptor_whose_name_matches_its_tag() {
        for capability in ZigbeeCapability::ALL {
            let schema = capability_schema(capability);
            assert_eq!(schema.name.as_str(), capability.schema_tag());
        }
    }

    #[test]
    fn barriers_are_critical_and_everything_else_is_standard() {
        for capability in ZigbeeCapability::ALL {
            let schema = capability_schema(capability);
            if capability.is_critical() {
                assert_eq!(
                    schema.safety,
                    SafetyClass::Critical,
                    "{} must be critical",
                    capability.schema_tag()
                );
            } else {
                assert_eq!(
                    schema.safety,
                    SafetyClass::Standard,
                    "{} must be standard",
                    capability.schema_tag()
                );
            }
        }
        assert_eq!(availability_schema().safety, SafetyClass::Standard);
    }

    #[test]
    fn only_a_button_press_is_not_retained() {
        for capability in ZigbeeCapability::ALL {
            let schema = capability_schema(capability);
            assert_eq!(
                schema.retained,
                capability != ZigbeeCapability::Button,
                "{} retention",
                capability.schema_tag()
            );
            assert!(!schema.ephemeral);
        }
        assert!(availability_schema().retained);
    }

    #[test]
    fn descriptor_sets_are_deduplicated_and_complete() {
        let schemas = zigbee_schemas();
        assert_eq!(schemas.len(), ZigbeeCapability::ALL.len() + 1);
        let mut names: Vec<&str> = schemas.iter().map(|schema| schema.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), schemas.len());

        assert_eq!(emitted_schema_names().len(), schemas.len());
        assert_eq!(
            command_schema_names().len(),
            ZigbeeCapability::ALL
                .into_iter()
                .filter(|capability| capability.is_commandable())
                .count()
        );
        assert!(command_schema_names().contains(&lock()));
        assert!(!command_schema_names().contains(&battery()));
    }
}
