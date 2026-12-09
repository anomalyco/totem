//! Versioned Totem Schema descriptors emitted and accepted by `totem-adapter-mqtt`.

use serde_json::json;
use totem_adapter_sdk::schemas as sdk;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

use crate::discovery::{DiscoveryComponent, DiscoveryConfig};

pub fn mqtt_thing_mounted() -> SchemaName {
    SchemaName::parse("mqtt.thing.mounted@1").expect("static schema valid")
}

pub fn mqtt_thing_unmounted() -> SchemaName {
    SchemaName::parse("mqtt.thing.unmounted@1").expect("static schema valid")
}

pub fn availability() -> SchemaName {
    SchemaName::parse("availability@1").expect("static schema valid")
}

pub fn light_state() -> SchemaName {
    SchemaName::parse("light.state@1").expect("static schema valid")
}

pub fn light_command_request() -> SchemaName {
    SchemaName::parse("light.command.request@1").expect("static schema valid")
}

pub fn light_command_response() -> SchemaName {
    SchemaName::parse("light.command.response@1").expect("static schema valid")
}

pub fn switch_state() -> SchemaName {
    SchemaName::parse("switch.state@1").expect("static schema valid")
}

pub fn switch_command_request() -> SchemaName {
    SchemaName::parse("switch.command.request@1").expect("static schema valid")
}

pub fn switch_command_response() -> SchemaName {
    SchemaName::parse("switch.command.response@1").expect("static schema valid")
}

pub fn sensor_reading() -> SchemaName {
    SchemaName::parse("sensor.reading@1").expect("static schema valid")
}

pub fn binary_sensor_state() -> SchemaName {
    SchemaName::parse("binary_sensor.state@1").expect("static schema valid")
}

pub fn cover_state() -> SchemaName {
    SchemaName::parse("cover.state@1").expect("static schema valid")
}

pub fn cover_command_request() -> SchemaName {
    SchemaName::parse("cover.command.request@1").expect("static schema valid")
}

pub fn cover_command_response() -> SchemaName {
    SchemaName::parse("cover.command.response@1").expect("static schema valid")
}

pub fn lock_state() -> SchemaName {
    SchemaName::parse("lock.state@1").expect("static schema valid")
}

pub fn lock_command_request() -> SchemaName {
    SchemaName::parse("lock.command.request@1").expect("static schema valid")
}

pub fn lock_command_response() -> SchemaName {
    SchemaName::parse("lock.command.response@1").expect("static schema valid")
}

pub fn climate_state() -> SchemaName {
    SchemaName::parse("climate.state@1").expect("static schema valid")
}

pub fn climate_command_request() -> SchemaName {
    SchemaName::parse("climate.command.request@1").expect("static schema valid")
}

pub fn climate_command_response() -> SchemaName {
    SchemaName::parse("climate.command.response@1").expect("static schema valid")
}

pub fn button_event() -> SchemaName {
    SchemaName::parse("button.event@1").expect("static schema valid")
}

pub fn button_command_request() -> SchemaName {
    SchemaName::parse("button.command.request@1").expect("static schema valid")
}

pub fn button_command_response() -> SchemaName {
    SchemaName::parse("button.command.response@1").expect("static schema valid")
}

pub fn fan_state() -> SchemaName {
    SchemaName::parse("fan.state@1").expect("static schema valid")
}

pub fn fan_command_request() -> SchemaName {
    SchemaName::parse("fan.command.request@1").expect("static schema valid")
}

pub fn fan_command_response() -> SchemaName {
    SchemaName::parse("fan.command.response@1").expect("static schema valid")
}

/// `mqtt.number@1`: a number a device lets you set (a volume, a delay, a threshold).
pub fn number() -> SchemaName {
    SchemaName::parse("mqtt.number@1").expect("static schema valid")
}

/// `mqtt.select@1`: one of a fixed list of options a device lets you pick.
pub fn select() -> SchemaName {
    SchemaName::parse("mqtt.select@1").expect("static schema valid")
}

/// `mqtt.scene@1`: a scene a device runs when asked.
pub fn scene() -> SchemaName {
    SchemaName::parse("mqtt.scene@1").expect("static schema valid")
}

/// `mqtt.humidifier@1`: a humidifier's or dehumidifier's target, mode and reading.
pub fn humidifier() -> SchemaName {
    SchemaName::parse("mqtt.humidifier@1").expect("static schema valid")
}

/// The shared standard trait descriptors MQTT entities report and take, each from
/// `totem_adapter_sdk::schemas` so every integration registers one identical definition.
/// `lock@1`, `cover@1`, `valve@1` and `security_system@1` are `SafetyClass::Critical`.
pub fn standard_schemas() -> Vec<Schema> {
    vec![
        sdk::switch_schema(),
        sdk::brightness_schema(),
        sdk::color_schema(),
        sdk::color_temp_schema(),
        sdk::fan_schema(),
        sdk::cover_schema(),
        sdk::lock_schema(),
        sdk::valve_schema(),
        sdk::thermostat_schema(),
        sdk::security_system_schema(),
        sdk::temperature_schema(),
        sdk::humidity_schema(),
        sdk::occupancy_schema(),
        sdk::motion_schema(),
        sdk::contact_schema(),
        sdk::illuminance_schema(),
        sdk::leak_schema(),
        sdk::smoke_schema(),
        sdk::co_schema(),
        sdk::power_schema(),
        sdk::energy_schema(),
        sdk::battery_schema(),
        sdk::adapter_error_schema(),
    ]
}

/// The legacy MQTT-only state fact for a component, if it has one.
fn legacy_state(component: DiscoveryComponent) -> Option<SchemaName> {
    Some(match component {
        DiscoveryComponent::Light => light_state(),
        DiscoveryComponent::Switch => switch_state(),
        DiscoveryComponent::Sensor => sensor_reading(),
        DiscoveryComponent::BinarySensor => binary_sensor_state(),
        DiscoveryComponent::Cover => cover_state(),
        DiscoveryComponent::Lock => lock_state(),
        DiscoveryComponent::Climate => climate_state(),
        DiscoveryComponent::Button => button_event(),
        DiscoveryComponent::Fan => fan_state(),
        _ => return None,
    })
}

/// The `(emitted, accepted)` schemas for one discovered entity.
///
/// Standard traits always; with `legacy` the older MQTT-only facts too, and the older
/// MQTT-only requests on non-Critical entities. A Critical entity (lock, cover, valve, alarm)
/// accepts only its Critical trait, whatever `legacy` says.
pub fn schemas_for_config(
    config: &DiscoveryConfig,
    legacy: bool,
) -> (Vec<SchemaName>, Vec<SchemaName>) {
    let (traits_emitted, traits_accepted) = crate::codec::trait_schemas(config);
    let mut emitted = vec![mqtt_thing_mounted(), mqtt_thing_unmounted(), availability()];
    let old = legacy_state(config.component);
    let generic_only = traits_emitted.is_empty();
    if let Some(old) = old {
        if legacy || generic_only {
            emitted.push(old);
        }
    }
    emitted.extend(traits_emitted);
    emitted.push(sdk::adapter_error());
    let mut accepted = traits_accepted;
    if legacy && !config.component.is_critical() {
        let (_, old_accepted) = schemas_for_component(config.component);
        for schema in old_accepted {
            if crate::codec::is_legacy_request(&schema) {
                accepted.push(schema.clone());
                if let Some(resp) = response_schema_for_component(config.component) {
                    if !emitted.contains(&resp) {
                        emitted.push(resp);
                    }
                }
            }
        }
    }
    (emitted, accepted)
}

/// Returns the `(emitted, accepted)` schemas for a discovered MQTT component.
pub fn schemas_for_component(component: DiscoveryComponent) -> (Vec<SchemaName>, Vec<SchemaName>) {
    match component {
        DiscoveryComponent::Light => (
            vec![
                mqtt_thing_mounted(),
                mqtt_thing_unmounted(),
                availability(),
                light_state(),
                light_command_response(),
            ],
            vec![light_command_request()],
        ),
        DiscoveryComponent::Switch => (
            vec![
                mqtt_thing_mounted(),
                mqtt_thing_unmounted(),
                availability(),
                switch_state(),
                switch_command_response(),
            ],
            vec![switch_command_request()],
        ),
        DiscoveryComponent::Sensor => (
            vec![
                mqtt_thing_mounted(),
                mqtt_thing_unmounted(),
                availability(),
                sensor_reading(),
            ],
            Vec::new(),
        ),
        DiscoveryComponent::BinarySensor => (
            vec![
                mqtt_thing_mounted(),
                mqtt_thing_unmounted(),
                availability(),
                binary_sensor_state(),
            ],
            Vec::new(),
        ),
        DiscoveryComponent::Cover => (
            vec![
                mqtt_thing_mounted(),
                mqtt_thing_unmounted(),
                availability(),
                cover_state(),
                sdk::cover(),
            ],
            vec![sdk::cover()],
        ),
        DiscoveryComponent::Lock => (
            vec![
                mqtt_thing_mounted(),
                mqtt_thing_unmounted(),
                availability(),
                lock_state(),
                sdk::lock(),
            ],
            vec![sdk::lock()],
        ),
        DiscoveryComponent::Climate => (
            vec![
                mqtt_thing_mounted(),
                mqtt_thing_unmounted(),
                availability(),
                climate_state(),
                climate_command_response(),
            ],
            vec![climate_command_request()],
        ),
        DiscoveryComponent::Button => (
            vec![
                mqtt_thing_mounted(),
                mqtt_thing_unmounted(),
                availability(),
                button_event(),
                button_command_response(),
            ],
            vec![button_command_request()],
        ),
        DiscoveryComponent::Fan => (
            vec![
                mqtt_thing_mounted(),
                mqtt_thing_unmounted(),
                availability(),
                fan_state(),
                fan_command_response(),
            ],
            vec![fan_command_request()],
        ),
        DiscoveryComponent::Valve => (
            vec![mqtt_thing_mounted(), mqtt_thing_unmounted(), availability(), sdk::valve()],
            vec![sdk::valve()],
        ),
        DiscoveryComponent::AlarmControlPanel => (
            vec![
                mqtt_thing_mounted(),
                mqtt_thing_unmounted(),
                availability(),
                sdk::security_system(),
            ],
            vec![sdk::security_system()],
        ),
        DiscoveryComponent::Number => (
            vec![mqtt_thing_mounted(), mqtt_thing_unmounted(), availability(), number()],
            vec![number()],
        ),
        DiscoveryComponent::Select => (
            vec![mqtt_thing_mounted(), mqtt_thing_unmounted(), availability(), select()],
            vec![select()],
        ),
        DiscoveryComponent::Scene => (
            vec![mqtt_thing_mounted(), mqtt_thing_unmounted(), availability()],
            vec![scene()],
        ),
        DiscoveryComponent::Humidifier => (
            vec![
                mqtt_thing_mounted(),
                mqtt_thing_unmounted(),
                availability(),
                sdk::switch(),
                humidifier(),
            ],
            vec![sdk::switch(), humidifier()],
        ),
    }
}

/// Returns the response schema corresponding to a component's command request.
pub fn response_schema_for_component(component: DiscoveryComponent) -> Option<SchemaName> {
    match component {
        DiscoveryComponent::Light => Some(light_command_response()),
        DiscoveryComponent::Switch => Some(switch_command_response()),
        DiscoveryComponent::Cover => Some(cover_command_response()),
        DiscoveryComponent::Lock => Some(lock_command_response()),
        DiscoveryComponent::Climate => Some(climate_command_response()),
        DiscoveryComponent::Button => Some(button_command_response()),
        DiscoveryComponent::Fan => Some(fan_command_response()),
        DiscoveryComponent::Sensor
        | DiscoveryComponent::BinarySensor
        | DiscoveryComponent::Valve
        | DiscoveryComponent::AlarmControlPanel
        | DiscoveryComponent::Number
        | DiscoveryComponent::Select
        | DiscoveryComponent::Scene
        | DiscoveryComponent::Humidifier => None,
    }
}

/// Returns all schema descriptors registered by `MqttAdapter`: its own, and the shared
/// standard traits from `totem_adapter_sdk::schemas`.
pub fn all_mqtt_schemas() -> Vec<Schema> {
    let mut all = own_schemas();
    all.extend(standard_schemas());
    all
}

/// The descriptors only this adapter defines.
fn own_schemas() -> Vec<Schema> {
    vec![
        Schema::new(
            mqtt_thing_mounted(),
            json!({ "type": "object", "required": ["unique_id", "component"] }),
        )
        .with_retained(true)
        .with_description("Emitted when an MQTT-discovered Thing is mounted or updated"),
        Schema::new(
            mqtt_thing_unmounted(),
            json!({ "type": "object", "required": ["unique_id", "component"] }),
        )
        .with_description("Emitted when an MQTT-discovered Thing is removed via empty config"),
        totem_adapter_sdk::schemas::availability_schema(),
        Schema::new(
            light_state(),
            json!({ "type": "object", "required": ["on"] }),
        )
        .with_retained(true)
        .with_description("Normalized light state observation"),
        Schema::new(
            light_command_request(),
            json!({ "type": "object" }),
        )
        .with_description("Command request to control a light Thing"),
        Schema::new(
            light_command_response(),
            json!({ "type": "object", "required": ["published_topics"] }),
        )
        .with_description("Confirmation that a light command was published to MQTT"),
        Schema::new(
            switch_state(),
            json!({ "type": "object", "required": ["on"] }),
        )
        .with_retained(true)
        .with_description("Normalized switch state observation"),
        Schema::new(
            switch_command_request(),
            json!({ "type": "object", "required": ["on"] }),
        )
        .with_description("Command request to toggle a switch Thing"),
        Schema::new(
            switch_command_response(),
            json!({ "type": "object", "required": ["published_topics"] }),
        )
        .with_description("Confirmation that a switch command was published to MQTT"),
        Schema::new(
            sensor_reading(),
            json!({ "type": "object", "required": ["value"] }),
        )
        .with_retained(true)
        .with_description("Normalized numeric or text sensor reading"),
        Schema::new(
            binary_sensor_state(),
            json!({ "type": "object", "required": ["active"] }),
        )
        .with_retained(true)
        .with_description("Normalized binary sensor active/inactive observation"),
        Schema::new(
            cover_state(),
            json!({ "type": "object" }),
        )
        .with_retained(true)
        .with_description("Normalized cover state and optional position"),
        Schema::new(
            cover_command_request(),
            json!({ "type": "object" }),
        )
        .with_safety(SafetyClass::Critical)
        .with_description("Command request to open, close, stop, or position a cover Thing"),
        Schema::new(
            cover_command_response(),
            json!({ "type": "object", "required": ["published_topics"] }),
        )
        .with_description("Confirmation that a cover command was published to MQTT"),
        Schema::new(
            lock_state(),
            json!({ "type": "object", "required": ["locked"] }),
        )
        .with_retained(true)
        .with_description("Normalized lock state observation"),
        Schema::new(
            lock_command_request(),
            json!({ "type": "object", "required": ["action"] }),
        )
        .with_safety(SafetyClass::Critical)
        .with_description("Command request to lock or unlock a lock Thing"),
        Schema::new(
            lock_command_response(),
            json!({ "type": "object", "required": ["published_topics"] }),
        )
        .with_description("Confirmation that a lock command was published to MQTT"),
        Schema::new(
            climate_state(),
            json!({ "type": "object" }),
        )
        .with_retained(true)
        .with_description("Normalized climate state (mode, current/target temperature)"),
        Schema::new(
            climate_command_request(),
            json!({ "type": "object" }),
        )
        .with_description("Command request to set climate mode or target temperature"),
        Schema::new(
            climate_command_response(),
            json!({ "type": "object", "required": ["published_topics"] }),
        )
        .with_description("Confirmation that a climate command was published to MQTT"),
        Schema::new(
            button_event(),
            json!({ "type": "object", "required": ["pressed"] }),
        )
        .with_description("Stateless button press observation"),
        Schema::new(
            button_command_request(),
            json!({ "type": "object" }),
        )
        .with_description("Command request to trigger a button press"),
        Schema::new(
            button_command_response(),
            json!({ "type": "object", "required": ["published_topics"] }),
        )
        .with_description("Confirmation that a button press command was published to MQTT"),
        Schema::new(
            fan_state(),
            json!({ "type": "object" }),
        )
        .with_retained(true)
        .with_description("Normalized fan state and speed percentage"),
        Schema::new(
            fan_command_request(),
            json!({ "type": "object" }),
        )
        .with_description("Command request to control a fan Thing"),
        Schema::new(
            fan_command_response(),
            json!({ "type": "object", "required": ["published_topics"] }),
        )
        .with_description("Confirmation that a fan command was published to MQTT"),
        Schema::new(
            number(),
            json!({
                "type": "object",
                "properties": {
                    "value": { "type": "number" },
                    "min": { "type": "number" },
                    "max": { "type": "number" },
                    "step": { "type": "number" },
                    "unit": { "type": "string" }
                }
            }),
        )
        .with_retained(true)
        .with_safety(SafetyClass::Standard)
        .with_description("A number a device lets you set, within its minimum and maximum"),
        Schema::new(
            select(),
            json!({
                "type": "object",
                "properties": {
                    "option": { "type": "string" },
                    "options": { "type": "array", "items": { "type": "string" } }
                }
            }),
        )
        .with_retained(true)
        .with_safety(SafetyClass::Standard)
        .with_description("One of a fixed list of options a device lets you pick"),
        Schema::new(scene(), json!({ "type": "object" }))
            .with_retained(false)
            .with_safety(SafetyClass::Standard)
            .with_description("Runs a scene a device keeps"),
        Schema::new(
            humidifier(),
            json!({
                "type": "object",
                "properties": {
                    "on": { "type": "boolean" },
                    "target_humidity": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                    "current_humidity": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                    "mode": { "type": "string" },
                    "action": { "type": "string" }
                }
            }),
        )
        .with_retained(true)
        .with_safety(SafetyClass::Standard)
        .with_description("A humidifier's target humidity, mode and current reading"),
    ]
}

/// Whether `schema` is one of the shared standard descriptors (registered by several
/// integrations, so the hub may already hold it).
pub fn is_shared(schema: &SchemaName) -> bool {
    standard_schemas().iter().any(|s| &s.name == schema)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::DiscoveryTopic;

    fn config(component: &str, payload: serde_json::Value) -> DiscoveryConfig {
        let topic =
            DiscoveryTopic::parse(&format!("homeassistant/{component}/x/config"), "homeassistant")
                .unwrap();
        DiscoveryConfig::from_value(&topic, &payload).unwrap()
    }

    #[test]
    fn critical_traits_come_from_the_sdk_and_stay_critical() {
        let all = all_mqtt_schemas();
        for name in ["lock@1", "cover@1", "valve@1", "security_system@1"] {
            let desc = all.iter().find(|s| s.name.as_str() == name).expect(name);
            assert_eq!(desc.safety, SafetyClass::Critical, "{name}");
        }
        let names: Vec<&str> = all.iter().map(|s| s.name.as_str()).collect();
        let mut unique = names.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), names.len(), "one definition per name");
    }

    #[test]
    fn a_critical_entity_never_accepts_an_mqtt_only_request() {
        for component in ["lock", "cover", "valve", "alarm_control_panel"] {
            let (_, accepted) = schemas_for_config(&config(component, json!({"cmd_t": "x"})), true);
            assert_eq!(accepted.len(), 1, "{component}: {accepted:?}");
            assert!(accepted.iter().all(|s| !crate::codec::is_legacy_request(s)));
        }
        let (emitted, accepted) = schemas_for_config(&config("switch", json!({"cmd_t": "x"})), true);
        assert!(accepted.contains(&sdk::switch()));
        assert!(accepted.contains(&switch_command_request()));
        assert!(emitted.contains(&switch_state()));
        let (emitted, accepted) = schemas_for_config(&config("switch", json!({"cmd_t": "x"})), false);
        assert_eq!(accepted, vec![sdk::switch()]);
        assert!(!emitted.contains(&switch_state()));
    }

    #[test]
    fn legacy_critical_command_schemas_are_never_standard() {
        let all = all_mqtt_schemas();
        for name in ["lock.command.request@1", "cover.command.request@1"] {
            if let Some(desc) = all.iter().find(|s| s.name.as_str() == name) {
                assert_eq!(
                    desc.safety,
                    SafetyClass::Critical,
                    "{name} must never be exposed as SafetyClass::Standard"
                );
            }
        }
        let (_, lock_accepted) = schemas_for_component(DiscoveryComponent::Lock);
        assert!(
            !lock_accepted.contains(&lock_command_request()),
            "schemas_for_component(Lock) must not expose lock.command.request@1: {lock_accepted:?}"
        );
        assert_eq!(lock_accepted, vec![sdk::lock()]);

        let (_, cover_accepted) = schemas_for_component(DiscoveryComponent::Cover);
        assert!(
            !cover_accepted.contains(&cover_command_request()),
            "schemas_for_component(Cover) must not expose cover.command.request@1: {cover_accepted:?}"
        );
        assert_eq!(cover_accepted, vec![sdk::cover()]);
    }
}
