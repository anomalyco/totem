//! Versioned Totem Schema descriptors emitted and accepted by `totem-adapter-mqtt`.

use serde_json::json;
use totem_adapter_sdk::totem_core::{Schema, SchemaName};

use crate::discovery::DiscoveryComponent;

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
                cover_command_response(),
            ],
            vec![cover_command_request()],
        ),
        DiscoveryComponent::Lock => (
            vec![
                mqtt_thing_mounted(),
                mqtt_thing_unmounted(),
                availability(),
                lock_state(),
                lock_command_response(),
            ],
            vec![lock_command_request()],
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
        DiscoveryComponent::Sensor | DiscoveryComponent::BinarySensor => None,
    }
}

/// Returns all schema descriptors registered by `MqttAdapter`.
pub fn all_mqtt_schemas() -> Vec<Schema> {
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
        Schema::new(
            availability(),
            json!({ "type": "object", "required": ["status"] }),
        )
        .with_retained(true)
        .with_description("Retained online/offline availability state for a Thing"),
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
    ]
}
