//! `totem-adapter-mqtt`: Clean-room MQTT + Home Assistant MQTT Discovery adapter for Totem.
//!
//! Bridges Zigbee2MQTT, Z-Wave JS UI, Tasmota, Shelly, ESPHome-MQTT, and Frigate
//! directly onto the Totem EventBus using only the public `totem-core` adapter API.

pub mod adapter;
pub mod discovery;
pub mod schemas;
pub mod template;
pub mod transport;

pub use adapter::{
    MountedThingInfo, MqttAdapter, MqttAdapterConfig, DEFAULT_MAX_MOUNTED_THINGS,
    DEFAULT_MAX_RETIRED_PATHS,
};
pub use discovery::{
    AvailabilityMode, AvailabilityTopicConfig, DeviceMetadata, DiscoveryComponent, DiscoveryConfig,
    DiscoveryParseError, DiscoveryTopic,
};
pub use template::{evaluate_value_template, TemplateError, MAX_TEMPLATE_DEPTH, MAX_TEMPLATE_LEN};
pub use transport::{
    mqtt_topic_matches, mqtt_topic_matches_spec, MockMqttBroker, MockMqttTransport, MqttMessage,
    MqttTransport, MqttTransportError, MqttTransportEvent, QoS, RumqttcConfig, RumqttcTransport,
};
