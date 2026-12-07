//! `totem-adapter-mqtt`: Clean-room MQTT + Home Assistant MQTT Discovery adapter for Totem.
//!
//! Bridges Zigbee2MQTT, Z-Wave JS UI, Tasmota, Shelly, ESPHome-MQTT, and Frigate
//! directly onto the Totem EventBus using only the public `totem-core` adapter API.
//!
//! - [`discovery`]: HA MQTT Discovery, component-based and device-based (pure).
//! - [`tasmota`]: Tasmota's own discovery (pure).
//! - [`codec`]: MQTT messages to and from Totem's standard traits (pure).
//! - [`template`]: the declarative `value_template` / command template subset (pure).
//! - [`transport`]: the `rumqttc` I/O shell (plain TCP or TLS) and an in-memory broker.
//! - [`adapter`]: the adapter shell that mounts Things and moves messages.

#![forbid(unsafe_code)]

pub mod adapter;
pub mod codec;
pub mod discovery;
pub mod schemas;
pub mod tasmota;
pub mod template;
pub mod transport;

pub use adapter::{
    MountedThingInfo, MqttAdapter, MqttAdapterConfig, DEFAULT_MAX_MOUNTED_THINGS,
    DEFAULT_MAX_RETIRED_PATHS, DEFAULT_TASMOTA_DISCOVERY_PREFIX,
};
pub use codec::{CommandError, Encoded, LightCaps, Projection};
pub use discovery::{
    parse_device_discovery, AvailabilityMode, AvailabilityTopicConfig, DeviceComponentEntry,
    DeviceDiscoveryTopic, DeviceMetadata, DiscoveryComponent, DiscoveryConfig,
    DiscoveryParseError, DiscoveryTopic, OriginMetadata,
};
pub use tasmota::{TasmotaDevice, TasmotaError, TasmotaKind, TasmotaTopic};
pub use template::{
    evaluate_value_template, render_command_template, TemplateError, MAX_TEMPLATE_DEPTH,
    MAX_TEMPLATE_LEN,
};
pub use transport::{
    mqtt_topic_matches, mqtt_topic_matches_spec, tls_client_config, MockMqttBroker,
    MockMqttTransport, MqttMessage, MqttTransport, MqttTransportError, MqttTransportEvent, QoS,
    RumqttcConfig, RumqttcTransport,
};
