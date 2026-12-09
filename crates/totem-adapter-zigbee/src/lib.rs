//! `totem-adapter-zigbee`: a clean-room local adapter for Zigbee devices reached through a
//! Zigbee2MQTT bridge, plus a pure decoder for native coordinator ZCL frames.
//!
//! The adapter is a function, not a task. [`ZigbeeCodec`] turns one MQTT message into
//! [`ThingDelta`](totem_adapter_sdk::pure::ThingDelta)s and one bus command into the publish
//! frame that performs it. It holds no credential, opens no socket, reads no clock and takes no
//! lock, so a recorded bridge capture replays to exactly the same deltas as a live one.
//!
//! # Split of responsibility
//!
//! - **The codec** ([`codec`]) describes work as values: deltas for the host to apply and a
//!   [`ZigbeeFrame`] for the host to publish. It builds every key from [`slugify`](codec::slugify)
//!   of a bridge-supplied name, so no bridge-supplied string ever reaches a key unfiltered, and
//!   it bounds every input it parses.
//! - **The ZCL decoder** ([`zcl`]) is the other half of the pure core: bytes from a native
//!   coordinator frame to attribute reports and device-state fields, with no I/O of any kind.
//! - **The schemas** ([`schemas`]) declare what this adapter speaks, reusing Totem's canonical
//!   descriptors wherever they exist.
//! - **The shell** ([`adapter`], [`transport`]) supplies everything a value cannot: the
//!   adapter's identity, the prefix it owns, the egress rule its transport may use, the
//!   transport itself, and the single event loop that folds each message back into state.
//!
//! # Topic grammar
//!
//! Relative to one configured topic prefix (`zigbee2mqtt` by default):
//!
//! | Topic | Meaning |
//! | --- | --- |
//! | `<prefix>/bridge/state` | bridge availability |
//! | `<prefix>/bridge/devices` | the device inventory and each device's `exposes` |
//! | `<prefix>/<friendly_name>` | one device state document |
//! | `<prefix>/<friendly_name>/availability` | one device's availability |
//! | `<prefix>/zcl/<cluster>/<device>` | one native ZCL frame |
//!
//! Commands publish to `<prefix>/<friendly_name>/set`.
//!
//! # Thing layout and safety
//!
//! Each device owns one thing per capability, keyed `<slug>/<capability>`, plus
//! `<slug>/availability`. `lock@1`, `cover@1` and `blind@1` are
//! [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical), so a host
//! that wants one to emit must declare the device with
//! [`ZigbeeConfig::with_declared_devices`] and pin it. Alarm *sensors* (`smoke@1`, `co@1`,
//! `leak@1`) stay `Standard` on purpose: they only report, and a Critical classification would
//! silence a newly discovered smoke sensor until a host pinned it.
//!
//! # Example
//!
//! ```
//! use totem_adapter_zigbee::{ZigbeeCodec, ZigbeeFrame, ZigbeeState};
//! use totem_adapter_sdk::pure::ThingDelta;
//!
//! let codec = ZigbeeCodec::new("zigbee2mqtt");
//! let state = ZigbeeState::default();
//!
//! // No network, no clock, no credential: bytes in, deltas out.
//! let (state, _) = codec.decode_frame(
//!     &state,
//!     ZigbeeFrame {
//!         topic: "zigbee2mqtt/bridge/devices".to_string(),
//!         payload: br#"[{ "friendly_name": "Kitchen Lamp", "definition": { "exposes": [
//!             { "type": "switch", "name": "state", "property": "state", "access": 7 }
//!         ] } }]"#.to_vec(),
//!         retained: false,
//!     },
//! )?;
//! let (state, deltas) = codec.decode_frame(
//!     &state,
//!     ZigbeeFrame {
//!         topic: "zigbee2mqtt/Kitchen Lamp".to_string(),
//!         payload: br#"{"state":"ON"}"#.to_vec(),
//!         retained: false,
//!     },
//! )?;
//!
//! let upserted: Vec<&str> = deltas
//!     .iter()
//!     .filter_map(|delta| match delta {
//!         ThingDelta::Upsert { key, state, .. } if state.get("on").is_some() => {
//!             Some(key.as_str())
//!         }
//!         _ => None,
//!     })
//!     .collect();
//! assert_eq!(upserted, vec!["kitchen-lamp/switch"]);
//! assert_eq!(state.device_count(), 1);
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod adapter;
pub mod codec;
pub mod native;
pub mod schemas;
pub mod transport;
pub mod zcl;

pub use adapter::{
    build_zigbee_adapter, DeclaredDevice, ZigbeeAdapter, ZigbeeConfig, ZigbeeShared,
    DEFAULT_ADAPTER_NAME, DEFAULT_BROKER_CIDRS, DEFAULT_OWNED_PREFIX, DEFAULT_PUBLISH_TIMEOUT,
    DEFAULT_TOPIC_PREFIX,
};
pub use codec::{
    availability_key, capabilities_from_exposes, capabilities_from_fields, capability_for_property,
    capability_key, capability_state, classify, classify_topic, ias_zone_kind_for,
    is_safe_topic_segment, parse_availability_key, parse_capability_key, slugify, BridgeDevice,
    InboundTopic, ZigbeeCapability, ZigbeeCodec, ZigbeeCommand, ZigbeeDevice, ZigbeeDeviceClass,
    ZigbeeExpose, ZigbeeFrame, ZigbeeState, AVAILABILITY_SCHEMA_TAG, BATTERY_SCHEMA_TAG,
    BLIND_SCHEMA_TAG, BRIGHTNESS_SCHEMA_TAG, BUTTON_SCHEMA_TAG, COLOR_SCHEMA_TAG,
    COLOR_TEMP_SCHEMA_TAG, CONTACT_SCHEMA_TAG, COVER_SCHEMA_TAG, CO_SCHEMA_TAG, ENERGY_SCHEMA_TAG,
    HUMIDITY_SCHEMA_TAG, ILLUMINANCE_SCHEMA_TAG, LEAK_SCHEMA_TAG, LOCK_SCHEMA_TAG,
    LOW_BATTERY_PERCENT, MAX_ACTION_BYTES, MAX_BRIGHTNESS_RAW, MAX_COLOR_TEMP_KELVIN, MAX_DEVICES,
    MAX_EXPOSES_PER_DEVICE, MAX_EXPOSE_DEPTH, MAX_FIELD_NAME_BYTES, MAX_FRIENDLY_NAME_BYTES,
    MAX_MIREDS, MAX_PAYLOAD_BYTES, MAX_SETPOINT_CELSIUS, MAX_SLUG_BYTES, MAX_STATE_FIELDS,
    MAX_TOPIC_BYTES, MAX_TOPIC_PREFIX_BYTES, MIN_COLOR_TEMP_KELVIN, MIN_MIREDS,
    MIN_SETPOINT_CELSIUS, MOTION_SCHEMA_TAG, OCCUPANCY_SCHEMA_TAG, OUTLET_SCHEMA_TAG,
    POWER_SCHEMA_TAG, SMOKE_SCHEMA_TAG, SWITCH_SCHEMA_TAG, TEMPERATURE_SCHEMA_TAG,
    THERMOSTAT_SCHEMA_TAG,
};
pub use schemas::{
    availability_schema, battery_schema, blind_schema, button_schema, capability_schema, co_schema,
    color_schema, command_schema_names, contact_schema, emitted_schema_names, energy_schema,
    identify_request, identify_request_schema, illuminance_schema, leak_schema, lock_schema,
    motion_schema, native_zigbee_schemas, outlet_schema, power_schema, smoke_schema,
    zigbee_schemas,
};
pub use transport::{
    ChannelTransport, ZigbeeMessage, ZigbeeTransport, ZigbeeTransportError,
    DEFAULT_CHANNEL_CAPACITY,
};
pub use native::{
    CoordinatorStatus, DeclaredNativeDevice, NativeByteStream, NativeProjector,
    NativeZigbeeAdapter, NativeZigbeeConfig, NativeZigbeeShared, NetworkReadyInfo,
    NetworkSlotName, StoredNetwork, VaultNetworkError, VaultNetworkStore,
    DEFAULT_NETWORK_SECRET_NAME, ZIGBEE_RADIO_PROTOCOL,
};
pub use zcl::{
    attribute_field, decode_cluster_frame, ias_zone_fields, reports_to_fields, IasZoneKind,
    IasZoneStatus, ZclAttributeReport, ZclError, ZclReport, ZclValue,
};

/// Discovery fingerprints a host can use to find a Zigbee2MQTT deployment.
///
/// Zigbee2MQTT itself does not advertise a service of its own, so discovery has to lean on
/// what a deployment *does* expose. Everything here is a hint for
/// `totem-adapter-discovery`, not a guarantee:
///
/// - **mDNS**: a bridge is reached through an MQTT broker, and brokers commonly advertise
///   `_mqtt._tcp.local`. That service says "there is a broker here", not "there is a Zigbee
///   bridge behind it" — a host must still confirm by reading `<prefix>/bridge/devices`.
/// - **HTTP**: a bridge with its frontend enabled serves it on port 8080 by default. The
///   frontend is a single-page application, so a host should treat a successful `GET /` on
///   that port as a *candidate* and confirm over MQTT rather than fingerprinting a body.
/// - **SSDP**: none. Neither Zigbee2MQTT nor a stock MQTT broker answers SSDP, so no SSDP
///   fingerprint is declared rather than declaring one that would never match.
pub mod discovery {
    /// mDNS service types worth probing for a broker that may front a bridge.
    pub const MDNS_SERVICE_TYPES: &[&str] = &["_mqtt._tcp.local"];

    /// SSDP search targets. Deliberately empty: see the module documentation.
    pub const SSDP_SEARCH_TARGETS: &[&str] = &[];

    /// Default TCP port of an MQTT broker.
    pub const DEFAULT_MQTT_PORT: u16 = 1883;

    /// Default TCP port of the Zigbee2MQTT frontend.
    pub const DEFAULT_FRONTEND_PORT: u16 = 8080;

    /// Topic prefixes worth probing on a discovered broker.
    pub const TOPIC_PREFIX_HINTS: &[&str] = &["zigbee2mqtt", "zigbee2mqtt/bridge"];

    /// The topic that confirms a bridge: reading it yields the device inventory.
    pub const CONFIRMATION_TOPIC_SUFFIX: &str = "bridge/devices";

    /// Whether a discovered candidate should be confirmed before an adapter is built.
    pub const REQUIRES_MQTT_CONFIRMATION: bool = true;
}
