//! `totem-adapter-vacuum`: a clean-room local adapter for robot vacuums running
//! [Valetudo](https://valetudo.cloud/).
//!
//! Valetudo replaces a robot's cloud with a local HTTP API and an optional local MQTT
//! interface, so a Roborock, Dreame or Viomi robot flashed with it needs no account, no cloud
//! and no credential. This adapter is local-first by construction: it declares strictly local
//! egress, holds no secret capability at all, and never talks to anything but the robot's own
//! address.
//!
//! # Split of responsibility
//!
//! - **The pure core** ([`codec`], always compiled) is a total function from values to values.
//!   It decodes the Valetudo REST v2 state document and the two capability documents, decodes
//!   inbound MQTT messages, and encodes a command as either an
//!   [`HttpSpec`](totem_adapter_sdk::pure::HttpSpec) or an
//!   [`MqttPublish`](codec::MqttPublish) - always from one validated
//!   [`CommandPlan`](codec::CommandPlan), so the two transports cannot drift. It has no socket,
//!   no clock, no lock, no random source and no way to abort the process, so a recorded document
//!   replays to exactly the same facts and commands.
//! - **The schemas** ([`schemas`], feature `host`) declare the two versioned payloads this
//!   adapter speaks, `vacuum@1` and `battery@1`.
//! - **The discovery declaration** ([`discovery`], always compiled) ships the mDNS and SSDP
//!   fingerprints a host may hand to `totem-adapter-discovery`, together with an honest account
//!   of what is and is not verified about them.
//! - **The shell** ([`host`] and [`mqtt`], feature `host`) supplies everything a value cannot:
//!   the adapter's identity, the prefix it owns, the strictly local egress rule it may use, the
//!   HTTP client, the pluggable MQTT bridge, the poll loop and the single place state is
//!   folded. It holds no second copy of the Valetudo model and never encodes or interprets a
//!   document itself.
//!
//! # Totem surface
//!
//! | Thing | Schema | Direction | Meaning |
//! | --- | --- | --- | --- |
//! | `<prefix>/robot` | `vacuum@1` | emits + accepts | state (`docked`, `cleaning`, `paused`, `returning`, `error`), fan speed, cleanable segment ids, error token |
//! | `<prefix>/robot/battery` | `battery@1` | emits | level in percent, low flag, charging |
//!
//! Commands are accepted on `vacuum@1` only, and only on the robot thing:
//!
//! | `action` | Fields | Valetudo effect |
//! | --- | --- | --- |
//! | `start` | - | start or resume cleaning |
//! | `pause` | - | pause cleaning |
//! | `stop` | - | stop cleaning |
//! | `dock` | - | return to the dock |
//! | `locate` | - | make the robot announce its position |
//! | `set_fan_speed` | `fan_speed` | select a fan-speed preset |
//! | `clean_segments` | `segment_ids`, optional `repeat` | clean the named segments |
//!
//! Every schema is [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard):
//! a robot vacuum drives itself around a home, but it is not a lock, a cover, a valve or an
//! alarm, so there is nothing here for
//! [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical) to protect.
//!
//! # Discovery
//!
//! The authoritative fingerprint is the protocol: a robot is a Valetudo robot when
//! `GET /api/v2/robot/state` answers with the attribute vocabulary this codec models
//! ([`looks_like_valetudo_state`]). [`discovery`] additionally ships declarative mDNS and SSDP
//! rules for passive discovery, both explicitly marked as unverified - see that module.
//!
//! # MQTT
//!
//! Totem's workspace ships no MQTT client crate, so this adapter does not link one. The pure
//! codec owns the whole MQTT vocabulary, and the shell talks to a broker through the
//! [`VacuumMqttBridge`](mqtt::VacuumMqttBridge) seam - a wiring step can put
//! `totem-adapter-mqtt` behind it without this crate depending on it. Without a bridge the
//! adapter is a plain REST poller and commander, which is the default.
//!
//! # Example
//!
//! ```
//! use totem_adapter_vacuum::{VacuumCodec, VacuumCommand, VacuumState};
//! use totem_adapter_sdk::pure::{SchemaTag, ThingKey};
//!
//! // No socket, no clock, no credential: bytes in, values out.
//! let codec = VacuumCodec::new();
//! let body = br#"{"attributes":[
//!     {"__class":"StatusStateAttribute","value":"docked","flag":"none"},
//!     {"__class":"BatteryStateAttribute","level":87,"flag":"charging"},
//!     {"__class":"FanSpeedStateAttribute","value":"medium"}
//! ]}"#;
//!
//! let (state, deltas) = codec.decode_state(&VacuumState::default(), 200, body)?;
//! assert_eq!(deltas.len(), 2, "the robot and its battery");
//! assert_eq!(state.battery_level, Some(87));
//!
//! // A command becomes the request that performs it - validated, not performed.
//! let spec = codec.encode_command(
//!     &state,
//!     &ThingKey::new("robot")?,
//!     &SchemaTag::new("vacuum@1")?,
//!     VacuumCommand::set_fan_speed("max"),
//! )?;
//! assert_eq!(spec.relative_path, "/api/v2/robot/capabilities/FanSpeedControlCapability/preset");
//! spec.validate()?;
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

#![forbid(unsafe_code)]

pub mod discovery;
#[cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented, clippy::indexing_slicing, clippy::arithmetic_side_effects))]
pub mod codec;
#[cfg(feature = "host")]
pub mod schemas;

#[cfg(feature = "host")]
pub mod host;
#[cfg(feature = "host")]
pub mod mqtt;

pub use crate::codec::{
    looks_like_valetudo_state, CommandPlan, FanSpeedPreset, MqttMessage, MqttPublish,
    MqttTopicBase, Observation, SegmentId, VacuumAction, VacuumCodec, VacuumCommand, VacuumState,
    VacuumStatus, BASIC_CONTROL_PATH, BATTERY_KEY, BATTERY_SCHEMA_TAG, CHARGING_FLAG,
    FAN_SPEED_CAPABILITY_PATH, GENERIC_ERROR_CODE, LOCATE_CAPABILITY_PATH,
    LOW_BATTERY_PERCENT, MAP_SEGMENTATION_CAPABILITY_PATH, MAX_CAPABILITY_BYTES,
    MAX_ERROR_CODE_BYTES, MAX_MQTT_PAYLOAD_BYTES, MAX_PRESETS, MAX_PRESET_BYTES,
    MAX_REPEAT_COUNT, MAX_SEGMENTS, MAX_SEGMENT_ID_BYTES, MAX_STATE_BYTES, MAX_TOPIC_BYTES,
    MAX_TOPIC_TOKEN_BYTES, MQTT_COMMAND_QOS, NO_ERROR_CODE, ROBOT_KEY, STATE_PATH,
    VACUUM_SCHEMA_TAG,
};
pub use crate::discovery::{
    vacuum_discovery_rules, vacuum_discovery_rules_json, VacuumDiscoveryRule, VALETUDO_HTTP_PORT,
    VALETUDO_STATE_PATH, VACUUM_ADAPTER_ID, VACUUM_DISPLAY_NAME, VACUUM_MDNS_RULE_NAME,
    VACUUM_MDNS_SERVICE_TYPE, VACUUM_SSDP_HEADER, VACUUM_SSDP_NEEDLE, VACUUM_SSDP_RULE_NAME,
};
#[cfg(feature = "host")]
pub use crate::schemas::{
    accepted_schema_names, battery, battery_schema, emitted_schema_names, vacuum, vacuum_schema,
    vacuum_schemas, BatteryReading, VacuumReading, VACUUM_SAFETY_CLASS,
};

#[cfg(feature = "host")]
pub use crate::host::{
    build_vacuum_adapter, build_vacuum_adapter_with_mqtt, CommandTransport, VacuumAdapter,
    VacuumConfig, VacuumShared, DEFAULT_ADAPTER_NAME, DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_DEVICE_CIDRS, DEFAULT_MQTT_TOPIC_PREFIX, DEFAULT_OWNED_PREFIX, DEFAULT_POLL_INTERVAL,
    DEFAULT_REQUEST_TIMEOUT, MAX_RESPONSE_BYTES,
};
#[cfg(feature = "host")]
pub use crate::mqtt::{InMemoryMqtt, VacuumMqttBridge};
