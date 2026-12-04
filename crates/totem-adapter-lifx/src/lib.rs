//! `totem-adapter-lifx`: a clean-room local adapter for LIFX lights over the LAN UDP protocol.
//!
//! The LIFX LAN protocol is a binary, little-endian, connectionless protocol on UDP port 56700.
//! There is no cloud, no account and no credential: a device answers any host on the same link,
//! so this adapter is local-first by construction and declares no secret capability at all.
//!
//! # Split of responsibility
//!
//! - **The pure core** ([`packet`] and [`pure_codec`], always compiled) is a total function from
//!   values to values. [`packet`] encodes and decodes the 36-byte frame and every message this
//!   adapter models; [`pure_codec`] owns every decision: which Totem paths exist, which schemas a
//!   Thing publishes, what a Request puts on the wire, and what a device reply becomes. Neither
//!   module has a socket, a clock, a lock, a random source or a way to abort the process, so a
//!   recorded sequence of datagrams replays to exactly the same facts and commands.
//! - **The shell** ([`adapter`]) supplies everything a value cannot: the UDP socket, the
//!   broadcast probe, the bounded retry budget, Thing mounting and fact emission. It holds no
//!   second copy of the LIFX model and never encodes or interprets a frame itself.
//!
//! # Totem surface
//!
//! | Schema | Direction | Meaning |
//! | --- | --- | --- |
//! | `switch@1` | emits + accepts | power level (`0` is off, anything else is on) |
//! | `brightness@1` | emits + accepts | `0.0..=1.0` |
//! | `color@1` | emits + accepts | hue in degrees and saturation in `0.0..=1.0` |
//! | `color_temp@1` | emits + accepts | Kelvin (clamped to the device's `1500..=9000`) plus mireds |
//!
//! A device mounts at `<prefix>/<label-slug>`; a multizone device additionally mounts one Thing
//! per zone at `<prefix>/<label-slug>/zones/<index>`, which publishes brightness, colour and
//! colour temperature but not power (power is device-wide).
//!
//! Every schema is [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard): a LIFX light is
//! a lamp, and this adapter exposes no lock, cover, valve or alarm, so there is nothing here for
//! [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical) to protect.
//!
//! # Discovery
//!
//! Devices are found by broadcasting a `GetService` frame and collecting `StateService` replies,
//! then asking each answering device for its label, version, colour and zones. That needs no
//! mDNS responder on the LAN. [`discovery`] additionally ships a declarative mDNS fingerprint
//! for passive discovery, marked as unverified — see that module for the details.
//!
//! # Example
//!
//! ```
//! use totem_adapter_lifx::packet::{
//!     decode_packet, encode_packet_vec, LifxPayload, MacAddress, MessageType, PacketHeader,
//!     TargetField,
//! };
//! use totem_adapter_lifx::pure_codec::{LifxInput, LifxReducer, LightState};
//! use totem_adapter_lifx::packet::Hsbk;
//!
//! // No socket, no clock, no credential: bytes in, values out.
//! let mac = MacAddress::new([0xd0, 0x73, 0xd5, 0x00, 0x00, 0x01]);
//! let header = PacketHeader::request(0x544F_544D, TargetField::Mac(mac), 1, MessageType::SetPower);
//! let datagram = encode_packet_vec(
//!     &header,
//!     &LifxPayload::SetPower { level: 65_535, duration_ms: 250 },
//! )?;
//! let decoded = decode_packet(&datagram)?;
//! assert_eq!(decoded.header.message_type, MessageType::SetPower);
//!
//! // The reducer turns a device reply into Totem facts without touching the network.
//! let mut reducer = LifxReducer::new("/lifx", 0x544F_544D, 250);
//! reducer.reduce(LifxInput::ServiceReply {
//!     mac,
//!     endpoint: totem_adapter_lifx::pure_codec::LifxEndpoint::new("192.168.7.42", 56700),
//!     service: 1,
//!     port: 56700,
//! });
//! reducer.reduce(LifxInput::LabelReply {
//!     mac,
//!     label: totem_adapter_lifx::packet::Label::from_text("Kitchen Lamp"),
//! });
//! let effects = reducer.reduce(LifxInput::StateReply {
//!     mac,
//!     state: LightState::new(Hsbk::new(0, 0, 65_535, 3_500), 65_535),
//! });
//! assert!(effects
//!     .iter()
//!     .any(|effect| matches!(effect, totem_adapter_lifx::pure_codec::LifxEffect::EmitFact { .. })));
//! # Ok::<(), totem_adapter_lifx::packet::CodecError>(())
//! ```

#![forbid(unsafe_code)]

pub mod adapter;
pub mod discovery;
pub mod packet;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod pure_codec;
pub mod schemas;

pub use crate::adapter::{
    LifxAdapter, LifxAdapterConfig, DEFAULT_BIND_ADDR, DEFAULT_BROADCAST_ADDR,
    DEFAULT_DISCOVERY_INTERVAL, DEFAULT_DISCOVERY_WAIT, DEFAULT_LOCAL_CIDRS,
    DEFAULT_MAX_RETRIES, DEFAULT_POLL_INTERVAL, DEFAULT_REQUEST_TIMEOUT, DEFAULT_SOURCE_ID,
    MAX_PENDING_COMMANDS, MAX_RETRY_LIMIT,
};
pub use crate::discovery::{
    lifx_discovery_rules, lifx_discovery_rules_json, LifxDiscoveryRule, LIFX_ADAPTER_ID,
    LIFX_DISPLAY_NAME, LIFX_MDNS_RULE_NAME, LIFX_MDNS_SERVICE_TYPE,
};
pub use crate::packet::{
    decode_packet, encode_packet, encode_packet_vec, CodecError, DecodedPacket, Hsbk, Label,
    LifxPayload, MacAddress, MessageType, PacketHeader, TargetField, FLAG_ACK_REQUIRED,
    FLAG_RES_REQUIRED, HEADER_LEN, LIFX_UDP_PORT, MAX_DATAGRAM_LEN, PROTOCOL_LAN,
};
pub use crate::pure_codec::{
    clamp_kelvin, hue_degrees_to_raw, input_from_frame, is_local_host, kelvin_to_mireds,
    light_facts, observed_from_payload, raw_to_hue_degrees, raw_to_unit, reduce, slugify_segment,
    unit_to_raw, CommandFailure, CommandIntent, CommandTicket, DeviceVersion, LifxDevice,
    LifxEffect, LifxEndpoint, LifxFact, LifxInput, LifxReducer, LifxSchema, LifxState, LifxTarget,
    LightState, ObservedState, ZoneState, CODE_NOT_FOUND, CODE_TIMEOUT, CODE_UNREACHABLE,
    CODE_UNSUPPORTED, DEFAULT_TRANSITION_MS, KELVIN_MAX, KELVIN_MIN, MAX_DEVICES,
    MAX_TOTAL_PATHS, MAX_ZONES_PER_DEVICE,
};
pub use crate::schemas::{
    color, color_schema, lifx_schema_names, lifx_schemas, ColorState, LIFX_SAFETY_CLASS,
};
