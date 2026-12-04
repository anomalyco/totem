//! `totem-adapter-govee`: a clean-room, local-first adapter for Govee lights over the LAN UDP
//! protocol.
//!
//! Govee's local protocol is JSON over UDP with no authentication and no cloud round trip:
//! devices answer a multicast `scan` on `239.255.255.250:4001`, the adapter listens on `:4002`,
//! and commands go to a device on `:4003`. This crate speaks exactly that, and nothing else.
//!
//! # Split of responsibility
//!
//! - **The pure core** ([`codec`] and [`net_policy`], always compiled) is a total function from
//!   values to values. [`codec`] encodes and decodes every datagram this adapter models and owns
//!   every decision: which Totem paths exist, which schemas a Thing publishes, what a Request
//!   puts on the wire, and what a device reply becomes. [`net_policy`] decides which addresses
//!   may appear in each role. Neither module has a socket, a clock, a lock, a random source or a
//!   way to abort the process, so a recorded sequence of datagrams replays to exactly the same
//!   facts and commands.
//! - **The shell** ([`adapter`]) supplies everything a value cannot: the UDP socket, the
//!   multicast scan, the bounded retry budget, Thing mounting and fact emission. It holds no
//!   second copy of the Govee model and never encodes or interprets a datagram itself.
//!
//! # Totem surface
//!
//! | Schema | Direction | Meaning |
//! | --- | --- | --- |
//! | `switch@1` | emits + accepts | `onOff` |
//! | `brightness@1` | emits + accepts | `0.0..=1.0`, from the device's `1..=100` percentage |
//! | `color@1` | emits + accepts | hue in degrees and saturation in `0.0..=1.0`, from sRGB |
//! | `color_temp@1` | emits + accepts | Kelvin; the device accepts `2000..=9000` |
//!
//! A device mounts at `<prefix>/<sku>-<device-id>` where both segments are slugged to ASCII
//! alphanumerics and `-`, so a hostile scan reply cannot escape the adapter's owned prefix.
//!
//! Every schema is [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard): a Govee light is
//! a lamp, and this adapter exposes no lock, cover, valve or alarm.
//!
//! # Discovery
//!
//! Discovery is the protocol's own multicast scan. No mDNS/SSDP rule is declared because Govee
//! LAN devices do not reliably advertise one; [`discovery`] ships the LAN fingerprint as data for
//! the wiring step. A deployment may add unicast scan targets with
//! [`GoveeAdapterConfig::with_static_targets`] when multicast is filtered.
//!
//! # Example
//!
//! ```
//! use totem_adapter_govee::{
//!     GoveeCodec, GoveeEndpoint, GoveeEffect, GoveeInput, GoveeScanReply,
//! };
//!
//! // No socket, no clock, no credential: values in, effects out.
//! let mut codec = GoveeCodec::new("/govee", 4003);
//! let effects = codec.reduce(GoveeInput::ScanReply {
//!     endpoint: GoveeEndpoint::new("192.168.1.44", 4002),
//!     reply: GoveeScanReply {
//!         device: "AA:BB:CC:DD:EE:FF".to_string(),
//!         sku: "H6159".to_string(),
//!         ..GoveeScanReply::default()
//!     },
//! });
//!
//! assert!(matches!(effects.as_slice(), [GoveeEffect::SendDatagram { .. }]));
//! assert_eq!(
//!     codec.state().path_for("AA:BB:CC:DD:EE:FF"),
//!     Some("/govee/h6159-aa-bb-cc-dd-ee-ff")
//! );
//! ```

#![forbid(unsafe_code)]

pub mod adapter;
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
pub mod codec;
pub mod discovery;
pub mod net_policy;
pub mod schemas;

pub use crate::adapter::{
    GoveeAdapter, GoveeAdapterConfig, DEFAULT_BIND_ADDR, DEFAULT_DISCOVERY_INTERVAL,
    DEFAULT_DISCOVERY_WAIT, DEFAULT_LOCAL_CIDRS, DEFAULT_MAX_RETRIES, DEFAULT_MULTICAST_ADDR,
    DEFAULT_POLL_INTERVAL, DEFAULT_REQUEST_TIMEOUT, MAX_PENDING_COMMANDS, MAX_RETRY_LIMIT,
};
pub use crate::codec::{
    brightness_to_unit, clamp_color_temp_kelvin, decode_datagram, encode_command, facts, hs_to_rgb,
    intent_satisfied, kelvin_to_mireds, reduce, rgb_to_hs, slugify_segment, unit_to_brightness,
    CodecError, CommandFailure, CommandIntent, CommandTicket, GoveeCodec, GoveeCommand,
    GoveeDatagram, GoveeDevice, GoveeEffect, GoveeFact, GoveeInput, GoveeScanReply, GoveeSchema,
    GoveeState, GoveeStatus, Rgb, CODE_ENCODE, CODE_NOT_FOUND, CODE_TIMEOUT, CODE_UNREACHABLE,
    CODE_UNSUPPORTED, FALLBACK_SKU, FALLBACK_SLUG, MAX_DEVICES, MAX_DISCOVERY_PROBES,
    MAX_PATH_SUFFIX, MAX_POLL_PROBES, MAX_SLUG_CHARS, MAX_TOTAL_PATHS,
};
pub use crate::discovery::{
    govee_discovery_rules, govee_discovery_rules_json, govee_lan_fingerprint, govee_scan_payload,
    GoveeDiscoveryRule, GoveeLanFingerprint, GOVEE_ADAPTER_ID, GOVEE_COMMAND_PORT,
    GOVEE_DISPLAY_NAME, GOVEE_LISTEN_PORT, GOVEE_MULTICAST_HOST, GOVEE_SCAN_COMMAND,
    GOVEE_SCAN_PORT,
};
pub use crate::net_policy::{
    is_local_host, is_multicast_host, is_private_ipv4, parse_ipv4_octets, validate_bind_host,
    validate_device_host, validate_port, validate_scan_target_host, GoveeEndpoint, NetPolicyError,
    GOVEE_LISTEN_PORT as NET_GOVEE_LISTEN_PORT, MAX_BRIGHTNESS, MAX_COLOR_TEMP_KELVIN,
    MAX_DATAGRAM_BYTES, MAX_SCHEMA_COLOR_TEMP_KELVIN, MIN_BRIGHTNESS, MIN_COLOR_TEMP_KELVIN,
    MIN_SCHEMA_COLOR_TEMP_KELVIN,
};
pub use crate::schemas::{
    color, color_schema, govee_schema_names, govee_schemas, is_critical_schema_tag,
    validate_schemas, ColorState, BRIGHTNESS_SCHEMA_TAG, COLOR_SCHEMA_TAG, COLOR_TEMP_SCHEMA_TAG,
    CRITICAL_SCHEMA_TAGS, GOVEE_SAFETY_CLASS, SWITCH_SCHEMA_TAG,
};
