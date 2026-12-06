//! `totem-adapter-wiz`: a clean-room, local-first adapter for WiZ lights and plugs over their
//! LAN UDP protocol.
//!
//! WiZ devices speak JSON-RPC style documents over UDP port 38899 with no authentication and no
//! cloud round trip: a `getSystemConfig` question (broadcast or sent to one address) says who a
//! device is, `getPilot` reads its state and `setPilot` changes it. A device answers at the
//! address and port the question came from, so this adapter binds an ephemeral port and never
//! collides with another controller on the same computer.
//!
//! # Split of responsibility
//!
//! - **The pure core** ([`codec`] and [`net_policy`], always compiled) is a total function from
//!   values to values: it encodes and decodes every datagram, decides which paths exist, which
//!   schemas a device publishes, what a Request puts on the wire and what a reply means.
//!   [`net_policy`] decides which addresses may appear in each role. Neither has a socket, a
//!   clock, a lock or a random source, so a recorded sequence of datagrams replays exactly.
//! - **The shell** ([`adapter`]) supplies the UDP socket, the broadcast, the bounded retry
//!   budget, Thing mounting and fact emission. It never encodes or interprets a datagram itself.
//!
//! # Totem surface
//!
//! | Schema | Direction | Meaning |
//! | --- | --- | --- |
//! | `switch@1` | emits + accepts | `state` |
//! | `brightness@1` | emits + accepts | `0.0..=1.0`, from the device's `10..=100` dimming |
//! | `color@1` | emits + accepts | hue in degrees and saturation in `0.0..=1.0`, from sRGB |
//! | `color_temp@1` | emits + accepts | Kelvin; the device accepts `2200..=6500` |
//!
//! What a device publishes follows its module name: a plug only switches, a dimmable white light
//! also dims, a tunable white light also changes colour temperature, a colour light does all
//! four. A discovered device mounts at `<prefix>/light-<mac>` (or `plug-<mac>`); a light the
//! person entered by address mounts at `<prefix>/<id>` straight away and is taken by the device
//! that answers from that address.
//!
//! Every schema is [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard).
//!
//! # Example
//!
//! ```
//! use totem_adapter_wiz::{WizCodec, WizEffect, WizEndpoint, WizInput, WizSystemConfig};
//!
//! let mut codec = WizCodec::new("/wiz");
//! let effects = codec.reduce(WizInput::SystemConfigReply {
//!     endpoint: WizEndpoint::light("192.168.1.44"),
//!     config: WizSystemConfig {
//!         mac: "a8bb5006033d".to_string(),
//!         module_name: "ESP01_SHRGB_03".to_string(),
//!         fw_version: "1.30.0".to_string(),
//!     },
//! });
//! assert!(matches!(effects.as_slice(), [WizEffect::SendDatagram { .. }]));
//! assert_eq!(codec.state().path_for("a8bb5006033d"), Some("/wiz/light-a8bb5006033d"));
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
pub mod net_policy;
pub mod schemas;

pub use crate::adapter::{
    WizAdapter, WizAdapterConfig, DEFAULT_BIND_ADDR, DEFAULT_BROADCAST_ADDR,
    DEFAULT_DISCOVERY_INTERVAL, DEFAULT_DISCOVERY_WAIT, DEFAULT_LOCAL_CIDRS, DEFAULT_MAX_RETRIES,
    DEFAULT_POLL_INTERVAL, DEFAULT_REQUEST_TIMEOUT, MAX_PENDING_COMMANDS, MAX_RETRY_LIMIT,
};
pub use crate::codec::{
    clamp_color_temp_kelvin, decode_datagram, dimming_to_unit, encode_command, facts, hs_to_rgb,
    intent_satisfied, kelvin_to_mireds, normalize_mac, reduce, rgb_to_hs, slugify_segment,
    unit_to_dimming, CodecError, CommandFailure, CommandIntent, CommandTicket, Rgb, SetPilot,
    WizCodec, WizCommand, WizDatagram, WizDevice, WizEffect, WizFact, WizInput, WizKind, WizPilot,
    WizSchema, WizState, WizSystemConfig, CODE_ENCODE, CODE_NOT_FOUND, CODE_REFUSED, CODE_TIMEOUT,
    CODE_UNREACHABLE, CODE_UNSUPPORTED, FALLBACK_SLUG, MAX_DEVICES, MAX_DISCOVERY_PROBES,
    MAX_POLL_PROBES, MAX_SLUG_CHARS, MAX_TOTAL_PATHS,
};
pub use crate::discovery::{
    wiz_discovery_payload, wiz_lan_fingerprint, WizLanFingerprint, WIZ_ADAPTER_ID,
    WIZ_DISCOVERY_METHOD, WIZ_DISPLAY_NAME,
};
pub use crate::net_policy::{
    is_broadcast_host, is_local_host, parse_ipv4_octets, validate_bind_host,
    validate_broadcast_host, validate_device_host, validate_port, NetPolicyError, WizEndpoint,
    MAX_COLOR_TEMP_KELVIN, MAX_DATAGRAM_BYTES, MAX_DIMMING, MIN_COLOR_TEMP_KELVIN, MIN_DIMMING,
    WIZ_BROADCAST_HOST, WIZ_PORT,
};
pub use crate::schemas::{
    color, color_schema, validate_schemas, wiz_schema_names, wiz_schemas, ColorState,
    WIZ_SAFETY_CLASS,
};
