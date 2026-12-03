//! `totem-adapter-tplink`: a clean-room local adapter for TP-Link Kasa and Tapo devices.
//!
//! The adapter is a function, not a task. [`TplinkCodec`] turns one decoded device reply into
//! [`TplinkEffect`](codec::TplinkEffect)s and one Totem Request into the JSON document that
//! performs it. It holds no credential, opens no socket, reads no clock and takes no lock, so a
//! recorded reply replays to exactly the same effects as a live one.
//!
//! # Two local protocols, zero cloud
//!
//! | Transport | Port | Wire | Authentication |
//! | --- | --- | --- | --- |
//! | [`TplinkTransport::Kasa`] | 9999 (TCP or UDP) | XOR autokey cipher over JSON, 4-byte big-endian length header on TCP and none on UDP | none |
//! | [`TplinkTransport::Klap`] | 80 (HTTP) | SHA-256 handshake, then AES-128-CBC with a SHA-256 signature per request | TP-Link account credentials, hashed into the handshake |
//!
//! Both are implemented from public protocol descriptions, cited in each module: [`xor`] and
//! [`kasa`] for the legacy protocol, [`klap`] (with [`aes`] and [`http`]) for KLAP v2. No code
//! was copied from any other project.
//!
//! # Split of responsibility
//!
//! - **The pure core** ([`aes`], [`xor`], [`http`], [`kasa`], [`klap`], [`codec`], [`net_policy`],
//!   [`discovery`], always compiled) describes work as values: a
//!   [`WireRequest`](codec::WireRequest) for the host to send and
//!   [`TplinkEffect`](codec::TplinkEffect)s for the host to apply. It builds every key, request
//!   target and JSON field from fixed literals plus parsed numbers, so no device-supplied string
//!   ever reaches a key, a URL or a command.
//! - **The shell** ([`adapter`], feature `host`) supplies everything a value cannot: the
//!   connection, the handshake, the LAN check, the vault handle a KLAP credential comes from, the
//!   poll interval and the single place effects are performed.
//!
//! # Totem surfaces
//!
//! | Family | Key | Schemas |
//! | --- | --- | --- |
//! | plug / wall switch | `switch/<n>` | `switch@1` |
//! | strip outlet | `outlet/<n>` | `outlet@1` |
//! | dimmer | `dimmer/<n>` | `switch@1`, `brightness@1` |
//! | bulb | `bulb/<n>` | `switch@1`, `brightness@1`, `color@1`, `color_temp@1` |
//! | energy reading | `<channel>/power` | `power@1` |
//!
//! `power@1` carries instantaneous watts plus voltage and current when the device reports them.
//! Plugs, outlets, dimmers and bulbs are ordinary actuation surfaces and stay
//! [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard); locks, covers,
//! valves and alarms are [`CRITICAL_SCHEMA_TAGS`] and the host refuses to register any of them
//! below [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical). This
//! adapter projects no barrier surface today, and the guard exists so a future one cannot be
//! mounted as standard by accident.
//!
//! # Example
//!
//! ```
//! use totem_adapter_tplink::{RequestPurpose, TplinkCodec, TplinkEffect, TplinkInput, TplinkState};
//!
//! let codec = TplinkCodec::kasa();
//! // One sysinfo document; nothing this codec does not own is read.
//! let body = br#"{"system":{"get_sysinfo":{
//!     "model":"HS110","type":"IOT.SMARTPLUGSWITCH","relay_state":1,"feature":"ENE","err_code":0
//! }}}"#;
//!
//! // No network, no clock, no credential: bytes in, effects out.
//! let (next, effects) = codec.reduce(
//!     &TplinkState::default(),
//!     TplinkInput::Poll { purpose: RequestPurpose::Status, body: body.to_vec() },
//! );
//!
//! assert!(next.polled);
//! assert_eq!(next.channels.len(), 1);
//! assert!(effects.iter().any(|effect| matches!(
//!     effect,
//!     TplinkEffect::EmitFact { key, schema, .. }
//!         if key.as_str() == "switch/0" && schema.as_str() == "switch@1"
//! )));
//!
//! // An unchanged reply produces no effects at all.
//! let (_, again) = codec.reduce(
//!     &next,
//!     TplinkInput::Poll { purpose: RequestPurpose::Status, body: body.to_vec() },
//! );
//! assert!(again.is_empty());
//! ```

#![forbid(unsafe_code)]

pub mod aes;
pub mod codec;
pub mod discovery;
pub mod http;
pub mod kasa;
pub mod klap;
pub mod net_policy;
pub mod sha1;
pub mod xor;

#[cfg(feature = "host")]
pub mod adapter;

pub use codec::{
    channel_key, is_critical_schema_tag, parse_channel_key, parse_command_payload, parse_power_key,
    power_key, response_payload, ChannelPatch, ChannelState, CommandPlan, PowerReading, PowerUnit,
    RequestPurpose, TplinkChannel, TplinkCodec, TplinkEffect, TplinkFamily, TplinkInput,
    TplinkState, TplinkTransport, WireRequest, BRIGHTNESS_SCHEMA_TAG, COLOR_SCHEMA_TAG,
    COLOR_TEMP_SCHEMA_TAG, CRITICAL_SCHEMA_TAGS, MAX_CHANNEL_INDEX, OUTLET_SCHEMA_TAG,
    POWER_SCHEMA_TAG, SWITCH_SCHEMA_TAG,
};
pub use discovery::{
    catalog_rules_json, kasa_discovery_probe, parse_kasa_discovery_response, DiscoveredDevice,
    DiscoveryError, ADAPTER_ID, KASA_DISCOVERY_PORT, MDNS_SERVICE_TYPES, SSDP_SERVICE_TYPES,
};
pub use net_policy::{DEFAULT_KASA_PORT, DEFAULT_KLAP_PORT};

#[cfg(feature = "host")]
pub use adapter::{
    build_tplink_adapter, build_tplink_adapter_with_vault, color_schema, discover_kasa_devices,
    outlet_schema, power_schema, tplink_schemas, validate_schemas, KasaDatagram, KlapCredentials,
    TplinkConfig, DEFAULT_DEVICE_CIDRS, DEFAULT_POLL_INTERVAL, DEFAULT_REQUEST_TIMEOUT,
    MAX_POLL_INTERVAL, MIN_POLL_INTERVAL,
};
