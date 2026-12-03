//! `totem-adapter-meross`: a clean-room local adapter for Meross LAN devices.
//!
//! The adapter is a function, not a task. [`MerossCodec`](codec::MerossCodec) turns one decoded
//! device reply into [`MerossEffect`](codec::MerossEffect)s and one Totem Request into the signed
//! JSON document that performs it. It holds no credential, opens no socket, reads no clock and
//! takes no lock, so a recorded reply replays to exactly the same effects as a live one.
//!
//! # Local, signed JSON, zero cloud
//!
//! | Surface | Port | Wire | Authentication |
//! | --- | --- | --- | --- |
//! | `/config` | 80 (HTTP) | JSON envelope with `md5(messageId + key + timestamp)` in the header | the per-device key, read from `totem-adapter-vault` |
//!
//! The device key is the only credential. It is read from an opaque `secret://` handle at build
//! time and is never written into configuration, a log line, a URL or the codec. The codec
//! describes an unsigned request in [`MerossRequest`](codec::MerossRequest); the shell calls
//! [`MerossRequest::encode`](codec::MerossRequest::encode) with the key immediately before each
//! POST, and the signature itself is a pure MD5 function.
//!
//! # Split of responsibility
//!
//! - **The pure core** ([`md5`], [`http`], [`net_policy`], [`discovery`], [`codec`], always
//!   compiled) describes work as values: a [`PollRequest`](codec::PollRequest) for the host to
//!   send and [`MerossEffect`](codec::MerossEffect)s for the host to apply. It builds every key,
//!   schema tag, namespace and command field from fixed literals plus parsed numbers.
//! - **The shell** ([`adapter`], feature `host`) supplies everything a value cannot: the
//!   connection, the Unix timestamp, the vault handle, the LAN check, the poll interval, the
//!   wait between garage observations, and the single place effects are performed.
//!
//! # Totem surfaces
//!
//! | Family | Key | Schemas |
//! | --- | --- | --- |
//! | plug | `switch/<n>` | `switch@1` |
//! | strip outlet | `outlet/<n>` | `outlet@1` |
//! | bulb | `bulb/<n>` | `switch@1`, `brightness@1`, `color@1`, `color_temp@1` |
//! | garage door | `cover/<n>` | `cover@1` (Critical) |
//! | energy reading | `<channel>/power` | `power@1` |
//!
//! Plugs, strips and bulbs stay on [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard).
//! A garage door is a physical barrier: `cover@1` is in [`CRITICAL_SCHEMA_TAGS`] and the host
//! refuses to register it below [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical).
//! A cover command is answered only after the door's reed switch reports the requested end state;
//! a door that never moves is a failure, never a success.
//!
//! # Example
//!
//! ```
//! use totem_adapter_meross::{MerossCodec, MerossEffect, MerossInput, MerossState, RequestPurpose};
//!
//! let codec = MerossCodec::new();
//! // One Appliance.System.All reply; every field this codec does not own is ignored.
//! let body = br#"{
//!     "header": {
//!         "namespace": "Appliance.System.All",
//!         "method": "GETACK"
//!     },
//!     "payload": {
//!         "all": {
//!             "system": {
//!                 "hardware": { "type": "mss310", "uuid": "00112233445566778899aabbccddeeff" },
//!                 "online": { "status": 1 }
//!             },
//!             "digest": { "togglex": [{ "channel": 0, "onoff": 1 }] }
//!         }
//!     }
//! }"#;
//!
//! // No network, no clock, no credential: bytes in, effects out.
//! let (next, effects) = codec.reduce(
//!     &MerossState::default(),
//!     MerossInput::Poll {
//!         purpose: RequestPurpose::All,
//!         channel: None,
//!         body: body.to_vec(),
//!     },
//! );
//!
//! assert!(next.polled);
//! assert_eq!(next.channels.len(), 1);
//! assert!(effects.iter().any(|effect| matches!(
//!     effect,
//!     MerossEffect::EmitFact { key, schema, .. }
//!         if key.as_str() == "switch/0" && schema.as_str() == "switch@1"
//! )));
//!
//! // An unchanged reply produces no effects at all.
//! let (_, again) = codec.reduce(
//!     &next,
//!     MerossInput::Poll {
//!         purpose: RequestPurpose::All,
//!         channel: None,
//!         body: body.to_vec(),
//!     },
//! );
//! assert!(again.is_empty());
//! ```

#![forbid(unsafe_code)]

pub mod codec;
pub mod discovery;
pub mod http;
pub mod md5;
pub mod net_policy;

#[cfg(feature = "host")]
pub mod adapter;

pub use codec::{
    channel_key, hsv_from_rgb, is_critical_schema_tag, kelvin_from_meross_temperature,
    meross_temperature_from_kelvin, parse_channel_key, parse_command_payload, parse_power_key,
    parse_reply, power_key, response_payload, rgb_from_hsv, sanitize_text, ChannelPatch,
    ChannelState, CommandPlan, GarageDoorState, GarageVerification, MerossChannel, MerossCodec,
    MerossEffect, MerossError, MerossFamily, MerossInput, MerossMethod, MerossReply, MerossRequest,
    MerossState, PendingMove, PollRequest, PowerReading, RequestPurpose, VerificationAttempt,
    BRIGHTNESS_SCHEMA_TAG, COLOR_SCHEMA_TAG, COLOR_TEMP_SCHEMA_TAG, COVER_SCHEMA_TAG,
    CRITICAL_SCHEMA_TAGS, DEFAULT_VERIFICATION_INTERVAL_MS, DEFAULT_VERIFICATION_TIMEOUT_MS,
    MAX_CHANNEL_INDEX, MAX_COLOR_TEMP_KELVIN, MAX_CURRENT_AMPS, MAX_DEVICE_KEY_BYTES, MAX_PERCENT,
    MAX_POWER_WATTS, MAX_VERIFICATION_ATTEMPTS, MAX_VOLTAGE_VOLTS, MIN_COLOR_TEMP_KELVIN,
    NS_ELECTRICITY, NS_GARAGE_DOOR, NS_LIGHT, NS_SYSTEM_ALL, NS_TOGGLE_X, OUTLET_SCHEMA_TAG,
    POWER_SCHEMA_TAG, REQUEST_FROM, SWITCH_SCHEMA_TAG,
};
pub use discovery::{
    catalog_rules_json, fingerprints_json, is_meross_hostname, ADAPTER_ID, DHCP_HOSTNAME_PREFIXES,
    MAC_OUIS, MDNS_SERVICE_TYPES, MEROSS_CONFIG_PATH, MEROSS_HTTP_PORT, MEROSS_PROBE_NAMESPACE,
    SSDP_SERVICE_TYPES,
};
pub use http::{
    encode_json_post, header_value, parse_response, HttpError, HttpResponse, MAX_BODY_BYTES,
    MAX_HEADERS, MAX_HEADER_BYTES, MAX_TARGET_BYTES,
};
pub use md5::{md5_hex, meross_sign, Digest};
pub use net_policy::{
    is_lan_ipv4_octets, parse_ipv4_octets, validate_host, validate_port, HostKind, NetPolicyError,
    DEFAULT_MEROSS_PORT, MAX_HOST_BYTES,
};

#[cfg(feature = "host")]
pub use adapter::{
    build_meross_adapter, build_meross_adapter_with_vault, color_schema, cover_schema,
    meross_schemas, outlet_schema, power_schema, validate_schemas, MerossConfig,
    DEFAULT_DEVICE_CIDRS, DEFAULT_POLL_INTERVAL, DEFAULT_REQUEST_TIMEOUT, MAX_POLL_INTERVAL,
    MIN_POLL_INTERVAL,
};
