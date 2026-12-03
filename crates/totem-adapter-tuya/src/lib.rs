//! `totem-adapter-tuya`: a clean-room local adapter for Tuya Wi-Fi devices.
//!
//! The adapter is a function, not a task. [`TuyaCodec`] turns one decrypted device reply into
//! [`TuyaEffect`](codec::TuyaEffect)s and one Totem Request into the document that performs it.
//! It holds no key, opens no socket, reads no clock and takes no lock, so a recorded reply replays
//! to exactly the same effects as a live one.
//!
//! # Three local revisions, zero cloud
//!
//! | Revision | Frame | Integrity | Payload key |
//! | --- | --- | --- | --- |
//! | 3.3 | `0x000055AA` on TCP 6668 | CRC-32 | the static local key, AES-128-ECB |
//! | 3.4 | `0x000055AA` on TCP 6668 | HMAC-SHA256 | a negotiated session key, AES-128-ECB |
//! | 3.5 | `0x00006699` on TCP 6668 | AES-GCM tag | a negotiated session key, AES-128-GCM |
//!
//! Discovery is UDP: plaintext announcements on 6666, encrypted announcements on 6667, and a
//! solicitation on 7000 that protocol 3.5 devices answer. Nothing here contacts a cloud service at
//! run time.
//!
//! # Split of responsibility
//!
//! - **The pure core** ([`aes`], [`crc32`], [`md5`], [`frame`], [`session`], [`dps`], [`mapping`],
//!   [`codec`], [`net_policy`], [`discovery`], always compiled) describes work as values: a
//!   [`WireRequest`](codec::WireRequest) for the host to seal and send, and
//!   [`TuyaEffect`](codec::TuyaEffect)s for the host to apply. It builds every key, thing key and
//!   JSON field from fixed literals plus parsed numbers, so no device-supplied string ever reaches
//!   a key, a path or a command.
//! - **The shell** ([`adapter`], feature `host`) supplies everything a value cannot: the
//!   connection, the session negotiation, the LAN check, the vault handle the local key comes
//!   from, the poll and heartbeat intervals, and the single place effects are performed.
//!
//! # Totem surfaces
//!
//! One device becomes one thing per channel at `channel/<n>`, plus one energy thing at
//! `channel/<n>/power` when the mapping binds a power data point.
//!
//! | Surface | Schema | Payload |
//! | --- | --- | --- |
//! | switch | `switch@1` | `{"on": <bool>}` |
//! | outlet | `outlet@1` | `{"on": <bool>, "in_use"?: <bool>}` |
//! | brightness | `brightness@1` | `{"level": 0.0..=1.0}` |
//! | color | `color@1` | `{"hue": 0..=360, "saturation": 0..=100}` |
//! | color_temp | `color_temp@1` | `{"kelvin": 1000..=20000}` |
//! | blind | `blind@1` | `{"position": 0.0..=1.0, "tilt"?: 0.0..=1.0}` |
//! | fan | `fan@1` | `{"on": <bool>, "speed"?: 0..=100}` |
//! | power | `power@1` | `{"watts": <number>, "volts"?, "amps"?}` |
//!
//! `blind@1` actuates a physical barrier and stays
//! [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical); every other
//! surface is [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard).
//!
//! # Mapping
//!
//! Tuya numbers its data points per product, so the mapping is configuration: see [`mapping`] for
//! the binding shape and [`DpMap::from_json`] for its JSON form. This crate ships no device
//! defaults, because a guessed data-point number would actuate the wrong surface.
//!
//! # Example
//!
//! ```
//! use totem_adapter_tuya::{
//!     DpBinding, DpMap, RequestPurpose, TotemSurface, TuyaCodec, TuyaEffect, TuyaInput,
//!     TuyaState, TuyaVersion,
//! };
//!
//! // One switchable channel on data point 1, and a power reading on data point 18 in deciwatts.
//! let map = DpMap::new(vec![
//!     DpBinding { dp: 1, surface: TotemSurface::Switch, field: None, channel: 0, scale: None, invert: false },
//!     DpBinding { dp: 18, surface: TotemSurface::Power, field: None, channel: 0, scale: None, invert: false },
//! ])
//! .expect("a valid mapping");
//! let codec = TuyaCodec::new(TuyaVersion::V33, map);
//!
//! // One decrypted status document; nothing this codec does not own is read.
//! let body = br#"{"devId":"abc123","dps":{"1":true,"18":304}}"#;
//!
//! // No network, no clock, no key: bytes in, effects out.
//! let (next, effects) = codec.reduce(
//!     &TuyaState::default(),
//!     TuyaInput::Poll { purpose: RequestPurpose::Status, body: body.to_vec() },
//! );
//!
//! assert!(next.polled);
//! assert_eq!(next.channels.len(), 1);
//! assert!(effects.iter().any(|effect| matches!(
//!     effect,
//!     TuyaEffect::EmitFact { key, schema, .. }
//!         if key.as_str() == "channel/0" && schema.as_str() == "switch@1"
//! )));
//!
//! // An unchanged reply produces no effects at all.
//! let (_, again) = codec.reduce(
//!     &next,
//!     TuyaInput::Poll { purpose: RequestPurpose::Status, body: body.to_vec() },
//! );
//! assert!(again.is_empty());
//! ```

#![forbid(unsafe_code)]

pub mod aes;
pub mod codec;
pub mod crc32;
pub mod discovery;
pub mod dps;
pub mod frame;
pub mod mapping;
pub mod md5;
pub mod net_policy;
pub mod session;

#[cfg(feature = "host")]
pub mod adapter;

pub use codec::{
    channel_view, is_critical_schema_tag, parse_command_payload, response_payload, surface_payload,
    ChannelView, CommandPatch, CommandPlan, QueryPayload, RequestPurpose, RequestShape, TuyaCodec,
    TuyaEffect, TuyaInput, TuyaState, WireRequest, ACCEPTED_SCHEMA_TAGS, BLIND_SCHEMA_TAG,
    BRIGHTNESS_SCHEMA_TAG, COLOR_SCHEMA_TAG, COLOR_TEMP_SCHEMA_TAG, CRITICAL_SCHEMA_TAGS,
    EMITTED_SCHEMA_TAGS, FAN_SCHEMA_TAG, MAX_IDENTIFIER_BYTES, OUTLET_SCHEMA_TAG, POWER_SCHEMA_TAG,
    SWITCH_SCHEMA_TAG,
};
pub use discovery::{
    catalog_rules_json, discovery_key, parse_announcement, parse_any_announcement,
    parse_encrypted_announcement, solicitation_packet, DiscoveredDevice, DiscoveryError,
    ADAPTER_ID, ANNOUNCEMENT_PORTS, DISCOVERY_KEY_SEED, ENCRYPTED_ANNOUNCEMENT_PORT,
    MDNS_SERVICE_TYPES, PLAINTEXT_ANNOUNCEMENT_PORT, SOLICITATION_PORT, SSDP_SERVICE_TYPES,
};
pub use dps::{DpValue, DpsError, StatusDocument, MAX_DP_COUNT, MAX_DP_ID, MAX_TEXT_BYTES};
pub use frame::{command, Frame, FrameError, FrameKind, Integrity, Retcode};
pub use mapping::{
    channel_key, hex_to_hue_saturation, hue_saturation_to_hex, parse_channel_key, parse_power_key,
    power_key, DpBinding, DpField, DpMap, DpScale, MapError, ResolvedBinding, TotemSurface,
    MAX_CHANNEL_INDEX, MAX_KELVIN, MIN_KELVIN,
};
pub use net_policy::{DEFAULT_TUYA_PORT, MAX_HOST_BYTES};
pub use session::{
    derive_session_key, negotiation_device_nonce, negotiation_finish_payload,
    negotiation_start_payload, open_frame, open_negotiation, parse_local_key, seal_negotiation,
    seal_request, NegotiationIntegrity, Opened, SessionError, SessionKeys, TuyaVersion,
    LOCAL_KEY_LEN, NONCE_LEN, VERSION_HEADER_LEN,
};

#[cfg(feature = "host")]
pub use adapter::{
    blind_schema, build_tuya_adapter, build_tuya_adapter_with_vault, color_schema,
    discover_tuya_devices, fan_schema, mapped_surfaces, outlet_schema, power_schema,
    schemas_for_surfaces, send_solicitation, surface_schema, tuya_schemas, validate_schemas,
    TuyaConfig, DEFAULT_DEVICE_CIDRS, DEFAULT_HEARTBEAT_INTERVAL, DEFAULT_POLL_INTERVAL,
    DEFAULT_REQUEST_TIMEOUT, MAX_FRAMES_PER_EXCHANGE, MAX_POLL_INTERVAL, MIN_POLL_INTERVAL,
};
