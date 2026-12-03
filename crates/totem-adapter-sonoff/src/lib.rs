//! `totem-adapter-sonoff`: a clean-room local adapter for Sonoff LAN / eWeLink DIY devices.
//!
//! The adapter is a function, not a task. [`SonoffCodec`] turns one device reply into
//! [`SonoffEffect`]s and one Totem Request into the JSON document that performs it. It holds no
//! socket and reads no clock; the only secret it holds is the 16-byte AES key derived from the
//! device key, and a recorded exchange replays to exactly the same effects as a live one.
//!
//! # One local protocol, zero cloud
//!
//! Sonoff DIY devices expose a small HTTP/1.1 service on **port 8081**. Every operation is a
//! `POST` to a fixed path:
//!
//! | Path | Purpose |
//! | --- | --- |
//! | `/zeroconf/info` | read switch, gang, dimmer, power and TH state |
//! | `/zeroconf/switch` | set a single relay |
//! | `/zeroconf/switches` | set one gang of a multi-gang device |
//! | `/zeroconf/dimmable` | set a dimmer level |
//! | `/zeroconf/sledonline` | set the network indicator LED |
//!
//! A sealed device wraps `data` in AES-128-CBC with the key `MD5(devicekey)` and carries a
//! base64 IV beside it. The device key comes strictly from a `secret://` vault handle; the raw
//! key is never retained and never logged. Nothing in this crate contacts a cloud endpoint.
//!
//! # Split of responsibility
//!
//! - **The pure core** ([`aes`], [`md5`], [`http`], [`codec`], [`net_policy`], [`discovery`],
//!   always compiled) describes work as values: a [`WireRequest`] for the host to send and
//!   [`SonoffEffect`]s for the host to apply. It builds every key, request target and JSON field
//!   from fixed literals plus parsed numbers, so no device-supplied string reaches a key, a URL or
//!   a command.
//! - **The shell** ([`adapter`], feature `host`) supplies what a value cannot: the connection, the
//!   LAN check, the vault handle, a fresh IV, the poll interval and the one place effects happen.
//!
//! # Totem surfaces
//!
//! | Family | Key | Schemas |
//! | --- | --- | --- |
//! | single relay | `switch/<n>` | `switch@1` |
//! | multi-gang relay | `outlet/<n>` | `outlet@1` |
//! | dimmer | `brightness/<n>` | `brightness@1` |
//! | energy reading | `power/<n>` | `power@1` |
//! | TH sensor | `temperature/<n>`, `humidity/<n>` | `temperature@1`, `humidity@1` |
//!
//! # Example
//!
//! ```
//! use totem_adapter_sonoff::{SonoffCodec, SonoffEffect, SonoffInput, SonoffState};
//!
//! let codec = SonoffCodec::plain("1000test");
//! let body = br#"{"seq":1,"error":0,"data":{"switch":"on","power":"12.5","voltage":"230.1","current":"0.05"}}"#;
//!
//! // No network, no clock, no credential: bytes in, effects out.
//! let (next, effects) = codec.reduce(
//!     &SonoffState::default(),
//!     SonoffInput::Poll { endpoint: totem_adapter_sonoff::SonoffEndpoint::Info, body: body.to_vec() },
//! );
//!
//! assert!(next.polled);
//! assert!(effects.iter().any(|effect| matches!(
//!     effect,
//!     SonoffEffect::EmitFact { key, schema, .. }
//!         if key.as_str() == "switch/0" && schema.as_str() == "switch@1"
//! )));
//!
//! // An unchanged reply produces no further Facts.
//! let (_, again) = codec.reduce(
//!     &next,
//!     SonoffInput::Poll { endpoint: totem_adapter_sonoff::SonoffEndpoint::Info, body: body.to_vec() },
//! );
//! assert!(again.is_empty());
//! ```

#![forbid(unsafe_code)]

pub mod aes;
pub mod codec;
pub mod discovery;
pub mod http;
pub mod md5;
pub mod net_policy;

#[cfg(feature = "host")]
pub mod adapter;

pub use codec::{
    brightness_key, humidity_key, is_critical_schema_tag, outlet_key, parse_thing_key, power_key,
    sanitize_text, switch_key, temperature_key, ChannelPatch, ChannelState, CommandPlan,
    PowerReading, SonoffCodec, SonoffEffect, SonoffEndpoint, SonoffInput, SonoffKey, SonoffState,
    SonoffTarget, WireRequest, BRIGHTNESS_SCHEMA_TAG, CRITICAL_SCHEMA_TAGS, HUMIDITY_SCHEMA_TAG,
    MAX_GANG_INDEX, OUTLET_SCHEMA_TAG, POWER_SCHEMA_TAG, SWITCH_SCHEMA_TAG, TEMPERATURE_SCHEMA_TAG,
};
pub use discovery::{
    catalog_rules_json, matches_service_type, parse_announcement, parse_txt_pairs,
    parse_txt_records, DiscoveredDevice, DiscoveryError, ADAPTER_ID, MAX_TXT_VALUE_BYTES,
    MDNS_SERVICE_TYPE, MDNS_SERVICE_TYPES, SSDP_SERVICE_TYPES,
};
pub use net_policy::{HostKind, NetPolicyError, DEFAULT_SONOFF_PORT};

#[cfg(feature = "host")]
pub use adapter::{
    build_sonoff_adapter, build_sonoff_adapter_with_vault, mdns_service_type, outlet_schema,
    power_schema, sonoff_schemas, validate_schemas, SonoffConfig, DEFAULT_DEVICE_CIDRS,
    DEFAULT_POLL_INTERVAL, DEFAULT_REQUEST_TIMEOUT, MAX_POLL_INTERVAL, MIN_POLL_INTERVAL,
};
