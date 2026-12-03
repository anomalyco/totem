//! `totem-adapter-solar`: a clean-room local adapter for solar gateways, inverters and smart
//! meters.
//!
//! The adapter is a function, not a task. [`SolarCodec`] turns one decoded device reply into
//! [`SolarEffect`](codec::SolarEffect)s and describes the next request the host should make. It
//! holds no credential, opens no socket, reads no clock and takes no lock, so a recorded reply
//! replays to exactly the same effects as a live one.
//!
//! # Three local protocols, zero cloud
//!
//! | Dialect | Transport | Port | Authentication |
//! | --- | --- | --- | --- |
//! | [`SolarDialect::Envoy`] | local HTTP(S) JSON, `/production.json` and `/ivp/meters/readings` | 443 or 80 | bearer token from the vault, optional pinned local CA |
//! | [`SolarDialect::SunSpec`] | Modbus TCP, function code `0x03`, SunSpec models 101/102/103 and 201–204 | 502 or 1502 | none |
//! | [`SolarDialect::Dsmr`] | one DSMR P1 telegram per poll, CRC-16 verified | bridge port | none |
//!
//! Every protocol is implemented from public specifications, cited in each module: [`envoy`],
//! [`modbus`] with [`sunspec`], and [`dsmr`]. No code was copied from any other project.
//!
//! # Split of responsibility
//!
//! - **The pure core** ([`codec`], [`envoy`], [`modbus`], [`sunspec`], [`dsmr`], [`net_policy`],
//!   [`sanitize`], [`discovery`], always compiled) describes work as values: a
//!   [`WireRequest`](codec::WireRequest) for the host to perform and
//!   [`SolarEffect`](codec::SolarEffect)s for the host to apply. It builds every request target
//!   from fixed literals plus validated configuration, so no device-supplied string ever reaches
//!   a URL, a key or a schema tag.
//! - **The shell** ([`adapter`], feature `host`) supplies everything a value cannot: the
//!   connection, the LAN check, the vault handle a bearer token comes from, the poll interval and
//!   the single place effects are performed.
//!
//! # Totem surfaces
//!
//! | Channel | Key | Schemas |
//! | --- | --- | --- |
//! | photovoltaic production | `production` | `power@1`, `energy@1` |
//! | site consumption | `consumption` | `power@1`, `energy@1` |
//! | grid import | `grid-import` | `power@1`, `energy@1` |
//! | grid export | `grid-export` | `power@1`, `energy@1` |
//! | signed grid power | `grid-net` | `power@1`, `energy@1` |
//! | home battery | `battery` | `power@1`, `battery@1` |
//!
//! `power@1` and `energy@1` use the payload shape and the `role` vocabulary
//! `totem-adapter-energy` already defines, so a meter mounted here can be bound to an energy role
//! by path glob and integrated with no translation layer. This adapter is read-only: it accepts
//! no Request schema and every surface stays
//! [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard).
//!
//! # Example
//!
//! ```
//! use totem_adapter_solar::{SolarCodec, SolarInput, SolarState};
//!
//! let codec = SolarCodec::envoy();
//! // One `/production.json` document; nothing this codec does not own is read.
//! let body = br#"{
//!     "production":  [{ "type": "inverters", "wNow": 1234.5, "whLifetime": 1234567.0 }],
//!     "consumption": [{ "type": "eim", "wNow": 1802.3, "whLifetime": 3456789.0 }],
//!     "storage":     [{ "type": "acb", "wNow": -120.0, "percentFull": 80 }]
//! }"#;
//!
//! // No network, no clock, no credential: bytes in, effects out.
//! let (next, effects) = codec.reduce(
//!     &SolarState::default(),
//!     SolarInput::EnvoyProduction { body: body.to_vec() },
//! );
//!
//! assert!(next.polled);
//! assert_eq!(next.channels.len(), 3);
//! assert!(effects.iter().any(|effect| matches!(
//!     effect,
//!     totem_adapter_solar::SolarEffect::EmitFact { key, schema, .. }
//!         if key.as_str() == "production" && schema.as_str() == "power@1"
//! )));
//!
//! // An unchanged reply produces no effects at all.
//! let (_, again) = codec.reduce(
//!     &next,
//!     SolarInput::EnvoyProduction { body: body.to_vec() },
//! );
//! assert!(again.is_empty());
//! ```

#![forbid(unsafe_code)]

pub mod codec;
pub mod discovery;
pub mod dsmr;
pub mod envoy;
pub mod modbus;
pub mod net_policy;
pub mod sanitize;
pub mod sunspec;

#[cfg(feature = "host")]
pub mod adapter;

pub use codec::{
    channel_key, is_critical_schema_tag, parse_channel_key, ChannelSnapshot, DeviceIdentity,
    MeterRole, RequestPurpose, SolarChannel, SolarCodec, SolarDialect, SolarEffect, SolarInput,
    SolarRole, SolarState, SunSpecScan, WireRequest, BATTERY_SCHEMA_TAG, CRITICAL_SCHEMA_TAGS,
    DEFAULT_MODBUS_UNIT_ID, DEFAULT_SUNSPEC_BASE, ENERGY_SCHEMA_TAG, MAX_ENERGY_KWH,
    MAX_POWER_WATTS, MAX_SCAN_EXCHANGES, POWER_SCHEMA_TAG,
};
pub use discovery::{
    catalog_rules_json, unverified_catalog_rules_json, ADAPTER_ID, ENVOY_MAC_OUI_HINTS,
    MDNS_SERVICE_TYPES, SSDP_SERVICE_TYPES, UNVERIFIED_MDNS_SERVICE_TYPES,
};
pub use net_policy::{
    DEFAULT_DSMR_PORT, DEFAULT_ENVOY_HTTPS_PORT, DEFAULT_ENVOY_HTTP_PORT, DEFAULT_MODBUS_PORT,
};

#[cfg(feature = "host")]
pub use adapter::{
    battery_schema, build_solar_adapter, build_solar_adapter_with_vault, energy_schema,
    power_schema, solar_schemas, validate_schemas, BearerToken, SolarConfig, DEFAULT_DEVICE_CIDRS,
    DEFAULT_POLL_INTERVAL, DEFAULT_REQUEST_TIMEOUT, MAX_POLL_BACKOFF_STEPS, MAX_POLL_INTERVAL,
    MAX_STALE_POLLS, MIN_POLL_INTERVAL,
};
