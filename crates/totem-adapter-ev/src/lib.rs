//! `totem-adapter-ev`: a clean-room local adapter for EV chargers.
//!
//! The adapter is a function, not a task. [`EvCodec`] turns one decoded charger message into
//! [`EvEffect`](codec::EvEffect)s and one Totem Request into the wire message that performs it. It
//! holds no credential, opens no socket, reads no clock and takes no lock, so a recorded exchange
//! replays to exactly the same effects as a live one.
//!
//! # Two local protocols, zero cloud
//!
//! | Transport | Shape | Wire | Authentication |
//! | --- | --- | --- | --- |
//! | [`EvTransport::Ocpp16j`] | listens; the charge point dials in | OCPP-J 1.6 CALL / CALLRESULT / CALLERROR over an RFC 6455 WebSocket | none (OCPP 1.6 has no transport security) |
//! | [`EvTransport::OpenEvse`] | polls | HTTP JSON: `GET /status`, `POST /override`, `GET /rapi` | HTTP Basic, when the unit has a web password |
//!
//! Both are implemented from public protocol descriptions, cited in each module: [`ws`] and
//! [`ocpp`] for the central-system side, [`openevse`] and [`http`] for the gateway side. No code was
//! copied from any other project.
//!
//! # Split of responsibility
//!
//! - **The pure core** ([`base64`], [`sha1`], [`http`], [`ws`], [`ocpp`], [`openevse`], [`codec`],
//!   [`net_policy`], [`discovery`], always compiled) describes work as values: a frame to write, a
//!   request to send, effects for the host to apply. It builds every key, target and payload from
//!   fixed literals plus parsed numbers, so no device-supplied string ever reaches a key, a URL or
//!   a command.
//! - **The shell** ([`adapter`], feature `host`) supplies everything a value cannot: the listener,
//!   the connection, the LAN check, the vault handle a credential comes from, the poll interval and
//!   the single place effects are performed.
//!
//! # Totem surfaces
//!
//! | Key | Emitted | Accepted |
//! | --- | --- | --- |
//! | `charger/<n>` | `ev_charger@1`, `switch@1` | `ev_charger@1`, `switch@1` |
//! | `charger/<n>/power` | `power@1` | — |
//! | `charger/<n>/energy` | `energy@1` | — |
//!
//! `ev_charger@1` carries the canonical `state` (`available`, `preparing`, `charging`,
//! `suspended`, `finishing`, `faulted`), the measured `current_amps`, the charger's `max_amps`,
//! the `session_kwh` and, when this adapter has installed one, `limit_amps` or `limit_watts`.
//! `switch@1` is the enable/pause surface. `power@1` and `energy@1` carry the `ev_charger` energy
//! role so [`totem-adapter-energy`](https://docs.rs/totem-adapter-energy) can bind them without
//! extra configuration.
//!
//! Every schema is [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard):
//! an EV charger is a load, not a barrier. What makes it safe is the envelope in the pure core —
//! a limit outside `[min_amps, cap]` is refused before a byte is written — and
//! [`CRITICAL_SCHEMA_TAGS`](codec::CRITICAL_SCHEMA_TAGS), which stops a future barrier surface
//! from being registered below
//! [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical).
//!
//! # Example
//!
//! ```
//! use totem_adapter_ev::{codec, EvCodec, EvInput, EvState, EvTransport};
//!
//! let codec = EvCodec::new(EvTransport::OpenEvse);
//! // One /status document; nothing this codec does not own is read.
//! let body = br#"{"state":3,"amp":16000,"voltage":230,"max_current":32,"session_energy":25034}"#;
//!
//! // No network, no clock, no credential: bytes in, effects out.
//! let (next, effects) = codec.reduce(&EvState::default(), EvInput::OpenEvseStatus { body: body.to_vec() });
//!
//! assert!(next.polled);
//! assert!(effects.iter().any(|effect| matches!(
//!     effect,
//!     codec::EvEffect::EmitFact { key, schema, .. }
//!         if key.as_str() == "charger/1" && schema.as_str() == "ev_charger@1"
//! )));
//!
//! // An unchanged reply produces no effects at all.
//! let (_, again) = codec.reduce(&next, EvInput::OpenEvseStatus { body: body.to_vec() });
//! assert!(again.is_empty());
//! ```

#![forbid(unsafe_code)]

pub mod base64;
pub mod codec;
pub mod discovery;
pub mod http;
pub mod net_policy;
pub mod ocpp;
pub mod openevse;
pub mod sha1;
pub mod ws;

#[cfg(feature = "host")]
pub mod adapter;

pub use codec::{
    connector_accepted_tags, connector_emitted_tags, connector_key, energy_key, energy_payload,
    ev_charger_payload, is_critical_schema_tag, is_valid_id_tag, parse_connector_key,
    parse_sub_key, power_key, power_payload, ChargerState, ConnectorState, EvCodec, EvEffect,
    EvInput, EvState, EvTransport, HttpPlan, Limit, OcppCallPlan, OcppOutcome, PendingCommand,
    SubSurface, WirePurpose, CRITICAL_SCHEMA_TAGS, DEFAULT_HEARTBEAT_INTERVAL_S,
    DEFAULT_NOMINAL_VOLTAGE, DEFAULT_PHASES, DEFAULT_STACK_LEVEL, ENERGY_ROLE, ENERGY_SCHEMA_TAG,
    EV_CHARGER_SCHEMA_TAG, MAX_AMPS_CEILING, MAX_CONNECTOR_ID, MAX_ENERGY_KWH, MAX_POWER_WATTS,
    MAX_VOLTS, MIN_AMPS, POWER_SCHEMA_TAG, PROFILE_ID_BASE, SWITCH_SCHEMA_TAG,
};
pub use discovery::{
    catalog_rules_json, parse_txt, DiscoveredCharger, DiscoveryError, ADAPTER_ID,
    MDNS_INSTANCE_PREFIXES, MDNS_SERVICE_TYPES, SSDP_SERVICE_TYPES,
};
pub use net_policy::{DEFAULT_OCPP_PORT, DEFAULT_OPENEVSE_PORT};
pub use ocpp::{ErrorCode, OcppFrame, RemoteStatus};
pub use openevse::{EvseState, OpenEvseStatus, OverrideState, RapiCommand, RapiOutcome};
pub use ws::{Frame, Opcode, UpgradeRequest};

#[cfg(feature = "host")]
pub use adapter::{
    build_ev_adapter, build_ev_adapter_with_vault, energy_schema, ev_charger_schema, ev_schemas,
    power_schema, validate_schemas, EvConfig, OpenEvseCredentials, DEFAULT_DEVICE_CIDRS,
    DEFAULT_POLL_INTERVAL, DEFAULT_REQUEST_TIMEOUT, MAX_POLL_INTERVAL, MIN_POLL_INTERVAL,
};
