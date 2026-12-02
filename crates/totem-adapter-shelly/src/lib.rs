//! `totem-adapter-shelly`: a clean-room local adapter for Shelly Gen2/Gen3 devices.
//!
//! The adapter is a pure function, not a task. [`ShellyCodec`] turns one device status document
//! into [`ThingDelta`](totem_adapter_sdk::pure::ThingDelta)s and one bus command into the HTTP
//! request that performs it. It holds no credential, opens no socket, reads no clock and takes
//! no lock, so a recorded status document replays to exactly the same deltas as a live one.
//!
//! # Split of responsibility
//!
//! - **The codec** ([`codec`], always compiled) describes work as values: an
//!   [`HttpSpec`](totem_adapter_sdk::pure::HttpSpec) for the host to perform and deltas for the
//!   host to apply. It builds every key, path and query value from fixed literals plus a parsed
//!   numeric channel index, so no device-supplied string ever reaches a key or a URL.
//! - **The host** ([`host`], feature `host`) supplies everything a value cannot: the adapter's
//!   identity, the prefix it owns, the egress rule it may use, the opaque vault handle a static
//!   `Authorization` header is expanded from, the clock it polls on, and the single event loop
//!   that folds each response back into state.
//!
//! # Authentication
//!
//! Shelly Gen2+ devices protect their HTTP channel with RFC 7616 digest authentication
//! (SHA-256) and answer an unauthenticated request with `401` plus a challenge, which only the
//! host's own HTTP client can complete. What the host module can declare is a host-owned static
//! `Authorization: Basic <secret>` header, for a device or reverse proxy that accepts one; it is
//! never sent over a plaintext `http://` origin, and the codec never sees a credential.
//!
//! # One interpreter per family
//!
//! A [`PollInterpreter`](totem_adapter_sdk::PollInterpreter) accepts exactly one command
//! schema. That is why [`ShellyFamily`] exists and why one interpreter is mounted per family:
//! a cover keeps `cover@1`, which is
//! [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical), while
//! switches and dimmers stay on `switch@1`
//! ([`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard)) and a
//! dimmer adds `brightness@1`.
//!
//! What [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical) does is
//! narrow and specific: it is what makes the core
//! downgrade an unpinned path-glob `Allow` on a newly mounted thing to `Ask`. Denying a tainted
//! LLM request is a separate mechanism — the core denies such a request only when a matching
//! grant carries the `deny_tainted_llm` constraint, whatever the safety class of the schema.
//! A Critical emit on a thing the host has not pinned cannot suspend for `Ask`, so a cover must
//! be declared up front and pinned by the host rather than discovered by a poll.
//!
//! Every family also projects the meter readings a channel reports: `power.watts@1`,
//! `energy.kwh@1` and `temperature@1`, each as its own thing under the channel key.
//! `energy.kwh@1` carries a resettable cumulative counter, not a monotonic one: a device's
//! `aenergy.total` can be reset through `Switch.ResetCounters`, `Light.ResetCounters` or
//! `Cover.ResetCounters`.
//!
//! # Example
//!
//! ```
//! use totem_adapter_shelly::{ShellyCodec, ShellyState};
//! use totem_adapter_sdk::pure::{PollAdapter, ThingDelta};
//!
//! let codec = ShellyCodec::switch();
//! // One flat status document; every component this codec does not own is ignored.
//! let body = br#"{
//!     "sys": { "uptime": 10 },
//!     "pm1:0": { "id": 0, "apower": 10.0 },
//!     "switch:0": { "id": 0, "output": true, "apower": 12.5 }
//! }"#;
//!
//! // No network, no clock, no credential: bytes in, deltas out.
//! let (next, deltas) = codec.decode_poll(&ShellyState::default(), 200, body)?;
//!
//! let mut upserted: Vec<&str> = deltas
//!     .iter()
//!     .filter(|delta| matches!(delta, ThingDelta::Upsert { .. }))
//!     .map(|delta| delta.key().as_str())
//!     .collect();
//! upserted.sort_unstable();
//! assert_eq!(upserted, vec!["switch/0", "switch/0/power"]);
//!
//! // Readings this channel does not report are removed rather than left stale.
//! let mut removed: Vec<&str> = deltas
//!     .iter()
//!     .filter(|delta| matches!(delta, ThingDelta::Remove { .. }))
//!     .map(|delta| delta.key().as_str())
//!     .collect();
//! removed.sort_unstable();
//! assert_eq!(removed, vec!["switch/0/energy", "switch/0/temperature"]);
//!
//! assert_eq!(next.channels.len(), 1);
//! assert!(next.polled);
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

#![forbid(unsafe_code)]

pub mod codec;

#[cfg(feature = "host")]
pub mod host;

pub use codec::{
    channel_key, parse_channel_key, reading_key, ShellyChannel, ShellyCodec, ShellyCommand,
    ShellyFamily, ShellyReading, ShellyState, BRIGHTNESS_SCHEMA_TAG, COVER_SCHEMA_TAG,
    ENERGY_SCHEMA_TAG, MAX_CHANNEL_INDEX, POWER_SCHEMA_TAG, SWITCH_SCHEMA_TAG,
    TEMPERATURE_SCHEMA_TAG,
};

#[cfg(feature = "host")]
pub use host::{
    build_shelly_adapter, build_shelly_adapter_with_broker, build_shelly_interpreter,
    energy_kwh_schema, family_command_schema, power_watts_schema, shelly_schemas, ShellyConfig,
    DEFAULT_CLOCK_GLOB, DEFAULT_DEVICE_CIDRS,
};
