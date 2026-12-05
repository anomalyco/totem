//! `totem-adapter-nest`: a clean-room Google Nest Smart Device Management (SDM) adapter.
//!
//! The adapter is a function, not a task. [`NestCodec`] turns one SDM device document or one
//! Cloud Pub/Sub pull batch into [`NestEffect`]s, and one Totem Request into the Google API
//! command documents that perform it. It holds no credential, opens no socket, reads no clock and
//! takes no lock, so a recorded cloud reply replays to exactly the same effects as a live one.
//!
//! # Two cloud surfaces, one credential
//!
//! | Surface | Wire | Authentication |
//! | --- | --- | --- |
//! | Smart Device Management REST | JSON over HTTPS (`GET /v1/enterprises/{project}/devices`, `POST ...:executeCommand`) | OAuth 2.0 bearer token |
//! | Cloud Pub/Sub pull | JSON over HTTPS (`POST /v1/{subscription}:pull`, `:acknowledge`) | OAuth 2.0 bearer token |
//!
//! Both calls are made through the host-owned [`totem-adapter-vault`] `EgressBroker`, which
//! expands an opaque `secret://` handle with the sealed OAuth 2.0 access token (refreshing it
//! through `HttpOAuthRefresher` when needed). No raw token, refresh token or client secret ever
//! appears in configuration, a request document, a log line or this crate's memory.
//!
//! # Split of responsibility
//!
//! - **The pure core** ([`sdm`], [`pubsub`], [`codec`], [`discovery`], always compiled) describes
//!   work as values: a [`WireRequest`](codec::WireRequest) for the shell to send and
//!   [`NestEffect`]s for the shell to apply. Every device id, trait name and command field is
//!   parsed from fixed literals plus validated numbers, so no cloud-supplied string ever reaches
//!   a Thing key, a request target or a command name.
//! - **The shell** ([`adapter`], feature `host`) supplies everything a value cannot: the HTTPS
//!   exchange through the vault egress broker, the poll and Pub/Sub timers, the adapter state
//!   lock and the single place effects are performed.
//!
//! # Totem surfaces
//!
//! | Nest device | Key | Schemas |
//! | --- | --- | --- |
//! | `sdm.devices.types.THERMOSTAT` | `thermostat/<n>` | `thermostat@1`, `temperature@1`, `humidity@1` |
//! | `sdm.devices.types.CAMERA` / `DOORBELL` / `DISPLAY` | `camera/<n>` | `motion@1`, `detection@1`, `doorbell.ring@1`, `sound@1` |
//!
//! Keys carry a bounded slot number assigned by the codec, never the cloud device id, so a
//! hostile or renamed device cannot escape the adapter's owned prefix. Every schema this adapter
//! publishes is [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard):
//! a thermostat setpoint and a camera event are ordinary, reversible surfaces. The codec still
//! carries the [`CRITICAL_SCHEMA_TAGS`] guard so a future barrier surface cannot be mounted as
//! standard by accident.
//!
//! # Example
//!
//! ```
//! use totem_adapter_nest::{NestCodec, NestEffect, NestInput, NestState};
//!
//! let codec = NestCodec::new("example-project").expect("a valid project id");
//! let body = br#"{"devices":[{
//!     "name":"enterprises/example-project/devices/thermo-1",
//!     "type":"sdm.devices.types.THERMOSTAT",
//!     "traits":{
//!         "sdm.devices.traits.Temperature":{"ambientTemperatureCelsius":21.5},
//!         "sdm.devices.traits.ThermostatMode":{"mode":"HEAT"}
//!     }
//! }]}"#;
//!
//! // No network, no clock, no credential: bytes in, effects out.
//! let (next, effects) = codec.reduce(
//!     &NestState::default(),
//!     NestInput::Devices { body: body.to_vec() },
//! );
//!
//! assert!(next.polled);
//! assert!(effects.iter().any(|effect| matches!(
//!     effect,
//!     NestEffect::EmitFact { key, schema, .. }
//!         if key.as_str() == "thermostat/0" && schema.as_str() == "temperature@1"
//! )));
//!
//! // An unchanged document produces no state facts at all.
//! let (_, again) = codec.reduce(
//!     &next,
//!     NestInput::Devices { body: body.to_vec() },
//! );
//! assert!(again.is_empty());
//! ```

#![forbid(unsafe_code)]

pub mod codec;
pub mod discovery;
pub mod pubsub;
pub mod sdm;

#[cfg(feature = "host")]
pub mod adapter;

pub use codec::{
    backoff_delay_ms, is_critical_schema_tag, NestCodec, NestDeviceKind, NestEffect, NestError,
    NestInput, NestState, RequestPurpose, RequestTarget, SdmCommand, WireMethod, WireRequest,
    CRITICAL_SCHEMA_TAGS, DEFAULT_MAX_MESSAGES, DETECTION_SCHEMA_TAG, DOORBELL_RING_SCHEMA_TAG,
    HUMIDITY_SCHEMA_TAG, MAX_DEVICES, MAX_FAN_TIMER_SECONDS, MAX_MESSAGES, MAX_SETPOINT_CELSIUS,
    MIN_SETPOINT_CELSIUS, MOTION_SCHEMA_TAG, SOUND_SCHEMA_TAG, TEMPERATURE_SCHEMA_TAG,
    THERMOSTAT_SCHEMA_TAG,
};
pub use discovery::{catalog_rules_json, ADAPTER_ID, MDNS_SERVICE_TYPES, SSDP_SERVICE_TYPES};
pub use pubsub::{
    decode_base64, encode_base64, parse_pull_response, PubSubError, PullBatch, PullMessage,
    MAX_MESSAGE_BYTES, MAX_PULL_BODY_BYTES,
};
pub use sdm::{
    merge_traits, parse_device_list, parse_traits_reply, valid_timestamp, valid_uuid,
    validate_project_id, DeviceKind, DeviceList, DeviceRef, DeviceResource, EcoMode, FanTimerMode,
    HvacStatus, ResourceEvent, SdmError, ThermostatMode, ThermostatTraits, MAX_AMBIENT_CELSIUS,
    MIN_AMBIENT_CELSIUS,
};

#[cfg(feature = "host")]
pub use adapter::{
    build_nest_adapter, build_nest_adapter_with_broker, detection, detection_schema, doorbell_ring,
    doorbell_ring_schema, humidity, humidity_schema, motion, motion_schema, nest_schemas, nest_schemas_with_history, sound,
    sound_schema, temperature, temperature_schema, thermostat, thermostat_schema, validate_schemas,
    NestConfig, DEFAULT_API_BASE_URL, DEFAULT_POLL_INTERVAL, DEFAULT_PUBSUB_BASE_URL,
    DEFAULT_PUBSUB_POLL_INTERVAL, DEFAULT_REQUEST_TIMEOUT, MAX_POLL_INTERVAL, MAX_REQUEST_TIMEOUT,
    MIN_POLL_INTERVAL, MIN_PUBSUB_POLL_INTERVAL,
};
