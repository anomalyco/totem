//! `totem-adapter-hvac`: a clean-room local HVAC and thermal-comfort adapter.
//!
//! The adapter is a function, not a task. [`HvacCodec`] turns one device reply into
//! [`HvacEffect`]s and one Totem Request into the request that performs it. It holds no socket,
//! reads no clock and takes no lock, so a recorded reply replays to exactly the same effects as a
//! live one.
//!
//! # Three local sources, zero cloud
//!
//! | Family | Transport | Wire |
//! | --- | --- | --- |
//! | Midea / MrCool / Carrier air conditioner | TCP 6444 | `0x5A5A` frame, `0xAA` body; v3 plaintext, v2 AES-128-ECB with a per-device token |
//! | Venstar ColorTouch / Explorer thermostat | HTTP 80 | JSON `GET /query/info`, `POST /control` |
//! | Thermal comfort | derived | Magnus dew point, NOAA heat index, absolute humidity, frost point, mould risk |
//!
//! Both device protocols are implemented from public descriptions, cited in each module. No code
//! was copied from Home Assistant, HACS, midea-local or any other project.
//!
//! # Split of responsibility
//!
//! - **The pure core** ([`aes`], [`midea`], [`venstar`], [`http`], [`comfort`], [`net_policy`],
//!   [`codec`], [`discovery`], always compiled) describes work as values: a [`WireRequest`] for
//!   the host to send and [`HvacEffect`]s for the host to apply. Keys are fixed-size values, keys
//!   are built only from literals, and every device-supplied number is range-checked.
//! - **The shell** ([`adapter`], feature `host`) supplies everything a value cannot: the
//!   connection, the LAN check, the vault handle a Midea v2 credential comes from, the poll
//!   interval and the single place effects are performed.
//!
//! # Totem surfaces
//!
//! | Key | Emitted | Accepted | Safety |
//! | --- | --- | --- | --- |
//! | `climate/0` | `thermostat@1`, `temperature@1`, `humidity@1` | `thermostat@1` | `Standard` |
//! | `comfort/0` | `thermal_comfort@1` | none | `Standard` |
//!
//! `comfort/0` is mounted only once both an indoor temperature and a humidity reading are known.
//! Locks, covers, valves and alarms are [`CRITICAL_SCHEMA_TAGS`] and the host refuses to register
//! any of them below `SafetyClass::Critical`; this adapter projects none of them today.
//!
//! # Example
//!
//! ```
//! use totem_adapter_hvac::{
//!     HvacCodec, HvacInput, HvacState, MideaFan, MideaMode, MideaStatus, MideaVersion,
//!     RequestPurpose,
//! };
//!
//! let codec = HvacCodec::midea(MideaVersion::V3);
//! let status = MideaStatus {
//!     power: true,
//!     mode: MideaMode::Cool,
//!     fan: MideaFan::Auto,
//!     target_celsius: 22.0,
//!     eco: false,
//!     swing: false,
//!     indoor_celsius: Some(23.0),
//!     outdoor_celsius: None,
//!     humidity_percent: Some(50.0),
//! };
//! let frame = totem_adapter_hvac::midea::build_status_frame(
//!     MideaVersion::V3,
//!     &status,
//!     None,
//! )
//! .unwrap();
//!
//! let (next, effects) = codec.reduce(
//!     &HvacState::default(),
//!     HvacInput::Poll {
//!         purpose: RequestPurpose::Status,
//!         body: frame,
//!     },
//! );
//!
//! assert!(next.climate_mounted);
//! assert!(effects.iter().any(|effect| matches!(
//!     effect,
//!     totem_adapter_hvac::HvacEffect::EmitFact { schema, .. }
//!         if schema.as_str() == "thermostat@1"
//! )));
//! ```

#![forbid(unsafe_code)]

pub mod aes;
pub mod codec;
pub mod comfort;
pub mod discovery;
pub mod http;
pub mod midea;
pub mod net_policy;
pub mod venstar;

#[cfg(feature = "host")]
pub mod adapter;

pub use codec::{
    climate_key, comfort_key, is_critical_schema_tag, parse_command_payload, ClimatePatch,
    ClimateState, CommandPlan, FanSpeed, HvacAction, HvacCodec, HvacEffect, HvacInput, HvacKind,
    HvacMode, HvacSnapshot, HvacState, RequestPurpose, WireRequest, CLIMATE_KEY, COMFORT_KEY,
    CRITICAL_SCHEMA_TAGS, HUMIDITY_SCHEMA_TAG, MAX_TARGET_CELSIUS, MIN_TARGET_CELSIUS,
    TEMPERATURE_SCHEMA_TAG, THERMAL_COMFORT_SCHEMA_TAG, THERMOSTAT_SCHEMA_TAG,
};
pub use comfort::{
    absolute_humidity_gm3, compute as compute_comfort, dew_point_celsius, frost_point_celsius,
    heat_index_celsius, mold_risk, ComfortError, MoldRisk, ThermalComfort, MAX_HUMIDITY_PERCENT,
    MAX_TEMPERATURE_CELSIUS, MIN_HUMIDITY_PERCENT, MIN_TEMPERATURE_CELSIUS,
};
pub use discovery::{
    catalog_rules_json, ADAPTER_ID, MDNS_SERVICE_TYPES, MIDEA_LAN_PORT, SSDP_SERVICE_TYPES,
    VENSTAR_HTTP_PORT,
};
pub use http::{HttpError, HttpRequest, HttpResponse, HttpVerb};
pub use midea::{
    build_ack_frame, build_control, build_query, build_status_frame, parse_control_frame,
    parse_reply, sanitize_text, MideaCommand, MideaError, MideaFan, MideaKeys, MideaMode,
    MideaReply, MideaStatus, MideaVersion, APPLIANCE_AC, BODY_SYNC, FRAME_SYNC, MAX_BODY_BYTES,
    MAX_TARGET_CELSIUS as MIDEA_MAX_TARGET_CELSIUS, MESSAGE_CONTROL, MESSAGE_QUERY, MESSAGE_STATUS,
    MIN_TARGET_CELSIUS as MIDEA_MIN_TARGET_CELSIUS, TARGET_STEP_CELSIUS,
};
pub use net_policy::{
    is_lan_ipv4_octets, parse_ipv4_octets, validate_host, validate_port, HostKind, NetPolicyError,
    DEFAULT_MIDEA_PORT, DEFAULT_VENSTAR_PORT, MAX_HOST_BYTES,
};
pub use venstar::{
    celsius_to_fahrenheit, control_body, fahrenheit_to_celsius, parse_control_reply, parse_info,
    VenstarCommand, VenstarControlReply, VenstarError, VenstarInfo, VenstarMode, VenstarUnit,
    CONTROL_PATH, INFO_PATH,
};

#[cfg(feature = "host")]
pub use adapter::{
    build_hvac_adapter, build_hvac_adapter_with_vault, comfort_schema, hvac_schemas,
    validate_schemas, HvacConfig, HvacTarget, DEFAULT_HVAC_CIDRS, DEFAULT_POLL_INTERVAL,
    DEFAULT_REQUEST_TIMEOUT, MAX_POLL_BACKOFF_STEPS, MAX_POLL_INTERVAL, MIN_POLL_INTERVAL,
};
