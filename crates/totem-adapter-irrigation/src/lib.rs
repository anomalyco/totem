//! `totem-adapter-irrigation`: a clean-room local adapter for OpenSprinkler irrigation
//! controllers.
//!
//! The adapter is a function, not a task. [`IrrigationCodec`] turns one decoded controller reply
//! into [`IrrigationEffect`](codec::IrrigationEffect)s and one Totem Request into the HTTP target
//! that performs it. It holds no credential, opens no socket, reads no clock and takes no lock, so
//! a recorded reply replays to exactly the same effects as a live one.
//!
//! # Local HTTP/JSON, zero cloud
//!
//! | Endpoint | Read or write | What it carries |
//! | --- | --- | --- |
//! | `/js` | read | per-zone open/closed bits and the zone count |
//! | `/jc` | read | controller variables: rain delay, sensors, per-zone program status |
//! | `/jn` | read | zone names and the zone-disabled bitfields |
//! | `/jo` | read | options: watering level, sensor type, master zone indices |
//! | `/cm?sid=N&en=1&t=SEC` | write | open one zone for a bounded run; `en=0` closes it |
//! | `/cv?rsn=1` | write | stop every running and queued zone |
//! | `/cv?rd=HRS` | write | set (or with `0`, clear) a rain delay |
//!
//! Every call carries the device password as the lowercase MD5 hash the firmware requires, and
//! that hash comes from `totem-adapter-vault` through an opaque `secret://` handle. The codec
//! never sees it: it builds the parameter list, and the shell appends the digest.
//!
//! Everything here is implemented from the vendor's public API reference, cited in each module:
//! [`opensprinkler`] for the endpoints and documents, [`http`] for the transport subset, [`md5`]
//! for the password digest and [`net_policy`] for the LAN rule. No code was copied from any other
//! project.
//!
//! # Split of responsibility
//!
//! - **The pure core** ([`md5`], [`net_policy`], [`http`], [`opensprinkler`], [`codec`],
//!   [`discovery`], always compiled) describes work as values: a
//!   [`WireRequest`](opensprinkler::WireRequest) for the host to send and
//!   [`IrrigationEffect`](codec::IrrigationEffect)s for the host to apply. It builds every key,
//!   request target and JSON field from fixed literals plus parsed numbers, so no device-supplied
//!   string ever reaches a key, a URL or a command.
//! - **The shell** ([`adapter`], feature `host`) supplies everything a value cannot: the
//!   connection, the LAN check, the vault handle the password comes from, the poll interval and
//!   the single place effects are performed.
//!
//! # Totem surfaces
//!
//! | Thing | Key | Schemas |
//! | --- | --- | --- |
//! | one irrigation zone | `zones/<n>` | emits `valve@1`, accepts `valve@1` and `valve.request@1` |
//! | the controller | `controller` | emits `irrigation.status@1`, accepts `irrigation.control@1` |
//!
//! A zone's `valve@1` payload carries `active`, `in_use`, `set_duration_secs`,
//! `remaining_duration_secs` and `valve_type: "irrigation"`, plus the field names the HomeKit
//! Bridge projection reads for the same `Valve` (`D0`) and linked `Irrigation System` (`CF`)
//! services — both are projected from one `valve@1` Thing.
//!
//! Every actuatable schema is [`CRITICAL_SCHEMA_TAGS`] and the host refuses to register any of
//! them below [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical),
//! because opening a valve releases water into a yard. `irrigation.status@1` is read-only
//! telemetry and stays standard.
//!
//! # The run-duration bound
//!
//! A manual run is the one command that can flood a yard, so it is bounded twice: a request above
//! the configured cap (default [`DEFAULT_MAX_RUN_SECS`], one hour) is clamped to it and reported
//! with a `duration_capped` diagnostic, and the cap itself is clamped to [`HARD_MAX_RUN_SECS`].
//! A request that names no duration runs for [`DEFAULT_RUN_SECS`]. Closing a zone and stopping
//! every zone are never bounded.
//!
//! # Example
//!
//! ```
//! use totem_adapter_irrigation::{
//!     IrrigationCodec, IrrigationEffect, IrrigationInput, IrrigationState, RequestPurpose,
//! };
//!
//! let codec = IrrigationCodec::new();
//! // One controller reply; nothing this codec does not own is read.
//! let body = br#"{"sn":[1,0,0,0,0,0,0,0],"nstations":8}"#;
//!
//! // No network, no clock, no credential: bytes in, effects out.
//! let (next, effects) = codec.reduce(
//!     &IrrigationState::default(),
//!     IrrigationInput::Poll { purpose: RequestPurpose::StationStatus, body: body.to_vec() },
//! );
//!
//! assert!(next.polled);
//! assert_eq!(next.zones.len(), 8);
//! assert!(effects.iter().any(|effect| matches!(
//!     effect,
//!     IrrigationEffect::EmitFact { key, schema, .. }
//!         if key.as_str() == "zones/0" && schema.as_str() == "valve@1"
//! )));
//!
//! // An unchanged reply produces no effects at all.
//! let (_, again) = codec.reduce(
//!     &next,
//!     IrrigationInput::Poll { purpose: RequestPurpose::StationStatus, body: body.to_vec() },
//! );
//! assert!(again.is_empty());
//! ```

#![forbid(unsafe_code)]

pub mod codec;
pub mod discovery;
pub mod http;
pub mod md5;
pub mod net_policy;
pub mod opensprinkler;

#[cfg(feature = "host")]
pub mod adapter;

pub use codec::{
    controller_key, controller_payload, is_controller_key, is_critical_schema_tag,
    parse_valve_payload, parse_zone_key, valve_payload, zone_key, CommandPatch, CommandPlan,
    ControllerState, IrrigationCodec, IrrigationEffect, IrrigationInput, IrrigationState,
    ValveCommand, ZoneState, CONTROLLER_KEY, CRITICAL_SCHEMA_TAGS, DEFAULT_MAX_RAIN_DELAY_HOURS,
    DEFAULT_MAX_RUN_SECS, DEFAULT_RUN_SECS, HARD_MAX_RAIN_DELAY_HOURS, HARD_MAX_RUN_SECS,
    IRRIGATION_CONTROL_SCHEMA_TAG, IRRIGATION_STATUS_SCHEMA_TAG, MIN_RUN_SECS, SLOW_REFRESH_POLLS,
    VALVE_REQUEST_SCHEMA_TAG, VALVE_SCHEMA_TAG, VALVE_TYPE_IRRIGATION, ZONE_SEGMENT,
};
pub use discovery::{
    catalog_rules_json, looks_like_opensprinkler, matched_probe_keys, parse_probe_response,
    probe_request, DiscoveryError, ProbedController, ADAPTER_ID, MDNS_SERVICE_TYPES,
    MIN_PROBE_KEYS, PROBE_KEYS, PROBE_PATH, SSDP_SERVICE_TYPES,
};
pub use md5::{is_md5_hex, md5, md5_hex, normalize_md5_hex, DIGEST_LEN, MD5_HEX_LEN};
pub use net_policy::{DEFAULT_HTTP_PORT, MAX_HOST_BYTES};
pub use opensprinkler::{
    bit_set, controller_request, manual_run_request, options_request, parse_controller,
    parse_options, parse_result, parse_station_names, parse_station_status, rain_delay_request,
    result_meaning, sanitize_text, station_names_request, station_status_request, stop_all_request,
    ControllerDoc, OptionsDoc, OsError, ProgramStatus, RequestPurpose, StationNamesDoc,
    StationStatusDoc, WireRequest, CHANGE_VARIABLES_PATH, CONTROLLER_PATH, MANUAL_PROGRAM_ID,
    MANUAL_RUN_PATH, MAX_DEVICE_RAIN_DELAY_HOURS, MAX_DEVICE_RUN_SECS, MAX_STATIONS,
    MAX_STATION_INDEX, MAX_TEXT_BYTES, MAX_WATER_LEVEL_PCT, OPTIONS_PATH, PASSWORD_PARAM,
    RESULT_SUCCESS, RESULT_UNAUTHORIZED, SENSOR_TYPE_RAIN, STATION_NAMES_PATH, STATION_STATUS_PATH,
};

#[cfg(feature = "host")]
pub use adapter::{
    build_irrigation_adapter, build_irrigation_adapter_with_vault, irrigation_control_schema,
    irrigation_schemas, irrigation_status_schema, probe_controller, validate_schemas,
    valve_request_schema, valve_schema, ControllerCredential, IrrigationConfig,
    DEFAULT_DEVICE_CIDRS, DEFAULT_POLL_INTERVAL, DEFAULT_REQUEST_TIMEOUT, MAX_POLL_BACKOFF_STEPS,
    MAX_POLL_INTERVAL, MIN_POLL_INTERVAL,
};
