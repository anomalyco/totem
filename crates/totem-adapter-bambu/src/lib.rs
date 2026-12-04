//! `totem-adapter-bambu`: a clean-room local adapter for Bambu Lab LAN-mode 3D printers.
//!
//! The adapter is a function, not a task. [`BambuCodec`] turns one local MQTT report into
//! [`ThingDelta`](totem_adapter_sdk::pure::ThingDelta)s and one bus command into the publish
//! frame that performs it. It holds no credential, opens no socket, reads no clock and takes no
//! lock, so a recorded printer report replays to exactly the same deltas as a live one.
//!
//! # LAN mode only
//!
//! Nothing here talks to a cloud account. The printer exposes its own MQTT broker, and a host
//! connects to it over TLS with the fixed user name `bblp` and the printer's LAN access code:
//!
//! | Direction | Topic | Meaning |
//! | --- | --- | --- |
//! | subscribe | `device/{serial}/report` | one JSON report document |
//! | publish | `device/{serial}/request` | one JSON command document |
//!
//! The access code is the only credential. A deployment almost always supplies it as an opaque
//! `secret://` vault handle ([`BambuConfig::with_access_code_handle`]); the raw value never
//! reaches the codec, a log line or a bus payload.
//!
//! # Split of responsibility
//!
//! - **The codec** ([`codec`]) is the whole security boundary. It parses untrusted report
//!   JSON into validated telemetry, derives every bus key from the configured serial, and
//!   builds command documents from fixed literals plus bounded values. It knows no MQTT client,
//!   no clock and no credential.
//! - **The schemas** ([`schemas`]) declare what this adapter speaks: a new `printer3d@1`
//!   descriptor plus the canonical `temperature@1` and `switch@1`.
//! - **The discovery hints** ([`discovery`]) are constants for `totem-adapter-discovery`.
//! - **The shell** ([`adapter`], [`transport`]) supplies everything a value cannot: the adapter
//!   identity, the prefix it owns, the egress rule, the vault handle, the host-owned transport
//!   and the single event loop that folds each report back into state.
//!
//! # Thing layout and safety
//!
//! One adapter manages one printer. Every thing is keyed by a slug derived from the printer's
//! serial, so no serial ever reaches a key unfiltered:
//!
//! | Key | Schema | Direction |
//! | --- | --- | --- |
//! | `<slug>/printer` | `printer3d@1` | telemetry and control |
//! | `<slug>/nozzle-temperature` | `temperature@1` | telemetry |
//! | `<slug>/bed-temperature` | `temperature@1` | telemetry |
//! | `<slug>/chamber-temperature` | `temperature@1` | telemetry |
//! | `<slug>/chamber-light` | `switch@1` | telemetry and control |
//!
//! `printer3d@1` is [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical):
//! it can pause, resume or stop a machine that heats a nozzle and moves at speed, so a host must
//! pin the thing before it may emit or accept commands. The temperature readings and the chamber
//! light stay `Standard`.
//!
//! # Example
//!
//! ```
//! use totem_adapter_bambu::{BambuCodec, BambuFrame, BambuState, PRINTER3D_SCHEMA_TAG};
//! use totem_adapter_sdk::pure::ThingDelta;
//!
//! let codec = BambuCodec::new("01S00C123456789").expect("a serial is a topic segment");
//! let (state, deltas) = codec
//!     .decode_frame(
//!         &BambuState::default(),
//!         BambuFrame {
//!             topic: "device/01S00C123456789/report".to_string(),
//!             payload: br#"{"print":{"gcode_state":"RUNNING","mc_percent":"42"}}"#.to_vec(),
//!             retained: false,
//!         },
//!     )
//!     .expect("a well-formed report");
//!
//! assert!(state.is_printing());
//! assert!(deltas.iter().any(|delta| matches!(
//!     delta,
//!     ThingDelta::Upsert { state, .. }
//!         if state.get("state").and_then(|value| value.as_str()) == Some("printing")
//! )));
//! # let _ = PRINTER3D_SCHEMA_TAG;
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod codec;
pub mod discovery;
#[cfg(feature = "host")]
pub mod schemas;

#[cfg(feature = "host")]
pub mod adapter;
#[cfg(feature = "host")]
pub mod transport;

pub use codec::{
    is_critical_schema_tag, is_safe_serial, parse_printer_action, parse_switch_on, parse_thing_key,
    printer_key, printer_slug, sanitize_text, slugify, thing_key, AmsTray, BambuCodec,
    BambuCommand, BambuFrame, BambuState, BambuThing, GcodeState, HmsError, PrinterAction,
    SpeedLevel, CRITICAL_SCHEMA_TAGS, LOW_REMAINING_PERCENT, MAX_AMS_TRAYS, MAX_AMS_UNITS,
    MAX_FILAMENT_BYTES, MAX_HMS_ERRORS, MAX_PAYLOAD_BYTES, MAX_PROGRESS_PERCENT, MAX_SERIAL_BYTES,
    MAX_SLUG_BYTES, MAX_TEMPERATURE_CELSIUS, MAX_TOPIC_BYTES, MAX_TRAYS_PER_UNIT,
    MIN_TEMPERATURE_CELSIUS, PRINTER3D_SCHEMA_TAG, SWITCH_SCHEMA_TAG, TEMPERATURE_SCHEMA_TAG,
};
pub use discovery::{
    ADAPTER_ID, CONFIRMATION_TOPIC_SUFFIX, DEFAULT_CAMERA_PORT, DEFAULT_FTPS_PORT,
    DEFAULT_MQTT_TLS_PORT, MDNS_SERVICE_TYPES, MQTT_USERNAME, REPORT_TOPIC_SUFFIX,
    REQUEST_TOPIC_SUFFIX, REQUIRES_MQTT_CONFIRMATION, SSDP_SEARCH_TARGETS,
};
#[cfg(feature = "host")]
pub use schemas::{
    bambu_schemas, command_schema_names, emitted_schema_names, printer3d, printer3d_schema,
    temperature, thing_schema, PRINTER3D_STATE_WORDS, SPEED_LEVEL_WORDS,
};

#[cfg(feature = "host")]
pub use adapter::{
    build_bambu_adapter, build_bambu_adapter_with_vault, AccessCode, BambuAdapter, BambuConfig,
    BambuShared, DEFAULT_ACCESS_CODE_HANDLE, DEFAULT_ADAPTER_NAME, DEFAULT_LOCAL_CIDRS,
    DEFAULT_OWNED_PREFIX, DEFAULT_PUBLISH_TIMEOUT,
};
#[cfg(feature = "host")]
pub use transport::{
    BambuMessage, BambuTransport, BambuTransportError, ChannelTransport, DEFAULT_CHANNEL_CAPACITY,
};
