//! `totem-adapter-ups`: a clean-room local adapter for uninterruptible power supplies served by
//! Network UPS Tools.
//!
//! The NUT data server (`upsd`) speaks an ASCII, line-oriented protocol on TCP port 3493. There is
//! no cloud, no account and — for the read-only commands this adapter uses — no credential: a
//! server answers any host its `upsd.conf` allows, and NUT's own documentation describes read
//! access as anonymous. This adapter is therefore local-first by construction and declares no
//! secret capability at all.
//!
//! It is also strictly an observer. It sends `LIST UPS` and `LIST VAR`, and nothing else: no
//! `SET`, no `INSTCMD`, no `FSD`. It cannot switch a UPS off, cannot start a battery test and
//! cannot actuate anything, so a graceful hub shutdown stays a *Flow* decision made from the facts
//! this adapter publishes.
//!
//! # Split of responsibility
//!
//! - **The pure core** ([`nut`] and [`pure_codec`], always compiled) is a total function from values
//!   to values. [`nut`] encodes and decodes the line protocol; [`pure_codec`] owns every decision:
//!   which Totem paths exist, which schemas a unit publishes, what a poll puts on the wire, and
//!   what a reply becomes. Neither module has a socket, a clock, a lock, a random source or a way
//!   to abort the process, so a recorded transcript replays to exactly the same facts.
//! - **The shell** ([`adapter`], feature `host`) supplies everything a value cannot: the TCP
//!   connection, the bounded line reader, the poll interval, Thing mounting and fact emission. It
//!   holds no second copy of the NUT model and never encodes or interprets a line itself.
//!
//! # Totem surface
//!
//! | Schema | Direction | Meaning |
//! | --- | --- | --- |
//! | `ups.status@1` | emits | mains presence, battery operation, low-battery and forced-shutdown flags, plus load, runtime and input voltage |
//! | `battery@1` | emits | charge in percent with its low, charging and replace flags |
//! | `power@1` | emits | real power in watts, with input voltage and load when the driver reports them |
//!
//! A unit mounts at `<prefix>/<unit-slug>`, where the slug is the unit name with everything but
//! ASCII alphanumerics and `-` removed. The adapter accepts no Request at all.
//!
//! Every schema is [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard):
//! a UPS reading is telemetry, and this adapter exposes no lock, cover, valve or alarm.
//!
//! # Discovery
//!
//! A NUT server is found by connecting to port 3493 and asking `LIST UPS`, which needs no
//! announcement on the LAN. [`discovery`] additionally ships a declarative mDNS fingerprint for
//! NUT's own `_upsd._tcp` service type — see that module for what is and is not verified.
//!
//! # Example
//!
//! ```
//! use totem_adapter_ups::nut::decode_response;
//! use totem_adapter_ups::pure_codec::{UpsEndpoint, UpsInput, UpsReducer};
//!
//! // No socket, no clock, no credential: text in, facts out.
//! let endpoint = UpsEndpoint::new("192.168.7.42", 3493);
//! let mut reducer = UpsReducer::new("/ups");
//! reducer.reduce(UpsInput::Discover { endpoints: vec![endpoint.clone()] });
//! reducer.reduce(UpsInput::Connected { endpoint: endpoint.clone() });
//!
//! for line in decode_response("BEGIN LIST UPS\nUPS su700 \"APC Smart-UPS 700\"\nEND LIST UPS\n")? {
//!     reducer.reduce(UpsInput::Line { endpoint: endpoint.clone(), line });
//! }
//! for line in decode_response(
//!     "BEGIN LIST VAR su700\n\
//!      VAR su700 ups.status \"OB DISCHRG LB\"\n\
//!      VAR su700 battery.charge \"18\"\n\
//!      VAR su700 battery.runtime \"240\"\n\
//!      END LIST VAR su700\n",
//! )? {
//!     reducer.reduce(UpsInput::Line { endpoint: endpoint.clone(), line });
//! }
//!
//! assert_eq!(reducer.state().units().len(), 1);
//! assert_eq!(reducer.state().paths().len(), 1);
//! # Ok::<(), totem_adapter_ups::nut::NutError>(())
//! ```

#![forbid(unsafe_code)]

pub mod discovery;
pub mod nut;
pub mod schemas;

#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod pure_codec;

#[cfg(feature = "host")]
pub mod adapter;

pub use crate::discovery::{
    ups_discovery_rules, ups_discovery_rules_json, UpsDiscoveryRule, UPS_ADAPTER_ID,
    UPS_DISPLAY_NAME, UPS_MDNS_DEVICE_LIST_KEY, UPS_MDNS_PROTO_VERSION_KEY, UPS_MDNS_RULE_NAME,
    UPS_MDNS_SERVICE_TYPE, UPS_MDNS_TXT_VERSION_KEY,
};
pub use crate::nut::{
    decode_line, decode_response, encode_command, encode_get_var, encode_list_ups, encode_list_var,
    encode_logout, tokenize, validate_token, ListKind, NutCommand, NutError, NutErrorCode, NutLine,
    MAX_ELEMENTS, MAX_LINES_PER_RESPONSE, MAX_LINE_BYTES, MAX_TOKEN_CHARS, NUT_DEFAULT_PORT,
};
pub use crate::pure_codec::{
    is_local_host, is_private_ipv4, parse_ipv4_octets, reduce, slugify_segment, unit_facts,
    ConnectFailure, ConnectionPhase, UnitFacts, UpsEffect, UpsEndpoint, UpsFact, UpsId, UpsInput,
    UpsReducer, UpsSchema, UpsServer, UpsState, UpsUnit, CODE_CREDENTIALS, CODE_NOT_FOUND,
    CODE_PROTOCOL, CODE_STALE, CODE_TIMEOUT, CODE_UNREACHABLE, DEFAULT_PREFIX, FALLBACK_SLUG,
    FLAG_BYPASS, FLAG_CHARGING, FLAG_DISCHARGING, FLAG_FORCED_SHUTDOWN, FLAG_LOW_BATTERY,
    FLAG_ON_BATTERY, FLAG_ON_LINE, FLAG_OVERLOAD, FLAG_REPLACE_BATTERY, MAX_DESCRIPTION_CHARS,
    MAX_DISCOVERY_ENDPOINTS, MAX_FLAG_CHARS, MAX_INPUT_VOLTAGE, MAX_NAME_CHARS, MAX_PATH_SUFFIX,
    MAX_POLL_COMMANDS, MAX_RUNTIME_SECS, MAX_SERVERS, MAX_SLUG_CHARS, MAX_STATUS_FLAGS,
    MAX_TOTAL_PATHS, MAX_UNITS, MAX_VAR_NAME_CHARS, MAX_VAR_VALUE_CHARS, MAX_WATTS, TRACKED_VARS,
    VAR_BATTERY_CHARGE, VAR_BATTERY_CHARGER_STATUS, VAR_BATTERY_RUNTIME, VAR_INPUT_VOLTAGE,
    VAR_UPS_LOAD, VAR_UPS_REALPOWER, VAR_UPS_STATUS,
};
pub use crate::schemas::{BatteryState, PowerState, UpsStatusState};
#[cfg(feature = "host")]
pub use crate::schemas::{
    battery, battery_schema, power, power_schema, ups_schema_names, ups_schemas, ups_status,
    ups_status_schema, UPS_SAFETY_CLASS,
};

#[cfg(feature = "host")]
pub use crate::adapter::{
    build_ups_adapter, UpsAdapter, UpsAdapterConfig, DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_DISCOVERY_WAIT, DEFAULT_LOCAL_CIDRS, DEFAULT_POLL_INTERVAL, MAX_PENDING_LINES,
    MAX_POLL_INTERVAL, MIN_POLL_INTERVAL,
};
