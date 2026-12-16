//! `wrath-adapter-alarm`: a clean-room Alarmo-parity security and alarm panel adapter.
//!
//! The adapter is a pure function plus a thin bus shell. [`AlarmReducer`] turns an explicit
//! tick, a sensor observation or a control command into the next [`AlarmState`] and a list of
//! [`AlarmEffect`]s. It holds no clock, opens no socket, reads no file, takes no lock and never
//! awaits, so a recorded sequence of ticks and sensor values replays to exactly the same facts.
//! The `adapter` module (feature `host`) owns the bus subscriptions, the wall clock that
//! validates a tick, and every emitted fact or forwarded request.
//!
//! # Modes
//!
//! | Mode | Meaning |
//! | --- | --- |
//! | `disarmed` | No protection; 24-hour safety sensors are still watched |
//! | `armed_home` | Perimeter only |
//! | `armed_away` | Perimeter and interior |
//! | `armed_night` | Perimeter only |
//! | `armed_vacation` | Perimeter and interior for an extended absence |
//! | `arming` | Exit delay running |
//! | `pending` | Entry delay running |
//! | `triggered` | Intrusion or hazard alarm active |
//! | `panic` | Panic alarm active |
//!
//! # Wrath surfaces
//!
//! | Surface | Key | Schema | Safety |
//! | --- | --- | --- | --- |
//! | panel state | configured panel path | `security_system@1` | **Critical** |
//! | HomeKit write | configured panel path | `security_system.request@1` | **Critical** |
//! | Wrath control | configured panel path | `alarm.control@1` | **Critical** |
//! | transition event | configured panel path | `alarm.event@1` | Standard |
//! | watched sensors | configured sensor paths | `contact@1`, `motion@1`, `occupancy@1`, `smoke@1`, `leak@1`, `co@1` | Standard |
//!
//! `security_system@1` carries a HAP-compatible `state` (`disarmed`, `armed_home`, `armed_away`,
//! `armed_night`, `triggered`) and `target_state`, so the HomeKit Bridge's Security System
//! (`7E`) projection reads it without translation, plus a full-fidelity `mode` that preserves
//! `armed_vacation`, `arming`, `pending` and `panic`.
//!
//! # Credentials
//!
//! PINs are verified through a salted, stretched SHA-256 verifier with constant-time digest
//! comparison ([`PinHash`]). No plaintext PIN is stored in configuration, written to a Fact,
//! formatted into an event or logged. Failed attempts are counted per slot **and** on a global
//! throttle, so rotating slots cannot avoid the lockout.
//!
//! # Example
//!
//! ```
//! use wrath_adapter_alarm::{
//!     AlarmCommand, AlarmInput, AlarmMode, AlarmReducer, AlarmSensorConfig, AlarmState,
//!     AlarmUserConfig, SensorKind, ZoneKind,
//! };
//! use wrath_adapter_alarm::{
//!     AlarmConfig, DelayConfig, PinHash, PinInput,
//! };
//!
//! let salt = [7u8; 16];
//! let code = PinInput::new("1234").unwrap();
//! let hash = PinHash::derive_with_rounds(&code, 1, salt, 4_096).unwrap();
//! let config = AlarmConfig::new("/security")
//!     .with_sensor(AlarmSensorConfig::new(
//!         "/sensors/front_door",
//!         "Front Door",
//!         SensorKind::Contact,
//!         ZoneKind::Perimeter,
//!     ))
//!     .with_user(AlarmUserConfig::new(1, "Resident", hash))
//!     .with_delays(DelayConfig::new(30, 20));
//!
//! let reducer = AlarmReducer::from_config(&config).unwrap();
//! let state = AlarmState::default();
//! let armed = reducer.reduce(
//!     &state,
//!     AlarmInput::Command {
//!         command: AlarmCommand::Arm {
//!             mode: wrath_adapter_alarm::ArmMode::ArmedAway,
//!             pin: Some(code),
//!             user_slot: Some(1),
//!             force_arm: false,
//!             bypass_open_sensors: false,
//!         },
//!         now_secs: 100,
//!     },
//! );
//!
//! assert_eq!(armed.state.mode(), AlarmMode::Arming);
//! assert_eq!(armed.state.exit_deadline_secs(), Some(130));
//! ```
//!
//! # Prior art
//!
//! Behaviour was studied from Alarmo's public documentation and from Home Assistant's alarm
//! panel domain concepts (arm modes, code slots, exit/entry delays, bypass and open-sensor
//! refusal). No code was copied from Alarmo, Home Assistant, HACS or any other project; every
//! type, schema and algorithm here is original and expressed in Wrath's own primitives.

#![forbid(unsafe_code)]

pub mod config;
pub mod error;
pub mod pin;
pub mod reducer;
pub mod schemas;

#[cfg(feature = "host")]
pub mod adapter;

pub use config::{
    AlarmConfig, AlarmSensorConfig, AlarmUserConfig, DelayConfig, LockoutPolicy, SensorKind,
    ZoneKind,
};
pub use error::{AlarmError, AlarmResult};
pub use pin::{PinError, PinHash, PinInput};
pub use reducer::{
    panel_state, AlarmCommand, AlarmEffect, AlarmInput, AlarmOutcome, AlarmReducer, AlarmState,
    SensorReading, SensorSpec, UserSlot, GLOBAL_THROTTLE_SLOT,
};
pub use schemas::{
    AlarmEvent, AlarmEventKind, AlarmMode, AlarmType, ArmMode, NotifyMessage, NotifyPriority,
    SecuritySystemState,
};
#[cfg(feature = "host")]
pub use schemas::{
    alarm_control, alarm_control_schema, alarm_event, alarm_event_schema, co, co_schema, contact,
    contact_schema, leak, leak_schema, motion, motion_schema, notify_send_request,
    notify_send_request_schema, occupancy, occupancy_schema, security_system,
    security_system_request, security_system_request_schema, security_system_schema, smoke,
    smoke_schema, switch,
};

#[cfg(feature = "host")]
pub use adapter::{
    build_alarm_adapter, AlarmAdapter, AlarmControlRequest, ControlAction, SecuritySystemRequest,
    DEFAULT_REQUEST_DEADLINE_MS, MAX_REQUEST_DEADLINE_MS,
};
