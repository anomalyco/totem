//! Pure functional core of the EV charger adapter.
//!
//! Everything here is a total, deterministic function of its arguments:
//!
//! ```text
//!   reduce: (state, input) -> (state, [EvEffect])
//! ```
//!
//! There is no socket, no clock, no credential, no task and no lock in this module. The shell in
//! [`crate::adapter`] owns every effect: it accepts the WebSocket connection, dials the OpenEVSE
//! unit, mounts Things, emits Facts and answers Requests. A recorded exchange therefore replays to
//! exactly the same effects, which is what the tests assert.
//!
//! # Two transports, one thing model
//!
//! [`EvTransport::Ocpp16j`] is push-based: a charge point dials this adapter, and every state
//! change arrives as an OCPP-J message. [`EvTransport::OpenEvse`] is poll-based: the shell reads
//! `/status`. Both are reduced here to the same [`ConnectorState`], so nothing above this module
//! can tell an OCPP charge point from an OpenEVSE unit.
//!
//! # Keys and schemas
//!
//! | Key | Emitted | Accepted |
//! | --- | --- | --- |
//! | `charger/<n>` | `ev_charger@1`, `switch@1` | `ev_charger@1`, `switch@1` |
//! | `charger/<n>/power` | `power@1` | — |
//! | `charger/<n>/energy` | `energy@1` | — |
//!
//! `n` is the OCPP connector id, bounded by [`MAX_CONNECTOR_ID`]; an OpenEVSE unit is connector
//! `1`. Connector `0` is the charge point itself and never becomes a thing.
//!
//! `switch@1` reports whether **charging is enabled**, which is not the same as whether energy is
//! flowing: for OCPP that is an active transaction, for OpenEVSE it is the controller's service
//! state. `ev_charger@1` reports what the charger is actually doing, and its `state` is one of six
//! canonical values ([`ChargerState`]) regardless of which protocol produced it.
//!
//! # Command semantics, and why a response is not a fact about the world
//!
//! An OCPP command returns a result for the *message*; the physical outcome arrives later as a
//! `StatusNotification` or a `StopTransaction`. So an accepted `RemoteStartTransaction` answers the
//! Request and updates `switch@1` (the commanded surface) but never claims that the connector is
//! charging — only a charge-point message can say that.
//!
//! # Security boundary
//!
//! No device-supplied string becomes a [`ThingKey`], a schema tag or a request target. Keys are
//! built from a fixed segment plus a connector id that was parsed as an integer and bounds-checked;
//! OCPP actions are matched against a fixed list; RAPI commands come from a closed enum; and every
//! free-text value that reaches a diagnostic is stripped of control bytes and truncated.
//!
//! # Safety
//!
//! A current or power limit is refused unless it lies inside `[min_amps, cap]`, where `cap` is the
//! smaller of this adapter's configured ceiling and the charger's own reported maximum. This
//! adapter projects no barrier surface, and [`CRITICAL_SCHEMA_TAGS`] exists so a future one cannot
//! be registered below `SafetyClass::Critical` by accident.
//!
//! # Sources
//!
//! - OCA *OCPP-J 1.6 Specification* and *OCPP 1.6 edition 2*: see [`crate::ocpp`].
//! - The OpenEVSE WiFi API description and status model: see [`crate::openevse`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::{json, Value};
use totem_adapter_sdk::pure::{AlgebraError, SchemaTag, ThingKey};

use crate::ocpp::{self, OcppError, OcppFrame};
use crate::openevse::{self, EvseState, OpenEvseStatus, OverrideState, RapiCommand, RapiOutcome};

/// Schema tag of a charger's observed state (`ev_charger@1`).
pub const EV_CHARGER_SCHEMA_TAG: &str = "ev_charger@1";

/// Schema tag of an instantaneous power reading (`power@1`).
pub const POWER_SCHEMA_TAG: &str = "power@1";

/// Schema tag of a metered energy counter (`energy@1`).
pub const ENERGY_SCHEMA_TAG: &str = "energy@1";

/// Schema tag of the charging enable/pause surface (`switch@1`).
pub const SWITCH_SCHEMA_TAG: &str = "switch@1";

/// Schema tags this adapter classifies as safety-critical.
///
/// A host must register every one of these at `SafetyClass::Critical`; see
/// [`is_critical_schema_tag`].
pub const CRITICAL_SCHEMA_TAGS: &[&str] = &["cover@1", "lock@1", "valve@1", "alarm@1"];

/// Largest connector id this adapter will create a thing for.
pub const MAX_CONNECTOR_ID: u32 = ocpp::MAX_CONNECTOR_ID;

/// Lowest current limit this adapter will send, in amperes.
///
/// Six amperes is the lowest current a J1772 / IEC 61851 pilot can signal.
pub const MIN_AMPS: u32 = 6;

/// Highest current limit this adapter will ever send, in amperes, whatever a charger reports.
pub const MAX_AMPS_CEILING: u32 = 80;

/// Largest instantaneous power this adapter will publish, in watts.
pub const MAX_POWER_WATTS: f64 = 100_000.0;

/// Largest voltage this adapter will publish, in volts.
pub const MAX_VOLTS: f64 = 1_000.0;

/// Largest energy counter this adapter will publish, in kilowatt-hours.
pub const MAX_ENERGY_KWH: f64 = 1.0e7;

/// Default nominal voltage used to convert a watt limit into an amp limit.
pub const DEFAULT_NOMINAL_VOLTAGE: f64 = 230.0;

/// Default number of phases used to convert a watt limit into an amp limit.
pub const DEFAULT_PHASES: u8 = 3;

/// Default heartbeat interval this adapter asks a charge point for, in seconds.
pub const DEFAULT_HEARTBEAT_INTERVAL_S: u32 = 300;

/// Default charging-profile stack level.
pub const DEFAULT_STACK_LEVEL: u32 = 0;

/// Base of the charging-profile ids this adapter installs.
///
/// One id per connector, so a new limit replaces the previous one on that connector instead of
/// stacking up.
pub const PROFILE_ID_BASE: i64 = 100;

/// The energy role every reading this adapter emits carries.
pub const ENERGY_ROLE: &str = "ev_charger";

/// Returns `true` for a schema tag that must be registered as `SafetyClass::Critical`.
#[must_use]
pub fn is_critical_schema_tag(tag: &str) -> bool {
    CRITICAL_SCHEMA_TAGS.contains(&tag)
}

/// Which local protocol a charger speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum EvTransport {
    /// OCPP 1.6J over a local WebSocket; this adapter is the central system.
    #[default]
    Ocpp16j,
    /// The OpenEVSE WiFi gateway's local HTTP JSON API.
    OpenEvse,
}

impl EvTransport {
    /// Stable lowercase name, used in adapter names and diagnostics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ocpp16j => "ocpp",
            Self::OpenEvse => "openevse",
        }
    }

    /// The port this transport normally uses.
    #[must_use]
    pub fn default_port(self) -> u16 {
        match self {
            Self::Ocpp16j => crate::net_policy::DEFAULT_OCPP_PORT,
            Self::OpenEvse => crate::net_policy::DEFAULT_OPENEVSE_PORT,
        }
    }
}

/// A charger's state, reduced to six canonical values.
///
/// The mapping is deliberately lossy in one direction only: every protocol state becomes one of
/// these, and an unrecognised state becomes [`ChargerState::Faulted`] rather than "probably fine".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChargerState {
    /// Free for a new session.
    Available,
    /// Occupied, waiting for the user or the vehicle.
    Preparing,
    /// Energy is being delivered.
    Charging,
    /// Not delivering energy although a session exists: paused by the charger, the vehicle or the
    /// operator.
    Suspended,
    /// The session ended and the connector is waiting to be released.
    Finishing,
    /// An error prevents charging.
    Faulted,
}

impl ChargerState {
    /// The wire spelling of this state.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Preparing => "preparing",
            Self::Charging => "charging",
            Self::Suspended => "suspended",
            Self::Finishing => "finishing",
            Self::Faulted => "faulted",
        }
    }

    /// Reduces an OCPP connector status.
    ///
    /// `Reserved` becomes `preparing` (the connector is occupied and waiting) and `Unavailable`
    /// becomes `suspended` (charging is not permitted right now). Neither is a fault, and neither
    /// is "available".
    #[must_use]
    pub fn from_ocpp(status: ocpp::ChargePointStatus) -> Self {
        match status {
            ocpp::ChargePointStatus::Available => Self::Available,
            ocpp::ChargePointStatus::Preparing | ocpp::ChargePointStatus::Reserved => {
                Self::Preparing
            }
            ocpp::ChargePointStatus::Charging => Self::Charging,
            ocpp::ChargePointStatus::SuspendedEv
            | ocpp::ChargePointStatus::SuspendedEvse
            | ocpp::ChargePointStatus::Unavailable => Self::Suspended,
            ocpp::ChargePointStatus::Finishing => Self::Finishing,
            ocpp::ChargePointStatus::Faulted => Self::Faulted,
        }
    }

    /// Reduces an OpenEVSE controller state.
    #[must_use]
    pub fn from_openevse(state: EvseState) -> Self {
        match state {
            EvseState::Starting | EvseState::NotConnected => Self::Available,
            EvseState::VehicleConnected => Self::Preparing,
            EvseState::Charging => Self::Charging,
            EvseState::Sleeping | EvseState::Disabled => Self::Suspended,
            EvseState::Fault { .. } => Self::Faulted,
        }
    }
}

/// A limit this adapter has commanded, in the unit it was commanded in.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limit {
    /// The numeric limit.
    pub value: f64,
    /// The unit of `value`.
    pub unit: ocpp::RateUnit,
}

impl Limit {
    /// The limit in amperes, when it was commanded in amperes.
    #[must_use]
    pub fn amps(self) -> Option<f64> {
        match self.unit {
            ocpp::RateUnit::Amps => Some(self.value),
            ocpp::RateUnit::Watts => None,
        }
    }

    /// The limit in watts, when it was commanded in watts.
    #[must_use]
    pub fn watts(self) -> Option<f64> {
        match self.unit {
            ocpp::RateUnit::Watts => Some(self.value),
            ocpp::RateUnit::Amps => None,
        }
    }
}

/// Everything the codec remembers about one connector.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ConnectorState {
    /// The canonical state, when known.
    pub state: Option<ChargerState>,
    /// The device's own status word, kept for display only.
    pub raw_status: Option<String>,
    /// Measured current in amperes.
    pub current_amps: Option<f64>,
    /// The charger's own maximum current in amperes.
    pub max_amps: Option<u32>,
    /// The limit this adapter last commanded, when there is one.
    pub limit: Option<Limit>,
    /// Energy delivered in the current or last session, in kilowatt-hours.
    pub session_kwh: Option<f64>,
    /// The lifetime energy counter, in kilowatt-hours.
    pub total_kwh: Option<f64>,
    /// Instantaneous power in watts.
    pub power_watts: Option<f64>,
    /// Measured voltage in volts.
    pub volts: Option<f64>,
    /// The OCPP transaction id, when a transaction is running.
    pub transaction_id: Option<i64>,
    /// The meter reading at the start of the transaction, in Wh.
    pub meter_start_wh: Option<i64>,
    /// Whether a transaction is running, when known.
    pub transaction_active: Option<bool>,
    /// Whether charging is enabled, when known.
    pub enabled: Option<bool>,
    /// Whether a vehicle is connected, when the device says so.
    pub vehicle_connected: Option<bool>,
}

/// Everything the codec remembers between inputs.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct EvState {
    /// Known connectors, ordered by id so effects are deterministic.
    pub connectors: BTreeMap<u32, ConnectorState>,
    /// The last payload emitted per `key|schema`, so an unchanged value emits nothing.
    pub emitted: BTreeMap<String, Value>,
    /// Keys already mounted, so a mount effect is produced once.
    pub mounted: BTreeSet<String>,
    /// Commands sent to a charge point and not yet answered, by message id.
    pub pending: BTreeMap<String, PendingCommand>,
    /// The command this adapter sent to an OpenEVSE unit and has not yet heard about.
    ///
    /// An HTTP exchange has no correlation id of its own, so at most one command is in flight: the
    /// shell performs one exchange at a time and feeds the reply back here.
    pub openevse_pending: Option<PendingCommand>,
    /// Purposes for which the OpenEVSE RAPI fallback has already been used.
    pub fallback_used: BTreeSet<String>,
    /// Whether a charge point currently holds a WebSocket session.
    pub session_open: bool,
    /// How many sessions this adapter has served; part of every message id.
    pub session_seq: u32,
    /// How many calls this session has sent; part of every message id.
    pub call_seq: u32,
    /// The next transaction id this adapter will assign.
    pub next_transaction_id: i64,
    /// The identity of the connected charge point, for display only.
    pub charge_point_id: Option<String>,
    /// What the charge point said about itself at boot.
    pub boot: Option<ocpp::BootNotification>,
    /// The charge point's own status (connector `0`), for display only.
    pub charge_point_status: Option<String>,
    /// Whether at least one observation has been folded in.
    pub polled: bool,
}

/// A command this adapter sent and is waiting to hear about.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingCommand {
    /// The thing the Request addressed.
    pub key: ThingKey,
    /// The schema the Request used.
    pub schema: SchemaTag,
    /// What the command asked for.
    pub purpose: WirePurpose,
    /// The connector it addressed.
    pub connector_id: u32,
    /// The limit it installed, for a limit command.
    pub limit: Option<Limit>,
}

/// Why a wire request is being sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WirePurpose {
    /// Read the charger's state.
    Status,
    /// Enable charging.
    EnableCharging,
    /// Pause charging.
    PauseCharging,
    /// Install a current or power limit.
    SetLimit,
}

impl WirePurpose {
    /// Stable lowercase name, used as a key and in diagnostics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::EnableCharging => "enable_charging",
            Self::PauseCharging => "pause_charging",
            Self::SetLimit => "set_limit",
        }
    }
}

/// One OCPP call to send over the open session.
#[derive(Debug, Clone, PartialEq)]
pub struct OcppCallPlan {
    /// The message id the answer must carry.
    pub id: String,
    /// The encoded OCPP-J frame.
    pub text: String,
    /// What the call asks for.
    pub purpose: WirePurpose,
}

/// One HTTP request to send to an OpenEVSE unit.
#[derive(Debug, Clone, PartialEq)]
pub struct HttpPlan {
    /// What the request asks for.
    pub purpose: WirePurpose,
    /// The request to encode and write.
    pub request: crate::http::HttpRequest,
}

/// How a call this adapter sent was answered.
#[derive(Debug, Clone, PartialEq)]
pub enum OcppOutcome {
    /// A CALLRESULT payload arrived.
    Result(Value),
    /// A CALLERROR arrived.
    Error {
        /// The error code the charge point used.
        code: String,
        /// Its description, sanitized.
        description: String,
    },
    /// Nothing arrived in time, or the session ended first.
    Timeout,
}

/// Everything the codec can be handed.
#[derive(Debug, Clone, PartialEq)]
pub enum EvInput {
    /// A charge point completed the WebSocket handshake.
    OcppSessionOpened {
        /// The identity from the request target.
        charge_point_id: String,
    },
    /// The WebSocket session ended.
    OcppSessionClosed {
        /// Why it ended, sanitized for display only.
        reason: String,
    },
    /// One text frame arrived from the charge point.
    OcppMessage {
        /// The frame's UTF-8 payload.
        text: String,
        /// The current time as an ISO 8601 UTC timestamp, supplied by the shell.
        now: String,
    },
    /// A call this adapter sent was answered, or was not.
    OcppCommandResult {
        /// The message id of the call.
        id: String,
        /// What came back.
        outcome: OcppOutcome,
    },
    /// A `/status` body arrived from an OpenEVSE unit.
    OpenEvseStatus {
        /// The response body.
        body: Vec<u8>,
    },
    /// A command reply arrived from an OpenEVSE unit.
    OpenEvseReply {
        /// The plan that produced this exchange.
        plan: HttpPlan,
        /// The HTTP status code.
        status: u16,
        /// The response body.
        body: Vec<u8>,
    },
    /// A Totem Request arrived for one of this adapter's things.
    Command {
        /// The thing addressed, relative to the adapter's prefix.
        key: ThingKey,
        /// The schema the Request used.
        schema: SchemaTag,
        /// The Request payload.
        payload: Value,
    },
    /// The transport failed.
    TransportFailed {
        /// What went wrong, sanitized for display only.
        message: String,
    },
}

/// Everything the codec asks the host to do.
#[derive(Debug, Clone, PartialEq)]
pub enum EvEffect {
    /// Create a thing with the schemas it advertises.
    MountThing {
        /// The thing.
        key: ThingKey,
        /// Schemas it emits.
        emitted: Vec<SchemaTag>,
        /// Schemas it accepts.
        accepted: Vec<SchemaTag>,
    },
    /// Publish a Fact.
    EmitFact {
        /// The thing.
        key: ThingKey,
        /// The Fact's schema.
        schema: SchemaTag,
        /// The Fact's payload.
        payload: Value,
    },
    /// Write one OCPP-J frame to the open session.
    SendOcppFrame {
        /// The encoded frame.
        text: String,
    },
    /// Write one OCPP call and wait for its answer.
    SendOcppCall {
        /// The call.
        plan: OcppCallPlan,
    },
    /// Perform one HTTP exchange with an OpenEVSE unit.
    SendHttp {
        /// The exchange.
        plan: HttpPlan,
    },
    /// Answer a Request.
    Respond {
        /// The thing the Request addressed.
        key: ThingKey,
        /// The Response schema.
        schema: SchemaTag,
        /// The Response payload.
        payload: Value,
    },
    /// Refuse a Request.
    Rejected {
        /// A stable machine-readable code.
        code: String,
        /// A human-readable message.
        message: String,
    },
    /// Report something the operator should know about.
    Diagnostic {
        /// A stable machine-readable code.
        code: String,
        /// A human-readable message.
        message: String,
    },
    /// Close the WebSocket session.
    CloseSession {
        /// A stable machine-readable code.
        code: String,
        /// A human-readable reason.
        reason: String,
    },
}

/// Builds the key of a connector thing.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the connector id is zero or above [`MAX_CONNECTOR_ID`].
pub fn connector_key(connector_id: u32) -> Result<ThingKey, AlgebraError> {
    if connector_id == 0 || connector_id > MAX_CONNECTOR_ID {
        return Err(AlgebraError::InvalidKey {
            key: format!("charger/{connector_id}"),
            reason: format!("connector id must be in 1..={MAX_CONNECTOR_ID}"),
        });
    }
    ThingKey::new(format!("charger/{connector_id}"))
}

/// Builds the key of a connector's power thing.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the connector id is out of range.
pub fn power_key(connector_id: u32) -> Result<ThingKey, AlgebraError> {
    ThingKey::new(format!("charger/{connector_id}/power")).and_then(|key| {
        if connector_id == 0 || connector_id > MAX_CONNECTOR_ID {
            return Err(AlgebraError::InvalidKey {
                key: key.as_str().to_string(),
                reason: format!("connector id must be in 1..={MAX_CONNECTOR_ID}"),
            });
        }
        Ok(key)
    })
}

/// Builds the key of a connector's energy thing.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the connector id is out of range.
pub fn energy_key(connector_id: u32) -> Result<ThingKey, AlgebraError> {
    ThingKey::new(format!("charger/{connector_id}/energy")).and_then(|key| {
        if connector_id == 0 || connector_id > MAX_CONNECTOR_ID {
            return Err(AlgebraError::InvalidKey {
                key: key.as_str().to_string(),
                reason: format!("connector id must be in 1..={MAX_CONNECTOR_ID}"),
            });
        }
        Ok(key)
    })
}

fn invalid_key(key: &ThingKey, reason: &str) -> AlgebraError {
    AlgebraError::InvalidKey {
        key: key.as_str().to_string(),
        reason: reason.to_string(),
    }
}

/// Parses a connector key back into its connector id.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] for anything that is not exactly `charger/<canonical id>`.
pub fn parse_connector_key(key: &ThingKey) -> Result<u32, AlgebraError> {
    let segments = key.segments();
    if segments.len() != 2 || segments[0] != "charger" {
        return Err(invalid_key(
            key,
            "a connector key is exactly 'charger/<id>'",
        ));
    }
    let raw = segments[1];
    if raw.is_empty() || (raw.len() > 1 && raw.starts_with('0')) {
        return Err(invalid_key(key, "connector id is not canonical"));
    }
    if !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid_key(key, "connector id is not canonical"));
    }
    let id: u32 = raw
        .parse()
        .map_err(|_| invalid_key(key, "connector id is not canonical"))?;
    if id == 0 || id > MAX_CONNECTOR_ID {
        return Err(invalid_key(key, "connector id is out of range"));
    }
    Ok(id)
}

/// Which read-only surface a sub-key names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubSurface {
    /// `charger/<n>/power`.
    Power,
    /// `charger/<n>/energy`.
    Energy,
}

/// Parses a power or energy key back into its connector and surface.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] for anything that is not `charger/<id>/power` or
/// `charger/<id>/energy`.
pub fn parse_sub_key(key: &ThingKey) -> Result<(u32, SubSurface), AlgebraError> {
    let segments = key.segments();
    if segments.len() != 3 || segments[0] != "charger" {
        return Err(invalid_key(
            key,
            "a reading key is exactly 'charger/<id>/power' or 'charger/<id>/energy'",
        ));
    }
    let surface = match segments[2] {
        "power" => SubSurface::Power,
        "energy" => SubSurface::Energy,
        _ => {
            return Err(invalid_key(
                key,
                "a reading key is exactly 'charger/<id>/power' or 'charger/<id>/energy'",
            ))
        }
    };
    let connector = parse_connector_key(&ThingKey::new(format!("charger/{}", segments[1]))?)?;
    Ok((connector, surface))
}

fn tag(raw: &str) -> SchemaTag {
    SchemaTag::new(raw).expect("static schema tag is valid")
}

/// The schemas a connector thing emits.
#[must_use]
pub fn connector_emitted_tags() -> Vec<SchemaTag> {
    vec![tag(EV_CHARGER_SCHEMA_TAG), tag(SWITCH_SCHEMA_TAG)]
}

/// The schemas a connector thing accepts.
#[must_use]
pub fn connector_accepted_tags() -> Vec<SchemaTag> {
    vec![tag(EV_CHARGER_SCHEMA_TAG), tag(SWITCH_SCHEMA_TAG)]
}

/// The schemas a connector's power thing emits. It accepts nothing.
#[must_use]
pub fn power_emitted_tags() -> Vec<SchemaTag> {
    vec![tag(POWER_SCHEMA_TAG)]
}

/// The schemas a connector's energy thing emits. It accepts nothing.
#[must_use]
pub fn energy_emitted_tags() -> Vec<SchemaTag> {
    vec![tag(ENERGY_SCHEMA_TAG)]
}

/// The pure codec.
///
/// It holds configuration only: no state, no connection, no credential.
#[derive(Debug, Clone, PartialEq)]
pub struct EvCodec {
    transport: EvTransport,
    id_tag: String,
    min_amps: u32,
    max_amps_cap: u32,
    phases: u8,
    nominal_voltage: f64,
    heartbeat_interval_s: u32,
    stack_level: u32,
    auto_release: bool,
    expected_identity: Option<String>,
}

impl Default for EvCodec {
    fn default() -> Self {
        Self::new(EvTransport::Ocpp16j)
    }
}

impl EvCodec {
    /// A codec for one transport with this adapter's defaults.
    #[must_use]
    pub fn new(transport: EvTransport) -> Self {
        Self {
            transport,
            id_tag: "totem".to_string(),
            min_amps: MIN_AMPS,
            max_amps_cap: MAX_AMPS_CEILING,
            phases: DEFAULT_PHASES,
            nominal_voltage: DEFAULT_NOMINAL_VOLTAGE,
            heartbeat_interval_s: DEFAULT_HEARTBEAT_INTERVAL_S,
            stack_level: DEFAULT_STACK_LEVEL,
            auto_release: true,
            expected_identity: None,
        }
    }

    /// Sets the identifier sent with a remote start.
    ///
    /// The value is validated here, not at the wire: an unusable identifier is refused rather than
    /// truncated, because a charge point would reject it anyway.
    #[must_use]
    pub fn with_id_tag(mut self, id_tag: impl Into<String>) -> Self {
        let candidate = id_tag.into();
        if is_valid_id_tag(&candidate) {
            self.id_tag = candidate;
        }
        self
    }

    /// Sets the ampere bounds every limit must respect.
    ///
    /// `min` is clamped up to [`MIN_AMPS`] and `cap` is clamped down to [`MAX_AMPS_CEILING`], so no
    /// configuration can widen the envelope beyond what the protocol can signal.
    #[must_use]
    pub fn with_amp_bounds(mut self, min: u32, cap: u32) -> Self {
        self.min_amps = min.clamp(MIN_AMPS, MAX_AMPS_CEILING);
        self.max_amps_cap = cap.clamp(self.min_amps, MAX_AMPS_CEILING);
        self
    }

    /// Sets the number of phases used to convert a watt limit into an amp limit.
    #[must_use]
    pub fn with_phases(mut self, phases: u8) -> Self {
        self.phases = if phases == 1 { 1 } else { 3 };
        self
    }

    /// Sets the nominal voltage used to convert a watt limit into an amp limit.
    #[must_use]
    pub fn with_nominal_voltage(mut self, volts: f64) -> Self {
        if volts.is_finite() && (100.0..=MAX_VOLTS).contains(&volts) {
            self.nominal_voltage = volts;
        }
        self
    }

    /// Sets the heartbeat interval this adapter asks a charge point for.
    #[must_use]
    pub fn with_heartbeat_interval(mut self, seconds: u32) -> Self {
        self.heartbeat_interval_s = seconds.clamp(30, 86_400);
        self
    }

    /// Sets the charging-profile stack level.
    #[must_use]
    pub fn with_stack_level(mut self, level: u32) -> Self {
        self.stack_level = level.min(255);
        self
    }

    /// Sets whether an OpenEVSE override is released when the vehicle disconnects.
    #[must_use]
    pub fn with_auto_release(mut self, auto_release: bool) -> Self {
        self.auto_release = auto_release;
        self
    }

    /// Accepts only the named charge point identity.
    #[must_use]
    pub fn with_expected_identity(mut self, identity: Option<String>) -> Self {
        self.expected_identity =
            identity.filter(|value| crate::net_policy::validate_identity(value).is_ok());
        self
    }

    /// The transport this codec speaks.
    #[must_use]
    pub fn transport(&self) -> EvTransport {
        self.transport
    }

    /// The identifier sent with a remote start.
    #[must_use]
    pub fn id_tag(&self) -> &str {
        &self.id_tag
    }

    /// The lowest ampere limit this codec will send.
    #[must_use]
    pub fn min_amps(&self) -> u32 {
        self.min_amps
    }

    /// The highest ampere limit this codec will send, before the charger's own maximum is applied.
    #[must_use]
    pub fn max_amps_cap(&self) -> u32 {
        self.max_amps_cap
    }

    /// The number of phases used for watt-to-amp conversion.
    #[must_use]
    pub fn phases(&self) -> u8 {
        self.phases
    }

    /// The nominal voltage used for watt-to-amp conversion.
    #[must_use]
    pub fn nominal_voltage(&self) -> f64 {
        self.nominal_voltage
    }

    /// The heartbeat interval this codec asks for, in seconds.
    #[must_use]
    pub fn heartbeat_interval_s(&self) -> u32 {
        self.heartbeat_interval_s
    }

    /// The identity this codec accepts, when it is pinned to one charge point.
    #[must_use]
    pub fn expected_identity(&self) -> Option<&str> {
        self.expected_identity.as_deref()
    }

    /// The request a poll should perform, when the transport is poll-based.
    #[must_use]
    pub fn poll_request(&self) -> Option<HttpPlan> {
        match self.transport {
            EvTransport::OpenEvse => Some(HttpPlan {
                purpose: WirePurpose::Status,
                request: openevse::status_request(),
            }),
            EvTransport::Ocpp16j => None,
        }
    }

    /// The effective ampere ceiling for one connector: this codec's cap, narrowed by the charger's
    /// own reported maximum.
    #[must_use]
    pub fn effective_amp_cap(&self, connector: &ConnectorState) -> u32 {
        match connector.max_amps {
            Some(reported) if reported > 0 => reported.min(self.max_amps_cap),
            _ => self.max_amps_cap,
        }
    }

    /// Folds one input into the next state and the effects it implies.
    #[must_use]
    pub fn reduce(&self, state: &EvState, input: EvInput) -> (EvState, Vec<EvEffect>) {
        let mut builder = Builder {
            codec: self,
            state: state.clone(),
            effects: Vec::new(),
        };
        builder.apply(input);
        (builder.state, builder.effects)
    }
}

/// Returns `true` for an identifier a charge point will accept (`CiString20Type`).
#[must_use]
pub fn is_valid_id_tag(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= ocpp::MAX_ID_TAG_BYTES
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// A requested limit, before it is checked against the charger.
#[derive(Debug, Clone, Copy, PartialEq)]
struct LimitRequest {
    value: f64,
    unit: ocpp::RateUnit,
}

/// One unit conversion for a sampled value.
fn scaled(sample: &ocpp::Sample, default_scale: f64) -> f64 {
    match sample.unit.as_deref() {
        Some("kWh") if sample.measurand.starts_with("Energy") => sample.value * 1_000.0,
        Some("kW") if sample.measurand.starts_with("Power") => sample.value * 1_000.0,
        _ => sample.value * default_scale,
    }
}

struct Builder<'a> {
    codec: &'a EvCodec,
    state: EvState,
    effects: Vec<EvEffect>,
}

impl Builder<'_> {
    fn diagnostic(&mut self, code: &str, message: &str) {
        self.effects.push(EvEffect::Diagnostic {
            code: code.to_string(),
            message: ocpp::sanitize_text(message, 200),
        });
    }

    fn reject(&mut self, code: &str, message: &str) {
        self.effects.push(EvEffect::Rejected {
            code: code.to_string(),
            message: ocpp::sanitize_text(message, 200),
        });
    }

    fn connector(&mut self, connector_id: u32) -> &mut ConnectorState {
        self.state.connectors.entry(connector_id).or_default()
    }

    fn mount_key(&mut self, key: &ThingKey, emitted: Vec<SchemaTag>, accepted: Vec<SchemaTag>) {
        if !self.state.mounted.insert(key.as_str().to_string()) {
            return;
        }
        self.effects.push(EvEffect::MountThing {
            key: key.clone(),
            emitted,
            accepted,
        });
    }

    fn mount(&mut self, connector_id: u32) {
        if let Ok(key) = connector_key(connector_id) {
            self.mount_key(&key, connector_emitted_tags(), connector_accepted_tags());
        }
    }

    fn emit(&mut self, key: &ThingKey, schema: &str, payload: Value) {
        let slot = format!("{}|{schema}", key.as_str());
        if self.state.emitted.get(&slot) == Some(&payload) {
            return;
        }
        self.state.emitted.insert(slot, payload.clone());
        self.effects.push(EvEffect::EmitFact {
            key: key.clone(),
            schema: tag(schema),
            payload,
        });
    }

    fn emit_connector_facts(&mut self, connector_id: u32) {
        let Some(connector) = self.state.connectors.get(&connector_id).cloned() else {
            return;
        };
        self.mount(connector_id);
        let Ok(key) = connector_key(connector_id) else {
            return;
        };
        self.emit(&key, EV_CHARGER_SCHEMA_TAG, ev_charger_payload(&connector));
        if let Some(enabled) = connector.enabled {
            self.emit(&key, SWITCH_SCHEMA_TAG, json!({ "on": enabled }));
        }
        if let Some(watts) = connector.power_watts {
            if let Ok(power) = power_key(connector_id) {
                self.mount_key(&power, power_emitted_tags(), Vec::new());
                self.emit(
                    &power,
                    POWER_SCHEMA_TAG,
                    power_payload(watts, connector.volts),
                );
            }
        }
        if let Some(kwh) = connector.total_kwh {
            if let Ok(energy) = energy_key(connector_id) {
                self.mount_key(&energy, energy_emitted_tags(), Vec::new());
                self.emit(&energy, ENERGY_SCHEMA_TAG, energy_payload(kwh));
            }
        }
    }

    fn apply(&mut self, input: EvInput) {
        match input {
            EvInput::OcppSessionOpened { charge_point_id } => {
                self.session_opened(&charge_point_id);
            }
            EvInput::OcppSessionClosed { reason } => {
                self.state.session_open = false;
                self.state.pending.clear();
                self.state.fallback_used.clear();
                self.diagnostic(
                    "session_closed",
                    &format!("the charge point disconnected: {reason}"),
                );
            }
            EvInput::OcppMessage { text, now } => self.ocpp_message(&text, &now),
            EvInput::OcppCommandResult { id, outcome } => self.command_result(&id, outcome),
            EvInput::OpenEvseStatus { body } => self.openevse_status(&body),
            EvInput::OpenEvseReply { plan, status, body } => {
                self.openevse_reply(&plan, status, &body);
            }
            EvInput::Command {
                key,
                schema,
                payload,
            } => self.command(&key, &schema, &payload),
            EvInput::TransportFailed { message } => {
                self.diagnostic("transport_failed", &message);
            }
        }
    }

    fn session_opened(&mut self, charge_point_id: &str) {
        if let Err(err) = crate::net_policy::validate_identity(charge_point_id) {
            self.effects.push(EvEffect::CloseSession {
                code: "invalid_identity".to_string(),
                reason: err.to_string(),
            });
            return;
        }
        if let Some(expected) = self.codec.expected_identity() {
            if expected != charge_point_id {
                self.effects.push(EvEffect::CloseSession {
                    code: "unexpected_charge_point".to_string(),
                    reason: format!("only {expected} is accepted on this adapter"),
                });
                return;
            }
        }
        self.state.session_open = true;
        self.state.session_seq = self.state.session_seq.wrapping_add(1);
        self.state.call_seq = 0;
        self.state.pending.clear();
        self.state.fallback_used.clear();
        self.state.charge_point_id = Some(charge_point_id.to_string());
        self.diagnostic("session_opened", charge_point_id);
    }

    fn next_message_id(&mut self) -> String {
        self.state.call_seq = self.state.call_seq.wrapping_add(1);
        format!("t-{}-{}", self.state.session_seq, self.state.call_seq)
    }

    fn next_transaction_id(&mut self) -> i64 {
        // Ids start at 1: a charge point treats 0 as "no transaction", and the first id this
        // adapter assigns must be usable in a RemoteStopTransaction.
        let next = if self.state.next_transaction_id >= i64::from(i32::MAX) {
            1
        } else {
            self.state.next_transaction_id + 1
        };
        self.state.next_transaction_id = next;
        next
    }

    fn send_frame(&mut self, frame: &OcppFrame) {
        self.effects.push(EvEffect::SendOcppFrame {
            text: ocpp::encode_frame(frame),
        });
    }

    fn ocpp_message(&mut self, text: &str, now: &str) {
        if !ocpp::validate_timestamp(now) {
            self.diagnostic(
                "invalid_clock",
                "the shell supplied a timestamp that is not ISO 8601 UTC; no reply was sent",
            );
            return;
        }
        match ocpp::parse_frame(text) {
            Err(err) => {
                if matches!(err, OcppError::UnknownMessageType(_)) {
                    // The specification says a receiver ignores a message whose type number it does
                    // not know, so there is nothing to answer.
                    self.diagnostic("unknown_message_type", &err.to_string());
                    return;
                }
                if let Some(id) = ocpp::message_id_of(text) {
                    let frame = ocpp::call_error(&id, err.error_code(), &err.to_string());
                    self.send_frame(&frame);
                }
                self.diagnostic("frame_rejected", &err.to_string());
            }
            Ok(OcppFrame::Call {
                id,
                action,
                payload,
            }) => self.call_from_charge_point(&id, &action, &payload, now),
            Ok(OcppFrame::CallResult { id, .. }) | Ok(OcppFrame::CallError { id, .. }) => {
                self.diagnostic(
                    "unexpected_response",
                    &format!("an unsolicited response arrived for {id}"),
                );
            }
        }
    }

    fn refuse_call(&mut self, id: &str, err: &OcppError) {
        let frame = ocpp::call_error(id, err.error_code(), &err.to_string());
        self.send_frame(&frame);
        self.diagnostic("payload_rejected", &err.to_string());
    }

    fn call_from_charge_point(&mut self, id: &str, action: &str, payload: &Value, now: &str) {
        match action {
            ocpp::BOOT_NOTIFICATION => match ocpp::parse_boot_notification(payload) {
                Err(err) => self.refuse_call(id, &err),
                Ok(boot) => {
                    self.diagnostic(
                        "charge_point_booted",
                        &format!("{} {} booted", boot.vendor, boot.model),
                    );
                    self.state.boot = Some(boot);
                    let conf =
                        ocpp::boot_notification_conf(now, self.codec.heartbeat_interval_s(), true);
                    let frame = ocpp::call_result(id, conf);
                    self.send_frame(&frame);
                }
            },
            ocpp::HEARTBEAT => {
                let frame = ocpp::call_result(id, ocpp::heartbeat_conf(now));
                self.send_frame(&frame);
            }
            ocpp::STATUS_NOTIFICATION => match ocpp::parse_status_notification(payload) {
                Err(err) => self.refuse_call(id, &err),
                Ok(notification) => {
                    let frame = ocpp::call_result(id, ocpp::empty_conf());
                    self.send_frame(&frame);
                    self.status_notification(&notification);
                }
            },
            ocpp::METER_VALUES => match ocpp::parse_meter_values(payload) {
                Err(err) => self.refuse_call(id, &err),
                Ok(values) => {
                    let frame = ocpp::call_result(id, ocpp::empty_conf());
                    self.send_frame(&frame);
                    self.meter_values(&values);
                }
            },
            ocpp::START_TRANSACTION => match ocpp::parse_start_transaction(payload) {
                Err(err) => self.refuse_call(id, &err),
                Ok(start) => {
                    let transaction_id = self.next_transaction_id();
                    let frame =
                        ocpp::call_result(id, ocpp::start_transaction_conf(transaction_id, true));
                    self.send_frame(&frame);
                    self.start_transaction(&start, transaction_id);
                }
            },
            ocpp::STOP_TRANSACTION => match ocpp::parse_stop_transaction(payload) {
                Err(err) => self.refuse_call(id, &err),
                Ok(stop) => {
                    let frame =
                        ocpp::call_result(id, ocpp::stop_transaction_conf(stop.id_tag.is_some()));
                    self.send_frame(&frame);
                    self.stop_transaction(&stop);
                }
            },
            other if ocpp::UNSUPPORTED_ACTIONS.contains(&other) => {
                let frame = ocpp::call_error(
                    id,
                    ocpp::ErrorCode::NotSupported,
                    "this central system does not implement that action",
                );
                self.send_frame(&frame);
                self.diagnostic("action_not_supported", other);
            }
            other => {
                let frame = ocpp::call_error(
                    id,
                    ocpp::ErrorCode::NotImplemented,
                    "unknown action for this central system",
                );
                self.send_frame(&frame);
                self.diagnostic("action_not_implemented", other);
            }
        }
    }

    fn status_notification(&mut self, notification: &ocpp::StatusNotification) {
        self.state.polled = true;
        if notification.connector_id == 0 {
            self.state.charge_point_status = Some(notification.status.as_str().to_string());
            return;
        }
        if notification.error_code != "NoError" {
            self.diagnostic(
                "charge_point_error",
                &format!(
                    "connector {} reported {} ({})",
                    notification.connector_id,
                    notification.error_code,
                    notification.status.as_str()
                ),
            );
        }
        let connector = self.connector(notification.connector_id);
        connector.state = Some(ChargerState::from_ocpp(notification.status));
        connector.raw_status = Some(notification.status.as_str().to_string());
        self.emit_connector_facts(notification.connector_id);
    }

    fn meter_values(&mut self, values: &ocpp::MeterValues) {
        self.state.polled = true;
        let connector_id = if values.connector_id == 0 {
            // A single-socket charge point may report its main meter on connector 0. With more
            // than one connector there is no honest way to attribute the reading, so it is dropped.
            if self.state.connectors.len() == 1 {
                *self.state.connectors.keys().next().unwrap_or(&1)
            } else {
                self.diagnostic(
                    "connector_zero_ignored",
                    "a main-meter reading arrived with no single connector to attribute it to",
                );
                return;
            }
        } else {
            values.connector_id
        };

        let mut power: Option<f64> = None;
        let mut current: Option<f64> = None;
        let mut volts: Option<f64> = None;
        let mut energy_wh: Option<f64> = None;

        for sample in &values.samples {
            match sample.measurand.as_str() {
                ocpp::MEASURAND_ENERGY_REGISTER => {
                    let wh = scaled(sample, 1.0);
                    if wh / 1_000.0 <= MAX_ENERGY_KWH {
                        energy_wh = Some(wh);
                    } else {
                        self.diagnostic("meter_value_out_of_range", "energy register");
                    }
                }
                ocpp::MEASURAND_POWER => {
                    let watts = scaled(sample, 1.0);
                    if watts <= MAX_POWER_WATTS {
                        power = Some(watts);
                    } else {
                        self.diagnostic("meter_value_out_of_range", "power");
                    }
                }
                ocpp::MEASURAND_CURRENT => {
                    if sample.value <= f64::from(MAX_AMPS_CEILING) {
                        current = Some(sample.value);
                    } else {
                        self.diagnostic("meter_value_out_of_range", "current");
                    }
                }
                ocpp::MEASURAND_VOLTAGE => {
                    if sample.value <= MAX_VOLTS {
                        volts = Some(sample.value);
                    } else {
                        self.diagnostic("meter_value_out_of_range", "voltage");
                    }
                }
                _ => {}
            }
        }

        if power.is_none() {
            if let (Some(amps), Some(v)) = (current, volts) {
                power = Some(amps * v);
            }
        }

        let connector = self.connector(connector_id);
        if let Some(watts) = power {
            connector.power_watts = Some(watts);
        }
        if let Some(amps) = current {
            connector.current_amps = Some(amps);
        }
        if let Some(v) = volts {
            connector.volts = Some(v);
        }
        if let Some(wh) = energy_wh {
            connector.total_kwh = Some(wh / 1_000.0);
        }
        self.emit_connector_facts(connector_id);
    }

    fn start_transaction(&mut self, start: &ocpp::StartTransaction, transaction_id: i64) {
        self.state.polled = true;
        let connector = self.connector(start.connector_id);
        connector.transaction_id = Some(transaction_id);
        connector.meter_start_wh = Some(start.meter_start_wh);
        connector.transaction_active = Some(true);
        connector.enabled = Some(true);
        connector.session_kwh = Some(0.0);
        connector.total_kwh = Some(start.meter_start_wh as f64 / 1_000.0);
        self.emit_connector_facts(start.connector_id);
    }

    fn stop_transaction(&mut self, stop: &ocpp::StopTransaction) {
        self.state.polled = true;
        let Some(connector_id) = self
            .state
            .connectors
            .iter()
            .find(|(_, connector)| connector.transaction_id == Some(stop.transaction_id))
            .map(|(id, _)| *id)
        else {
            self.diagnostic(
                "unknown_transaction",
                &format!(
                    "transaction {} is not one this adapter assigned",
                    stop.transaction_id
                ),
            );
            return;
        };

        let connector = self.connector(connector_id);
        let session = connector
            .meter_start_wh
            .map(|start| (stop.meter_stop_wh - start).max(0) as f64 / 1_000.0);
        connector.session_kwh = session;
        connector.total_kwh = Some(stop.meter_stop_wh as f64 / 1_000.0);
        connector.transaction_id = None;
        connector.meter_start_wh = None;
        connector.transaction_active = Some(false);
        connector.enabled = Some(false);
        if stop.reason.as_deref() == Some("Remote") {
            self.diagnostic(
                "transaction_stopped_remotely",
                "the charge point stopped on request",
            );
        }
        self.emit_connector_facts(connector_id);
    }

    fn command_result(&mut self, id: &str, outcome: OcppOutcome) {
        let Some(pending) = self.state.pending.remove(id) else {
            self.diagnostic(
                "unknown_command_result",
                &format!("no command is waiting for {id}"),
            );
            return;
        };
        match outcome {
            OcppOutcome::Timeout => self.reject(
                "charger_timeout",
                "the charge point did not answer the command in time",
            ),
            OcppOutcome::Error { code, description } => self.reject(
                "charger_call_error",
                &format!("the charge point answered {code}: {description}"),
            ),
            OcppOutcome::Result(payload) => match ocpp::parse_remote_status(&payload) {
                Err(err) => self.reject("malformed_result", &err.to_string()),
                Ok(ocpp::RemoteStatus::Accepted) => {
                    self.command_accepted(&pending);
                }
                Ok(ocpp::RemoteStatus::Rejected) => self.reject(
                    "charger_rejected",
                    &format!(
                        "the charge point refused the {} request",
                        pending.purpose.as_str()
                    ),
                ),
                Ok(ocpp::RemoteStatus::NotSupported) => self.reject(
                    "not_supported",
                    &format!(
                        "the charge point does not support {}",
                        pending.purpose.as_str()
                    ),
                ),
            },
        }
    }

    fn command_accepted(&mut self, pending: &PendingCommand) {
        match pending.purpose {
            WirePurpose::EnableCharging => {
                self.connector(pending.connector_id).enabled = Some(true);
                self.emit_connector_facts(pending.connector_id);
                self.effects.push(EvEffect::Respond {
                    key: pending.key.clone(),
                    schema: pending.schema.clone(),
                    payload: json!({ "on": true }),
                });
            }
            WirePurpose::PauseCharging => {
                self.connector(pending.connector_id).enabled = Some(false);
                self.emit_connector_facts(pending.connector_id);
                self.effects.push(EvEffect::Respond {
                    key: pending.key.clone(),
                    schema: pending.schema.clone(),
                    payload: json!({ "on": false }),
                });
            }
            WirePurpose::SetLimit | WirePurpose::Status => {
                let limit = pending.limit;
                if let Some(limit) = limit {
                    self.connector(pending.connector_id).limit = Some(limit);
                }
                self.emit_connector_facts(pending.connector_id);
                let payload = self
                    .state
                    .connectors
                    .get(&pending.connector_id)
                    .map(ev_charger_payload)
                    .unwrap_or_else(|| json!({ "state": ChargerState::Available.as_str() }));
                self.effects.push(EvEffect::Respond {
                    key: pending.key.clone(),
                    schema: pending.schema.clone(),
                    payload,
                });
            }
        }
    }

    fn openevse_status(&mut self, body: &[u8]) {
        self.state.polled = true;
        let status = match openevse::parse_status(body) {
            Ok(status) => status,
            Err(err) => {
                self.diagnostic("status_rejected", &err.to_string());
                return;
            }
        };
        if status.state.is_fault() {
            self.diagnostic(
                "charger_fault",
                &format!("the controller reports {}", status.state.label()),
            );
        }
        self.apply_openevse_status(&status);
    }

    fn apply_openevse_status(&mut self, status: &OpenEvseStatus) {
        let connector = self.connector(1);
        connector.state = Some(ChargerState::from_openevse(status.state));
        connector.raw_status = Some(status.state.label().to_string());
        connector.vehicle_connected = status.vehicle_connected;
        connector.current_amps = status.charge_current_amps;
        connector.max_amps = status.max_current_amps;
        connector.session_kwh = status.session_kwh;
        connector.total_kwh = status.total_kwh;
        connector.volts = status.voltage;
        connector.power_watts =
            status
                .power_watts
                .or(match (status.charge_current_amps, status.voltage) {
                    (Some(amps), Some(volts)) => Some(amps * volts),
                    _ => None,
                });
        connector.enabled = Some(!matches!(
            status.state,
            EvseState::Sleeping | EvseState::Disabled
        ));
        self.emit_connector_facts(1);
    }

    fn openevse_reply(&mut self, plan: &HttpPlan, status: u16, body: &[u8]) {
        if plan.purpose == WirePurpose::Status {
            self.openevse_status(body);
            return;
        }
        let connector_id = 1;
        match plan.purpose {
            WirePurpose::EnableCharging | WirePurpose::PauseCharging => {
                if (200..300).contains(&status) {
                    let enabled = plan.purpose == WirePurpose::EnableCharging;
                    self.connector(connector_id).enabled = Some(enabled);
                    self.emit_connector_facts(connector_id);
                    let key = connector_key(connector_id).expect("connector 1 is a valid key");
                    self.effects.push(EvEffect::Respond {
                        key,
                        schema: tag(SWITCH_SCHEMA_TAG),
                        payload: json!({ "on": enabled }),
                    });
                    return;
                }
                if status == 404 && !self.state.fallback_used.contains(plan.purpose.as_str()) {
                    // Older firmware has no /override; the equivalent RAPI command does the same
                    // thing, and the fallback is used at most once per purpose.
                    self.state
                        .fallback_used
                        .insert(plan.purpose.as_str().to_string());
                    let command = if plan.purpose == WirePurpose::EnableCharging {
                        RapiCommand::Enable
                    } else {
                        RapiCommand::Disable
                    };
                    self.effects.push(EvEffect::SendHttp {
                        plan: HttpPlan {
                            purpose: plan.purpose,
                            request: openevse::rapi_request(command),
                        },
                    });
                    return;
                }
                self.reject_http(status, plan.purpose);
            }
            WirePurpose::SetLimit => {
                if !(200..300).contains(&status) {
                    self.reject_http(status, plan.purpose);
                    return;
                }
                match openevse::parse_rapi_reply(body) {
                    Err(err) => self.reject("malformed_reply", &err.to_string()),
                    Ok(RapiOutcome::Ok) => {
                        let pending = self.state.openevse_pending.take();
                        if let Some(limit) = pending.and_then(|command| command.limit) {
                            self.connector(connector_id).limit = Some(limit);
                        }
                        self.emit_connector_facts(connector_id);
                        let key = connector_key(connector_id).expect("connector 1 is a valid key");
                        let payload = self
                            .state
                            .connectors
                            .get(&connector_id)
                            .map(ev_charger_payload)
                            .unwrap_or_else(
                                || json!({ "state": ChargerState::Available.as_str() }),
                            );
                        self.effects.push(EvEffect::Respond {
                            key,
                            schema: tag(EV_CHARGER_SCHEMA_TAG),
                            payload,
                        });
                    }
                    Ok(RapiOutcome::NotAcknowledged) => self.reject(
                        "rapi_rejected",
                        "the controller did not acknowledge the current limit",
                    ),
                    Ok(RapiOutcome::Blocked { reason }) => self.reject(
                        "rapi_blocked",
                        &format!("the firmware refused the command: {reason}"),
                    ),
                    Ok(RapiOutcome::Unknown) => self.reject(
                        "rapi_unknown_reply",
                        "the controller answered something this adapter does not recognise",
                    ),
                }
            }
            WirePurpose::Status => {}
        }
    }

    fn reject_http(&mut self, status: u16, purpose: WirePurpose) {
        match status {
            401 | 403 => self.reject(
                "unauthorized",
                "the charger requires credentials; declare a secret handle for this adapter",
            ),
            404 => self.reject(
                "override_unsupported",
                &format!(
                    "this firmware answers neither /override nor RAPI for {}",
                    purpose.as_str()
                ),
            ),
            429 => self.reject("throttled", "the charger is rate limiting this adapter"),
            other => self.reject(
                "charger_error",
                &format!("the charger answered HTTP {other}"),
            ),
        }
    }

    fn command(&mut self, key: &ThingKey, schema: &SchemaTag, payload: &Value) {
        let connector_id = match parse_connector_key(key) {
            Ok(id) => id,
            Err(_) => {
                self.reject(
                    "unknown_thing",
                    "this adapter only accepts commands on a connector thing",
                );
                return;
            }
        };
        match schema.as_str() {
            SWITCH_SCHEMA_TAG => self.switch_command(key, connector_id, payload),
            EV_CHARGER_SCHEMA_TAG => self.limit_command(key, connector_id, payload),
            other => self.reject(
                "unsupported_schema",
                &format!("{other} is not a schema this adapter accepts"),
            ),
        }
    }

    fn switch_command(&mut self, key: &ThingKey, connector_id: u32, payload: &Value) {
        let Some(on) = payload.get("on").and_then(Value::as_bool) else {
            self.reject("invalid_payload", "switch@1 requires a boolean `on`");
            return;
        };
        match self.codec.transport {
            EvTransport::Ocpp16j => self.ocpp_switch(key, connector_id, on),
            EvTransport::OpenEvse => {
                if connector_id != 1 {
                    self.reject(
                        "unknown_connector",
                        "an OpenEVSE unit has exactly one connector",
                    );
                    return;
                }
                let state = if on {
                    OverrideState::Active
                } else {
                    OverrideState::Disabled
                };
                let purpose = if on {
                    WirePurpose::EnableCharging
                } else {
                    WirePurpose::PauseCharging
                };
                self.effects.push(EvEffect::SendHttp {
                    plan: HttpPlan {
                        purpose,
                        request: openevse::override_request(state, None, self.codec.auto_release),
                    },
                });
            }
        }
    }

    fn ocpp_switch(&mut self, key: &ThingKey, connector_id: u32, on: bool) {
        if !self.state.session_open {
            self.reject(
                "charger_offline",
                "no charge point is connected to this central system",
            );
            return;
        }
        let connector = self
            .state
            .connectors
            .get(&connector_id)
            .cloned()
            .unwrap_or_default();
        let transaction_id = connector.transaction_id;
        if on && connector.transaction_active == Some(true) {
            self.reject(
                "already_charging",
                "a transaction is already running on this connector",
            );
            return;
        }
        if !on && connector.transaction_active != Some(true) {
            self.reject(
                "not_charging",
                "no transaction is running on this connector",
            );
            return;
        }

        let (action, payload, purpose) = if on {
            let profile = connector.limit.map(|limit| ocpp::ChargingProfile {
                id: PROFILE_ID_BASE + i64::from(connector_id),
                stack_level: self.codec.stack_level,
                purpose: ocpp::ProfilePurpose::TxProfile,
                kind: ocpp::ProfileKind::Relative,
                // A profile inside RemoteStartTransaction must not carry a transaction id.
                transaction_id: None,
                rate_unit: limit.unit,
                limit: limit.value,
                number_phases: Some(self.codec.phases),
            });
            (
                ocpp::REMOTE_START_TRANSACTION,
                ocpp::remote_start_payload(connector_id, self.codec.id_tag(), profile.as_ref()),
                WirePurpose::EnableCharging,
            )
        } else {
            let Some(transaction_id) = transaction_id else {
                self.reject(
                    "not_charging",
                    "no transaction is running on this connector",
                );
                return;
            };
            (
                ocpp::REMOTE_STOP_TRANSACTION,
                ocpp::remote_stop_payload(transaction_id),
                WirePurpose::PauseCharging,
            )
        };

        self.send_call(key, connector_id, action, payload, purpose, None);
    }

    fn limit_command(&mut self, key: &ThingKey, connector_id: u32, payload: &Value) {
        let request = match parse_limit_request(payload) {
            Ok(request) => request,
            Err(message) => {
                self.reject("invalid_payload", &message);
                return;
            }
        };
        let connector = self
            .state
            .connectors
            .get(&connector_id)
            .cloned()
            .unwrap_or_default();
        let cap = self.codec.effective_amp_cap(&connector);
        let min = self.codec.min_amps();
        let volts = self.codec.nominal_voltage();
        let phases = f64::from(self.codec.phases);

        let limit = match request.unit {
            ocpp::RateUnit::Amps => {
                if request.value < f64::from(min) || request.value > f64::from(cap) {
                    self.reject(
                        "limit_out_of_range",
                        &format!(
                            "an ampere limit must be between {min} and {cap} for this charger"
                        ),
                    );
                    return;
                }
                Limit {
                    value: request.value,
                    unit: ocpp::RateUnit::Amps,
                }
            }
            ocpp::RateUnit::Watts => {
                let min_watts = f64::from(min) * volts * phases;
                let cap_watts = f64::from(cap) * volts * phases;
                if request.value < min_watts || request.value > cap_watts {
                    self.reject(
                        "limit_out_of_range",
                        &format!(
                            "a watt limit must be between {min_watts:.0} and {cap_watts:.0} for this charger"
                        ),
                    );
                    return;
                }
                Limit {
                    value: request.value,
                    unit: ocpp::RateUnit::Watts,
                }
            }
        };

        match self.codec.transport {
            EvTransport::Ocpp16j => self.ocpp_limit(key, connector_id, &connector, limit),
            EvTransport::OpenEvse => {
                if connector_id != 1 {
                    self.reject(
                        "unknown_connector",
                        "an OpenEVSE unit has exactly one connector",
                    );
                    return;
                }
                // OpenEVSE has no watt setpoint, so a watt limit is converted here, in the one
                // place that knows the configured voltage and phase count.
                let amps = match limit.unit {
                    ocpp::RateUnit::Amps => limit.value,
                    ocpp::RateUnit::Watts => limit.value / (volts * phases),
                };
                let amps = amps.round();
                if amps < f64::from(min) || amps > f64::from(cap) {
                    self.reject(
                        "limit_out_of_range",
                        &format!("a converted ampere limit must be between {min} and {cap}"),
                    );
                    return;
                }
                let applied = Limit {
                    value: amps,
                    unit: ocpp::RateUnit::Amps,
                };
                self.state.openevse_pending = Some(PendingCommand {
                    key: key.clone(),
                    schema: tag(EV_CHARGER_SCHEMA_TAG),
                    purpose: WirePurpose::SetLimit,
                    connector_id,
                    limit: Some(applied),
                });
                self.effects.push(EvEffect::SendHttp {
                    plan: HttpPlan {
                        purpose: WirePurpose::SetLimit,
                        request: openevse::rapi_request(RapiCommand::SetCurrent(amps as u32)),
                    },
                });
            }
        }
    }

    fn ocpp_limit(
        &mut self,
        key: &ThingKey,
        connector_id: u32,
        connector: &ConnectorState,
        limit: Limit,
    ) {
        if !self.state.session_open {
            self.reject(
                "charger_offline",
                "no charge point is connected to this central system",
            );
            return;
        }
        let transaction_id = match connector.transaction_active {
            Some(true) => connector.transaction_id,
            _ => None,
        };
        let profile = ocpp::ChargingProfile {
            id: PROFILE_ID_BASE + i64::from(connector_id),
            stack_level: self.codec.stack_level,
            purpose: if transaction_id.is_some() {
                ocpp::ProfilePurpose::TxProfile
            } else {
                ocpp::ProfilePurpose::TxDefaultProfile
            },
            kind: ocpp::ProfileKind::Relative,
            transaction_id,
            rate_unit: limit.unit,
            limit: limit.value,
            number_phases: Some(self.codec.phases),
        };
        let payload = ocpp::set_charging_profile_payload(connector_id, &profile);
        self.send_call(
            key,
            connector_id,
            ocpp::SET_CHARGING_PROFILE,
            payload,
            WirePurpose::SetLimit,
            Some(limit),
        );
    }

    fn send_call(
        &mut self,
        key: &ThingKey,
        connector_id: u32,
        action: &str,
        payload: Value,
        purpose: WirePurpose,
        limit: Option<Limit>,
    ) {
        let id = self.next_message_id();
        let frame = ocpp::call(&id, action, payload);
        let text = ocpp::encode_frame(&frame);
        self.state.pending.insert(
            id.clone(),
            PendingCommand {
                key: key.clone(),
                schema: tag(match purpose {
                    WirePurpose::EnableCharging | WirePurpose::PauseCharging => SWITCH_SCHEMA_TAG,
                    _ => EV_CHARGER_SCHEMA_TAG,
                }),
                purpose,
                connector_id,
                limit,
            },
        );
        self.effects.push(EvEffect::SendOcppCall {
            plan: OcppCallPlan { id, text, purpose },
        });
    }
}

/// Parses the single limit field a `ev_charger@1` Request may carry.
///
/// # Errors
///
/// A human-readable reason, as a `String`, when the payload carries no limit, several limits, or a
/// value that is not a finite number.
fn parse_limit_request(payload: &Value) -> Result<LimitRequest, String> {
    let mut found: Option<LimitRequest> = None;
    let mut count = 0usize;

    if let Some(raw) = payload.get("max_amps") {
        count += 1;
        let value = limit_number(raw, "max_amps")?;
        if value.fract() != 0.0 {
            return Err("max_amps must be a whole number of amperes".to_string());
        }
        found = Some(LimitRequest {
            value,
            unit: ocpp::RateUnit::Amps,
        });
    }
    if let Some(raw) = payload.get("current_amps") {
        count += 1;
        let value = limit_number(raw, "current_amps")?;
        if value.fract() != 0.0 {
            return Err("current_amps must be a whole number of amperes".to_string());
        }
        found = Some(LimitRequest {
            value,
            unit: ocpp::RateUnit::Amps,
        });
    }
    if let Some(raw) = payload.get("limit_watts") {
        count += 1;
        let value = limit_number(raw, "limit_watts")?;
        found = Some(LimitRequest {
            value,
            unit: ocpp::RateUnit::Watts,
        });
    }

    match (count, found) {
        (1, Some(request)) => Ok(request),
        (0, _) => Err(
            "ev_charger@1 requires exactly one of max_amps, current_amps or limit_watts"
                .to_string(),
        ),
        _ => Err(
            "ev_charger@1 accepts exactly one of max_amps, current_amps or limit_watts".to_string(),
        ),
    }
}

fn limit_number(raw: &Value, field: &str) -> Result<f64, String> {
    let value = raw
        .as_f64()
        .ok_or_else(|| format!("{field} must be a number"))?;
    if !value.is_finite() {
        return Err(format!("{field} must be a finite number"));
    }
    Ok(value)
}

/// The `ev_charger@1` payload for a connector.
#[must_use]
pub fn ev_charger_payload(connector: &ConnectorState) -> Value {
    let mut payload = json!({
        "state": connector
            .state
            .unwrap_or(ChargerState::Available)
            .as_str(),
    });
    if let Some(amps) = connector.current_amps {
        payload["current_amps"] = json!(round2(amps));
    }
    if let Some(max) = connector.max_amps {
        payload["max_amps"] = json!(max);
    }
    if let Some(kwh) = connector.session_kwh {
        payload["session_kwh"] = json!(round3(kwh));
    }
    if let Some(limit) = connector.limit {
        match limit.unit {
            ocpp::RateUnit::Amps => payload["limit_amps"] = json!(round2(limit.value)),
            ocpp::RateUnit::Watts => payload["limit_watts"] = json!(round2(limit.value)),
        }
    }
    if let Some(connected) = connector.vehicle_connected {
        payload["vehicle_connected"] = json!(connected);
    }
    if let Some(active) = connector.transaction_active {
        payload["transaction_active"] = json!(active);
    }
    if let Some(raw) = connector.raw_status.as_deref() {
        payload["raw_status"] = json!(raw);
    }
    payload
}

/// The `power@1` payload for a reading.
#[must_use]
pub fn power_payload(watts: f64, volts: Option<f64>) -> Value {
    let mut payload = json!({ "watts": round2(watts), "role": ENERGY_ROLE });
    if let Some(volts) = volts {
        payload["volts"] = json!(round2(volts));
    }
    payload
}

/// The `energy@1` payload for a lifetime counter.
#[must_use]
pub fn energy_payload(kwh: f64) -> Value {
    json!({ "kwh": round3(kwh), "cumulative": true, "role": ENERGY_ROLE })
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn round3(value: f64) -> f64 {
    (value * 1_000.0).round() / 1_000.0
}

/// A short description of a codec configuration, for diagnostics and tests.
#[must_use]
pub fn describe(codec: &EvCodec) -> String {
    format!(
        "{} id_tag={} amps={}..={} phases={} volts={}",
        codec.transport().as_str(),
        codec.id_tag(),
        codec.min_amps(),
        codec.max_amps_cap(),
        codec.phases(),
        codec.nominal_voltage()
    )
}

impl fmt::Display for ChargerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-01-15T10:30:00Z";

    fn ocpp_codec() -> EvCodec {
        EvCodec::new(EvTransport::Ocpp16j).with_id_tag("totem")
    }

    fn openevse_codec() -> EvCodec {
        EvCodec::new(EvTransport::OpenEvse)
    }

    fn session_open(codec: &EvCodec) -> EvState {
        let (state, _) = codec.reduce(
            &EvState::default(),
            EvInput::OcppSessionOpened {
                charge_point_id: "CP-001".to_string(),
            },
        );
        state
    }

    fn call(id: &str, action: &str, payload: Value) -> EvInput {
        EvInput::OcppMessage {
            text: ocpp::encode_frame(&ocpp::call(id, action, payload)),
            now: NOW.to_string(),
        }
    }

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("test key")
    }

    fn schema(raw: &str) -> SchemaTag {
        SchemaTag::new(raw).expect("test schema")
    }

    fn facts(effects: &[EvEffect], schema_tag: &str) -> Vec<Value> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                EvEffect::EmitFact {
                    schema, payload, ..
                } if schema.as_str() == schema_tag => Some(payload.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn keys_are_built_from_a_bounded_connector_id() {
        assert_eq!(connector_key(1).unwrap().as_str(), "charger/1");
        assert_eq!(power_key(2).unwrap().as_str(), "charger/2/power");
        assert_eq!(energy_key(2).unwrap().as_str(), "charger/2/energy");
        assert!(connector_key(0).is_err());
        assert!(connector_key(MAX_CONNECTOR_ID + 1).is_err());
        assert_eq!(parse_connector_key(&key("charger/3")).unwrap(), 3);
        assert!(parse_connector_key(&key("charger/03")).is_err());
        assert!(parse_connector_key(&key("charger/0")).is_err());
        assert!(parse_connector_key(&key("charger/1/power")).is_err());
        assert!(parse_connector_key(&key("outlet/1")).is_err());
        assert_eq!(
            parse_sub_key(&key("charger/1/power")).unwrap(),
            (1, SubSurface::Power)
        );
        assert_eq!(
            parse_sub_key(&key("charger/1/energy")).unwrap(),
            (1, SubSurface::Energy)
        );
        assert!(parse_sub_key(&key("charger/1/other")).is_err());
    }

    #[test]
    fn a_boot_notification_is_answered_and_recorded() {
        let codec = ocpp_codec();
        let state = session_open(&codec);
        let (next, effects) = codec.reduce(
            &state,
            call(
                "1",
                ocpp::BOOT_NOTIFICATION,
                json!({ "chargePointVendor": "VendorX", "chargePointModel": "SingleSocket" }),
            ),
        );
        assert!(next.boot.is_some());
        let frames: Vec<&String> = effects
            .iter()
            .filter_map(|effect| match effect {
                EvEffect::SendOcppFrame { text } => Some(text),
                _ => None,
            })
            .collect();
        assert_eq!(frames.len(), 1);
        assert!(frames[0].contains(r#""status":"Accepted""#));
        assert!(frames[0].contains(r#""interval":300"#));
    }

    #[test]
    fn a_heartbeat_is_answered_with_the_supplied_time() {
        let codec = ocpp_codec();
        let state = session_open(&codec);
        let (_, effects) = codec.reduce(&state, call("2", ocpp::HEARTBEAT, json!({})));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::SendOcppFrame { text } if text.contains(NOW)
        )));
    }

    #[test]
    fn an_invalid_clock_suppresses_every_reply() {
        let codec = ocpp_codec();
        let state = session_open(&codec);
        let (_, effects) = codec.reduce(
            &state,
            EvInput::OcppMessage {
                text: ocpp::encode_frame(&ocpp::call("3", ocpp::HEARTBEAT, json!({}))),
                now: "yesterday".to_string(),
            },
        );
        assert!(!effects
            .iter()
            .any(|effect| matches!(effect, EvEffect::SendOcppFrame { .. })));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Diagnostic { code, .. } if code == "invalid_clock"
        )));
    }

    #[test]
    fn a_status_notification_mounts_the_connector_and_emits_its_state() {
        let codec = ocpp_codec();
        let state = session_open(&codec);
        let (next, effects) = codec.reduce(
            &state,
            call(
                "4",
                ocpp::STATUS_NOTIFICATION,
                json!({ "connectorId": 1, "errorCode": "NoError", "status": "Charging" }),
            ),
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::MountThing { key, .. } if key.as_str() == "charger/1"
        )));
        let payload = &facts(&effects, EV_CHARGER_SCHEMA_TAG)[0];
        assert_eq!(payload["state"], json!("charging"));
        assert_eq!(payload["raw_status"], json!("Charging"));
        assert!(next.connectors.contains_key(&1));

        // An unchanged status emits nothing at all.
        let (_, again) = codec.reduce(
            &next,
            call(
                "5",
                ocpp::STATUS_NOTIFICATION,
                json!({ "connectorId": 1, "errorCode": "NoError", "status": "Charging" }),
            ),
        );
        assert!(facts(&again, EV_CHARGER_SCHEMA_TAG).is_empty());
    }

    #[test]
    fn every_ocpp_status_reduces_to_a_canonical_state() {
        for (raw, expected) in [
            ("Available", "available"),
            ("Preparing", "preparing"),
            ("Reserved", "preparing"),
            ("Charging", "charging"),
            ("SuspendedEV", "suspended"),
            ("SuspendedEVSE", "suspended"),
            ("Unavailable", "suspended"),
            ("Finishing", "finishing"),
            ("Faulted", "faulted"),
        ] {
            let status = ocpp::ChargePointStatus::parse(raw).expect("a known status");
            assert_eq!(ChargerState::from_ocpp(status).as_str(), expected, "{raw}");
        }
    }

    #[test]
    fn connector_zero_updates_the_charge_point_but_not_a_thing() {
        let codec = ocpp_codec();
        let state = session_open(&codec);
        let (next, effects) = codec.reduce(
            &state,
            call(
                "6",
                ocpp::STATUS_NOTIFICATION,
                json!({ "connectorId": 0, "errorCode": "NoError", "status": "Available" }),
            ),
        );
        assert_eq!(next.charge_point_status.as_deref(), Some("Available"));
        assert!(next.connectors.is_empty());
        assert!(!effects
            .iter()
            .any(|effect| matches!(effect, EvEffect::MountThing { .. })));
    }

    #[test]
    fn meter_values_publish_power_and_energy_and_derive_missing_power() {
        let codec = ocpp_codec();
        let state = session_open(&codec);
        let (next, effects) = codec.reduce(
            &state,
            call(
                "7",
                ocpp::METER_VALUES,
                json!({
                    "connectorId": 1,
                    "transactionId": 9,
                    "meterValue": [{
                        "timestamp": NOW,
                        "sampledValue": [
                            { "value": "1500", "measurand": ocpp::MEASURAND_ENERGY_REGISTER, "unit": "Wh" },
                            { "value": "16", "measurand": ocpp::MEASURAND_CURRENT, "unit": "A" },
                            { "value": "230", "measurand": ocpp::MEASURAND_VOLTAGE, "unit": "V" }
                        ]
                    }]
                }),
            ),
        );
        let power = &facts(&effects, POWER_SCHEMA_TAG)[0];
        assert_eq!(power["watts"], json!(3680.0));
        assert_eq!(power["volts"], json!(230.0));
        assert_eq!(power["role"], json!("ev_charger"));
        let energy = &facts(&effects, ENERGY_SCHEMA_TAG)[0];
        assert_eq!(energy["kwh"], json!(1.5));
        assert_eq!(energy["cumulative"], json!(true));
        let connector = &next.connectors[&1];
        assert_eq!(connector.current_amps, Some(16.0));
        assert_eq!(connector.total_kwh, Some(1.5));
    }

    #[test]
    fn an_out_of_range_meter_value_is_dropped_not_published() {
        let codec = ocpp_codec();
        let state = session_open(&codec);
        let (next, effects) = codec.reduce(
            &state,
            call(
                "8",
                ocpp::METER_VALUES,
                json!({
                    "connectorId": 1,
                    "meterValue": [{
                        "sampledValue": [
                            { "value": "999999", "measurand": ocpp::MEASURAND_POWER, "unit": "W" }
                        ]
                    }]
                }),
            ),
        );
        assert!(facts(&effects, POWER_SCHEMA_TAG).is_empty());
        assert_eq!(next.connectors[&1].power_watts, None);
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Diagnostic { code, .. } if code == "meter_value_out_of_range"
        )));
    }

    #[test]
    fn a_transaction_lifecycle_updates_the_switch_surface_and_session_energy() {
        let codec = ocpp_codec();
        let state = session_open(&codec);
        let (state, _) = codec.reduce(
            &state,
            call(
                "9",
                ocpp::START_TRANSACTION,
                json!({
                    "connectorId": 1,
                    "idTag": "ABC12345",
                    "meterStart": 15_000,
                    "timestamp": NOW
                }),
            ),
        );
        assert_eq!(state.connectors[&1].transaction_active, Some(true));
        let transaction_id = state.connectors[&1]
            .transaction_id
            .expect("a transaction id");

        let (state, effects) = codec.reduce(
            &state,
            call(
                "10",
                ocpp::STOP_TRANSACTION,
                json!({
                    "transactionId": transaction_id,
                    "meterStop": 18_500,
                    "timestamp": NOW,
                    "reason": "Remote"
                }),
            ),
        );
        let connector = &state.connectors[&1];
        assert_eq!(connector.session_kwh, Some(3.5));
        assert_eq!(connector.total_kwh, Some(18.5));
        assert_eq!(connector.transaction_active, Some(false));
        assert_eq!(connector.enabled, Some(false));
        let switch = &facts(&effects, SWITCH_SCHEMA_TAG)[0];
        assert_eq!(switch["on"], json!(false));
    }

    #[test]
    fn an_unknown_action_is_refused_with_not_implemented() {
        let codec = ocpp_codec();
        let state = session_open(&codec);
        let (_, effects) = codec.reduce(&state, call("11", "Reset", json!({})));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::SendOcppFrame { text } if text.contains("NotImplemented")
        )));

        let (_, effects) = codec.reduce(&state, call("12", "Authorize", json!({ "idTag": "A" })));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::SendOcppFrame { text } if text.contains("NotSupported")
        )));
    }

    #[test]
    fn a_malformed_frame_is_answered_with_a_call_error_when_it_has_an_id() {
        let codec = ocpp_codec();
        let state = session_open(&codec);
        let (_, effects) = codec.reduce(
            &state,
            EvInput::OcppMessage {
                text: r#"[2,"abc","Heartbeat",[1]]"#.to_string(),
                now: NOW.to_string(),
            },
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::SendOcppFrame { text } if text.contains("FormationViolation") && text.contains("abc")
        )));
    }

    #[test]
    fn an_unknown_message_type_is_ignored_without_a_reply() {
        let codec = ocpp_codec();
        let state = session_open(&codec);
        let (_, effects) = codec.reduce(
            &state,
            EvInput::OcppMessage {
                text: r#"[9,"abc","Heartbeat",{}]"#.to_string(),
                now: NOW.to_string(),
            },
        );
        assert!(!effects
            .iter()
            .any(|effect| matches!(effect, EvEffect::SendOcppFrame { .. })));
    }

    #[test]
    fn a_remote_start_is_planned_answered_and_responded_to() {
        let codec = ocpp_codec();
        let state = session_open(&codec);
        let (state, effects) = codec.reduce(
            &state,
            EvInput::Command {
                key: key("charger/1"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": true }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                EvEffect::SendOcppCall { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("a call plan");
        assert_eq!(plan.purpose, WirePurpose::EnableCharging);
        assert!(plan.text.contains("RemoteStartTransaction"));
        assert!(plan.text.contains(r#""idTag":"totem""#));
        assert!(state.pending.contains_key(&plan.id));

        let (state, effects) = codec.reduce(
            &state,
            EvInput::OcppCommandResult {
                id: plan.id.clone(),
                outcome: OcppOutcome::Result(json!({ "status": "Accepted" })),
            },
        );
        assert!(state.pending.is_empty());
        assert_eq!(state.connectors[&1].enabled, Some(true));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Respond { payload, .. } if payload == &json!({ "on": true })
        )));
        // The message was accepted; the physical state is still unknown, so no charging claim.
        assert_eq!(state.connectors[&1].state, None);
    }

    #[test]
    fn a_rejected_remote_start_becomes_a_rejection() {
        let codec = ocpp_codec();
        let state = session_open(&codec);
        let (state, effects) = codec.reduce(
            &state,
            EvInput::Command {
                key: key("charger/1"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": true }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                EvEffect::SendOcppCall { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("a call plan");
        let (_, effects) = codec.reduce(
            &state,
            EvInput::OcppCommandResult {
                id: plan.id,
                outcome: OcppOutcome::Result(json!({ "status": "Rejected" })),
            },
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Rejected { code, .. } if code == "charger_rejected"
        )));
    }

    #[test]
    fn a_call_error_and_a_timeout_become_rejections() {
        let codec = ocpp_codec();
        let state = session_open(&codec);
        let (state, effects) = codec.reduce(
            &state,
            EvInput::Command {
                key: key("charger/1"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": true }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                EvEffect::SendOcppCall { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("a call plan");

        let (_, effects) = codec.reduce(
            &state,
            EvInput::OcppCommandResult {
                id: plan.id.clone(),
                outcome: OcppOutcome::Error {
                    code: "NotSupported".to_string(),
                    description: "no remote start".to_string(),
                },
            },
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Rejected { code, .. } if code == "charger_call_error"
        )));

        let (_, effects) = codec.reduce(
            &state,
            EvInput::OcppCommandResult {
                id: plan.id,
                outcome: OcppOutcome::Timeout,
            },
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Rejected { code, .. } if code == "charger_timeout"
        )));
    }

    #[test]
    fn a_limit_becomes_a_charging_profile_with_the_right_purpose() {
        let codec = ocpp_codec();
        let state = session_open(&codec);
        let (state, effects) = codec.reduce(
            &state,
            EvInput::Command {
                key: key("charger/1"),
                schema: schema(EV_CHARGER_SCHEMA_TAG),
                payload: json!({ "max_amps": 16 }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                EvEffect::SendOcppCall { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("a call plan");
        assert!(plan.text.contains("SetChargingProfile"));
        assert!(plan
            .text
            .contains(r#""chargingProfilePurpose":"TxDefaultProfile""#));
        assert!(plan.text.contains(r#""chargingRateUnit":"A""#));
        assert!(plan.text.contains(r#""limit":16.0"#));
        assert!(plan.text.contains(r#""numberPhases":3"#));

        let (state, effects) = codec.reduce(
            &state,
            EvInput::OcppCommandResult {
                id: plan.id,
                outcome: OcppOutcome::Result(json!({ "status": "Accepted" })),
            },
        );
        assert_eq!(
            state.connectors[&1].limit,
            Some(Limit {
                value: 16.0,
                unit: ocpp::RateUnit::Amps
            })
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Respond { payload, .. } if payload["limit_amps"] == json!(16.0)
        )));
    }

    #[test]
    fn a_watt_limit_keeps_its_unit_on_the_wire() {
        let codec = ocpp_codec().with_amp_bounds(6, 32);
        let state = session_open(&codec);
        let (_, effects) = codec.reduce(
            &state,
            EvInput::Command {
                key: key("charger/1"),
                schema: schema(EV_CHARGER_SCHEMA_TAG),
                payload: json!({ "limit_watts": 7_360.0 }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                EvEffect::SendOcppCall { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("a call plan");
        assert!(plan.text.contains(r#""chargingRateUnit":"W""#));
        assert!(plan.text.contains(r#""limit":7360.0"#));
    }

    #[test]
    fn a_limit_outside_the_envelope_is_refused_without_touching_the_wire() {
        let codec = ocpp_codec().with_amp_bounds(6, 32);
        let state = session_open(&codec);
        for payload in [
            json!({ "max_amps": 5 }),
            json!({ "max_amps": 33 }),
            json!({ "max_amps": 16.5 }),
            json!({ "limit_watts": 100.0 }),
            json!({ "limit_watts": 1_000_000.0 }),
            json!({}),
            json!({ "max_amps": 16, "limit_watts": 3_680.0 }),
            json!({ "max_amps": "sixteen" }),
        ] {
            let (_, effects) = codec.reduce(
                &state,
                EvInput::Command {
                    key: key("charger/1"),
                    schema: schema(EV_CHARGER_SCHEMA_TAG),
                    payload: payload.clone(),
                },
            );
            assert!(
                effects.iter().any(|effect| matches!(
                    effect,
                    EvEffect::Rejected { code, .. } if code == "invalid_payload" || code == "limit_out_of_range"
                )),
                "{payload} must be refused"
            );
            assert!(!effects
                .iter()
                .any(|effect| matches!(effect, EvEffect::SendOcppCall { .. })));
        }
    }

    #[test]
    fn a_charger_maximum_narrows_the_configured_ceiling() {
        let codec = ocpp_codec().with_amp_bounds(6, 63);
        let mut connector = ConnectorState::default();
        assert_eq!(codec.effective_amp_cap(&connector), 63);
        connector.max_amps = Some(32);
        assert_eq!(codec.effective_amp_cap(&connector), 32);

        let state = session_open(&codec);
        let (state, _) = codec.reduce(
            &state,
            call(
                "20",
                ocpp::STATUS_NOTIFICATION,
                json!({ "connectorId": 1, "errorCode": "NoError", "status": "Available" }),
            ),
        );
        let mut state = state;
        state.connectors.get_mut(&1).expect("connector 1").max_amps = Some(32);
        let (_, effects) = codec.reduce(
            &state,
            EvInput::Command {
                key: key("charger/1"),
                schema: schema(EV_CHARGER_SCHEMA_TAG),
                payload: json!({ "max_amps": 40 }),
            },
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Rejected { code, .. } if code == "limit_out_of_range"
        )));
    }

    #[test]
    fn a_command_needs_a_session_and_a_supported_schema() {
        let codec = ocpp_codec();
        let offline = EvState::default();
        let (_, effects) = codec.reduce(
            &offline,
            EvInput::Command {
                key: key("charger/1"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": true }),
            },
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Rejected { code, .. } if code == "charger_offline"
        )));

        let state = session_open(&codec);
        let (_, effects) = codec.reduce(
            &state,
            EvInput::Command {
                key: key("charger/1"),
                schema: schema("brightness@1"),
                payload: json!({ "level": 0.5 }),
            },
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Rejected { code, .. } if code == "unsupported_schema"
        )));

        let (_, effects) = codec.reduce(
            &state,
            EvInput::Command {
                key: key("charger/1/power"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": true }),
            },
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Rejected { code, .. } if code == "unknown_thing"
        )));

        let (_, effects) = codec.reduce(
            &state,
            EvInput::Command {
                key: key("charger/1"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "level": 1 }),
            },
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Rejected { code, .. } if code == "invalid_payload"
        )));
    }

    #[test]
    fn a_session_must_carry_the_expected_identity_when_one_is_pinned() {
        let codec = ocpp_codec().with_expected_identity(Some("CP-001".to_string()));
        let (_, effects) = codec.reduce(
            &EvState::default(),
            EvInput::OcppSessionOpened {
                charge_point_id: "OTHER".to_string(),
            },
        );
        assert!(effects
            .iter()
            .any(|effect| matches!(effect, EvEffect::CloseSession { .. })));

        let (state, effects) = codec.reduce(
            &EvState::default(),
            EvInput::OcppSessionOpened {
                charge_point_id: "CP-001".to_string(),
            },
        );
        assert!(state.session_open);
        assert!(!effects
            .iter()
            .any(|effect| matches!(effect, EvEffect::CloseSession { .. })));
    }

    #[test]
    fn an_unusable_identity_closes_the_session() {
        let codec = ocpp_codec();
        let (state, effects) = codec.reduce(
            &EvState::default(),
            EvInput::OcppSessionOpened {
                charge_point_id: "bad identity".to_string(),
            },
        );
        assert!(!state.session_open);
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::CloseSession { code, .. } if code == "invalid_identity"
        )));
    }

    #[test]
    fn message_ids_are_unique_within_a_session_and_change_with_it() {
        let codec = ocpp_codec();
        let state = session_open(&codec);
        let (state, first) = codec.reduce(
            &state,
            EvInput::Command {
                key: key("charger/1"),
                schema: schema(EV_CHARGER_SCHEMA_TAG),
                payload: json!({ "max_amps": 16 }),
            },
        );
        let (_, second) = codec.reduce(
            &state,
            EvInput::Command {
                key: key("charger/1"),
                schema: schema(EV_CHARGER_SCHEMA_TAG),
                payload: json!({ "max_amps": 20 }),
            },
        );
        let id_of = |effects: &[EvEffect]| {
            effects
                .iter()
                .find_map(|effect| match effect {
                    EvEffect::SendOcppCall { plan } => Some(plan.id.clone()),
                    _ => None,
                })
                .expect("a call plan")
        };
        assert_ne!(id_of(&first), id_of(&second));
        assert!(id_of(&first).len() <= ocpp::MAX_MESSAGE_ID_BYTES);
    }

    #[test]
    fn an_openevse_status_poll_mounts_and_emits_every_surface() {
        let codec = openevse_codec();
        let body = br#"{"state":3,"status":"active","vehicle":1,"amp":16000,"voltage":230,
            "max_current":32,"session_energy":25034,"total_energy":998,"power":3686}"#;
        let (state, effects) = codec.reduce(
            &EvState::default(),
            EvInput::OpenEvseStatus {
                body: body.to_vec(),
            },
        );
        assert!(state.polled);
        let payload = &facts(&effects, EV_CHARGER_SCHEMA_TAG)[0];
        assert_eq!(payload["state"], json!("charging"));
        assert_eq!(payload["current_amps"], json!(16.0));
        assert_eq!(payload["max_amps"], json!(32));
        assert_eq!(payload["session_kwh"], json!(25.034));
        assert_eq!(payload["vehicle_connected"], json!(true));
        assert_eq!(facts(&effects, SWITCH_SCHEMA_TAG)[0]["on"], json!(true));
        assert_eq!(facts(&effects, POWER_SCHEMA_TAG)[0]["watts"], json!(3686.0));
        assert_eq!(facts(&effects, ENERGY_SCHEMA_TAG)[0]["kwh"], json!(998.0));
    }

    #[test]
    fn a_sleeping_or_disabled_openevse_reports_charging_as_paused() {
        let codec = openevse_codec();
        for state_code in [254u16, 255] {
            let body = format!(r#"{{"state":{state_code},"vehicle":1}}"#);
            let (state, effects) = codec.reduce(
                &EvState::default(),
                EvInput::OpenEvseStatus {
                    body: body.into_bytes(),
                },
            );
            assert_eq!(state.connectors[&1].state, Some(ChargerState::Suspended));
            assert_eq!(facts(&effects, SWITCH_SCHEMA_TAG)[0]["on"], json!(false));
        }
    }

    #[test]
    fn an_openevse_fault_is_reported_as_a_diagnostic_and_a_faulted_state() {
        let codec = openevse_codec();
        let (_, effects) = codec.reduce(
            &EvState::default(),
            EvInput::OpenEvseStatus {
                body: br#"{"state":6}"#.to_vec(),
            },
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Diagnostic { code, .. } if code == "charger_fault"
        )));
        assert_eq!(
            facts(&effects, EV_CHARGER_SCHEMA_TAG)[0]["state"],
            json!("faulted")
        );
    }

    #[test]
    fn an_openevse_override_is_planned_and_its_reply_answered() {
        let codec = openevse_codec();
        let (state, effects) = codec.reduce(
            &EvState::default(),
            EvInput::Command {
                key: key("charger/1"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": false }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                EvEffect::SendHttp { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("an http plan");
        assert_eq!(plan.purpose, WirePurpose::PauseCharging);
        assert_eq!(plan.request.target, "/override");
        assert!(String::from_utf8_lossy(&plan.request.body).contains("disabled"));

        let (state, effects) = codec.reduce(
            &state,
            EvInput::OpenEvseReply {
                plan,
                status: 200,
                body: br#"{"msg":"Updated"}"#.to_vec(),
            },
        );
        assert_eq!(state.connectors[&1].enabled, Some(false));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Respond { payload, .. } if payload == &json!({ "on": false })
        )));
    }

    #[test]
    fn a_missing_override_endpoint_falls_back_to_rapi_exactly_once() {
        let codec = openevse_codec();
        let (state, effects) = codec.reduce(
            &EvState::default(),
            EvInput::Command {
                key: key("charger/1"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": true }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                EvEffect::SendHttp { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("an http plan");

        let (state, effects) = codec.reduce(
            &state,
            EvInput::OpenEvseReply {
                plan: plan.clone(),
                status: 404,
                body: Vec::new(),
            },
        );
        let fallback = effects
            .iter()
            .find_map(|effect| match effect {
                EvEffect::SendHttp { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("a fallback plan");
        assert_eq!(fallback.request.target, "/rapi?rapi=%24FE&json=1");

        let (_, effects) = codec.reduce(
            &state,
            EvInput::OpenEvseReply {
                plan: fallback,
                status: 404,
                body: Vec::new(),
            },
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Rejected { code, .. } if code == "override_unsupported"
        )));
    }

    #[test]
    fn an_openevse_limit_becomes_a_rapi_set_current() {
        let codec = openevse_codec().with_amp_bounds(6, 32);
        let (state, effects) = codec.reduce(
            &EvState::default(),
            EvInput::Command {
                key: key("charger/1"),
                schema: schema(EV_CHARGER_SCHEMA_TAG),
                payload: json!({ "max_amps": 16 }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                EvEffect::SendHttp { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("an http plan");
        assert_eq!(plan.request.target, "/rapi?rapi=%24SC+16&json=1");

        let (state, effects) = codec.reduce(
            &state,
            EvInput::OpenEvseReply {
                plan,
                status: 200,
                body: br#"{"cmd":"$SC 16","ret":"$OK"}"#.to_vec(),
            },
        );
        assert_eq!(
            state.connectors[&1].limit,
            Some(Limit {
                value: 16.0,
                unit: ocpp::RateUnit::Amps
            })
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Respond { payload, .. } if payload["limit_amps"] == json!(16.0)
        )));
    }

    #[test]
    fn a_watt_limit_is_converted_for_openevse() {
        let codec = openevse_codec()
            .with_amp_bounds(6, 32)
            .with_nominal_voltage(230.0)
            .with_phases(1);
        let (_, effects) = codec.reduce(
            &EvState::default(),
            EvInput::Command {
                key: key("charger/1"),
                schema: schema(EV_CHARGER_SCHEMA_TAG),
                payload: json!({ "limit_watts": 3_680.0 }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                EvEffect::SendHttp { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("an http plan");
        assert_eq!(plan.request.target, "/rapi?rapi=%24SC+16&json=1");
    }

    #[test]
    fn an_openevse_rapi_refusal_becomes_a_rejection() {
        let codec = openevse_codec();
        let (state, effects) = codec.reduce(
            &EvState::default(),
            EvInput::Command {
                key: key("charger/1"),
                schema: schema(EV_CHARGER_SCHEMA_TAG),
                payload: json!({ "max_amps": 16 }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                EvEffect::SendHttp { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("an http plan");

        for (body, code) in [
            (br#"{"cmd":"$SC 16","ret":"$NK"}"#.to_vec(), "rapi_rejected"),
            (
                br#"{"cmd":"$SC 16","error":"blocked"}"#.to_vec(),
                "rapi_blocked",
            ),
            (
                br#"{"cmd":"$SC 16","ret":"??"}"#.to_vec(),
                "rapi_unknown_reply",
            ),
            (b"not json".to_vec(), "malformed_reply"),
        ] {
            let (_, effects) = codec.reduce(
                &state,
                EvInput::OpenEvseReply {
                    plan: plan.clone(),
                    status: 200,
                    body,
                },
            );
            assert!(
                effects.iter().any(|effect| matches!(
                    effect,
                    EvEffect::Rejected { code: found, .. } if found == code
                )),
                "expected {code}"
            );
        }
    }

    #[test]
    fn an_unauthorized_openevse_answer_says_what_to_do() {
        let codec = openevse_codec();
        let (state, effects) = codec.reduce(
            &EvState::default(),
            EvInput::Command {
                key: key("charger/1"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": true }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                EvEffect::SendHttp { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("an http plan");
        let (_, effects) = codec.reduce(
            &state,
            EvInput::OpenEvseReply {
                plan,
                status: 401,
                body: Vec::new(),
            },
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Rejected { code, message } if code == "unauthorized" && message.contains("secret handle")
        )));
    }

    #[test]
    fn a_poll_request_exists_only_for_the_polled_transport() {
        assert!(ocpp_codec().poll_request().is_none());
        let plan = openevse_codec().poll_request().expect("a poll plan");
        assert_eq!(plan.purpose, WirePurpose::Status);
        assert_eq!(plan.request.target, "/status");
    }

    #[test]
    fn configuration_is_clamped_into_the_protocol_envelope() {
        let codec = EvCodec::new(EvTransport::Ocpp16j)
            .with_amp_bounds(1, 500)
            .with_id_tag("not a valid tag")
            .with_nominal_voltage(5.0)
            .with_phases(2)
            .with_heartbeat_interval(1);
        assert_eq!(codec.min_amps(), MIN_AMPS);
        assert_eq!(codec.max_amps_cap(), MAX_AMPS_CEILING);
        assert_eq!(codec.id_tag(), "totem");
        assert_eq!(codec.nominal_voltage(), DEFAULT_NOMINAL_VOLTAGE);
        assert_eq!(codec.phases(), 3);
        assert_eq!(codec.heartbeat_interval_s(), 30);
        assert!(describe(&codec).contains("ocpp"));
    }

    #[test]
    fn a_closed_session_clears_pending_commands() {
        let codec = ocpp_codec();
        let state = session_open(&codec);
        let (state, _) = codec.reduce(
            &state,
            EvInput::Command {
                key: key("charger/1"),
                schema: schema(EV_CHARGER_SCHEMA_TAG),
                payload: json!({ "max_amps": 16 }),
            },
        );
        assert!(!state.pending.is_empty());
        let (state, effects) = codec.reduce(
            &state,
            EvInput::OcppSessionClosed {
                reason: "peer closed".to_string(),
            },
        );
        assert!(state.pending.is_empty());
        assert!(!state.session_open);
        assert!(effects.iter().any(|effect| matches!(
            effect,
            EvEffect::Diagnostic { code, .. } if code == "session_closed"
        )));
    }
}
