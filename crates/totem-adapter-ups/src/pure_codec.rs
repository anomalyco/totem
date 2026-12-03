//! Pure functional core of the local UPS adapter.
//!
//! Every decision this adapter makes lives here: which Totem paths exist, which schemas a unit
//! publishes, what a poll puts on the wire, and which facts a `upsd` reply becomes. Nothing else
//! does. The module is a total function from values to values — no socket, no clock, no locks, no
//! interior mutability, no randomness, no logging, no filesystem and no code path that can abort
//! the process — so a recorded transcript replays to exactly the same effects.
//!
//! # Algebra
//!
//! ```text
//! (UpsState, UpsInput) -> (UpsState, Vec<UpsEffect>)
//! ```
//!
//! published both as the free function [`reduce`] and as the stateful wrapper [`UpsReducer`].
//! Determinism is structural: every collection is ordered (`BTreeMap` / `BTreeSet`), every path is
//! built from a fixed literal plus a sanitised slug, and every number a driver reports is clamped
//! into a documented range before it reaches a payload.
//!
//! # The conversation this adapter has
//!
//! 1. The shell opens a TCP connection to a `upsd` endpoint ([`UpsEffect::OpenConnection`]).
//! 2. On [`UpsInput::Connected`] the reducer asks `LIST UPS`.
//! 3. Each `UPS <name> "<description>"` line inside that listing registers a unit and allocates
//!    it a path.
//! 4. On `END LIST UPS` the reducer asks `LIST VAR <name>` for every unit it knows on that
//!    endpoint.
//! 5. Each `VAR` line inside a unit's listing updates that unit's tracked variables; on
//!    `END LIST VAR` the reducer mounts the Thing (once) and emits whichever facts changed.
//! 6. [`UpsInput::PollTick`] re-asks `LIST VAR` for every unit on a connected endpoint and
//!    re-opens any endpoint whose connection dropped.
//!
//! # Untrusted input
//!
//! Two kinds of untrusted input arrive here and both are contained:
//!
//! - **Device text.** A unit name only ever reaches a Totem path through [`slugify_segment`],
//!   which keeps ASCII alphanumerics and `-` and nothing else. A unit name is only ever put back
//!   on the wire after [`crate::nut::validate_token`] accepts it, so a hostile name cannot inject
//!   an element, a quote or a comment into a command. An endpoint is only recorded when
//!   [`UpsEndpoint::is_local`] says it is a private, loopback or link-local literal, so a server
//!   that answers from a public address never becomes a destination this adapter will dial.
//! - **Device numbers.** Every reported value is parsed by a total function that rejects NaN,
//!   infinity and negative input, and then clamped into a documented range. A driver that reports
//!   `battery.charge` as `-4e9` produces no battery fact at all rather than a nonsense one.
//!
//! # Absent versus zero
//!
//! A variable the driver does not expose produces *no* field, not a zero. `ups.realpower` is only
//! ever read as real power in watts; apparent power (`ups.power`, in volt-amperes) is deliberately
//! not substituted for it, because a UPS that reports only VA is not reporting watts and a flow
//! that acts on "watts" should not be fed an estimate it cannot tell apart from a measurement.
//!
//! # Safety class
//!
//! A UPS status reading is telemetry. This adapter sends only `LIST` commands, never `SET`,
//! `INSTCMD` or `FSD`, so it cannot actuate a UPS at all — see [`crate::schemas::UPS_SAFETY_CLASS`].
//!
//! # Sources
//!
//! - NUT variable reference (`ups.status`, `ups.load`, `ups.realpower`, `battery.charge`,
//!   `battery.runtime`, `battery.charger.status`, `input.voltage`):
//!   <https://networkupstools.org/docs/developer-guide.chunked/apas02.html>
//! - NUT `data/cmdvartab` (units of every variable this adapter reads):
//!   <https://github.com/networkupstools/nut/blob/master/data/cmdvartab>
//! - NUT network protocol reference (the `LIST` / `VAR` grammar):
//!   <https://networkupstools.org/docs/developer-guide.chunked/net-protocol.html>

use std::collections::{BTreeMap, BTreeSet};

use crate::nut::{encode_command, validate_token, ListKind, NutCommand, NutLine};
use crate::schemas::{BatteryState, PowerState, UpsStatusState};

/// Default path prefix this adapter owns.
pub const DEFAULT_PREFIX: &str = "/ups";

/// Slug used when a unit name yields nothing usable.
pub const FALLBACK_SLUG: &str = "ups";

/// Upper bound on how many `upsd` endpoints this projection tracks.
pub const MAX_SERVERS: usize = 16;

/// Upper bound on how many UPS units this projection tracks across every endpoint.
pub const MAX_UNITS: usize = 64;

/// Ceiling on how many distinct paths may ever be allocated.
///
/// Paths are never freed, so a server that keeps renaming its units cannot grow the bookkeeping
/// without bound. Once this many paths exist a *new* path is refused; an existing one still works.
pub const MAX_TOTAL_PATHS: usize = 256;

/// Highest numeric suffix tried when a slug is already taken.
pub const MAX_PATH_SUFFIX: u32 = 64;

/// Longest slug, in characters, a unit name may produce.
pub const MAX_SLUG_CHARS: usize = 32;

/// How many characters of a unit name are inspected before slugging.
pub const MAX_NAME_CHARS: usize = 64;

/// Longest description kept from a `LIST UPS` reply, in characters.
pub const MAX_DESCRIPTION_CHARS: usize = 128;

/// Longest variable name kept, in characters.
pub const MAX_VAR_NAME_CHARS: usize = 64;

/// Longest variable value kept, in characters.
pub const MAX_VAR_VALUE_CHARS: usize = 128;

/// Most status tokens kept from one `ups.status` value.
pub const MAX_STATUS_FLAGS: usize = 32;

/// Longest status token kept, in characters.
pub const MAX_FLAG_CHARS: usize = 16;

/// Upper bound on endpoints one [`UpsInput::Discover`] step may open.
pub const MAX_DISCOVERY_ENDPOINTS: usize = 16;

/// Upper bound on commands one [`UpsInput::PollTick`] step may emit.
pub const MAX_POLL_COMMANDS: usize = 128;

/// Ceiling applied to a reported battery runtime, in seconds (one year).
pub const MAX_RUNTIME_SECS: u64 = 31_536_000;

/// The same ceiling as an `f64`, so the clamp never needs a lossy cast at the call site.
const MAX_RUNTIME_SECS_F64: f64 = 31_536_000.0;

/// Ceiling applied to a reported input voltage, in volts.
pub const MAX_INPUT_VOLTAGE: f64 = 1_000.0;

/// Ceiling applied to a reported real power, in watts (one megawatt).
pub const MAX_WATTS: f64 = 1_000_000.0;

/// Error code reported when a path has no unit behind it.
pub const CODE_NOT_FOUND: &str = "resource_not_found";

/// Error code reported when an endpoint could not be reached.
pub const CODE_UNREACHABLE: &str = "device_unreachable";

/// Error code reported when a connection attempt timed out.
pub const CODE_TIMEOUT: &str = "device_timeout";

/// Error code reported when a reply could not be interpreted or encoded.
pub const CODE_PROTOCOL: &str = "protocol_error";

/// Error code reported when `upsd` says its data is stale or its driver is gone.
pub const CODE_STALE: &str = "device_data_stale";

/// Error code reported when `upsd` demands a credential this adapter never sends.
pub const CODE_CREDENTIALS: &str = "credentials_required";

/// NUT variable carrying the space-separated status tokens.
pub const VAR_UPS_STATUS: &str = "ups.status";
/// NUT variable carrying battery charge, in percent of full.
pub const VAR_BATTERY_CHARGE: &str = "battery.charge";
/// NUT variable carrying remaining battery runtime, in seconds.
pub const VAR_BATTERY_RUNTIME: &str = "battery.runtime";
/// NUT variable carrying the modern charger state that replaced the `CHRG` / `DISCHRG` flags.
pub const VAR_BATTERY_CHARGER_STATUS: &str = "battery.charger.status";
/// NUT variable carrying load on the unit, in percent of its rating.
pub const VAR_UPS_LOAD: &str = "ups.load";
/// NUT variable carrying real power drawn by the load, in watts.
pub const VAR_UPS_REALPOWER: &str = "ups.realpower";
/// NUT variable carrying input voltage, in volts.
pub const VAR_INPUT_VOLTAGE: &str = "input.voltage";

/// Every variable this adapter reads. A `VAR` line for anything else is ignored.
pub const TRACKED_VARS: &[&str] = &[
    VAR_UPS_STATUS,
    VAR_BATTERY_CHARGE,
    VAR_BATTERY_RUNTIME,
    VAR_BATTERY_CHARGER_STATUS,
    VAR_UPS_LOAD,
    VAR_UPS_REALPOWER,
    VAR_INPUT_VOLTAGE,
];

/// Status token: mains is present and the unit runs from it.
pub const FLAG_ON_LINE: &str = "OL";
/// Status token: the unit runs from its battery.
pub const FLAG_ON_BATTERY: &str = "OB";
/// Status token: the battery is below the unit's low-battery threshold.
pub const FLAG_LOW_BATTERY: &str = "LB";
/// Status token: the battery is charging.
pub const FLAG_CHARGING: &str = "CHRG";
/// Status token: the battery is discharging.
pub const FLAG_DISCHARGING: &str = "DISCHRG";
/// Status token: the unit has been told to shut down.
pub const FLAG_FORCED_SHUTDOWN: &str = "FSD";
/// Status token: the battery needs replacing.
pub const FLAG_REPLACE_BATTERY: &str = "RB";
/// Status token: the unit is on bypass, so the battery is not protecting the load.
pub const FLAG_BYPASS: &str = "BYPASS";
/// Status token: the load exceeds the unit's rating.
pub const FLAG_OVERLOAD: &str = "OVER";

/// Parses a strict dotted-quad IPv4 literal into its four octets.
///
/// Strict on purpose: no leading zeros, no port suffix, no whitespace, no shorthand forms — so one
/// string has exactly one meaning and a server-supplied string cannot smuggle a second.
pub fn parse_ipv4_octets(host: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut index = 0usize;
    for part in host.split('.') {
        if index >= 4 {
            return None;
        }
        let bytes = part.as_bytes();
        if bytes.is_empty() || bytes.len() > 3 {
            return None;
        }
        if bytes.len() > 1 && bytes.first() == Some(&b'0') {
            return None;
        }
        let mut value = 0u16;
        for byte in bytes {
            if !byte.is_ascii_digit() {
                return None;
            }
            let digit = u16::from(*byte).saturating_sub(u16::from(b'0'));
            value = value.checked_mul(10)?.checked_add(digit)?;
        }
        if value > 255 {
            return None;
        }
        let slot = octets.get_mut(index)?;
        *slot = value as u8;
        index = index.saturating_add(1);
    }
    if index != 4 {
        return None;
    }
    Some(octets)
}

/// Returns `true` for loopback, RFC 1918 private and RFC 3927 link-local IPv4 addresses.
pub fn is_private_ipv4(octets: [u8; 4]) -> bool {
    let [first, second, _, _] = octets;
    match first {
        10 | 127 => true,
        172 => (16..=31).contains(&second),
        192 => second == 168,
        169 => second == 254,
        _ => false,
    }
}

/// Returns `true` when `host` is a private, loopback or link-local address literal.
///
/// Only literals are accepted. A name would have to be resolved, and resolution is an effect that
/// could point somewhere else after configuration time, so this adapter refuses names outright.
pub fn is_local_host(host: &str) -> bool {
    if host == "::1" {
        return true;
    }
    match parse_ipv4_octets(host) {
        Some(octets) => is_private_ipv4(octets),
        None => false,
    }
}

/// Turns a unit name into a single safe Totem path segment.
///
/// Only ASCII alphanumerics survive, lowercased; every other character collapses into a single
/// `-`, leading and trailing dashes are dropped, and the result is capped at [`MAX_SLUG_CHARS`]. A
/// name that yields nothing becomes [`FALLBACK_SLUG`]. Path separators, dots, percent signs and
/// every non-ASCII character are therefore impossible to inject.
pub fn slugify_segment(raw: &str) -> String {
    let mut out = String::new();
    let mut pending_dash = false;
    for ch in raw.chars().take(MAX_NAME_CHARS) {
        if out.len() >= MAX_SLUG_CHARS {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            pending_dash = false;
            out.push(ch.to_ascii_lowercase());
        } else {
            pending_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        FALLBACK_SLUG.to_string()
    } else {
        out
    }
}

fn truncate_chars(raw: &str, limit: usize) -> String {
    raw.chars().take(limit).collect()
}

/// One `upsd` address this adapter may dial.
///
/// A `String` host rather than a socket type: this module never touches the platform's socket or
/// address types, and a dotted-quad literal is enough to decide whether a destination is local.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UpsEndpoint {
    /// Dotted-quad IPv4 literal, or `::1`.
    pub host: String,
    /// TCP port.
    pub port: u16,
}

impl UpsEndpoint {
    /// Builds an endpoint from a host literal and a port.
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    /// Returns `true` when this endpoint is a private, loopback or link-local address with a
    /// usable port.
    ///
    /// This is the check an endpoint must pass before the reducer will record it or dial it.
    pub fn is_local(&self) -> bool {
        self.port != 0 && is_local_host(&self.host)
    }

    /// Returns a stable `host:port` key for logs, correlation and map keys.
    pub fn key(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Identity of one UPS unit: the endpoint that serves it plus the name `upsd` gave it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UpsId {
    /// Key of the endpoint that serves this unit.
    pub endpoint_key: String,
    /// Unit name, exactly as `upsd` reported it.
    pub name: String,
}

impl UpsId {
    /// Builds an identity from an endpoint key and a unit name.
    pub fn new(endpoint_key: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            endpoint_key: endpoint_key.into(),
            name: name.into(),
        }
    }
}

/// Which Totem schema a mounted UPS Thing publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UpsSchema {
    /// `ups.status@1`.
    UpsStatus,
    /// `battery@1`.
    Battery,
    /// `power@1`.
    Power,
}

/// One normalized Totem fact the shell should publish on a mounted Thing.
#[derive(Debug, Clone, PartialEq)]
pub enum UpsFact {
    /// `ups.status@1` payload.
    UpsStatus(UpsStatusState),
    /// `battery@1` payload.
    Battery(BatteryState),
    /// `power@1` payload.
    Power(PowerState),
}

/// The facts one unit last produced, kept so an unchanged reply emits nothing.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UnitFacts {
    /// Last `ups.status@1` payload, if the unit reports a status string.
    pub status: Option<UpsStatusState>,
    /// Last `battery@1` payload, if the unit reports a charge.
    pub battery: Option<BatteryState>,
    /// Last `power@1` payload, if the unit reports real power.
    pub power: Option<PowerState>,
}

/// Where a connection to one endpoint currently stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConnectionPhase {
    /// A connection has been requested and has not been answered yet.
    Connecting,
    /// The connection is up and lines are flowing.
    Connected,
    /// The connection is down; a poll will try again.
    Disconnected,
}

/// One `upsd` endpoint this adapter tracks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpsServer {
    /// Address this adapter dials.
    pub endpoint: UpsEndpoint,
    /// Where the connection stands.
    pub phase: ConnectionPhase,
    /// Whether a `LIST UPS` block is currently open.
    pub ups_list_open: bool,
}

/// One UPS unit this adapter tracks.
#[derive(Debug, Clone, PartialEq)]
pub struct UpsUnit {
    /// Endpoint that serves this unit.
    pub endpoint: UpsEndpoint,
    /// Unit name, exactly as `upsd` reported it.
    pub name: String,
    /// Description from `LIST UPS`, truncated.
    pub description: String,
    /// Totem path allocated to this unit.
    pub path: String,
    /// Whether the Thing has been mounted.
    pub mounted: bool,
    /// Whether a `LIST VAR` block for this unit is currently open.
    pub var_list_open: bool,
    /// The tracked variables this unit has reported so far.
    pub vars: BTreeMap<String, String>,
    /// The facts last emitted for this unit.
    pub last: UnitFacts,
}

/// Why a connection attempt did not produce a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectFailure {
    /// The dial did not complete in time.
    Timeout,
    /// The peer refused the connection.
    Refused,
    /// The address could not be dialled at all.
    Unreachable,
    /// The session started but the transport broke.
    Transport,
}

impl ConnectFailure {
    /// Returns the machine-readable code for this failure.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Timeout => CODE_TIMEOUT,
            Self::Refused | Self::Unreachable | Self::Transport => CODE_UNREACHABLE,
        }
    }

    /// Returns a short human-readable description of this failure.
    pub const fn message(self) -> &'static str {
        match self {
            Self::Timeout => "the connection to upsd did not complete in time",
            Self::Refused => "upsd refused the connection",
            Self::Unreachable => "upsd could not be reached",
            Self::Transport => "the connection to upsd broke",
        }
    }
}

/// Everything the shell must do, in order, to realise one reducer step.
#[derive(Debug, Clone, PartialEq)]
pub enum UpsEffect {
    /// Open a TCP connection to `endpoint`.
    OpenConnection {
        /// Destination; already checked as local by the reducer.
        endpoint: UpsEndpoint,
    },
    /// Close the connection to `endpoint`.
    CloseConnection {
        /// Destination to close.
        endpoint: UpsEndpoint,
    },
    /// Write one already-encoded command line to `endpoint`.
    SendLine {
        /// Destination; already checked as local by the reducer.
        endpoint: UpsEndpoint,
        /// The command the line encodes, for correlation and diagnostics.
        command: NutCommand,
        /// The fully encoded line, newline included.
        line: String,
    },
    /// Mount a Thing at `path`, publishing `schemas`.
    MountThing {
        /// Totem path to mount.
        path: String,
        /// Schemas the Thing publishes, in order.
        schemas: Vec<UpsSchema>,
    },
    /// Publish one normalized fact on the Thing mounted at `path`.
    EmitFact {
        /// Totem path of the Thing that should publish the fact.
        path: String,
        /// Fact payload.
        fact: UpsFact,
    },
    /// Something worth a log line happened; nothing else changes.
    ReportProblem {
        /// Endpoint the problem came from.
        endpoint: UpsEndpoint,
        /// Unit the problem concerns, when it concerns one.
        unit: Option<String>,
        /// Machine-readable code.
        code: String,
        /// Human-readable message.
        message: String,
    },
}

/// Everything that can move the projection forward.
#[derive(Debug, Clone, PartialEq)]
pub enum UpsInput {
    /// Open a connection to every endpoint in `endpoints` that is not known yet.
    Discover {
        /// Candidate destinations.
        endpoints: Vec<UpsEndpoint>,
    },
    /// A connection to `endpoint` is up.
    Connected {
        /// The endpoint that answered.
        endpoint: UpsEndpoint,
    },
    /// A connection attempt to `endpoint` failed.
    ConnectFailed {
        /// The endpoint that did not answer.
        endpoint: UpsEndpoint,
        /// Why it did not answer.
        reason: ConnectFailure,
    },
    /// The connection to `endpoint` closed.
    Disconnected {
        /// The endpoint that closed.
        endpoint: UpsEndpoint,
    },
    /// One decoded line arrived from `endpoint`.
    Line {
        /// The endpoint the line came from.
        endpoint: UpsEndpoint,
        /// The decoded line.
        line: NutLine,
    },
    /// Refresh every known unit and re-open any endpoint that is down.
    PollTick,
    /// Forget the unit mounted at `path`.
    Forget {
        /// Totem path to forget.
        path: String,
    },
}

/// The whole projection: endpoints, units and the paths allocated to them.
#[derive(Debug, Clone, PartialEq)]
pub struct UpsState {
    prefix: String,
    servers: BTreeMap<String, UpsServer>,
    units: BTreeMap<UpsId, UpsUnit>,
    paths: BTreeMap<String, UpsId>,
}

impl Default for UpsState {
    fn default() -> Self {
        Self::new(DEFAULT_PREFIX)
    }
}

impl UpsState {
    /// Builds an empty projection owning `prefix`.
    pub fn new(prefix: impl Into<String>) -> Self {
        let raw = prefix.into();
        let trimmed = raw.trim_end_matches('/');
        Self {
            prefix: if trimmed.is_empty() {
                DEFAULT_PREFIX.to_string()
            } else {
                trimmed.to_string()
            },
            servers: BTreeMap::new(),
            units: BTreeMap::new(),
            paths: BTreeMap::new(),
        }
    }

    /// Returns the path prefix every unit path starts with.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Returns every tracked endpoint, keyed by `host:port`.
    pub fn servers(&self) -> &BTreeMap<String, UpsServer> {
        &self.servers
    }

    /// Returns one tracked endpoint by key.
    pub fn server(&self, key: &str) -> Option<&UpsServer> {
        self.servers.get(key)
    }

    /// Returns every tracked unit, keyed by endpoint and name.
    pub fn units(&self) -> &BTreeMap<UpsId, UpsUnit> {
        &self.units
    }

    /// Returns one tracked unit.
    pub fn unit(&self, id: &UpsId) -> Option<&UpsUnit> {
        self.units.get(id)
    }

    /// Returns every allocated path and the unit behind it.
    pub fn paths(&self) -> &BTreeMap<String, UpsId> {
        &self.paths
    }

    /// Returns the path allocated to `id`.
    pub fn path_for(&self, id: &UpsId) -> Option<&str> {
        self.paths
            .iter()
            .find(|(_, candidate)| *candidate == id)
            .map(|(path, _)| path.as_str())
    }
}

/// The pure step: one input in, one new state and its effects out.
pub fn reduce(state: &UpsState, input: UpsInput) -> (UpsState, Vec<UpsEffect>) {
    let mut next = state.clone();
    let mut effects: Vec<UpsEffect> = Vec::new();
    apply(&mut next, input, &mut effects);
    (next, effects)
}

/// The stateful wrapper around [`reduce`], for a shell that holds one projection.
#[derive(Debug, Clone, PartialEq)]
pub struct UpsReducer {
    state: UpsState,
}

impl UpsReducer {
    /// Builds a reducer owning `prefix`.
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            state: UpsState::new(prefix),
        }
    }

    /// Advances the projection by one input and returns the effects it means.
    pub fn reduce(&mut self, input: UpsInput) -> Vec<UpsEffect> {
        let (next, effects) = reduce(&self.state, input);
        self.state = next;
        effects
    }

    /// Returns the current projection.
    pub fn state(&self) -> &UpsState {
        &self.state
    }
}

impl Default for UpsReducer {
    fn default() -> Self {
        Self::new(DEFAULT_PREFIX)
    }
}

/// Dispatches one input to the step that owns it.
fn apply(state: &mut UpsState, input: UpsInput, effects: &mut Vec<UpsEffect>) {
    match input {
        UpsInput::Discover { endpoints } => discover(state, endpoints, effects),
        UpsInput::Connected { endpoint } => connected(state, &endpoint, effects),
        UpsInput::ConnectFailed { endpoint, reason } => {
            connect_failed(state, &endpoint, reason, effects)
        }
        UpsInput::Disconnected { endpoint } => disconnected(state, &endpoint),
        UpsInput::Line { endpoint, line } => line_step(state, &endpoint, line, effects),
        UpsInput::PollTick => poll_tick(state, effects),
        UpsInput::Forget { path } => forget(state, &path),
    }
}

fn report(
    effects: &mut Vec<UpsEffect>,
    endpoint: &UpsEndpoint,
    unit: Option<String>,
    code: &str,
    message: String,
) {
    effects.push(UpsEffect::ReportProblem {
        endpoint: endpoint.clone(),
        unit,
        code: code.to_string(),
        message,
    });
}

fn send(
    effects: &mut Vec<UpsEffect>,
    endpoint: &UpsEndpoint,
    command: NutCommand,
    unit: Option<String>,
) {
    match encode_command(&command) {
        Ok(line) => effects.push(UpsEffect::SendLine {
            endpoint: endpoint.clone(),
            command,
            line,
        }),
        Err(err) => report(effects, endpoint, unit, CODE_PROTOCOL, err.to_string()),
    }
}

/// Opens a connection to every permitted endpoint this projection does not know yet.
fn discover(state: &mut UpsState, endpoints: Vec<UpsEndpoint>, effects: &mut Vec<UpsEffect>) {
    for endpoint in endpoints.into_iter().take(MAX_DISCOVERY_ENDPOINTS) {
        if !endpoint.is_local() {
            report(
                effects,
                &endpoint,
                None,
                CODE_UNREACHABLE,
                "refusing to dial a upsd endpoint that is not a local address".to_string(),
            );
            continue;
        }
        let key = endpoint.key();
        if state.servers.contains_key(&key) {
            continue;
        }
        if state.servers.len() >= MAX_SERVERS {
            report(
                effects,
                &endpoint,
                None,
                CODE_PROTOCOL,
                format!("already tracking {MAX_SERVERS} upsd endpoints; ignoring this one"),
            );
            break;
        }
        state.servers.insert(
            key,
            UpsServer {
                endpoint: endpoint.clone(),
                phase: ConnectionPhase::Connecting,
                ups_list_open: false,
            },
        );
        effects.push(UpsEffect::OpenConnection { endpoint });
    }
}

/// A connection came up: ask the endpoint what units it serves.
fn connected(state: &mut UpsState, endpoint: &UpsEndpoint, effects: &mut Vec<UpsEffect>) {
    let key = endpoint.key();
    let Some(server) = state.servers.get_mut(&key) else {
        return;
    };
    if server.phase == ConnectionPhase::Connected {
        return;
    }
    server.phase = ConnectionPhase::Connected;
    server.ups_list_open = false;
    send(effects, endpoint, NutCommand::ListUps, None);
}

/// A connection attempt failed: remember that, so a poll tries again.
fn connect_failed(
    state: &mut UpsState,
    endpoint: &UpsEndpoint,
    reason: ConnectFailure,
    effects: &mut Vec<UpsEffect>,
) {
    let key = endpoint.key();
    if let Some(server) = state.servers.get_mut(&key) {
        server.phase = ConnectionPhase::Disconnected;
        server.ups_list_open = false;
    }
    report(
        effects,
        endpoint,
        None,
        reason.code(),
        reason.message().to_string(),
    );
}

/// A connection closed: keep the units and their paths, drop the session.
fn disconnected(state: &mut UpsState, endpoint: &UpsEndpoint) {
    let key = endpoint.key();
    if let Some(server) = state.servers.get_mut(&key) {
        server.phase = ConnectionPhase::Disconnected;
        server.ups_list_open = false;
    }
    for unit in state.units.values_mut() {
        if unit.endpoint.key() == key {
            unit.var_list_open = false;
        }
    }
}

/// One decoded line arrived.
fn line_step(
    state: &mut UpsState,
    endpoint: &UpsEndpoint,
    line: NutLine,
    effects: &mut Vec<UpsEffect>,
) {
    let key = endpoint.key();
    if !state.servers.contains_key(&key) {
        return;
    }

    match line {
        NutLine::BeginList {
            kind: ListKind::Ups,
            ..
        } => {
            if let Some(server) = state.servers.get_mut(&key) {
                server.ups_list_open = true;
            }
        }
        NutLine::EndList {
            kind: ListKind::Ups,
            ..
        } => {
            if let Some(server) = state.servers.get_mut(&key) {
                server.ups_list_open = false;
            }
            request_var_lists(state, &key, effects);
        }
        NutLine::Ups { name, description } => {
            let open = state
                .servers
                .get(&key)
                .map(|server| server.ups_list_open)
                .unwrap_or(false);
            if open {
                register_unit(state, endpoint, &name, &description, effects);
            }
        }
        NutLine::BeginList {
            kind: ListKind::Var,
            ups: Some(name),
        } => {
            let id = UpsId::new(key.clone(), name);
            if let Some(unit) = state.units.get_mut(&id) {
                unit.var_list_open = true;
            }
        }
        NutLine::Var { ups, name, value } => {
            let id = UpsId::new(key.clone(), ups);
            let Some(unit) = state.units.get_mut(&id) else {
                return;
            };
            if !unit.var_list_open {
                return;
            }
            if !TRACKED_VARS.contains(&name.as_str()) {
                return;
            }
            unit.vars.insert(
                truncate_chars(&name, MAX_VAR_NAME_CHARS),
                truncate_chars(&value, MAX_VAR_VALUE_CHARS),
            );
        }
        NutLine::EndList {
            kind: ListKind::Var,
            ups: Some(name),
        } => {
            let id = UpsId::new(key.clone(), name);
            if let Some(unit) = state.units.get_mut(&id) {
                unit.var_list_open = false;
            }
            emit_unit(state, &id, effects);
        }
        NutLine::Err { code, extra } => {
            let detail = if extra.is_empty() {
                code.as_str().to_string()
            } else {
                format!("{} {}", code.as_str(), extra.join(" "))
            };
            let problem_code = if code.is_credential_required() {
                CODE_CREDENTIALS
            } else if code.is_stale() {
                CODE_STALE
            } else if code.is_unknown_ups() {
                CODE_NOT_FOUND
            } else {
                CODE_PROTOCOL
            };
            if code.is_unknown_ups() {
                if let Some(server) = state.servers.get_mut(&key) {
                    server.ups_list_open = false;
                }
            }
            report(effects, endpoint, None, problem_code, detail);
        }
        NutLine::Ok { .. }
        | NutLine::Other { .. }
        | NutLine::BeginList { .. }
        | NutLine::EndList { .. } => {}
    }
}

/// Registers a unit named inside a `LIST UPS` block, allocating it a path.
fn register_unit(
    state: &mut UpsState,
    endpoint: &UpsEndpoint,
    name: &str,
    description: &str,
    effects: &mut Vec<UpsEffect>,
) {
    if validate_token("UPS name", name).is_err() {
        report(
            effects,
            endpoint,
            None,
            CODE_PROTOCOL,
            format!("upsd reported a unit name that is not a safe NUT token: {name:?}"),
        );
        return;
    }

    let id = UpsId::new(endpoint.key(), name);
    let description = truncate_chars(description, MAX_DESCRIPTION_CHARS);
    if let Some(unit) = state.units.get_mut(&id) {
        unit.description = description;
        return;
    }
    if state.units.len() >= MAX_UNITS {
        report(
            effects,
            endpoint,
            Some(name.to_string()),
            CODE_PROTOCOL,
            format!("already tracking {MAX_UNITS} UPS units; ignoring this one"),
        );
        return;
    }
    let base = slugify_segment(name);
    let Some(path) = allocate_path(state, &base) else {
        report(
            effects,
            endpoint,
            Some(name.to_string()),
            CODE_PROTOCOL,
            "no free Totem path is available for this unit".to_string(),
        );
        return;
    };

    state.paths.insert(path.clone(), id.clone());
    state.units.insert(
        id,
        UpsUnit {
            endpoint: endpoint.clone(),
            name: name.to_string(),
            description,
            path,
            mounted: false,
            var_list_open: false,
            vars: BTreeMap::new(),
            last: UnitFacts::default(),
        },
    );
}

/// Finds a free path under the prefix for `base`, or `None` when the ceiling is reached.
fn allocate_path(state: &UpsState, base: &str) -> Option<String> {
    if state.paths.len() >= MAX_TOTAL_PATHS {
        return None;
    }
    let first = format!("{}/{}", state.prefix, base);
    if !state.paths.contains_key(&first) {
        return Some(first);
    }
    let mut suffix = 2u32;
    while suffix <= MAX_PATH_SUFFIX {
        let candidate = format!("{}/{}-{}", state.prefix, base, suffix);
        if !state.paths.contains_key(&candidate) {
            return Some(candidate);
        }
        suffix = suffix.saturating_add(1);
    }
    None
}

/// Asks for the variable list of every unit this endpoint serves.
fn request_var_lists(state: &UpsState, key: &str, effects: &mut Vec<UpsEffect>) {
    for unit in state.units.values() {
        if unit.endpoint.key() != key {
            continue;
        }
        send(
            effects,
            &unit.endpoint,
            NutCommand::ListVar {
                ups: unit.name.clone(),
            },
            Some(unit.name.clone()),
        );
    }
}

/// Refreshes every unit and re-opens every endpoint that is down.
fn poll_tick(state: &mut UpsState, effects: &mut Vec<UpsEffect>) {
    let mut budget = MAX_POLL_COMMANDS;

    let keys: Vec<String> = state.servers.keys().cloned().collect();
    for key in keys {
        if budget == 0 {
            break;
        }
        let Some(server) = state.servers.get_mut(&key) else {
            continue;
        };
        if server.phase != ConnectionPhase::Disconnected {
            continue;
        }
        server.phase = ConnectionPhase::Connecting;
        budget = budget.saturating_sub(1);
        effects.push(UpsEffect::OpenConnection {
            endpoint: server.endpoint.clone(),
        });
    }

    let ids: Vec<UpsId> = state.units.keys().cloned().collect();
    for id in ids {
        if budget == 0 {
            break;
        }
        let Some(unit) = state.units.get(&id) else {
            continue;
        };
        let connected = state
            .servers
            .get(&unit.endpoint.key())
            .map(|server| server.phase == ConnectionPhase::Connected)
            .unwrap_or(false);
        if !connected {
            continue;
        }
        let endpoint = unit.endpoint.clone();
        let name = unit.name.clone();
        budget = budget.saturating_sub(1);
        send(
            effects,
            &endpoint,
            NutCommand::ListVar { ups: name.clone() },
            Some(name),
        );
    }
}

/// Drops the unit mounted at `path`.
fn forget(state: &mut UpsState, path: &str) {
    if let Some(id) = state.paths.remove(path) {
        state.units.remove(&id);
    }
}

/// Mounts the unit's Thing once and emits every fact that changed.
fn emit_unit(state: &mut UpsState, id: &UpsId, effects: &mut Vec<UpsEffect>) {
    let Some(unit) = state.units.get(id) else {
        return;
    };
    let facts = unit_facts(&unit.vars);
    let path = unit.path.clone();
    let previous = unit.last.clone();
    let already_mounted = unit.mounted;

    let mut emits: Vec<UpsFact> = Vec::new();
    if facts.status != previous.status {
        if let Some(status) = facts.status.clone() {
            emits.push(UpsFact::UpsStatus(status));
        }
    }
    if facts.battery != previous.battery {
        if let Some(battery) = facts.battery.clone() {
            emits.push(UpsFact::Battery(battery));
        }
    }
    if facts.power != previous.power {
        if let Some(power) = facts.power.clone() {
            emits.push(UpsFact::Power(power));
        }
    }

    if !already_mounted {
        effects.push(UpsEffect::MountThing {
            path: path.clone(),
            schemas: vec![UpsSchema::UpsStatus, UpsSchema::Battery, UpsSchema::Power],
        });
    }
    for fact in emits {
        effects.push(UpsEffect::EmitFact {
            path: path.clone(),
            fact,
        });
    }

    if let Some(unit) = state.units.get_mut(id) {
        unit.mounted = true;
        unit.last = facts;
    }
}

/// Splits a status value into normalized tokens.
fn parse_flags(raw: &str) -> BTreeSet<String> {
    let mut flags: BTreeSet<String> = BTreeSet::new();
    for token in raw.split_whitespace().take(MAX_STATUS_FLAGS) {
        let upper = token.to_ascii_uppercase();
        if upper.is_empty() || upper.len() > MAX_FLAG_CHARS {
            continue;
        }
        if !upper.chars().all(|ch| ch.is_ascii_alphanumeric()) {
            continue;
        }
        flags.insert(upper);
    }
    flags
}

/// Parses a reported number, accepting the comma decimal separator some drivers emit.
///
/// Returns `None` for anything that is not a finite decimal number, so a nonsense reading becomes
/// an absent field rather than a nonsense one.
fn parse_number(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = if trimmed.contains('.') || !trimmed.contains(',') {
        trimmed.to_string()
    } else if trimmed.matches(',').count() == 1 {
        trimmed.replace(',', ".")
    } else {
        return None;
    };
    let value = normalized.parse::<f64>().ok()?;
    if !value.is_finite() {
        return None;
    }
    Some(value)
}

/// Parses a percentage, rejecting negatives and capping at `100.0`.
///
/// A negative percentage is not a reading at all, so it becomes an absent field rather than a
/// misleading `0.0`.
fn parse_percent(raw: &str) -> Option<f64> {
    let value = parse_number(raw)?;
    if value < 0.0 {
        return None;
    }
    Some(value.min(100.0))
}

/// Parses a duration in seconds, rejecting negatives and capping at [`MAX_RUNTIME_SECS`].
fn parse_seconds(raw: &str) -> Option<u64> {
    let value = parse_number(raw)?;
    if value < 0.0 {
        return None;
    }
    Some(value.min(MAX_RUNTIME_SECS_F64) as u64)
}

/// Parses a voltage, rejecting negatives and capping at [`MAX_INPUT_VOLTAGE`].
fn parse_voltage(raw: &str) -> Option<f64> {
    let value = parse_number(raw)?;
    if value < 0.0 {
        return None;
    }
    Some(value.min(MAX_INPUT_VOLTAGE))
}

/// Parses a real power, rejecting negatives and capping at [`MAX_WATTS`].
fn parse_watts(raw: &str) -> Option<f64> {
    let value = parse_number(raw)?;
    if value < 0.0 {
        return None;
    }
    Some(value.min(MAX_WATTS))
}

/// Derives every fact a unit's tracked variables support.
///
/// A schema with no supporting variable produces no fact at all: this adapter never invents a
/// zero.
pub fn unit_facts(vars: &BTreeMap<String, String>) -> UnitFacts {
    let flags = match vars.get(VAR_UPS_STATUS) {
        Some(raw) => parse_flags(raw),
        None => BTreeSet::new(),
    };

    let online = flags.contains(FLAG_ON_LINE);
    let on_battery = flags.contains(FLAG_ON_BATTERY);
    let low_battery = flags.contains(FLAG_LOW_BATTERY);
    let forced_shutdown = flags.contains(FLAG_FORCED_SHUTDOWN);
    let replace_battery = flags.contains(FLAG_REPLACE_BATTERY);
    let bypass = flags.contains(FLAG_BYPASS);
    let overloaded = flags.contains(FLAG_OVERLOAD);

    // `battery.charger.status` is the modern replacement for the historic CHRG / DISCHRG flags,
    // so both are accepted and either one sets the answer.
    let charger = vars
        .get(VAR_BATTERY_CHARGER_STATUS)
        .map(|raw| raw.trim().to_ascii_lowercase());
    let charging = flags.contains(FLAG_CHARGING) || charger.as_deref() == Some("charging");
    let discharging = flags.contains(FLAG_DISCHARGING) || charger.as_deref() == Some("discharging");

    let load_pct = vars.get(VAR_UPS_LOAD).and_then(|raw| parse_percent(raw));
    let runtime_secs = vars
        .get(VAR_BATTERY_RUNTIME)
        .and_then(|raw| parse_seconds(raw));
    let input_voltage = vars
        .get(VAR_INPUT_VOLTAGE)
        .and_then(|raw| parse_voltage(raw));

    let status = if vars.contains_key(VAR_UPS_STATUS) {
        let text = flags.iter().cloned().collect::<Vec<String>>().join(" ");
        Some(UpsStatusState {
            online,
            on_battery,
            low_battery,
            forced_shutdown,
            charging,
            discharging,
            replace_battery,
            bypass,
            overloaded,
            load_pct,
            runtime_secs,
            input_voltage,
            status: Some(text),
        })
    } else {
        None
    };

    let battery = vars
        .get(VAR_BATTERY_CHARGE)
        .and_then(|raw| parse_percent(raw))
        .map(|level| BatteryState {
            level,
            low: low_battery,
            charging: Some(charging),
            runtime_secs,
            replace: Some(replace_battery),
        });

    let power = vars
        .get(VAR_UPS_REALPOWER)
        .and_then(|raw| parse_watts(raw))
        .map(|watts| PowerState {
            watts,
            voltage: input_voltage,
            load_pct,
        });

    UnitFacts {
        status,
        battery,
        power,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nut::{NutErrorCode, MAX_TOKEN_CHARS};

    fn endpoint() -> UpsEndpoint {
        UpsEndpoint::new("127.0.0.1", 3493)
    }

    fn connected_reducer() -> UpsReducer {
        let mut reducer = UpsReducer::new("/ups");
        reducer.reduce(UpsInput::Discover {
            endpoints: vec![endpoint()],
        });
        reducer.reduce(UpsInput::Connected {
            endpoint: endpoint(),
        });
        reducer
    }

    fn feed(reducer: &mut UpsReducer, text: &str) -> Vec<UpsEffect> {
        let mut effects = Vec::new();
        for line in crate::nut::decode_response(text).expect("decodes") {
            effects.extend(reducer.reduce(UpsInput::Line {
                endpoint: endpoint(),
                line,
            }));
        }
        effects
    }

    #[test]
    fn a_public_endpoint_never_becomes_a_destination() {
        for hostile in [
            "203.0.113.9",
            "198.51.100.7",
            "192.0.2.1",
            "192.168.1.10.7",
            "192.168.1",
            "192.168.1.256",
            "example.invalid",
            "",
            "169.254.1.1 ",
        ] {
            let candidate = UpsEndpoint::new(hostile, 3493);
            assert!(!candidate.is_local(), "{hostile:?} must not count as local");
            let mut reducer = UpsReducer::new("/ups");
            let effects = reducer.reduce(UpsInput::Discover {
                endpoints: vec![candidate],
            });
            assert!(
                effects
                    .iter()
                    .all(|effect| !matches!(effect, UpsEffect::OpenConnection { .. })),
                "{hostile:?} must not be dialled"
            );
            assert!(reducer.state().servers().is_empty());
        }
        assert!(
            !UpsEndpoint::new("127.0.0.1", 0).is_local(),
            "port 0 is not a port"
        );
    }

    #[test]
    fn every_local_range_is_accepted() {
        for host in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.9",
            "172.31.255.254",
            "192.168.7.42",
            "169.254.4.5",
            "::1",
        ] {
            assert!(is_local_host(host), "{host} must count as local");
        }
        for host in ["172.32.0.1", "100.64.0.1", "255.255.255.255", "::2"] {
            assert!(!is_local_host(host), "{host} must not count as local");
        }
    }

    #[test]
    fn a_full_listing_mounts_one_thing_and_emits_three_facts() {
        let mut reducer = connected_reducer();
        let effects = feed(
            &mut reducer,
            "BEGIN LIST UPS\n\
             UPS su700 \"APC Smart-UPS 700\"\n\
             END LIST UPS\n",
        );
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, UpsEffect::SendLine { command: NutCommand::ListVar { ups }, .. } if ups == "su700")),
            "the unit's variables must be requested"
        );

        let effects = feed(
            &mut reducer,
            "BEGIN LIST VAR su700\n\
             VAR su700 ups.status \"OL CHRG\"\n\
             VAR su700 battery.charge \"100.0\"\n\
             VAR su700 battery.runtime \"1080\"\n\
             VAR su700 ups.load \"023.4\"\n\
             VAR su700 ups.realpower \"300\"\n\
             VAR su700 input.voltage \"230.5\"\n\
             VAR su700 ups.model \"Smart-UPS 700\"\n\
             END LIST VAR su700\n",
        );

        let mount = effects
            .iter()
            .find(|effect| matches!(effect, UpsEffect::MountThing { .. }))
            .expect("mounts");
        match mount {
            UpsEffect::MountThing { path, schemas } => {
                assert_eq!(path, "/ups/su700");
                assert_eq!(
                    schemas,
                    &vec![UpsSchema::UpsStatus, UpsSchema::Battery, UpsSchema::Power]
                );
            }
            other => panic!("expected a mount, got {other:?}"),
        }

        let facts: Vec<&UpsFact> = effects
            .iter()
            .filter_map(|effect| match effect {
                UpsEffect::EmitFact { fact, .. } => Some(fact),
                _ => None,
            })
            .collect();
        assert_eq!(facts.len(), 3, "one fact per supported schema");

        match facts[0] {
            UpsFact::UpsStatus(status) => {
                assert!(status.online);
                assert!(!status.on_battery);
                assert!(status.charging);
                assert_eq!(status.load_pct, Some(23.4));
                assert_eq!(status.runtime_secs, Some(1_080));
                assert_eq!(status.input_voltage, Some(230.5));
                assert_eq!(status.status.as_deref(), Some("CHRG OL"));
            }
            other => panic!("expected a status fact, got {other:?}"),
        }
        match facts[1] {
            UpsFact::Battery(battery) => {
                assert_eq!(battery.level, 100.0);
                assert!(!battery.low);
                assert_eq!(battery.charging, Some(true));
                assert_eq!(battery.runtime_secs, Some(1_080));
            }
            other => panic!("expected a battery fact, got {other:?}"),
        }
        match facts[2] {
            UpsFact::Power(power) => {
                assert_eq!(power.watts, 300.0);
                assert_eq!(power.voltage, Some(230.5));
                assert_eq!(power.load_pct, Some(23.4));
            }
            other => panic!("expected a power fact, got {other:?}"),
        }
    }

    #[test]
    fn an_unchanged_listing_emits_nothing() {
        let mut reducer = connected_reducer();
        let listing = "BEGIN LIST UPS\nUPS su700 \"APC\"\nEND LIST UPS\n";
        let vars = "BEGIN LIST VAR su700\n\
             VAR su700 ups.status \"OL\"\n\
             VAR su700 battery.charge \"100\"\n\
             END LIST VAR su700\n";
        feed(&mut reducer, listing);
        feed(&mut reducer, vars);
        let again = feed(&mut reducer, vars);
        assert!(
            again.is_empty(),
            "an identical reply means no effects: {again:?}"
        );
    }

    #[test]
    fn a_power_outage_changes_exactly_the_facts_that_changed() {
        let mut reducer = connected_reducer();
        feed(
            &mut reducer,
            "BEGIN LIST UPS\nUPS su700 \"APC\"\nEND LIST UPS\n",
        );
        feed(
            &mut reducer,
            "BEGIN LIST VAR su700\n\
             VAR su700 ups.status \"OL\"\n\
             VAR su700 battery.charge \"100\"\n\
             VAR su700 battery.runtime \"3600\"\n\
             END LIST VAR su700\n",
        );
        let effects = feed(
            &mut reducer,
            "BEGIN LIST VAR su700\n\
             VAR su700 ups.status \"OB DISCHRG LB\"\n\
             VAR su700 battery.charge \"18\"\n\
             VAR su700 battery.runtime \"240\"\n\
             END LIST VAR su700\n",
        );
        let facts: Vec<&UpsFact> = effects
            .iter()
            .filter_map(|effect| match effect {
                UpsEffect::EmitFact { fact, .. } => Some(fact),
                _ => None,
            })
            .collect();
        assert_eq!(
            facts.len(),
            2,
            "status and battery changed, power never existed"
        );
        match facts[0] {
            UpsFact::UpsStatus(status) => {
                assert!(!status.online);
                assert!(status.on_battery);
                assert!(status.low_battery);
                assert!(status.discharging);
                assert!(!status.charging);
                assert!(!status.forced_shutdown);
            }
            other => panic!("expected a status fact, got {other:?}"),
        }
    }

    #[test]
    fn the_modern_charger_variable_replaces_the_historic_flags() {
        let mut vars = BTreeMap::new();
        vars.insert(VAR_UPS_STATUS.to_string(), "OB".to_string());
        vars.insert(
            VAR_BATTERY_CHARGER_STATUS.to_string(),
            "discharging".to_string(),
        );
        let facts = unit_facts(&vars);
        let status = facts.status.expect("a status fact");
        assert!(status.discharging);
        assert!(!status.charging);
    }

    #[test]
    fn a_forced_shutdown_is_visible() {
        let mut vars = BTreeMap::new();
        vars.insert(VAR_UPS_STATUS.to_string(), "OB LB FSD".to_string());
        let status = unit_facts(&vars).status.expect("a status fact");
        assert!(status.forced_shutdown);
        assert!(status.low_battery);
        assert!(status.on_battery);
    }

    #[test]
    fn an_absent_variable_produces_no_fact_at_all() {
        let mut vars = BTreeMap::new();
        vars.insert(VAR_UPS_STATUS.to_string(), "OL".to_string());
        let facts = unit_facts(&vars);
        assert!(facts.status.is_some());
        assert!(
            facts.battery.is_none(),
            "no charge reported, no battery fact"
        );
        assert!(
            facts.power.is_none(),
            "no real power reported, no power fact"
        );
    }

    #[test]
    fn hostile_numbers_never_reach_a_payload() {
        let mut vars = BTreeMap::new();
        vars.insert(VAR_UPS_STATUS.to_string(), "OL".to_string());
        vars.insert(VAR_BATTERY_CHARGE.to_string(), "-4e9".to_string());
        vars.insert(VAR_UPS_REALPOWER.to_string(), "NaN".to_string());
        vars.insert(VAR_UPS_LOAD.to_string(), "inf".to_string());
        vars.insert(VAR_INPUT_VOLTAGE.to_string(), "1e300".to_string());
        vars.insert(VAR_BATTERY_RUNTIME.to_string(), "-1".to_string());
        let facts = unit_facts(&vars);
        assert!(facts.battery.is_none(), "a negative charge is not a charge");
        assert!(facts.power.is_none(), "NaN is not a power reading");
        let status = facts.status.expect("a status fact");
        assert!(status.load_pct.is_none(), "infinity is not a load");
        assert_eq!(status.input_voltage, Some(MAX_INPUT_VOLTAGE));
        assert!(
            status.runtime_secs.is_none(),
            "a negative runtime is not a runtime"
        );
    }

    #[test]
    fn reported_values_are_clamped_and_comma_decimals_are_accepted() {
        let mut vars = BTreeMap::new();
        vars.insert(VAR_BATTERY_CHARGE.to_string(), "140".to_string());
        vars.insert(VAR_UPS_LOAD.to_string(), "21,52".to_string());
        vars.insert(VAR_UPS_REALPOWER.to_string(), "1e9".to_string());
        vars.insert(VAR_BATTERY_RUNTIME.to_string(), "1e12".to_string());
        let facts = unit_facts(&vars);
        assert_eq!(facts.battery.as_ref().map(|b| b.level), Some(100.0));
        assert_eq!(facts.power.as_ref().map(|p| p.watts), Some(MAX_WATTS));
        assert_eq!(facts.power.as_ref().and_then(|p| p.load_pct), Some(21.52));
        assert_eq!(
            facts.battery.as_ref().and_then(|b| b.runtime_secs),
            Some(MAX_RUNTIME_SECS)
        );
    }

    #[test]
    fn a_name_outside_the_token_alphabet_is_refused_outright() {
        let long = "x".repeat(4_096);
        for hostile in [
            "../../etc/passwd",
            "/absolute/path",
            "a/b/c",
            "nul\u{0}byte",
            "percent%2fencoded",
            "question?mark",
            "hash#tag",
            "space separated",
            "quote\"inside",
            "back\\slash",
            "eq=uals",
            "💡💡💡",
            long.as_str(),
        ] {
            let mut reducer = connected_reducer();
            feed(&mut reducer, "BEGIN LIST UPS\n");
            let effects = reducer.reduce(UpsInput::Line {
                endpoint: endpoint(),
                line: NutLine::Ups {
                    name: hostile.to_string(),
                    description: String::new(),
                },
            });
            assert!(
                effects
                    .iter()
                    .any(|effect| matches!(effect, UpsEffect::ReportProblem { .. })),
                "{hostile:?} must be reported, not accepted"
            );
            assert!(
                reducer.state().units().is_empty(),
                "{hostile:?} must not be tracked"
            );
        }
    }

    #[test]
    fn no_unit_name_ever_reaches_a_path_verbatim() {
        for hostile in [
            "su700",
            "Rack_2.UPS",
            "..",
            ".",
            "---",
            "___",
            "a.b.c",
            &"x".repeat(MAX_TOKEN_CHARS),
        ] {
            let mut reducer = connected_reducer();
            feed(&mut reducer, "BEGIN LIST UPS\n");
            reducer.reduce(UpsInput::Line {
                endpoint: endpoint(),
                line: NutLine::Ups {
                    name: hostile.to_string(),
                    description: String::new(),
                },
            });
            let id = UpsId::new(endpoint().key(), hostile);
            let path = reducer
                .state()
                .path_for(&id)
                .unwrap_or_else(|| panic!("a path must exist for {hostile:?}"));
            assert!(path.starts_with("/ups/"), "prefix kept for {hostile:?}");
            let segment = path.trim_start_matches("/ups/");
            assert!(
                !segment.is_empty()
                    && segment
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-'),
                "segment {segment:?} for name {hostile:?} must be a safe slug"
            );
            assert!(!path.contains(".."), "no traversal for {hostile:?}");
            assert!(!path.contains("//"), "no empty segment for {hostile:?}");
        }
    }

    #[test]
    fn an_acceptable_but_awkward_name_still_yields_a_safe_path() {
        for (name, expected) in [
            ("su700", "/ups/su700"),
            ("Rack_2.UPS", "/ups/rack-2-ups"),
            ("---", "/ups/ups"),
            (".", "/ups/ups"),
        ] {
            let mut reducer = connected_reducer();
            feed(&mut reducer, "BEGIN LIST UPS\n");
            reducer.reduce(UpsInput::Line {
                endpoint: endpoint(),
                line: NutLine::Ups {
                    name: name.to_string(),
                    description: String::new(),
                },
            });
            let id = UpsId::new(endpoint().key(), name);
            assert_eq!(
                reducer.state().path_for(&id),
                Some(expected),
                "{name:?} must slug to {expected}"
            );
        }
    }

    #[test]
    fn two_endpoints_serving_the_same_name_get_distinct_paths() {
        let mut reducer = UpsReducer::new("/ups");
        let first = UpsEndpoint::new("127.0.0.1", 3493);
        let second = UpsEndpoint::new("127.0.0.1", 3494);
        for endpoint in [first.clone(), second.clone()] {
            reducer.reduce(UpsInput::Discover {
                endpoints: vec![endpoint.clone()],
            });
            reducer.reduce(UpsInput::Connected { endpoint });
        }
        for endpoint in [first.clone(), second.clone()] {
            reducer.reduce(UpsInput::Line {
                endpoint: endpoint.clone(),
                line: NutLine::BeginList {
                    kind: ListKind::Ups,
                    ups: None,
                },
            });
            reducer.reduce(UpsInput::Line {
                endpoint,
                line: NutLine::Ups {
                    name: "su700".to_string(),
                    description: String::new(),
                },
            });
        }
        let paths: Vec<&String> = reducer.state().paths().keys().collect();
        assert_eq!(paths, vec!["/ups/su700", "/ups/su700-2"]);
    }

    #[test]
    fn a_line_from_an_unknown_endpoint_is_ignored() {
        let mut reducer = UpsReducer::new("/ups");
        let effects = reducer.reduce(UpsInput::Line {
            endpoint: endpoint(),
            line: NutLine::BeginList {
                kind: ListKind::Ups,
                ups: None,
            },
        });
        assert!(effects.is_empty());
        assert!(reducer.state().servers().is_empty());
    }

    #[test]
    fn a_var_line_outside_its_listing_changes_nothing() {
        let mut reducer = connected_reducer();
        feed(
            &mut reducer,
            "BEGIN LIST UPS\nUPS su700 \"APC\"\nEND LIST UPS\n",
        );
        let effects = reducer.reduce(UpsInput::Line {
            endpoint: endpoint(),
            line: NutLine::Var {
                ups: "su700".to_string(),
                name: VAR_UPS_STATUS.to_string(),
                value: "OB".to_string(),
            },
        });
        assert!(effects.is_empty());
        let unit = reducer
            .state()
            .unit(&UpsId::new(endpoint().key(), "su700"))
            .expect("tracked");
        assert!(unit.vars.is_empty());
    }

    #[test]
    fn an_error_response_is_reported_and_classified() {
        let mut reducer = connected_reducer();
        for (line, expected) in [
            ("ERR DATA-STALE", CODE_STALE),
            ("ERR DRIVER-NOT-CONNECTED", CODE_STALE),
            ("ERR ACCESS-DENIED", CODE_CREDENTIALS),
            ("ERR USERNAME-REQUIRED", CODE_CREDENTIALS),
            ("ERR UNKNOWN-UPS", CODE_NOT_FOUND),
            ("ERR VAR-NOT-SUPPORTED", CODE_PROTOCOL),
        ] {
            let decoded = crate::nut::decode_line(line).expect("decodes");
            let effects = reducer.reduce(UpsInput::Line {
                endpoint: endpoint(),
                line: decoded,
            });
            let code = effects
                .iter()
                .find_map(|effect| match effect {
                    UpsEffect::ReportProblem { code, .. } => Some(code.as_str()),
                    _ => None,
                })
                .expect("a problem is reported");
            assert_eq!(code, expected, "{line} must classify as {expected}");
        }
    }

    #[test]
    fn a_poll_reopens_a_dropped_endpoint_and_refreshes_a_live_one() {
        let mut reducer = connected_reducer();
        feed(
            &mut reducer,
            "BEGIN LIST UPS\nUPS su700 \"APC\"\nEND LIST UPS\n",
        );
        let effects = reducer.reduce(UpsInput::PollTick);
        assert!(
            effects.iter().any(|effect| matches!(
                effect,
                UpsEffect::SendLine {
                    command: NutCommand::ListVar { .. },
                    ..
                }
            )),
            "a connected endpoint is refreshed"
        );

        reducer.reduce(UpsInput::Disconnected {
            endpoint: endpoint(),
        });
        let effects = reducer.reduce(UpsInput::PollTick);
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, UpsEffect::OpenConnection { .. })),
            "a dropped endpoint is re-opened"
        );
        assert!(
            effects
                .iter()
                .all(|effect| !matches!(effect, UpsEffect::SendLine { .. })),
            "nothing is written to a connection that is down"
        );
    }

    #[test]
    fn a_failed_connection_is_remembered_so_a_poll_retries() {
        let mut reducer = UpsReducer::new("/ups");
        reducer.reduce(UpsInput::Discover {
            endpoints: vec![endpoint()],
        });
        let effects = reducer.reduce(UpsInput::ConnectFailed {
            endpoint: endpoint(),
            reason: ConnectFailure::Refused,
        });
        assert!(effects
            .iter()
            .any(|effect| matches!(effect, UpsEffect::ReportProblem { code, .. } if code == CODE_UNREACHABLE)));
        assert_eq!(
            reducer
                .state()
                .server(&endpoint().key())
                .map(|server| server.phase),
            Some(ConnectionPhase::Disconnected)
        );
    }

    #[test]
    fn forgetting_a_path_drops_the_unit() {
        let mut reducer = connected_reducer();
        feed(
            &mut reducer,
            "BEGIN LIST UPS\nUPS su700 \"APC\"\nEND LIST UPS\n",
        );
        assert_eq!(reducer.state().units().len(), 1);
        reducer.reduce(UpsInput::Forget {
            path: "/ups/su700".to_string(),
        });
        assert!(reducer.state().units().is_empty());
        assert!(reducer.state().paths().is_empty());
    }

    #[test]
    fn replaying_a_recorded_session_is_deterministic() {
        let inputs = vec![
            UpsInput::Discover {
                endpoints: vec![endpoint()],
            },
            UpsInput::Connected {
                endpoint: endpoint(),
            },
            UpsInput::Line {
                endpoint: endpoint(),
                line: NutLine::BeginList {
                    kind: ListKind::Ups,
                    ups: None,
                },
            },
            UpsInput::Line {
                endpoint: endpoint(),
                line: NutLine::Ups {
                    name: "su700".to_string(),
                    description: "APC".to_string(),
                },
            },
            UpsInput::Line {
                endpoint: endpoint(),
                line: NutLine::EndList {
                    kind: ListKind::Ups,
                    ups: None,
                },
            },
            UpsInput::Line {
                endpoint: endpoint(),
                line: NutLine::BeginList {
                    kind: ListKind::Var,
                    ups: Some("su700".to_string()),
                },
            },
            UpsInput::Line {
                endpoint: endpoint(),
                line: NutLine::Var {
                    ups: "su700".to_string(),
                    name: VAR_UPS_STATUS.to_string(),
                    value: "OB LB".to_string(),
                },
            },
            UpsInput::Line {
                endpoint: endpoint(),
                line: NutLine::EndList {
                    kind: ListKind::Var,
                    ups: Some("su700".to_string()),
                },
            },
            UpsInput::PollTick,
            UpsInput::Disconnected {
                endpoint: endpoint(),
            },
        ];

        let mut first = UpsReducer::new("/ups");
        let mut second = UpsReducer::new("/ups");
        for input in inputs {
            let left = first.reduce(input.clone());
            let right = second.reduce(input);
            assert_eq!(left, right);
        }
        assert_eq!(first.state(), second.state());
    }

    #[test]
    fn every_emitted_line_is_a_line_the_codec_would_send() {
        let mut reducer = connected_reducer();
        let effects = feed(
            &mut reducer,
            "BEGIN LIST UPS\nUPS su700 \"APC\"\nEND LIST UPS\n",
        );
        for effect in &effects {
            if let UpsEffect::SendLine { command, line, .. } = effect {
                assert_eq!(
                    line,
                    &command
                        .encode()
                        .expect("the reducer only emits encodable commands")
                );
            }
        }
    }

    #[test]
    fn status_flags_are_normalized_and_bounded() {
        let mut raw = String::from("ol Chrg OB bad-token!! ok1");
        for index in 0..MAX_STATUS_FLAGS + 8 {
            raw.push_str(&format!(" f{index}"));
        }
        let flags = parse_flags(&raw);
        assert!(flags.contains("OL"));
        assert!(flags.contains("CHRG"));
        assert!(flags.contains("OB"));
        assert!(flags.contains("OK1"));
        assert!(!flags.iter().any(|flag| flag.contains('!')));
        assert!(flags.len() <= MAX_STATUS_FLAGS);
    }

    #[test]
    fn number_parsing_is_total() {
        assert_eq!(parse_number("023.4"), Some(23.4));
        assert_eq!(parse_number(" 100 "), Some(100.0));
        assert_eq!(parse_number("21,52"), Some(21.52));
        assert_eq!(parse_number("+5"), Some(5.0));
        assert_eq!(parse_number(""), None);
        assert_eq!(parse_number("   "), None);
        assert_eq!(parse_number("1,2,3"), None);
        assert_eq!(parse_number("1,234.5"), None);
        assert_eq!(parse_number("NaN"), None);
        assert_eq!(parse_number("inf"), None);
        assert_eq!(parse_number("<85"), None);
        assert_eq!(parse_number("n/a"), None);
    }

    #[test]
    fn slug_rules_keep_only_safe_characters() {
        assert_eq!(slugify_segment("su700"), "su700");
        assert_eq!(slugify_segment("Rack 2 UPS"), "rack-2-ups");
        assert_eq!(slugify_segment("a//b"), "a-b");
        assert_eq!(slugify_segment("..."), FALLBACK_SLUG);
        assert_eq!(slugify_segment(""), FALLBACK_SLUG);
        assert_eq!(slugify_segment(&"x".repeat(200)).len(), MAX_SLUG_CHARS);
    }

    #[test]
    fn the_error_code_table_agrees_with_the_wire_spelling() {
        assert_eq!(NutErrorCode::DataStale.as_str(), "DATA-STALE");
        assert!(NutErrorCode::DataStale.is_stale());
    }
}
