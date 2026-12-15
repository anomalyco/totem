//! Host-side shell for the pure EV charger codec.
//!
//! Everything in this module is host policy and I/O; every decision about *what* to send and
//! *what a reply means* lives in [`crate::codec`], [`crate::ocpp`], [`crate::openevse`],
//! [`crate::ws`] and [`crate::http`]. This file:
//!
//! - validates the configured endpoint and refuses anything that is not a LAN device or a LAN
//!   listener address ([`crate::net_policy`] plus a resolved-address check against the declared
//!   egress CIDRs);
//! - for [`EvTransport::Ocpp16j`], binds one listener, accepts **one** charge point at a time,
//!   performs the WebSocket handshake as a server, and pumps frames in both directions;
//! - for [`EvTransport::OpenEvse`], polls `/status` on a bounded interval with exponential backoff
//!   and performs each command as one short-lived HTTP exchange;
//! - folds every message into the codec, then performs the effects the codec returns: mounts,
//!   Facts, correlated Responses and diagnostics.
//!
//! # One charge point per adapter
//!
//! An OCPP central system addresses a charge point by the identity in its WebSocket URL, so one
//! adapter instance serves one charge point. A second connection is refused with `503` while the
//! first is open, which keeps a stray device on the LAN from displacing the configured one.
//!
//! # Credentials
//!
//! An OpenEVSE unit with a web password needs HTTP Basic credentials. They reach this module either
//! as an opaque `secret://` vault handle (preferred) or as an explicit [`OpenEvseCredentials`] value
//! for tests and single-operator deployments. They are base64-encoded into one header by
//! [`crate::http::basic_auth_value`], never written to a log line, never placed in a URL and never
//! handed to the codec, which has no notion of a credential at all.
//!
//! # LAN-only
//!
//! The manifest declares `EgressRule::LocalOnly` over the configured CIDRs, and this module
//! enforces the same list twice: every address a name resolves to must fall inside it before a
//! socket is opened, and every *inbound* OCPP connection must come from inside it before the
//! handshake is even read. Failing closed on both directions is what keeps a DNS answer or a
//! stray host from moving this adapter off the operator's network.
//!
//! # An older answer never overwrites a newer one
//!
//! For OpenEVSE the poll task and Request handlers each open their own connection, so a
//! `/status` read sent before a command can be answered after the command was confirmed, and of
//! two commands to one Thing the older one can be answered last. Each describes the unit before
//! the newer change. Every read and command is stamped in the SDK's [`StateFence`] when it goes
//! out, and a fact the fence calls stale is not published. A superseded command is still
//! answered; only its fact is withheld, and the next poll publishes the unit's state again.
//! OCPP reports are not stamped: a charge point's reports and its answers to calls arrive in
//! order on its one session.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use wrath_adapter_sdk::pure::{SchemaTag, ThingKey};
use wrath_adapter_sdk::wrath_core::{PrincipalId, SafetyClass, Schema, SchemaName};
use wrath_adapter_sdk::{
    schemas, AdapterApp, AdapterRuntime, FenceStamp, HandlerResponse, RequestContext, SdkError,
    SdkResult, StateFence,
};
use wrath_adapter_vault::network::ip_in_cidrs;
use wrath_adapter_vault::{is_valid_secret_name, normalize_secret_name, VaultStore};

use crate::codec::{
    is_critical_schema_tag, is_valid_id_tag, EvCodec, EvEffect, EvInput, EvState, EvTransport,
    HttpPlan, OcppOutcome, ENERGY_SCHEMA_TAG, EV_CHARGER_SCHEMA_TAG, POWER_SCHEMA_TAG,
    SWITCH_SCHEMA_TAG,
};
use crate::http::{self, HttpRequest};
use crate::net_policy;
use crate::ocpp::{self, OcppFrame};
use crate::ws;

/// Local-network CIDRs an EV charger typically lives on.
///
/// Loopback is included so a simulated charger in a test can be reached; the three RFC 1918 blocks
/// are the ranges a home network actually uses. A deployment should narrow this to the subnet its
/// charger sits on.
pub const DEFAULT_DEVICE_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

/// Default interval between OpenEVSE polls.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(15);

/// Smallest poll interval this adapter will run, whatever a configuration asks for.
pub const MIN_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Largest poll interval backoff may reach.
pub const MAX_POLL_INTERVAL: Duration = Duration::from_secs(300);

/// How many times a failing poll interval may double before it is capped.
pub const MAX_POLL_BACKOFF_STEPS: u32 = 4;

/// Default per-exchange timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest opening handshake this adapter will read from a charge point, in bytes.
pub const MAX_HANDSHAKE_BYTES: usize = http::MAX_HEADER_BYTES;

/// Literal prefix of an opaque vault handle.
const SECRET_SCHEME: &str = "secret://";

/// An OpenEVSE web credential.
///
/// Prefer [`EvConfig::with_secret_handle`]: a handle keeps the credential in the vault and out of
/// configuration files. This type exists for tests and for single-operator deployments that already
/// keep credentials in a secret manager of their own.
#[derive(Clone)]
pub struct OpenEvseCredentials {
    /// The web username. The firmware uses a default admin user when none is configured.
    pub username: String,
    /// The web password.
    pub password: String,
}

impl std::fmt::Debug for OpenEvseCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenEvseCredentials")
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// The usual EV charger deployment, expressed as one value.
///
/// Every field is public because other host code reads it, so [`EvConfig::validate`] runs again on
/// every builder that can change a security-relevant field and inside
/// [`build_ev_adapter_with_vault`]. Mutating a field after construction therefore cannot smuggle a
/// public host, a zero port or an unusable identifier past the LAN rule.
#[derive(Debug, Clone)]
pub struct EvConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Which local protocol the charger speaks.
    pub transport: EvTransport,
    /// OpenEVSE host: a private IPv4 literal or a hostname the shell resolves and re-checks.
    ///
    /// Unused by the OCPP transport, which listens rather than dials.
    pub host: String,
    /// Device port for OpenEVSE, or the listener port for OCPP.
    pub port: u16,
    /// Address the OCPP listener binds. Must be a local IPv4 literal.
    ///
    /// Unused by the OpenEVSE transport.
    pub bind: String,
    /// Report the actual OCPP address on each bind. With a receiver for
    /// this address, OCPP can ask the OS to choose a port by setting it to 0.
    pub bound_addr: Option<watch::Sender<Option<SocketAddr>>>,
    /// Accept only this charge point identity, when set.
    pub charge_point_id: Option<String>,
    /// Identifier sent with a remote start.
    pub id_tag: String,
    /// Lowest current limit this adapter will send, in amperes.
    pub min_amps: u32,
    /// Highest current limit this adapter will send, in amperes.
    pub max_amps_cap: u32,
    /// Number of phases, used to convert a watt limit into an amp limit.
    pub phases: u8,
    /// Nominal voltage, used to convert a watt limit into an amp limit.
    pub nominal_voltage: f64,
    /// Heartbeat interval this adapter asks a charge point for, in seconds.
    pub heartbeat_interval_s: u32,
    /// Charging-profile stack level.
    pub stack_level: u32,
    /// Whether an OpenEVSE override is released when the vehicle disconnects.
    pub auto_release: bool,
    /// CIDRs the adapter may reach, and may be reached from.
    pub egress_cidrs: Vec<String>,
    /// Interval between OpenEVSE polls; clamped to [`MIN_POLL_INTERVAL`].
    pub poll_interval: Duration,
    /// Per-exchange timeout.
    pub request_timeout: Duration,
    /// Opaque vault handle holding the OpenEVSE credential, when one is used.
    pub secret_handle: Option<String>,
    /// An explicit OpenEVSE credential, for tests and single-operator deployments.
    pub credentials: Option<OpenEvseCredentials>,
}

impl EvConfig {
    /// A configuration for an OCPP 1.6J charge point that will dial `bind`.
    ///
    /// # Errors
    ///
    /// Whatever [`EvConfig::validate`] reports.
    pub fn ocpp(bind: impl Into<String>) -> SdkResult<Self> {
        let mut config = Self::new(EvTransport::Ocpp16j);
        config.bind = bind.into();
        config.validate()?;
        Ok(config)
    }

    /// A configuration for an OpenEVSE unit on its default port.
    ///
    /// # Errors
    ///
    /// Whatever [`EvConfig::validate`] reports.
    pub fn openevse(host: impl Into<String>) -> SdkResult<Self> {
        let mut config = Self::new(EvTransport::OpenEvse);
        config.host = host.into();
        config.validate()?;
        Ok(config)
    }

    /// A configuration for one transport with that transport's defaults.
    #[must_use]
    pub fn new(transport: EvTransport) -> Self {
        Self {
            name: format!("ev-{}", transport.as_str()),
            owned_prefix: format!("/ev-{}", transport.as_str()),
            transport,
            host: "127.0.0.1".to_string(),
            port: transport.default_port(),
            bind: "127.0.0.1".to_string(),
            bound_addr: None,
            charge_point_id: None,
            id_tag: "wrath".to_string(),
            min_amps: crate::codec::MIN_AMPS,
            max_amps_cap: crate::codec::MAX_AMPS_CEILING,
            phases: crate::codec::DEFAULT_PHASES,
            nominal_voltage: crate::codec::DEFAULT_NOMINAL_VOLTAGE,
            heartbeat_interval_s: crate::codec::DEFAULT_HEARTBEAT_INTERVAL_S,
            stack_level: crate::codec::DEFAULT_STACK_LEVEL,
            auto_release: true,
            egress_cidrs: DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            secret_handle: None,
            credentials: None,
        }
    }

    /// Sets the adapter name.
    ///
    /// The default is per transport, not per device, so a second charger needs its own name or it
    /// would claim the same principal.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the prefix the adapter owns on the bus.
    #[must_use]
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    /// Sets the device or listener port.
    #[must_use]
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Sets the address the OCPP listener binds.
    #[must_use]
    pub fn with_bind(mut self, bind: impl Into<String>) -> Self {
        self.bind = bind.into();
        self
    }

    /// Sets the OpenEVSE host to dial.
    #[must_use]
    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        self.host = host.into();
        self
    }

    /// Accepts only the named charge point identity.
    #[must_use]
    pub fn with_charge_point_id(mut self, identity: impl Into<String>) -> Self {
        self.charge_point_id = Some(identity.into());
        self
    }

    /// Sets the identifier sent with a remote start.
    #[must_use]
    pub fn with_id_tag(mut self, id_tag: impl Into<String>) -> Self {
        self.id_tag = id_tag.into();
        self
    }

    /// Sets the ampere bounds every limit must respect.
    #[must_use]
    pub fn with_amp_bounds(mut self, min: u32, cap: u32) -> Self {
        self.min_amps = min;
        self.max_amps_cap = cap;
        self
    }

    /// Sets the number of phases used for watt-to-amp conversion.
    #[must_use]
    pub fn with_phases(mut self, phases: u8) -> Self {
        self.phases = phases;
        self
    }

    /// Sets the nominal voltage used for watt-to-amp conversion.
    #[must_use]
    pub fn with_nominal_voltage(mut self, volts: f64) -> Self {
        self.nominal_voltage = volts;
        self
    }

    /// Sets the heartbeat interval this adapter asks a charge point for.
    #[must_use]
    pub fn with_heartbeat_interval(mut self, seconds: u32) -> Self {
        self.heartbeat_interval_s = seconds;
        self
    }

    /// Sets the charging-profile stack level.
    #[must_use]
    pub fn with_stack_level(mut self, level: u32) -> Self {
        self.stack_level = level;
        self
    }

    /// Sets whether an OpenEVSE override is released when the vehicle disconnects.
    #[must_use]
    pub fn with_auto_release(mut self, auto_release: bool) -> Self {
        self.auto_release = auto_release;
        self
    }

    /// Replaces the CIDRs the adapter may reach, and may be reached from.
    #[must_use]
    pub fn with_egress_cidrs<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.egress_cidrs = cidrs.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the poll interval; values below [`MIN_POLL_INTERVAL`] are clamped at run time.
    #[must_use]
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    /// Sets the per-exchange timeout.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Declares an opaque vault handle holding the OpenEVSE credential.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] when the handle is not a well-formed `secret://<name>` reference. A
    /// raw credential pasted into configuration fails here, and the message never echoes it.
    pub fn with_secret_handle(mut self, handle: impl Into<String>) -> SdkResult<Self> {
        let handle = handle.into();
        validate_secret_handle(&handle)?;
        self.secret_handle = Some(handle);
        Ok(self)
    }

    /// Declares an explicit OpenEVSE credential.
    #[must_use]
    pub fn with_credentials(mut self, credentials: OpenEvseCredentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// Re-checks every rule the constructors enforce.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] for an empty name or prefix, a host or bind address that is not local,
    /// port `0`, an empty CIDR list, an unusable identifier or a malformed secret handle.
    pub fn validate(&self) -> SdkResult<()> {
        if self.name.trim().is_empty() {
            return Err(SdkError::handler(
                "invalid_config",
                "name must not be empty",
            ));
        }
        if !self.owned_prefix.starts_with('/') || self.owned_prefix.trim() == "/" {
            return Err(SdkError::handler(
                "invalid_config",
                "owned_prefix must be an absolute non-root path",
            ));
        }
        let ephemeral = self.transport == EvTransport::Ocpp16j
            && self.port == 0
            && self.bound_addr.is_some();
        if !ephemeral {
            net_policy::validate_port(self.port)
                .map_err(|err| SdkError::handler("invalid_port", err.to_string()))?;
        }
        match self.transport {
            EvTransport::OpenEvse => {
                net_policy::validate_host(&self.host)
                    .map_err(|err| SdkError::handler("invalid_host", err.to_string()))?;
            }
            EvTransport::Ocpp16j => {
                net_policy::validate_bind(&self.bind)
                    .map_err(|err| SdkError::handler("invalid_bind", err.to_string()))?;
            }
        }
        if self.egress_cidrs.is_empty() {
            return Err(SdkError::handler(
                "invalid_config",
                "egress_cidrs must declare at least one local CIDR",
            ));
        }
        if !is_valid_id_tag(&self.id_tag) {
            return Err(SdkError::handler(
                "invalid_config",
                "id_tag must be 1..=20 characters of letters, digits, '-', '_' or '.'",
            ));
        }
        if let Some(identity) = self.charge_point_id.as_deref() {
            net_policy::validate_identity(identity)
                .map_err(|err| SdkError::handler("invalid_charge_point_id", err.to_string()))?;
        }
        if let Some(handle) = self.secret_handle.as_deref() {
            validate_secret_handle(handle)?;
        }
        Ok(())
    }

    /// The pure codec this configuration implies.
    #[must_use]
    pub fn codec(&self) -> EvCodec {
        EvCodec::new(self.transport)
            .with_id_tag(self.id_tag.clone())
            .with_amp_bounds(self.min_amps, self.max_amps_cap)
            .with_phases(self.phases)
            .with_nominal_voltage(self.nominal_voltage)
            .with_heartbeat_interval(self.heartbeat_interval_s)
            .with_stack_level(self.stack_level)
            .with_auto_release(self.auto_release)
            .with_expected_identity(self.charge_point_id.clone())
    }

    /// The full bus path of a codec key.
    #[must_use]
    pub fn bus_path(&self, key: &ThingKey) -> String {
        format!(
            "{}/{}",
            self.owned_prefix.trim_end_matches('/'),
            key.as_str()
        )
    }
}

/// Requires an opaque, well-formed vault handle rather than raw credential material.
fn validate_secret_handle(handle: &str) -> SdkResult<()> {
    let Some(name) = handle.strip_prefix(SECRET_SCHEME) else {
        return Err(SdkError::handler(
            "invalid_secret_handle",
            "secret_handle must be an opaque secret:// vault reference; raw credentials are forbidden",
        ));
    };
    if !is_valid_secret_name(name) {
        return Err(SdkError::handler(
            "invalid_secret_handle",
            "secret_handle is not a valid vault secret name",
        ));
    }
    Ok(())
}

/// Descriptor for `ev_charger@1` (retained, [`SafetyClass::Standard`]).
///
/// `state` is required and is one of six canonical values. Everything else is optional, because a
/// charger reports what it has: a unit without a meter never carries `session_kwh`, and a charger
/// this adapter has not limited never carries `limit_amps`.
#[must_use]
pub fn ev_charger_schema() -> Schema {
    Schema::new(
        SchemaName::parse(EV_CHARGER_SCHEMA_TAG).expect("static ev_charger@1 schema name is valid"),
        serde_json::json!({
            "type": "object",
            "required": ["state"],
            "properties": {
                "state": {
                    "type": "string",
                    "enum": [
                        "available",
                        "preparing",
                        "charging",
                        "suspended",
                        "finishing",
                        "faulted"
                    ]
                },
                "current_amps": { "type": "number", "minimum": 0.0 },
                "max_amps": { "type": "integer", "minimum": 0 },
                "session_kwh": { "type": "number", "minimum": 0.0 },
                "limit_amps": { "type": "number", "minimum": 0.0 },
                "limit_watts": { "type": "number", "minimum": 0.0 },
                "vehicle_connected": { "type": "boolean" },
                "transaction_active": { "type": "boolean" },
                "raw_status": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Normalized EV charger state, measured current, charger maximum, session energy and any installed limit",
    )
}

/// Descriptor for `power@1` (retained, [`SafetyClass::Standard`]).
///
/// `watts` is required and `role` is always `ev_charger`, so a meter binding does not have to
/// guess. `volts` is present when the charger measures voltage.
#[must_use]
pub fn power_schema() -> Schema {
    wrath_adapter_sdk::schemas::power_schema()
}

/// Descriptor for `energy@1` (retained, [`SafetyClass::Standard`]).
///
/// The payload is a cumulative counter in kilowatt-hours, which is what an OCPP
/// `Energy.Active.Import.Register` and an OpenEVSE lifetime total both are.
#[must_use]
pub fn energy_schema() -> Schema {
    wrath_adapter_sdk::schemas::energy_schema()
}

/// Every schema this adapter emits and accepts.
#[must_use]
pub fn ev_schemas() -> Vec<Schema> {
    vec![
        ev_charger_schema(),
        schemas::switch_schema(),
        power_schema(),
        energy_schema(),
    ]
}

/// Refuses a schema set that would register a barrier surface below [`SafetyClass::Critical`].
///
/// # Errors
///
/// [`SdkError::Protocol`] naming the schema that was downgraded.
pub fn validate_schemas(registered: &[Schema]) -> SdkResult<()> {
    for schema in registered {
        if is_critical_schema_tag(schema.name.as_str()) && schema.safety != SafetyClass::Critical {
            return Err(SdkError::Protocol(format!(
                "{} must retain SafetyClass::Critical",
                schema.name.as_str()
            )));
        }
    }
    Ok(())
}

/// Every schema tag this adapter accepts a Request under.
const ACCEPTED_TAGS: &[&str] = &[EV_CHARGER_SCHEMA_TAG, SWITCH_SCHEMA_TAG];

/// Every schema tag this adapter emits.
const EMITTED_TAGS: &[&str] = &[
    EV_CHARGER_SCHEMA_TAG,
    SWITCH_SCHEMA_TAG,
    POWER_SCHEMA_TAG,
    ENERGY_SCHEMA_TAG,
];

fn schema_name(tag: &str) -> SdkResult<SchemaName> {
    SchemaName::parse(tag)
        .map_err(|err| SdkError::Protocol(format!("invalid schema tag {tag}: {err}")))
}

fn schema_tag(name: &SchemaName) -> SdkResult<SchemaTag> {
    SchemaTag::new(name.as_str()).map_err(|err| SdkError::Protocol(err.to_string()))
}

fn names(tags: &[SchemaTag]) -> Vec<SchemaName> {
    tags.iter()
        .filter_map(|tag| SchemaName::parse(tag.as_str()).ok())
        .collect()
}

fn relative_key(path: &str, prefix: &str) -> SdkResult<ThingKey> {
    let stripped = path
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('/'))
        .ok_or_else(|| {
            SdkError::handler("unknown_thing", format!("{path} is not under {prefix}"))
        })?;
    ThingKey::new(stripped).map_err(|err| SdkError::handler("unknown_thing", err.to_string()))
}

/// One resolved OpenEVSE endpoint plus everything the shell needs to talk to it.
struct Link {
    host: String,
    port: u16,
    cidrs: Vec<String>,
    timeout: Duration,
    credentials: Option<OpenEvseCredentials>,
}

impl Link {
    fn new(config: &EvConfig, credentials: Option<OpenEvseCredentials>) -> Self {
        Self {
            host: config.host.clone(),
            port: config.port,
            cidrs: config.egress_cidrs.clone(),
            timeout: config.request_timeout,
            credentials,
        }
    }

    async fn exchange(&self, request: &HttpRequest) -> SdkResult<(u16, Vec<u8>)> {
        let addr = resolve_lan_addr(&self.host, self.port, &self.cidrs).await?;
        let mut headers = request.headers.clone();
        if let Some(credentials) = self.credentials.as_ref() {
            let value = http::basic_auth_value(&credentials.username, &credentials.password)
                .map_err(|err| SdkError::handler("invalid_credentials", err.to_string()))?;
            headers.push(("Authorization".to_string(), value));
        }
        let outbound = HttpRequest {
            method: request.method,
            target: request.target.clone(),
            headers,
            body: request.body.clone(),
        };
        let bytes = http::encode_request(&self.host, &outbound)
            .map_err(|err| SdkError::Protocol(err.to_string()))?;

        let mut stream = connect(addr, self.timeout).await?;
        write_all(&mut stream, &bytes, self.timeout).await?;
        let response = read_http_response(&mut stream, self.timeout).await?;
        Ok((response.status, response.body))
    }
}

async fn connect(addr: SocketAddr, timeout: Duration) -> SdkResult<TcpStream> {
    tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| SdkError::Timeout(format!("connect to {addr} timed out")))?
        .map_err(SdkError::Io)
}

async fn write_all(stream: &mut TcpStream, bytes: &[u8], timeout: Duration) -> SdkResult<()> {
    tokio::time::timeout(timeout, async {
        stream.write_all(bytes).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| SdkError::Timeout("write timed out".to_string()))?
    .map_err(SdkError::Io)
}

/// Reads until a complete response has arrived, or a bound is hit.
async fn read_http_response(
    stream: &mut TcpStream,
    timeout: Duration,
) -> SdkResult<http::HttpResponse> {
    let cap = http::MAX_HEADER_BYTES + http::MAX_BODY_BYTES;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buffer: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];

    loop {
        if let Ok(response) = http::parse_response(&buffer) {
            return Ok(response);
        }
        if buffer.len() > cap {
            return Err(SdkError::PayloadTooLarge {
                limit: cap,
                actual: Some(buffer.len()),
            });
        }
        let read = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| SdkError::Timeout("device response timed out".to_string()))?
            .map_err(SdkError::Io)?;
        if read == 0 {
            return http::parse_response(&buffer)
                .map_err(|err| SdkError::Protocol(format!("incomplete HTTP response: {err}")));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// Resolves `host` and requires every answer to fall inside the declared local CIDRs.
///
/// Failing closed on *any* out-of-policy answer is what stops a DNS rebind: the adapter never dials
/// a name, only an address it has already checked.
async fn resolve_lan_addr(host: &str, port: u16, cidrs: &[String]) -> SdkResult<SocketAddr> {
    let addresses: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => tokio::net::lookup_host((host, port))
            .await
            .map_err(|err| SdkError::HttpTransport(format!("name resolution failed: {err}")))?
            .collect(),
    };
    let Some(first) = addresses.first().copied() else {
        return Err(SdkError::HttpTransport(
            "name resolution returned no addresses".to_string(),
        ));
    };
    for address in &addresses {
        if !ip_in_cidrs(address.ip(), cidrs) {
            return Err(SdkError::EgressDenied(format!(
                "resolved address {} is outside the declared local CIDRs",
                address.ip()
            )));
        }
    }
    Ok(first)
}

/// Most frames waiting to be written to one charger. A charger that stops reading cannot make
/// the hub hold more than this; past it a frame is dropped and the log says so.
const OUTBOX_CAPACITY: usize = 64;

/// Why a frame was not queued for the charger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutboxRefusal {
    /// The charger has not read the frames already waiting.
    Full,
    /// The session has ended.
    Closed,
}

/// The bounded queue of frames the session's writer sends to the charger.
#[derive(Clone)]
struct Outbox {
    tx: mpsc::Sender<ws::Frame>,
}

impl Outbox {
    fn new() -> (Self, mpsc::Receiver<ws::Frame>) {
        let (tx, rx) = mpsc::channel(OUTBOX_CAPACITY);
        (Self { tx }, rx)
    }

    /// Queues `frame`, or drops it and says so in the log when the charger is not reading.
    fn send(&self, frame: ws::Frame) -> Result<(), OutboxRefusal> {
        match self.tx.try_send(frame) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::warn!(
                    "The EV charger is not reading what the hub sends, so the hub dropped a message to it. If this keeps happening, restart the charger"
                );
                Err(OutboxRefusal::Full)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(OutboxRefusal::Closed),
        }
    }
}

/// The open charge-point session: an outbox of frames to write and the calls awaiting an answer.
struct Session {
    outbox: Outbox,
    pending: Arc<Mutex<BTreeMap<String, oneshot::Sender<OcppOutcome>>>>,
}

/// Shared shell state: the codec's state behind a lock, plus the transport handles.
struct Shared {
    state: Mutex<EvState>,
    codec: EvCodec,
    prefix: String,
    cidrs: Vec<String>,
    timeout: Duration,
    link: Option<Link>,
    listener: Mutex<Option<TcpListener>>,
    session: Mutex<Option<Session>>,
    /// Orders OpenEVSE polls and commands per Thing; see the module documentation.
    fence: Mutex<StateFence>,
}

impl Shared {
    fn reduce(&self, input: EvInput) -> Vec<EvEffect> {
        let mut guard = self.state.lock();
        let (next, effects) = self.codec.reduce(&guard, input);
        *guard = next;
        effects
    }

    fn bus_path(&self, key: &ThingKey) -> String {
        format!("{}/{}", self.prefix, key.as_str())
    }

    /// Mounts the one connector an OpenEVSE charger has, as its first answer would.
    fn mount_entered_charger(&self, rt: &AdapterRuntime) {
        let Ok(key) = crate::codec::connector_key(1) else {
            return;
        };
        let path = self.bus_path(&key);
        if rt.thing(&path).is_some() {
            return;
        }
        let emitted = names(&crate::codec::connector_emitted_tags());
        let accepted = names(&crate::codec::connector_accepted_tags());
        if let Err(err) = rt.mount_thing(&path, emitted, accepted) {
            tracing::warn!(path = %path, error = %err, "Could not add an EV charger device to the hub");
        }
    }

    /// Performs the effects a charger message implies: mounts, Facts, frames and diagnostics.
    ///
    /// `outbox` is the open session's writer, when there is one. Returns the close request, when
    /// the codec asked for one.
    ///
    /// `stamp` is the fence stamp of the poll read the effects answer, when they answer one: a
    /// fact for a Thing commanded since that read left is not published.
    fn apply_message_effects(
        &self,
        rt: &AdapterRuntime,
        effects: Vec<EvEffect>,
        outbox: Option<&Outbox>,
        stamp: Option<FenceStamp>,
    ) -> Option<(String, String)> {
        let mut close = None;
        for effect in effects {
            match effect {
                EvEffect::MountThing {
                    key,
                    emitted,
                    accepted,
                } => {
                    let path = self.bus_path(&key);
                    if rt.thing(&path).is_some() {
                        continue;
                    }
                    if let Err(err) = rt.mount_thing(&path, names(&emitted), names(&accepted)) {
                        tracing::warn!(path = %path, error = %err, "Could not add an EV charger device to the hub");
                    }
                }
                EvEffect::EmitFact {
                    key,
                    schema,
                    payload,
                } => {
                    if stamp.is_some_and(|stamp| !self.fence.lock().is_current(key.as_str(), stamp))
                    {
                        tracing::debug!(key = %key.as_str(), "dropping a stale poll answer");
                        continue;
                    }
                    let path = self.bus_path(&key);
                    match rt.thing(&path) {
                        Some(handle) => {
                            if let Ok(name) = schema_name(schema.as_str()) {
                                if let Err(err) = handle.emit(name, payload) {
                                    tracing::warn!(path = %path, error = %err, "Could not publish an EV charger reading");
                                }
                            }
                        }
                        None => {
                            tracing::debug!(path = %path, "no mounted thing for an EV charger fact")
                        }
                    }
                }
                EvEffect::SendOcppFrame { text } => {
                    if let Some(outbox) = outbox {
                        if outbox.send(ws::Frame::text(text)) == Err(OutboxRefusal::Closed) {
                            tracing::debug!("the charge point session is gone; dropping a frame");
                        }
                    }
                }
                EvEffect::CloseSession { code, reason } => close = Some((code, reason)),
                EvEffect::Diagnostic { code, message } => {
                    tracing::warn!(code = %code, message = %message, "The EV charger reported a problem");
                }
                EvEffect::Rejected { code, message } => {
                    tracing::warn!(code = %code, message = %message, "unexpected rejection on the message path");
                }
                EvEffect::SendOcppCall { .. } | EvEffect::SendHttp { .. } => {
                    tracing::debug!("ignoring a command effect on the message path");
                }
                EvEffect::Respond { .. } => {
                    tracing::debug!("ignoring a response effect on the message path");
                }
            }
        }
        close
    }

    /// Performs one OpenEVSE poll and reports whether the exchange succeeded.
    async fn poll_once(&self, rt: &AdapterRuntime) -> bool {
        let Some(link) = self.link.as_ref() else {
            return false;
        };
        let Some(plan) = self.codec.poll_request() else {
            return true;
        };
        // Taken before the read goes out: a command sent after this makes its answer stale.
        let stamp = self.fence.lock().read_started();
        let input = match link.exchange(&plan.request).await {
            Ok((_status, body)) => EvInput::OpenEvseStatus { body },
            Err(err) => {
                rt.not_connected(&err);
                let effects = self.reduce(EvInput::TransportFailed {
                    message: err.to_string(),
                });
                self.apply_message_effects(rt, effects, None, Some(stamp));
                return false;
            }
        };
        rt.connected();
        let effects = self.reduce(input);
        self.apply_message_effects(rt, effects, None, Some(stamp));
        true
    }
}

/// What a Request turned into.
enum CommandStep {
    Ocpp(crate::codec::OcppCallPlan),
    Http(Box<HttpPlan>),
}

/// How many exchanges one Request may cost.
///
/// A RAPI fallback is a second exchange for the same Request; the bound stops a codec bug from
/// turning one Request into an unbounded conversation with a device.
const MAX_COMMAND_EXCHANGES: usize = 3;

/// The next exchange the codec asked for, when it asked for one.
fn next_step(effects: &[EvEffect]) -> Option<CommandStep> {
    effects.iter().find_map(|effect| match effect {
        EvEffect::SendOcppCall { plan } => Some(CommandStep::Ocpp(plan.clone())),
        EvEffect::SendHttp { plan } => Some(CommandStep::Http(Box::new(plan.clone()))),
        _ => None,
    })
}

async fn handle_command(req: RequestContext, shared: Arc<Shared>) -> SdkResult<HandlerResponse> {
    let key = relative_key(req.path().as_str(), &shared.prefix)?;
    let schema = schema_tag(req.schema())?;
    let effects = shared.reduce(EvInput::Command {
        key: key.clone(),
        schema,
        payload: req.payload().clone(),
    });

    // A refusal is answered before anything is sent.
    if let Some(EvEffect::Rejected { code, message }) = effects
        .iter()
        .find(|effect| matches!(effect, EvEffect::Rejected { .. }))
    {
        return Err(SdkError::handler(code.clone(), message.clone()));
    }

    // Stamped before the first exchange and settled once the command is answered (or failed), so
    // a poll read that overlapped it, or an older command answered after it, is not published.
    let stamp = shared.fence.lock().command_started(key.as_str());
    let settled = exchange_command(&shared, effects).await;
    let publish = shared.fence.lock().command_settled(key.as_str(), stamp);
    let effects = settled?;

    let mut response: Option<HandlerResponse> = None;
    for effect in effects {
        match effect {
            EvEffect::EmitFact {
                key: fact_key,
                schema,
                payload,
            } => {
                let name = schema_name(schema.as_str())?;
                if fact_key == key {
                    if publish {
                        req.emit_fact_caused_by(name, payload)?;
                    }
                } else if !shared.fence.lock().is_current(fact_key.as_str(), stamp) {
                    continue;
                } else if let Some(handle) = req.runtime.thing(shared.bus_path(&fact_key)) {
                    handle.emit(name, payload)?;
                }
            }
            EvEffect::Respond {
                schema, payload, ..
            } => {
                response = Some(HandlerResponse::with_schema(
                    schema_name(schema.as_str())?,
                    payload,
                ));
            }
            EvEffect::Rejected { code, message } => return Err(SdkError::handler(code, message)),
            EvEffect::Diagnostic { code, message } => {
                tracing::warn!(code = %code, message = %message, "An EV charger command ran into a problem");
            }
            other => tracing::debug!(effect = ?other, "ignoring an unexpected reply effect"),
        }
    }

    response.ok_or_else(|| {
        SdkError::Protocol("the codec produced no response for this command".to_string())
    })
}

/// Performs every exchange a Request asks for and returns the effects of the last reply.
async fn exchange_command(shared: &Shared, mut effects: Vec<EvEffect>) -> SdkResult<Vec<EvEffect>> {
    let mut exchanges = 0usize;
    while let Some(step) = next_step(&effects) {
        exchanges += 1;
        if exchanges > MAX_COMMAND_EXCHANGES {
            return Err(SdkError::Protocol(
                "the codec asked for more exchanges than one Request may cost".to_string(),
            ));
        }
        effects = match step {
            CommandStep::Ocpp(call) => {
                let outcome = send_call(shared, call.id.clone(), call.text.clone()).await?;
                shared.reduce(EvInput::OcppCommandResult {
                    id: call.id,
                    outcome,
                })
            }
            CommandStep::Http(http_plan) => {
                let Some(link) = shared.link.as_ref() else {
                    return Err(SdkError::handler(
                        "transport_unavailable",
                        "this adapter has no HTTP transport",
                    ));
                };
                match link.exchange(&http_plan.request).await {
                    Ok((status, body)) => shared.reduce(EvInput::OpenEvseReply {
                        plan: *http_plan,
                        status,
                        body,
                    }),
                    Err(err) => {
                        let message = err.to_string();
                        let _ = shared.reduce(EvInput::TransportFailed {
                            message: message.clone(),
                        });
                        return Err(SdkError::handler("transport_failed", message));
                    }
                }
            }
        };
    }
    Ok(effects)
}

/// Sends one call on the open session and waits for its answer.
async fn send_call(shared: &Shared, id: String, text: String) -> SdkResult<OcppOutcome> {
    let (pending, outbox) = {
        let guard = shared.session.lock();
        let Some(session) = guard.as_ref() else {
            return Err(SdkError::handler(
                "charger_offline",
                "no charge point is connected to this central system",
            ));
        };
        (Arc::clone(&session.pending), session.outbox.clone())
    };

    let (tx, rx) = oneshot::channel();
    pending.lock().insert(id.clone(), tx);
    match outbox.send(ws::Frame::text(text)) {
        Ok(()) => {}
        Err(OutboxRefusal::Full) => {
            pending.lock().remove(&id);
            return Err(SdkError::handler(
                "charger_busy",
                "the charger is not reading what the hub sends, so the command was not sent",
            ));
        }
        Err(OutboxRefusal::Closed) => {
            pending.lock().remove(&id);
            return Err(SdkError::handler(
                "charger_offline",
                "the charge point session ended before the command could be sent",
            ));
        }
    }

    match tokio::time::timeout(shared.timeout, rx).await {
        Ok(Ok(outcome)) => Ok(outcome),
        _ => Ok(OcppOutcome::Timeout),
    }
}

async fn run_poll_loop(rt: AdapterRuntime, shared: Arc<Shared>, base: Duration) -> SdkResult<()> {
    let base = base.max(MIN_POLL_INTERVAL);
    let mut interval = base;
    let mut failures = 0u32;
    let mut shutdown = rt.shutdown();

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            () = tokio::time::sleep(interval) => {}
        }
        if rt.is_shutdown() {
            break;
        }

        if shared.poll_once(&rt).await {
            failures = 0;
            interval = base;
        } else {
            failures = failures.saturating_add(1);
            let steps = failures.min(MAX_POLL_BACKOFF_STEPS);
            let factor = 1u32 << steps;
            interval = base.saturating_mul(factor).min(MAX_POLL_INTERVAL);
        }
    }
    Ok(())
}

async fn run_listener(rt: AdapterRuntime, shared: Arc<Shared>) -> SdkResult<()> {
    let listener = shared.listener.lock().take();
    let Some(listener) = listener else {
        return Err(SdkError::handler(
            "listener_unavailable",
            "the OCPP listener was not bound",
        ));
    };
    let mut shutdown = rt.shutdown();

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let shared = Arc::clone(&shared);
                        let rt = rt.clone();
                        tokio::spawn(async move {
                            serve_connection(rt, shared, stream, peer).await;
                        });
                    }
                    Err(err) => tracing::warn!(error = %err, "the OCPP listener failed to accept"),
                }
            }
        }
        if rt.is_shutdown() {
            break;
        }
    }
    Ok(())
}

/// Serves one inbound connection: the LAN check, the handshake, then the frame pump.
async fn serve_connection(
    rt: AdapterRuntime,
    shared: Arc<Shared>,
    mut stream: TcpStream,
    peer: SocketAddr,
) {
    if !ip_in_cidrs(peer.ip(), &shared.cidrs) {
        tracing::warn!(peer = %peer, "Refused a charger connection from an address outside the ones allowed for it");
        return;
    }
    if shared.session.lock().is_some() {
        let refusal = ws::reject_response(503, "Service Unavailable");
        let _ = stream.write_all(&refusal).await;
        return;
    }

    let Some(head) = read_handshake(&mut stream, shared.timeout).await else {
        return;
    };
    let upgrade = match ws::parse_upgrade_request(&head) {
        Ok(upgrade) => upgrade,
        Err(err) => {
            tracing::warn!(peer = %peer, error = %err, "refusing an OCPP handshake");
            let refusal = ws::reject_response(400, "Bad Request");
            let _ = stream.write_all(&refusal).await;
            return;
        }
    };
    let response = match ws::handshake_response(&upgrade) {
        Ok(response) => response,
        Err(err) => {
            tracing::warn!(peer = %peer, error = %err, "could not build an OCPP handshake reply");
            return;
        }
    };
    if write_all(&mut stream, &response, shared.timeout)
        .await
        .is_err()
    {
        return;
    }

    let (outbox, outbox_rx) = Outbox::new();
    let pending: Arc<Mutex<BTreeMap<String, oneshot::Sender<OcppOutcome>>>> =
        Arc::new(Mutex::new(BTreeMap::new()));

    let effects = shared.reduce(EvInput::OcppSessionOpened {
        charge_point_id: upgrade.identity.clone(),
    });
    if let Some((code, reason)) = shared.apply_message_effects(&rt, effects, Some(&outbox), None) {
        tracing::warn!(peer = %peer, code = %code, reason = %reason, "closing an OCPP session");
        let close = ws::Frame::control(ws::Opcode::Close, ws::close_payload(1008, &reason));
        if let Ok(bytes) = ws::encode_frame(&close, None) {
            let _ = stream.write_all(&bytes).await;
            let _ = stream.flush().await;
        }
        return;
    }

    {
        let mut guard = shared.session.lock();
        *guard = Some(Session {
            outbox: outbox.clone(),
            pending: Arc::clone(&pending),
        });
    }

    let (mut reader, mut writer) = tokio::io::split(stream);
    let writer_timeout = shared.timeout;
    let writer_task = tokio::spawn(async move {
        let mut outbox_rx = outbox_rx;
        while let Some(frame) = outbox_rx.recv().await {
            let Ok(bytes) = ws::encode_frame(&frame, None) else {
                break;
            };
            let written = tokio::time::timeout(writer_timeout, async {
                writer.write_all(&bytes).await?;
                writer.flush().await
            })
            .await;
            if !matches!(written, Ok(Ok(()))) {
                break;
            }
        }
    });

    let reason = pump_frames(&rt, &shared, &mut reader, &outbox, &pending).await;

    // End the session: tell the codec, fail every waiting command and free the slot.
    {
        let mut guard = shared.session.lock();
        *guard = None;
    }
    let effects = shared.reduce(EvInput::OcppSessionClosed {
        reason: reason.clone(),
    });
    shared.apply_message_effects(&rt, effects, Some(&outbox), None);
    for (_, waiting) in std::mem::take(&mut *pending.lock()) {
        let _ = waiting.send(OcppOutcome::Timeout);
    }
    drop(outbox);
    writer_task.abort();
    tracing::info!(peer = %peer, reason = %reason, "an OCPP session ended");
}

/// Reads the opening handshake, up to the header terminator and no further.
async fn read_handshake(stream: &mut TcpStream, timeout: Duration) -> Option<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buffer: Vec<u8> = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    loop {
        if buffer.len() > MAX_HANDSHAKE_BYTES {
            return None;
        }
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            return Some(buffer);
        }
        let read = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
            .await
            .ok()?
            .ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// Pumps frames until the session ends, returning why.
async fn pump_frames(
    rt: &AdapterRuntime,
    shared: &Shared,
    reader: &mut tokio::io::ReadHalf<TcpStream>,
    outbox: &Outbox,
    pending: &Arc<Mutex<BTreeMap<String, oneshot::Sender<OcppOutcome>>>>,
) -> String {
    let mut buffer: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut assembler = ws::Assembler::new();
    let mut shutdown = rt.shutdown();

    loop {
        let read = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return "the adapter is shutting down".to_string();
                }
                continue;
            }
            read = reader.read(&mut chunk) => read,
        };
        let read = match read {
            Ok(0) => return "the charge point closed the connection".to_string(),
            Ok(read) => read,
            Err(err) => return format!("read failed: {err}"),
        };
        buffer.extend_from_slice(&chunk[..read]);

        loop {
            let (frame, consumed) = match ws::decode_frame(&buffer) {
                Ok(Some(decoded)) => decoded,
                Ok(None) => break,
                Err(err) => {
                    let close =
                        ws::Frame::control(ws::Opcode::Close, ws::close_payload(1002, "protocol"));
                    let _ = outbox.send(close);
                    return format!("protocol error: {err}");
                }
            };
            buffer.drain(..consumed);

            let complete = match assembler.push(frame) {
                Ok(complete) => complete,
                Err(err) => {
                    let close =
                        ws::Frame::control(ws::Opcode::Close, ws::close_payload(1002, "fragment"));
                    let _ = outbox.send(close);
                    return format!("fragmentation error: {err}");
                }
            };
            let Some(frame) = complete else {
                continue;
            };

            match frame.opcode {
                ws::Opcode::Text => {
                    let Ok(text) = frame.as_text() else {
                        return "a text frame was not valid UTF-8".to_string();
                    };
                    if take_outcome(&text, pending).is_some() {
                        // A response to a call this adapter sent: the waiting command owns it.
                        continue;
                    }
                    let effects = shared.reduce(EvInput::OcppMessage {
                        text,
                        now: now_timestamp(),
                    });
                    if let Some((code, reason)) =
                        shared.apply_message_effects(rt, effects, Some(outbox), None)
                    {
                        return format!("{code}: {reason}");
                    }
                }
                ws::Opcode::Binary => {
                    tracing::debug!("ignoring a binary frame on an OCPP session");
                }
                ws::Opcode::Ping => {
                    let pong = ws::Frame::control(ws::Opcode::Pong, frame.payload);
                    let _ = outbox.send(pong);
                }
                ws::Opcode::Pong => {}
                ws::Opcode::Close => {
                    let code = ws::parse_close(&frame.payload)
                        .map(|(code, _)| code)
                        .unwrap_or(1000);
                    let close =
                        ws::Frame::control(ws::Opcode::Close, ws::close_payload(1000, "closing"));
                    let _ = outbox.send(close);
                    return format!("the charge point closed with code {code}");
                }
                ws::Opcode::Continuation => {}
            }
        }
    }
}

/// Hands a response frame to the command waiting for it, when there is one.
///
/// Returns `Some` when the frame was an answer this adapter was waiting for, so the caller must
/// not also fold it into the codec as an unsolicited message.
fn take_outcome(
    text: &str,
    pending: &Arc<Mutex<BTreeMap<String, oneshot::Sender<OcppOutcome>>>>,
) -> Option<OcppOutcome> {
    let frame = ocpp::parse_frame(text).ok()?;
    let (id, outcome) = match &frame {
        OcppFrame::CallResult { id, payload } => (id, OcppOutcome::Result(payload.clone())),
        OcppFrame::CallError {
            id,
            code,
            description,
            ..
        } => (
            id,
            OcppOutcome::Error {
                code: code.as_str().to_string(),
                description: description.clone(),
            },
        ),
        OcppFrame::Call { .. } => return None,
    };
    let waiting = pending.lock().remove(id)?;
    let _ = waiting.send(outcome.clone());
    Some(outcome)
}

/// The current time as an ISO 8601 UTC timestamp, which the codec validates before echoing it.
fn now_timestamp() -> String {
    chrono::Utc::now()
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string()
}

/// Mounts the codec against an empty, fail-closed in-memory vault.
///
/// Kept as a convenience entrypoint for hosts that have not yet wired their shared
/// [`VaultStore`]. Because that vault holds no sealed secret, an OpenEVSE unit with a web password
/// fails closed with `credentials_unavailable` rather than leaking a credential. Real deployments
/// must pass their host-owned vault to [`build_ev_adapter_with_vault`].
///
/// # Errors
///
/// [`SdkError`] from [`EvConfig::validate`], from schema validation, or from building the adapter
/// app.
pub fn build_ev_adapter(config: EvConfig) -> SdkResult<Arc<AdapterApp>> {
    build_ev_adapter_with_vault(config, Arc::new(VaultStore::in_memory()))
}

/// Mounts the codec against a vault the caller owns.
///
/// # Errors
///
/// [`SdkError`] from [`EvConfig::validate`], from schema validation, from resolving the declared
/// secret handle, or from building the adapter app.
pub fn build_ev_adapter_with_vault(
    config: EvConfig,
    vault: Arc<VaultStore>,
) -> SdkResult<Arc<AdapterApp>> {
    config.validate()?;

    let registered = ev_schemas();
    validate_schemas(&registered)?;

    let credentials = resolve_credentials(&config, &vault)?;
    let prefix = config.owned_prefix.trim_end_matches('/').to_string();
    let glob = format!("{prefix}/**");
    let link = match config.transport {
        EvTransport::OpenEvse => Some(Link::new(&config, credentials)),
        EvTransport::Ocpp16j => None,
    };
    let shared = Arc::new(Shared {
        state: Mutex::new(EvState::default()),
        codec: config.codec(),
        prefix,
        cidrs: config.egress_cidrs.clone(),
        timeout: config.request_timeout,
        link,
        listener: Mutex::new(None),
        session: Mutex::new(None),
        fence: Mutex::new(StateFence::new()),
    });

    let mut builder = AdapterApp::builder(&config.name, &config.owned_prefix)?
        .version(env!("CARGO_PKG_VERSION"))
        .register_schemas(registered)
        .egress_local_only(config.egress_cidrs.clone());

    for tag in EMITTED_TAGS {
        builder = builder.emit_schema(schema_name(tag)?);
    }
    for tag in ACCEPTED_TAGS {
        let name = schema_name(tag)?;
        let handler_shared = Arc::clone(&shared);
        builder = builder.on_request_json(
            &glob,
            wrath_adapter_sdk::wrath_core::SchemaPattern::Exact(name),
            move |req| {
                let shared = Arc::clone(&handler_shared);
                async move { handle_command(req, shared).await }
            },
        )?;
    }

    let init_shared = Arc::clone(&shared);
    let run_shared = Arc::clone(&shared);
    let transport = config.transport;
    let bind = config.bind.clone();
    let bound_addr = config.bound_addr;
    let port = config.port;
    let poll_interval = config.poll_interval;
    let app = builder
        .on_init(move |rt| {
            let shared = Arc::clone(&init_shared);
            let bind = bind.clone();
            let bound_addr = bound_addr.clone();
            async move {
                match transport {
                    EvTransport::OpenEvse => {
                        // The charger the person entered exists from the start, under the name
                        // they gave it, whether or not it answers: it can be renamed, put in a
                        // room and used in a routine while it is off.
                        shared.mount_entered_charger(&rt);
                        // A unit that is offline at start-up must not stop the adapter from
                        // becoming ready: the poll loop retries with backoff.
                        if !shared.poll_once(&rt).await {
                            tracing::warn!(
                                "initial OpenEVSE poll did not complete; retrying on the poll interval"
                            );
                        }
                        Ok(())
                    }
                    EvTransport::Ocpp16j => {
                        let octets = net_policy::validate_bind(&bind).map_err(|err| {
                            SdkError::handler("invalid_bind", err.to_string())
                        })?;
                        let addr = SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::from(octets)),
                            port,
                        );
                        let listener = TcpListener::bind(addr).await.map_err(SdkError::Io)?;
                        let addr = listener.local_addr().map_err(SdkError::Io)?;
                        tracing::info!(address = %addr, "OCPP central system listening");
                        *shared.listener.lock() = Some(listener);
                        if let Some(tx) = bound_addr {
                            tx.send_replace(Some(addr));
                        }
                        Ok(())
                    }
                }
            }
        })
        .on_run(move |rt| {
            let shared = Arc::clone(&run_shared);
            async move {
                match transport {
                    EvTransport::OpenEvse => run_poll_loop(rt, shared, poll_interval).await,
                    EvTransport::Ocpp16j => run_listener(rt, shared).await,
                }
            }
        })
        .build()?;

    Ok(Arc::new(app))
}

/// Resolves the OpenEVSE credential from an explicit value or the declared vault handle.
fn resolve_credentials(
    config: &EvConfig,
    vault: &Arc<VaultStore>,
) -> SdkResult<Option<OpenEvseCredentials>> {
    if let Some(credentials) = config.credentials.clone() {
        return Ok(Some(credentials));
    }
    let Some(handle) = config.secret_handle.as_deref() else {
        return Ok(None);
    };
    let name = normalize_secret_name(handle)
        .map_err(|err| SdkError::handler("invalid_secret_handle", err.to_string()))?;
    let principal = PrincipalId::new(format!("/adapters/{}", config.name))
        .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;
    let entry = vault
        .get(&principal, name)
        .map_err(|err| {
            tracing::debug!(error = %err, "the charger's sign-in could not be read");
            SdkError::for_people(SIGN_IN_UNREADABLE)
        })?
        .ok_or_else(|| SdkError::for_people(SIGN_IN_MISSING))?;
    let raw = entry
        .value
        .as_str()
        .map_err(|_| SdkError::for_people(SIGN_IN_INCOMPLETE))?;
    parse_credentials(raw)
        .map(Some)
        .ok_or_else(|| SdkError::for_people(SIGN_IN_INCOMPLETE))
}

/// Shown when the saved sign-in is not a user name with its password.
const SIGN_IN_INCOMPLETE: &str = "The charger's web page needs a user name and a password. Enter both again in the integration's settings";

/// Shown when no sign-in is saved for the charger.
const SIGN_IN_MISSING: &str = "The charger's sign-in is missing from the hub's vault. Enter its user name and password again in the integration's settings";

/// Shown when the hub could not read the saved sign-in.
const SIGN_IN_UNREADABLE: &str = "The hub could not read the charger's saved sign-in. Enter its user name and password again in the integration's settings";

/// Reads a sealed credential as `{"username": "...", "password": "..."}` or `username:password`.
///
/// The error a caller sees never echoes the value.
fn parse_credentials(raw: &str) -> Option<OpenEvseCredentials> {
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) {
        let username = value.get("username")?.as_str()?.to_string();
        let password = value.get("password")?.as_str()?.to_string();
        if username.is_empty() || password.is_empty() {
            return None;
        }
        return Some(OpenEvseCredentials { username, password });
    }
    let (username, password) = raw.split_once(':')?;
    if username.is_empty() || password.is_empty() {
        return None;
    }
    Some(OpenEvseCredentials {
        username: username.to_string(),
        password: password.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate_and_name_the_transport() {
        let ocpp = EvConfig::ocpp("127.0.0.1").unwrap();
        assert_eq!(ocpp.name, "ev-ocpp");
        assert_eq!(ocpp.owned_prefix, "/ev-ocpp");
        assert_eq!(ocpp.port, net_policy::DEFAULT_OCPP_PORT);

        let openevse = EvConfig::openevse("192.168.0.20").unwrap();
        assert_eq!(openevse.name, "ev-openevse");
        assert_eq!(openevse.port, net_policy::DEFAULT_OPENEVSE_PORT);
        assert_eq!(openevse.transport, EvTransport::OpenEvse);
    }

    #[test]
    fn a_public_host_bind_or_zero_port_is_refused() {
        assert!(EvConfig::openevse("203.0.113.5").is_err());
        assert!(EvConfig::openevse("192.168.0.20:80").is_err());
        assert!(EvConfig::ocpp("203.0.113.5").is_err());
        assert!(EvConfig::ocpp("localhost").is_err());
        assert!(EvConfig::ocpp("127.0.0.1")
            .unwrap()
            .with_port(0)
            .validate()
            .is_err());
        assert!(EvConfig::ocpp("127.0.0.1")
            .unwrap()
            .with_egress_cidrs(Vec::<String>::new())
            .validate()
            .is_err());
        assert!(EvConfig::ocpp("127.0.0.1")
            .unwrap()
            .with_id_tag("not a tag")
            .validate()
            .is_err());
        assert!(EvConfig::ocpp("127.0.0.1")
            .unwrap()
            .with_charge_point_id("bad identity")
            .validate()
            .is_err());
    }

    #[test]
    fn only_an_ocpp_listener_can_request_an_ephemeral_port() {
        let (tx, _rx) = watch::channel(None);
        let mut device = EvConfig::openevse("127.0.0.1").unwrap().with_port(0);
        device.bound_addr = Some(tx);
        assert!(device.validate().is_err());
    }

    #[test]
    fn a_raw_credential_is_refused_as_a_secret_handle() {
        let config = EvConfig::openevse("192.168.0.20").unwrap();
        assert!(config.clone().with_secret_handle("hunter2").is_err());
        assert!(config
            .clone()
            .with_secret_handle("secret://openevse-web")
            .is_ok());
        assert!(config.with_secret_handle("secret://bad name").is_err());
    }

    #[test]
    fn credentials_never_appear_in_a_debug_render() {
        let credentials = OpenEvseCredentials {
            username: "owner@example.test".to_string(),
            password: "correct horse".to_string(),
        };
        let rendered = format!("{credentials:?}");
        assert!(!rendered.contains("owner@example.test"));
        assert!(!rendered.contains("correct horse"));
    }

    /// The reason a person reads when the charger's saved sign-in cannot be used.
    fn sign_in_failure(sealed: Option<&str>) -> String {
        let config = EvConfig::openevse("192.168.0.20")
            .unwrap()
            .with_secret_handle("secret://ev-driveway-password")
            .unwrap();
        let vault = Arc::new(VaultStore::in_memory());
        if let Some(sealed) = sealed {
            vault
                .put(wrath_adapter_vault::SecretEntry::new(
                    PrincipalId::new(format!("/adapters/{}", config.name)).unwrap(),
                    "ev-driveway-password",
                    Vec::new(),
                    wrath_adapter_vault::SecretKind::StaticToken,
                    wrath_adapter_vault::SecretValue::from_utf8(sealed),
                    None,
                ))
                .unwrap();
        }
        resolve_credentials(&config, &vault).unwrap_err().to_string()
    }

    #[test]
    fn a_password_saved_without_its_user_name_is_explained_in_plain_words() {
        let alone = sign_in_failure(Some("evpass"));
        let missing = sign_in_failure(None);
        for (reason, says) in [(&alone, "user name and"), (&missing, "is missing")] {
            assert!(reason.contains(says), "{reason}");
            for jargon in ["sealed", "handler", "credentials_unavailable", "username/password", "handle"] {
                assert!(!reason.to_ascii_lowercase().contains(jargon), "{reason}");
            }
        }
        assert!(!alone.contains("evpass"), "the saved value is never shown");
    }

    #[test]
    fn sealed_credentials_parse_from_json_or_a_pair() {
        let from_json =
            parse_credentials(r#"{"username":"owner@example.test","password":"pw"}"#).unwrap();
        assert_eq!(from_json.username, "owner@example.test");
        assert_eq!(from_json.password, "pw");

        let from_pair = parse_credentials("owner@example.test:pw").unwrap();
        assert_eq!(from_pair.password, "pw");

        assert!(parse_credentials("no-colon").is_none());
        assert!(parse_credentials(":pw").is_none());
        assert!(parse_credentials(r#"{"username":"only"}"#).is_none());
    }

    #[test]
    fn schemas_cover_every_tag_and_keep_barriers_critical() {
        let registered = ev_schemas();
        validate_schemas(&registered).unwrap();
        let names: Vec<String> = registered
            .iter()
            .map(|schema| schema.name.as_str().to_string())
            .collect();
        for tag in EMITTED_TAGS {
            assert!(
                names.iter().any(|name| name == tag),
                "{tag} must be registered"
            );
        }
        for tag in ACCEPTED_TAGS {
            assert!(
                names.iter().any(|name| name == tag),
                "{tag} must be registered"
            );
        }

        let downgraded = Schema::new(
            SchemaName::parse("cover@1").unwrap(),
            serde_json::json!({ "type": "object" }),
        )
        .with_safety(SafetyClass::Standard);
        assert!(validate_schemas(&[downgraded]).is_err());
    }

    #[test]
    fn a_codec_key_becomes_a_bus_path_under_the_prefix() {
        let config = EvConfig::ocpp("127.0.0.1")
            .unwrap()
            .with_owned_prefix("/ev/garage");
        let key = ThingKey::new("charger/1").unwrap();
        assert_eq!(config.bus_path(&key), "/ev/garage/charger/1");
        assert_eq!(
            relative_key("/ev/garage/charger/1", "/ev/garage").unwrap(),
            key
        );
        assert!(relative_key("/elsewhere/charger/1", "/ev/garage").is_err());
    }

    #[test]
    fn the_codec_follows_the_configuration() {
        let config = EvConfig::ocpp("127.0.0.1")
            .unwrap()
            .with_id_tag("garage")
            .with_amp_bounds(6, 32)
            .with_phases(1)
            .with_nominal_voltage(240.0)
            .with_heartbeat_interval(120)
            .with_charge_point_id("CP-001");
        let codec = config.codec();
        assert_eq!(codec.transport(), EvTransport::Ocpp16j);
        assert_eq!(codec.id_tag(), "garage");
        assert_eq!(codec.min_amps(), 6);
        assert_eq!(codec.max_amps_cap(), 32);
        assert_eq!(codec.phases(), 1);
        assert_eq!(codec.nominal_voltage(), 240.0);
        assert_eq!(codec.heartbeat_interval_s(), 120);
        assert_eq!(codec.expected_identity(), Some("CP-001"));
    }

    #[test]
    fn the_timestamp_the_shell_supplies_is_one_the_codec_accepts() {
        let now = now_timestamp();
        assert!(ocpp::validate_timestamp(&now), "{now} must be accepted");
    }

    #[test]
    fn a_charger_that_stops_reading_fills_a_bounded_outbox_and_the_rest_is_dropped() {
        let (outbox, mut frames) = Outbox::new();
        for n in 0..OUTBOX_CAPACITY {
            assert_eq!(outbox.send(ws::Frame::text(format!("[2,\"{n}\",\"Heartbeat\",{{}}]"))), Ok(()));
        }
        assert_eq!(
            outbox.send(ws::Frame::text("[2,\"late\",\"Heartbeat\",{}]")),
            Err(OutboxRefusal::Full),
            "a full outbox refuses the next frame instead of growing"
        );
        assert!(frames.try_recv().is_ok());
        assert_eq!(outbox.send(ws::Frame::text("[2,\"x\",\"Heartbeat\",{}]")), Ok(()));
        drop(frames);
        assert_eq!(outbox.send(ws::Frame::text("[]")), Err(OutboxRefusal::Closed));
    }

    #[test]
    fn an_outbox_frame_is_encoded_as_a_text_frame() {
        let frame = ws::Frame::text("[3,\"1\",{}]");
        let bytes = ws::encode_frame(&frame, None).unwrap();
        assert_eq!(bytes[0], 0x81);
    }
}
