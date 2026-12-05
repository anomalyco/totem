//! Host-side shell for the pure OpenSprinkler codec.
//!
//! Everything in this module is host policy and I/O; every decision about *what* to send and
//! *what a reply means* lives in [`crate::codec`], [`crate::opensprinkler`], [`crate::http`],
//! [`crate::md5`] and [`crate::net_policy`]. This file:
//!
//! - validates the configured endpoint and refuses anything that is not a LAN controller
//!   ([`crate::net_policy`] plus a resolved-address check against the declared egress CIDRs);
//! - opens one short-lived TCP connection per exchange and speaks the tiny HTTP subset the
//!   controller's API needs;
//! - folds each reply into the codec, then performs the effects the codec returns: mounts,
//!   Facts, correlated Responses and diagnostics;
//! - feeds a failed mount or publish back into the codec so the next poll retries it, which is
//!   what lets a `SafetyClass::Critical` zone become observable once a host pins a grant to it;
//! - polls on a bounded interval with exponential backoff, and never fails readiness because a
//!   controller happened to be offline at start-up.
//!
//! # Credentials
//!
//! The controller's API takes the device password as the lowercase MD5 hash of the plaintext
//! password in a `pw` query parameter. The credential reaches this module either as an opaque
//! `secret://` vault handle (preferred) or as an explicit [`ControllerCredential`] for tests and
//! single-operator deployments. It is hashed by [`crate::md5::md5_hex`], never written to a log
//! line, never placed in a diagnostic and never handed to the codec, which has no notion of a
//! credential at all. A sealed secret may hold the plaintext password, a JSON
//! `{"password": "..."}`, or an already-hashed digest as `{"md5": "..."}` / `{"api_key": "..."}`.
//!
//! # LAN-only egress
//!
//! The manifest declares `EgressRule::LocalOnly` over the configured CIDRs, and this module
//! enforces the same list on the actual dial: every address a name resolves to must fall inside
//! it, so a DNS answer cannot redirect the adapter to a public or cloud-metadata address after
//! configuration time. The socket is then opened against the validated address, not the name.
//!
//! # Safety
//!
//! Every actuatable schema this adapter registers is `SafetyClass::Critical`, and
//! [`validate_schemas`] refuses a schema set that would register one below that class. A Critical
//! Thing cannot emit until a host pins a grant to its `ThingId`; until then this shell reports the
//! failed publish to the codec and republishes on the next poll rather than dropping the state.
//!
//! # An older answer never overwrites a newer one
//!
//! Polls run in their own task while Request handlers send commands, each exchange on its own
//! connection, so answers can arrive in any order: a poll read sent before a command can be
//! answered after the command was confirmed, and of two commands to one Thing the older one can
//! be answered last. Each describes the device before the newer change. Every read and command is
//! stamped in the SDK's [`StateFence`] when it goes out, and a fact the fence calls stale is not
//! published. A superseded command is still answered; only its fact is withheld, and the next
//! poll publishes the device's state again.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use totem_adapter_sdk::pure::{SchemaTag, ThingKey};
use totem_adapter_sdk::totem_core::{PrincipalId, SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, FenceStamp, HandlerResponse, RequestContext, SdkError, SdkResult,
    StateFence,
};
use totem_adapter_vault::network::ip_in_cidrs;
use totem_adapter_vault::{is_valid_secret_name, normalize_secret_name, VaultStore};

use crate::codec::{
    is_critical_schema_tag, IrrigationCodec, IrrigationEffect, IrrigationInput, IrrigationState,
    IRRIGATION_CONTROL_SCHEMA_TAG, IRRIGATION_STATUS_SCHEMA_TAG, VALVE_REQUEST_SCHEMA_TAG,
    VALVE_SCHEMA_TAG,
};
use crate::discovery::{self, ProbedController};
use crate::http;
use crate::md5;
use crate::net_policy;
use crate::opensprinkler::WireRequest;

/// Local-network CIDRs an OpenSprinkler controller typically lives on.
///
/// Loopback is included so a simulated controller in a test can be reached; the three RFC 1918
/// blocks are the ranges a home network actually uses. A deployment should narrow this to the
/// subnet its controller sits on.
pub const DEFAULT_DEVICE_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

/// Default interval between polls.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(10);

/// Smallest poll interval this adapter will run, whatever a configuration asks for.
pub const MIN_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Largest poll interval backoff may reach.
pub const MAX_POLL_INTERVAL: Duration = Duration::from_secs(300);

/// How many times a failing poll interval may double before it is capped.
pub const MAX_POLL_BACKOFF_STEPS: u32 = 4;

/// Default per-exchange timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Literal prefix of an opaque vault handle.
const SECRET_SCHEME: &str = "secret://";

/// A controller's device password, in plaintext.
///
/// Prefer [`IrrigationConfig::with_secret_handle`]: a handle keeps the credential in the vault and
/// out of configuration files. This type exists for tests and for single-operator deployments that
/// already keep credentials in a secret manager of their own. The shell hashes it with
/// [`crate::md5::md5_hex`] before it reaches a request target.
#[derive(Clone)]
pub struct ControllerCredential {
    /// The plaintext device password, exactly as typed into the controller's web interface.
    pub password: String,
}

impl std::fmt::Debug for ControllerCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControllerCredential")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// The usual OpenSprinkler deployment, expressed as one value.
///
/// Every field is public because other host code reads it, so [`IrrigationConfig::validate`] runs
/// again on every builder that can change a security-relevant field and inside
/// [`build_irrigation_adapter_with_vault`]. Mutating a field after construction therefore cannot
/// smuggle a public host, a zero port or an unbounded run past the LAN and duration rules.
#[derive(Debug, Clone)]
pub struct IrrigationConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Controller host: a private IPv4 literal or a hostname the shell resolves and re-checks.
    pub host: String,
    /// Controller HTTP port.
    pub port: u16,
    /// CIDRs the adapter may reach.
    pub egress_cidrs: Vec<String>,
    /// Interval between polls; clamped to [`MIN_POLL_INTERVAL`].
    pub poll_interval: Duration,
    /// Per-exchange timeout.
    pub request_timeout: Duration,
    /// Upper bound on one manual zone run, in seconds; clamped to
    /// [`crate::codec::HARD_MAX_RUN_SECS`].
    pub max_run_secs: u32,
    /// Run applied when a request opens a zone without naming a duration, in seconds.
    pub default_run_secs: u32,
    /// Upper bound on a rain delay, in hours.
    pub max_rain_delay_hours: u32,
    /// Opaque vault handle holding the device password or its MD5 digest, when one is used.
    pub secret_handle: Option<String>,
    /// An explicit device password, for tests and single-operator deployments.
    pub credential: Option<ControllerCredential>,
}

impl IrrigationConfig {
    /// A configuration for a controller at `host` on the default HTTP port.
    ///
    /// # Errors
    ///
    /// Whatever [`IrrigationConfig::validate`] reports.
    pub fn new(host: impl Into<String>) -> SdkResult<Self> {
        let config = Self {
            name: "irrigation".to_string(),
            owned_prefix: "/irrigation".to_string(),
            host: host.into(),
            port: net_policy::DEFAULT_HTTP_PORT,
            egress_cidrs: DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_run_secs: crate::codec::DEFAULT_MAX_RUN_SECS,
            default_run_secs: crate::codec::DEFAULT_RUN_SECS,
            max_rain_delay_hours: crate::codec::DEFAULT_MAX_RAIN_DELAY_HOURS,
            secret_handle: None,
            credential: None,
        };
        config.validate()?;
        Ok(config)
    }

    /// Sets the adapter name.
    ///
    /// The default is per adapter, not per controller, so a second controller needs its own name
    /// or it would claim the same principal.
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

    /// Sets the controller HTTP port.
    #[must_use]
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Replaces the CIDRs the adapter may reach.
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

    /// Sets the upper bound on one manual zone run, in seconds.
    ///
    /// The value is clamped to [`crate::codec::HARD_MAX_RUN_SECS`] by [`IrrigationConfig::codec`],
    /// so a configuration can shorten the bound but never extend it past the hard ceiling.
    #[must_use]
    pub fn with_max_run_secs(mut self, secs: u32) -> Self {
        self.max_run_secs = secs;
        self
    }

    /// Sets the run applied when a request opens a zone without naming a duration.
    #[must_use]
    pub fn with_default_run_secs(mut self, secs: u32) -> Self {
        self.default_run_secs = secs;
        self
    }

    /// Sets the upper bound on a rain delay, in hours.
    #[must_use]
    pub fn with_max_rain_delay_hours(mut self, hours: u32) -> Self {
        self.max_rain_delay_hours = hours;
        self
    }

    /// Declares an opaque vault handle holding the device password or its MD5 digest.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] when the handle is not a well-formed `secret://<name>` reference. A
    /// raw password pasted into configuration fails here, and the message never echoes it.
    pub fn with_secret_handle(mut self, handle: impl Into<String>) -> SdkResult<Self> {
        let handle = handle.into();
        validate_secret_handle(&handle)?;
        self.secret_handle = Some(handle);
        Ok(self)
    }

    /// Declares an explicit device password.
    #[must_use]
    pub fn with_credential(mut self, credential: ControllerCredential) -> Self {
        self.credential = Some(credential);
        self
    }

    /// Re-checks every rule [`IrrigationConfig::new`] enforces.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] for an empty name or prefix, a host that is not a private IPv4
    /// literal or a plain hostname, port `0`, an empty CIDR list, or a malformed secret handle.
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
        net_policy::validate_host(&self.host)
            .map_err(|err| SdkError::handler("invalid_host", err.to_string()))?;
        net_policy::validate_port(self.port)
            .map_err(|err| SdkError::handler("invalid_port", err.to_string()))?;
        if self.egress_cidrs.is_empty() {
            return Err(SdkError::handler(
                "invalid_config",
                "egress_cidrs must declare at least one local CIDR",
            ));
        }
        if let Some(handle) = self.secret_handle.as_deref() {
            validate_secret_handle(handle)?;
        }
        Ok(())
    }

    /// The pure codec this configuration implies.
    #[must_use]
    pub fn codec(&self) -> IrrigationCodec {
        IrrigationCodec::new()
            .with_max_run_secs(self.max_run_secs)
            .with_default_run_secs(self.default_run_secs)
            .with_max_rain_delay_hours(self.max_rain_delay_hours)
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

/// Descriptor for `valve@1` (retained, **`SafetyClass::Critical`**).
///
/// One irrigation zone. `active` is true while the zone is open *or* queued, `in_use` only while
/// water is actually flowing, and `valve_type` is always `"irrigation"`. The remaining properties
/// are the field names the HomeKit Bridge projection reads when it maps one `valve@1` Thing onto
/// both the `Valve` (`D0`) and the linked `Irrigation System` (`CF`) services.
///
/// Classified [`SafetyClass::Critical`] because opening a valve releases water into a yard: an
/// unattended write is a physical actuation.
#[must_use]
pub fn valve_schema() -> Schema {
    Schema::new(
        SchemaName::parse(VALVE_SCHEMA_TAG).expect("static valve@1 schema name is valid"),
        serde_json::json!({
            "type": "object",
            "required": ["active", "in_use", "valve_type"],
            "properties": {
                "active": { "type": "boolean" },
                "in_use": { "type": "boolean" },
                "valve_type": { "type": "string", "enum": ["irrigation"] },
                "set_duration_secs": { "type": "integer", "minimum": 0 },
                "remaining_duration_secs": { "type": "integer", "minimum": 0 },
                "on": { "type": "boolean" },
                "kind": { "type": "string" },
                "set_duration": { "type": "integer", "minimum": 0 },
                "remaining_duration": { "type": "integer", "minimum": 0 },
                "program_mode": { "type": "string", "enum": ["none", "scheduled", "active"] },
                "system_active": { "type": "boolean" },
                "system_in_use": { "type": "boolean" },
                "system_remaining_duration": { "type": "integer", "minimum": 0 },
                "program_id": { "type": "integer", "minimum": 0 },
                "zone_name": { "type": "string" },
                "disabled": { "type": "boolean" },
                "master": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Critical)
    .with_description("Normalized irrigation zone valve state and control (SafetyClass::Critical)")
}

/// Descriptor for `valve.request@1` (non-retained, **`SafetyClass::Critical`**).
///
/// The write surface the HomeKit Bridge projection sends: `active` (or `on` / `system_active`) to
/// open or close a zone, and `set_duration` (or `set_duration_secs` / `duration`) to arm a run
/// length. A payload that carries only a duration arms the length and actuates nothing.
#[must_use]
pub fn valve_request_schema() -> Schema {
    Schema::new(
        SchemaName::parse(VALVE_REQUEST_SCHEMA_TAG).expect("static valve.request@1 name is valid"),
        serde_json::json!({
            "type": "object",
            "properties": {
                "active": { "type": ["boolean", "integer"] },
                "on": { "type": ["boolean", "integer"] },
                "system_active": { "type": ["boolean", "integer"] },
                "set_duration": { "type": "integer", "minimum": 1 },
                "set_duration_secs": { "type": "integer", "minimum": 1 },
                "duration": { "type": "integer", "minimum": 1 }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Critical)
    .with_description("Irrigation zone valve write request (SafetyClass::Critical)")
}

/// Descriptor for `irrigation.status@1` (retained, [`SafetyClass::Standard`]).
///
/// The controller's read-only state: rain delay, rain sensor, watering level, how many zones are
/// running or queued, and the device name. It is telemetry, not actuation, so it stays standard.
#[must_use]
pub fn irrigation_status_schema() -> Schema {
    Schema::new(
        SchemaName::parse(IRRIGATION_STATUS_SCHEMA_TAG)
            .expect("static irrigation.status@1 name is valid"),
        serde_json::json!({
            "type": "object",
            "properties": {
                "enabled": { "type": "boolean" },
                "rain_delay": { "type": "boolean" },
                "rain_delay_remaining_secs": { "type": "integer", "minimum": 0 },
                "rain_sensor": { "type": "boolean" },
                "sensor_active": { "type": "boolean" },
                "water_level_pct": { "type": "integer", "minimum": 0, "maximum": 250 },
                "paused": { "type": "boolean" },
                "queue_len": { "type": "integer", "minimum": 0 },
                "zones_running": { "type": "integer", "minimum": 0 },
                "zones_queued": { "type": "integer", "minimum": 0 },
                "board_count": { "type": "integer", "minimum": 0 },
                "device_name": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Read-only irrigation controller status: rain delay, rain sensor and watering level",
    )
}

/// Descriptor for `irrigation.control@1` (non-retained, **`SafetyClass::Critical`**).
///
/// The controller's two safety controls: `{"action": "stop_all"}` closes every running and queued
/// zone, and `{"action": "rain_delay", "hours": N}` (or `{"action": "clear_rain_delay"}`) sets or
/// clears a rain delay. Classified critical because both change what the controller will do with
/// water.
#[must_use]
pub fn irrigation_control_schema() -> Schema {
    Schema::new(
        SchemaName::parse(IRRIGATION_CONTROL_SCHEMA_TAG)
            .expect("static irrigation.control@1 name is valid"),
        serde_json::json!({
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": { "type": "string", "enum": ["stop_all", "rain_delay", "clear_rain_delay"] },
                "hours": { "type": "integer", "minimum": 0 },
                "accepted": { "type": "boolean" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Critical)
    .with_description("Irrigation controller stop-all and rain-delay control (SafetyClass::Critical)")
}

/// Every schema this adapter emits and accepts.
#[must_use]
pub fn irrigation_schemas() -> Vec<Schema> {
    vec![
        valve_schema(),
        valve_request_schema(),
        irrigation_status_schema(),
        irrigation_control_schema(),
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
const ACCEPTED_TAGS: &[&str] = &[
    VALVE_SCHEMA_TAG,
    VALVE_REQUEST_SCHEMA_TAG,
    IRRIGATION_CONTROL_SCHEMA_TAG,
];

/// Every schema tag this adapter emits.
const EMITTED_TAGS: &[&str] = &[
    VALVE_SCHEMA_TAG,
    IRRIGATION_STATUS_SCHEMA_TAG,
    IRRIGATION_CONTROL_SCHEMA_TAG,
];

fn schema_name(tag: &str) -> SdkResult<SchemaName> {
    SchemaName::parse(tag)
        .map_err(|err| SdkError::Protocol(format!("invalid schema tag {tag}: {err}")))
}

fn schema_tag(name: &SchemaName) -> SdkResult<SchemaTag> {
    SchemaTag::new(name.as_str()).map_err(|err| SdkError::Protocol(err.to_string()))
}

/// One resolved endpoint plus everything the shell needs to talk to it.
struct Link {
    host: String,
    port: u16,
    cidrs: Vec<String>,
    timeout: Duration,
    password_hash: Option<String>,
}

impl Link {
    fn new(config: &IrrigationConfig, password_hash: Option<String>) -> Self {
        Self {
            host: config.host.clone(),
            port: config.port,
            cidrs: config.egress_cidrs.clone(),
            timeout: config.request_timeout,
            password_hash,
        }
    }

    async fn exchange(&self, request: &WireRequest) -> SdkResult<Vec<u8>> {
        let target = match self.password_hash.as_deref() {
            Some(hash) => request
                .target_with_password(hash)
                .map_err(|err| SdkError::handler("invalid_credential", err.to_string()))?,
            None => request.target(),
        };
        let addr = resolve_lan_addr(&self.host, self.port, &self.cidrs).await?;

        let mut stream = connect(addr, self.timeout).await?;
        let bytes = http::encode_request(
            &self.host,
            &http::HttpRequest {
                method: "GET",
                target,
                headers: Vec::new(),
            },
        )
        .map_err(|err| SdkError::Protocol(err.to_string()))?;
        write_all(&mut stream, &bytes, self.timeout).await?;
        let response = read_http_response(&mut stream, self.timeout).await?;

        match response.status {
            200 => Ok(response.body),
            401 | 403 => Err(SdkError::handler(
                "device_unauthorized",
                "the controller refused the device password",
            )),
            status => Err(SdkError::HttpStatus {
                status,
                detail: "the controller rejected the request".to_string(),
            }),
        }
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

/// Reads until a complete response has arrived, the peer closes, or a bound is hit.
async fn read_http_response(
    stream: &mut TcpStream,
    timeout: Duration,
) -> SdkResult<http::HttpResponse> {
    let cap = http::MAX_HEADER_BYTES + http::MAX_BODY_BYTES;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buffer: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];

    loop {
        if let Ok(response) = http::parse_response(&buffer, false) {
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
            .map_err(|_| SdkError::Timeout("controller response timed out".to_string()))?
            .map_err(SdkError::Io)?;
        if read == 0 {
            return http::parse_response(&buffer, true)
                .map_err(|err| SdkError::Protocol(format!("incomplete HTTP response: {err}")));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// Resolves `host` and requires every answer to fall inside the declared local CIDRs.
///
/// Failing closed on *any* out-of-policy answer is what stops a DNS rebind: the adapter never
/// dials a name, only an address it has already checked.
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

/// Shared shell state: the codec's state behind a lock, plus the link.
struct Shared {
    state: Mutex<IrrigationState>,
    link: Link,
    codec: IrrigationCodec,
    prefix: String,
    /// Orders polls and commands per Thing so an older answer is never published over a newer
    /// one; see the module documentation.
    fence: Mutex<StateFence>,
}

impl Shared {
    fn reduce(&self, input: IrrigationInput) -> Vec<IrrigationEffect> {
        let mut guard = self.state.lock();
        let (next, effects) = self.codec.reduce(&guard, input);
        *guard = next;
        effects
    }

    fn bus_path(&self, key: &ThingKey) -> String {
        format!("{}/{}", self.prefix, key.as_str())
    }

    /// Reports an effect the shell could not perform, so the codec retries it on the next poll.
    fn report_failure(&self, input: IrrigationInput) {
        for effect in self.reduce(input) {
            if let IrrigationEffect::Diagnostic { code, message } = effect {
                tracing::warn!(code = %code, message = %message, "irrigation adapter diagnostic");
            }
        }
    }

    /// Performs the effects of a poll: mounts, Facts and diagnostics.
    fn apply_poll_effects(
        &self,
        rt: &AdapterRuntime,
        stamp: FenceStamp,
        effects: Vec<IrrigationEffect>,
    ) {
        let mut publish_failures: Vec<(ThingKey, SchemaTag)> = Vec::new();
        let mut mount_failures: Vec<ThingKey> = Vec::new();

        for effect in effects {
            match effect {
                IrrigationEffect::MountThing {
                    key,
                    emitted,
                    accepted,
                } => {
                    let path = self.bus_path(&key);
                    if rt.thing(&path).is_some() {
                        continue;
                    }
                    if let Err(err) = rt.mount_thing(&path, names(&emitted), names(&accepted)) {
                        tracing::warn!(path = %path, error = %err, "failed to mount an irrigation thing");
                        mount_failures.push(key);
                    }
                }
                IrrigationEffect::EmitFact {
                    key,
                    schema,
                    payload,
                } => {
                    if !self.fence.lock().is_current(key.as_str(), stamp) {
                        tracing::debug!(key = %key.as_str(), "dropping a irrigation poll answer older than a command");
                        continue;
                    }
                    let path = self.bus_path(&key);
                    let published = match rt.thing(&path) {
                        Some(handle) => match schema_name(schema.as_str()) {
                            Ok(name) => handle.emit(name, payload).map(|_| ()),
                            Err(err) => Err(err),
                        },
                        None => Err(SdkError::handler(
                            "unknown_thing",
                            format!("{path} is not mounted"),
                        )),
                    };
                    if let Err(err) = published {
                        tracing::warn!(
                            path = %path,
                            schema = %schema,
                            error = %err,
                            "failed to emit an irrigation fact; it will be published again on the next poll"
                        );
                        publish_failures.push((key, schema));
                    }
                }
                IrrigationEffect::RemoveThing { key } => {
                    // Totem's adapter API has no unmount, so a vanished zone is reported rather
                    // than silently forgotten; the codec keeps describing the removal so a host
                    // that can unmount is able to.
                    tracing::info!(path = %self.bus_path(&key), "an irrigation zone is no longer reported by the controller");
                }
                IrrigationEffect::Diagnostic { code, message } => {
                    tracing::warn!(code = %code, message = %message, "irrigation adapter diagnostic");
                }
                IrrigationEffect::Rejected { code, message } => {
                    tracing::warn!(code = %code, message = %message, "unexpected rejection during a poll");
                }
                IrrigationEffect::SendRequest { .. } | IrrigationEffect::Respond { .. } => {
                    tracing::debug!("ignoring a command effect during a poll");
                }
            }
        }

        for (key, schema) in publish_failures {
            self.report_failure(IrrigationInput::EmitFailed { key, schema });
        }
        for key in mount_failures {
            self.report_failure(IrrigationInput::MountFailed { key });
        }
    }

    /// Performs one full poll and reports whether every exchange succeeded.
    async fn poll_once(&self, rt: &AdapterRuntime) -> bool {
        let requests = {
            let guard = self.state.lock();
            self.codec.poll_requests(&guard)
        };
        let mut failure: Option<String> = None;
        for request in requests {
            // Taken before the read goes out: a command sent after this makes its answer stale.
            let stamp = self.fence.lock().read_started();
            let input = match self.link.exchange(&request).await {
                Ok(body) => IrrigationInput::Poll {
                    purpose: request.purpose,
                    body,
                },
                Err(err) => {
                    failure.get_or_insert_with(|| err.to_string());
                    IrrigationInput::TransportFailed {
                        purpose: request.purpose,
                        message: err.to_string(),
                    }
                }
            };
            let effects = self.reduce(input);
            self.apply_poll_effects(rt, stamp, effects);
        }
        match failure {
            None => {
                rt.connected();
                true
            }
            Some(reason) => {
                rt.not_connected(reason);
                false
            }
        }
    }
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

async fn handle_command(req: RequestContext, shared: Arc<Shared>) -> SdkResult<HandlerResponse> {
    let key = relative_key(req.path().as_str(), &shared.prefix)?;
    let schema = schema_tag(req.schema())?;

    let mut settled = Vec::new();
    let mut plan = None;
    for effect in shared.reduce(IrrigationInput::Command {
        key: key.clone(),
        schema: schema.clone(),
        payload: req.payload().clone(),
    }) {
        match effect {
            IrrigationEffect::SendRequest { plan: next } => plan = Some(next),
            IrrigationEffect::Rejected { code, message } => {
                return Err(SdkError::handler(code, message));
            }
            other => settled.push(other),
        }
    }

    // The command's stamp, and whether its answer may still be published: false when a newer
    // command to this Thing went out meanwhile, whose answer describes the device now.
    let mut fenced: Option<(FenceStamp, bool)> = None;
    if let Some(plan) = plan {
        let stamp = shared.fence.lock().command_started(key.as_str());
        let body = match shared.link.exchange(&plan.request).await {
            Ok(body) => body,
            Err(err) => {
                let _ = shared.fence.lock().command_settled(key.as_str(), stamp);
                return Err(err);
            }
        };
        let publish = shared.fence.lock().command_settled(key.as_str(), stamp);
        fenced = Some((stamp, publish));
        settled.extend(shared.reduce(IrrigationInput::CommandReply { plan, body }));
    }

    let mut response: Option<HandlerResponse> = None;
    for effect in settled {
        match effect {
            IrrigationEffect::EmitFact {
                key: fact_key,
                schema,
                payload,
            } => {
                let current = match fenced {
                    None => true,
                    Some((_, publish)) if fact_key == key => publish,
                    Some((stamp, _)) => shared.fence.lock().is_current(fact_key.as_str(), stamp),
                };
                if !current {
                    continue;
                }
                let name = schema_name(schema.as_str())?;
                let emitted = if fact_key == key {
                    req.emit_fact_caused_by(name, payload).map(|_| ())
                } else {
                    match req.runtime.thing(shared.bus_path(&fact_key)) {
                        Some(handle) => handle.emit(name, payload).map(|_| ()),
                        None => Err(SdkError::handler(
                            "unknown_thing",
                            format!("{} is not mounted", shared.bus_path(&fact_key)),
                        )),
                    }
                };
                if let Err(err) = emitted {
                    shared.report_failure(IrrigationInput::EmitFailed {
                        key: fact_key,
                        schema,
                    });
                    return Err(err);
                }
            }
            IrrigationEffect::Respond {
                schema, payload, ..
            } => {
                response = Some(HandlerResponse::with_schema(
                    schema_name(schema.as_str())?,
                    payload,
                ));
            }
            IrrigationEffect::Rejected { code, message } => {
                return Err(SdkError::handler(code, message));
            }
            IrrigationEffect::Diagnostic { code, message } => {
                tracing::warn!(code = %code, message = %message, "irrigation command diagnostic");
            }
            other => tracing::debug!(effect = ?other, "ignoring an unexpected command effect"),
        }
    }

    response.ok_or_else(|| {
        SdkError::Protocol("the codec produced no response for this command".to_string())
    })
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

/// Mounts the codec against an empty, fail-closed in-memory vault.
///
/// Kept as a convenience entrypoint for hosts that have not yet wired their shared
/// [`VaultStore`]. Because that vault holds no sealed secret, a password-protected controller
/// answers every call with an unauthorized result and the adapter reports
/// `device_unauthorized` rather than leaking a credential. Real deployments must pass their
/// host-owned vault to [`build_irrigation_adapter_with_vault`].
///
/// # Errors
///
/// [`SdkError`] from [`IrrigationConfig::validate`], from schema validation, or from building the
/// adapter app.
pub fn build_irrigation_adapter(config: IrrigationConfig) -> SdkResult<Arc<AdapterApp>> {
    build_irrigation_adapter_with_vault(config, Arc::new(VaultStore::in_memory()))
}

/// Mounts the codec against a vault the caller owns.
///
/// # Errors
///
/// [`SdkError`] from [`IrrigationConfig::validate`], from schema validation, from resolving the
/// declared secret handle, or from building the adapter app.
pub fn build_irrigation_adapter_with_vault(
    config: IrrigationConfig,
    vault: Arc<VaultStore>,
) -> SdkResult<Arc<AdapterApp>> {
    config.validate()?;

    let registered = irrigation_schemas();
    validate_schemas(&registered)?;

    let password_hash = resolve_password_hash(&config, &vault)?;
    let prefix = config.owned_prefix.trim_end_matches('/').to_string();
    let glob = format!("{prefix}/**");
    let shared = Arc::new(Shared {
        state: Mutex::new(IrrigationState::default()),
        link: Link::new(&config, password_hash),
        codec: config.codec(),
        prefix,
        fence: Mutex::new(StateFence::new()),
    });

    let mut builder = AdapterApp::builder(&config.name, &config.owned_prefix)?
        .version(env!("CARGO_PKG_VERSION"))
        .register_schemas(registered)
        .egress_local_only(config.egress_cidrs.clone());

    if let Some(handle) = config.secret_handle.as_deref() {
        builder = builder.secret_opaque(handle);
    }

    for tag in EMITTED_TAGS {
        builder = builder.emit_schema(schema_name(tag)?);
    }
    for tag in ACCEPTED_TAGS {
        let name = schema_name(tag)?;
        let handler_shared = Arc::clone(&shared);
        builder = builder.on_request_json(
            &glob,
            totem_adapter_sdk::totem_core::SchemaPattern::Exact(name),
            move |req| {
                let shared = Arc::clone(&handler_shared);
                async move { handle_command(req, shared).await }
            },
        )?;
    }

    let init_shared = Arc::clone(&shared);
    let run_shared = Arc::clone(&shared);
    let poll_interval = config.poll_interval;
    let app = builder
        .on_init(move |rt| {
            let shared = Arc::clone(&init_shared);
            async move {
                // A controller that is offline at start-up must not stop the adapter from
                // becoming ready: the poll loop retries with backoff and the operator sees a
                // diagnostic.
                if !shared.poll_once(&rt).await {
                    tracing::warn!(
                        "initial irrigation poll did not complete; retrying on the poll interval"
                    );
                }
                Ok(())
            }
        })
        .on_run(move |rt| {
            let shared = Arc::clone(&run_shared);
            async move { run_poll_loop(rt, shared, poll_interval).await }
        })
        .build()?;

    Ok(Arc::new(app))
}

/// Resolves the device password hash from an explicit credential or the declared vault handle.
///
/// The returned value is always a lowercase MD5 digest, because that is the only form the
/// controller's API accepts.
fn resolve_password_hash(
    config: &IrrigationConfig,
    vault: &Arc<VaultStore>,
) -> SdkResult<Option<String>> {
    if let Some(credential) = config.credential.as_ref() {
        if credential.password.is_empty() {
            return Err(SdkError::handler(
                "invalid_credential",
                "the configured device password is empty",
            ));
        }
        return Ok(Some(md5::md5_hex(credential.password.as_bytes())));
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
        .map_err(|err| SdkError::handler("credentials_unavailable", err.to_string()))?
        .ok_or_else(|| {
            SdkError::handler(
                "credentials_unavailable",
                "the declared secret handle holds no sealed credential",
            )
        })?;
    let raw = entry
        .value
        .as_str()
        .map_err(|err| SdkError::handler("credentials_unavailable", err.to_string()))?;
    password_hash_from_secret(raw).map(Some).ok_or_else(|| {
        SdkError::handler(
            "credentials_unavailable",
            "the sealed credential is not a device password or an MD5 digest",
        )
    })
}

/// Reads a sealed credential as a device password or an already-hashed digest.
///
/// Accepted shapes, in order: `{"md5": "<32 hex>"}` or `{"api_key": "<32 hex>"}` (used as-is),
/// `{"password": "<plaintext>"}` (hashed here), a bare 32-character hexadecimal digest (used
/// as-is) and any other non-empty bare string (hashed here). A bare digest is preferred over
/// hashing because that is the form the OpenSprinkler app and API documentation tell operators to
/// store.
///
/// The error a caller sees never echoes the value.
fn password_hash_from_secret(raw: &str) -> Option<String> {
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(digest) = value
            .get("md5")
            .or_else(|| value.get("api_key"))
            .and_then(serde_json::Value::as_str)
        {
            return md5::normalize_md5_hex(digest);
        }
        let password = value.get("password").and_then(serde_json::Value::as_str)?;
        if password.is_empty() {
            return None;
        }
        return Some(md5::md5_hex(password.as_bytes()));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(digest) = md5::normalize_md5_hex(trimmed) {
        return Some(digest);
    }
    Some(md5::md5_hex(trimmed.as_bytes()))
}

/// Performs one authenticated confirmation probe against a candidate controller.
///
/// This is the discovery path for a device that announces nothing: it reads `/jc` with the device
/// password and requires the documented controller variables to be present. Nothing here writes
/// to the controller.
///
/// # Errors
///
/// [`SdkError`] from the LAN check, the transport, or an unusable reply.
pub async fn probe_controller(
    host: &str,
    port: u16,
    cidrs: &[String],
    timeout: Duration,
    password_hash: Option<&str>,
) -> SdkResult<ProbedController> {
    net_policy::validate_host(host)
        .map_err(|err| SdkError::handler("invalid_host", err.to_string()))?;
    net_policy::validate_port(port)
        .map_err(|err| SdkError::handler("invalid_port", err.to_string()))?;

    let link = Link {
        host: host.to_string(),
        port,
        cidrs: cidrs.to_vec(),
        timeout,
        password_hash: password_hash.map(str::to_string),
    };
    let body = link.exchange(&discovery::probe_request()).await?;
    discovery::parse_probe_response(&body).map_err(|err| SdkError::Protocol(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::HARD_MAX_RUN_SECS;

    #[test]
    fn defaults_validate_and_name_the_adapter() {
        let config = IrrigationConfig::new("192.168.0.20").unwrap();
        assert_eq!(config.name, "irrigation");
        assert_eq!(config.owned_prefix, "/irrigation");
        assert_eq!(config.port, net_policy::DEFAULT_HTTP_PORT);
        assert_eq!(config.max_run_secs, crate::codec::DEFAULT_MAX_RUN_SECS);
        assert_eq!(config.default_run_secs, crate::codec::DEFAULT_RUN_SECS);
        assert!(config.secret_handle.is_none());
        assert!(config.credential.is_none());
    }

    #[test]
    fn a_public_host_or_zero_port_is_refused() {
        assert!(IrrigationConfig::new("203.0.113.5").is_err());
        assert!(IrrigationConfig::new("192.168.0.20:80").is_err());
        assert!(IrrigationConfig::new("192.168.0.20")
            .unwrap()
            .with_port(0)
            .validate()
            .is_err());
        assert!(IrrigationConfig::new("192.168.0.20")
            .unwrap()
            .with_egress_cidrs(Vec::<String>::new())
            .validate()
            .is_err());
        assert!(IrrigationConfig::new("192.168.0.20")
            .unwrap()
            .with_name("  ")
            .validate()
            .is_err());
        assert!(IrrigationConfig::new("192.168.0.20")
            .unwrap()
            .with_owned_prefix("/")
            .validate()
            .is_err());
    }

    #[test]
    fn a_raw_password_is_refused_as_a_secret_handle() {
        let config = IrrigationConfig::new("192.168.0.20").unwrap();
        assert!(config.clone().with_secret_handle("opendoor").is_err());
        assert!(config
            .clone()
            .with_secret_handle("secret://irrigation-device")
            .is_ok());
        assert!(config.with_secret_handle("secret://bad name").is_err());
    }

    #[test]
    fn a_credential_never_appears_in_a_debug_render() {
        let credential = ControllerCredential {
            password: "opendoor".to_string(),
        };
        let rendered = format!("{credential:?}");
        assert!(!rendered.contains("opendoor"));
        let config = IrrigationConfig::new("192.168.0.20")
            .unwrap()
            .with_credential(credential);
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("opendoor"));
    }

    #[test]
    fn the_codec_follows_the_configuration_and_bounds_it() {
        let config = IrrigationConfig::new("192.168.0.20")
            .unwrap()
            .with_max_run_secs(u32::MAX)
            .with_default_run_secs(120)
            .with_max_rain_delay_hours(24);
        let codec = config.codec();
        assert_eq!(codec.max_run_secs(), HARD_MAX_RUN_SECS);
        assert_eq!(codec.default_run_secs(), 120);
        assert_eq!(codec.max_rain_delay_hours(), 24);
    }

    #[test]
    fn schemas_cover_every_tag_and_keep_barriers_critical() {
        let registered = irrigation_schemas();
        validate_schemas(&registered).unwrap();
        let names: Vec<String> = registered
            .iter()
            .map(|schema| schema.name.as_str().to_string())
            .collect();
        for tag in EMITTED_TAGS.iter().chain(ACCEPTED_TAGS.iter()) {
            assert!(
                names.iter().any(|name| name == tag),
                "{tag} must be registered"
            );
        }
        for schema in &registered {
            if is_critical_schema_tag(schema.name.as_str()) {
                assert_eq!(schema.safety, SafetyClass::Critical, "{}", schema.name);
            }
        }
        assert_eq!(
            irrigation_status_schema().safety,
            SafetyClass::Standard,
            "read-only status stays standard"
        );

        let downgraded = Schema::new(
            SchemaName::parse("valve@1").unwrap(),
            serde_json::json!({ "type": "object" }),
        )
        .with_safety(SafetyClass::Standard);
        assert!(validate_schemas(&[downgraded]).is_err());
    }

    #[test]
    fn a_codec_key_becomes_a_bus_path_under_the_prefix() {
        let config = IrrigationConfig::new("192.168.0.20")
            .unwrap()
            .with_owned_prefix("/irrigation/bench");
        let key = ThingKey::new("zones/0").unwrap();
        assert_eq!(config.bus_path(&key), "/irrigation/bench/zones/0");
        assert_eq!(
            relative_key("/irrigation/bench/zones/0", "/irrigation/bench").unwrap(),
            key
        );
        assert!(relative_key("/elsewhere/zones/0", "/irrigation/bench").is_err());
    }

    #[test]
    fn a_sealed_credential_may_be_a_password_or_a_digest() {
        assert_eq!(
            password_hash_from_secret(r#"{"password":"sprinkler"}"#).as_deref(),
            Some("e0ff85143dfa717536cbb668cc8f8e8b")
        );
        assert_eq!(
            password_hash_from_secret(r#"{"md5":"E0FF85143DFA717536CBB668CC8F8E8B"}"#).as_deref(),
            Some("e0ff85143dfa717536cbb668cc8f8e8b")
        );
        assert_eq!(
            password_hash_from_secret(r#"{"api_key":"e0ff85143dfa717536cbb668cc8f8e8b"}"#)
                .as_deref(),
            Some("e0ff85143dfa717536cbb668cc8f8e8b")
        );
        assert_eq!(
            password_hash_from_secret("e0ff85143dfa717536cbb668cc8f8e8b").as_deref(),
            Some("e0ff85143dfa717536cbb668cc8f8e8b")
        );
        assert_eq!(
            password_hash_from_secret("  sprinkler  ").as_deref(),
            Some("e0ff85143dfa717536cbb668cc8f8e8b")
        );
        assert_eq!(password_hash_from_secret(""), None);
        assert_eq!(password_hash_from_secret("   "), None);
        assert_eq!(password_hash_from_secret(r#"{"password":""}"#), None);
        assert_eq!(password_hash_from_secret(r#"{"md5":"nope"}"#), None);
        assert_eq!(password_hash_from_secret(r#"{"username":"a"}"#), None);
    }

    #[test]
    fn an_empty_configured_password_is_refused() {
        let config = IrrigationConfig::new("192.168.0.20")
            .unwrap()
            .with_credential(ControllerCredential {
                password: String::new(),
            });
        let vault = Arc::new(VaultStore::in_memory());
        assert!(resolve_password_hash(&config, &vault).is_err());
    }

    #[test]
    fn an_explicit_credential_is_hashed_and_no_handle_means_no_password() {
        let vault = Arc::new(VaultStore::in_memory());
        let bare = IrrigationConfig::new("192.168.0.20").unwrap();
        assert_eq!(resolve_password_hash(&bare, &vault).unwrap(), None);

        let with_credential = bare.with_credential(ControllerCredential {
            password: "sprinkler".to_string(),
        });
        assert_eq!(
            resolve_password_hash(&with_credential, &vault)
                .unwrap()
                .as_deref(),
            Some("e0ff85143dfa717536cbb668cc8f8e8b")
        );
    }

    #[test]
    fn a_handle_with_no_sealed_secret_fails_closed() {
        let vault = Arc::new(VaultStore::in_memory());
        let config = IrrigationConfig::new("192.168.0.20")
            .unwrap()
            .with_secret_handle("secret://irrigation-device")
            .unwrap();
        let err = resolve_password_hash(&config, &vault).unwrap_err();
        assert_eq!(err.error_code(), "credentials_unavailable");
    }

    #[test]
    fn every_accepted_tag_has_a_handler_shape() {
        // The handler registration loops over these; a tag that is not a valid schema name would
        // fail at build time, so pin them here.
        for tag in ACCEPTED_TAGS {
            assert!(schema_name(tag).is_ok(), "{tag}");
            assert!(schema_tag(&schema_name(tag).unwrap()).is_ok(), "{tag}");
        }
        for tag in EMITTED_TAGS {
            assert!(schema_name(tag).is_ok(), "{tag}");
        }
    }
}
