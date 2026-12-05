//! Host-side shell for the pure Tuya codec.
//!
//! Everything in this module is host policy and I/O; every decision about *what* to send and
//! *what a reply means* lives in [`crate::codec`], [`crate::session`], [`crate::frame`],
//! [`crate::dps`] and [`crate::mapping`]. This file:
//!
//! - validates the configured endpoint and refuses anything that is not a LAN device
//!   ([`crate::net_policy`] plus a resolved-address check against the declared egress CIDRs);
//! - opens one TCP connection to port 6668, negotiates a session key when the revision needs one,
//!   and keeps that connection for the life of the adapter, reconnecting on any failure;
//! - sends a heartbeat on its own interval, polls on a bounded interval with exponential backoff,
//!   and folds every pushed status frame into the codec as it arrives;
//! - performs the effects the codec returns: mounts, Facts, correlated Responses and diagnostics;
//! - never fails readiness because a device happened to be offline at start-up.
//!
//! # Credentials
//!
//! The local key is the device's only secret and it reaches this module **only** as an opaque
//! `secret://` vault handle: [`TuyaConfig::new`] requires one, and [`build_tuya_adapter_with_vault`]
//! resolves it through a host-owned [`VaultStore`]. A raw key pasted into configuration is
//! refused, the key is never written to a log line, and the codec never sees it — the shell hands
//! it to [`crate::session`] and nothing else.
//!
//! # LAN-only egress
//!
//! The manifest declares `EgressRule::LocalOnly` over the configured CIDRs, and this module
//! enforces the same list on the actual dial: every address a name resolves to must fall inside
//! it, so a DNS answer cannot redirect the adapter to a public or cloud-metadata address after
//! configuration time. The socket is then opened against the validated address, not the name.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use totem_adapter_sdk::pure::{SchemaTag, ThingKey};
use totem_adapter_sdk::totem_core::{PrincipalId, SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::{
    schemas, AdapterApp, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult,
};
use totem_adapter_vault::network::ip_in_cidrs;
use totem_adapter_vault::{is_valid_secret_name, normalize_secret_name, VaultStore};

use crate::codec::{
    is_critical_schema_tag, CommandPlan, RequestPurpose, TuyaCodec, TuyaEffect, TuyaInput,
    TuyaState, WireRequest,
};
use crate::discovery::{self, DiscoveredDevice};
use crate::frame::{self, command};
use crate::mapping::{DpMap, TotemSurface};
use crate::net_policy;
use crate::session::{
    self, NegotiationIntegrity, SessionKeys, TuyaVersion, IV_LEN, LOCAL_KEY_LEN, NONCE_LEN,
};

/// Local-network CIDRs a Tuya device typically lives on.
///
/// Loopback is included so a simulated device in a test can be reached; the three RFC 1918 blocks
/// are the ranges a home network actually uses. A deployment should narrow this to the subnet its
/// devices sit on.
pub const DEFAULT_DEVICE_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

/// Default interval between polls.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(15);

/// Smallest poll interval this adapter will run, whatever a configuration asks for.
pub const MIN_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Largest poll interval backoff may reach.
pub const MAX_POLL_INTERVAL: Duration = Duration::from_secs(300);

/// How many times a failing poll interval may double before it is capped.
pub const MAX_POLL_BACKOFF_STEPS: u32 = 4;

/// Default per-exchange timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Default interval between heartbeats on an open connection.
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);

/// How many frames one exchange will read before it gives up waiting for its reply.
pub const MAX_FRAMES_PER_EXCHANGE: usize = 8;

/// Literal prefix of an opaque vault handle.
const SECRET_SCHEME: &str = "secret://";

/// The usual Tuya deployment, expressed as one value.
///
/// Every field is public because other host code reads it, so [`TuyaConfig::validate`] runs again
/// on every builder that can change a security-relevant field and inside
/// [`build_tuya_adapter_with_vault`]. Mutating a field after construction therefore cannot
/// smuggle a public host, a zero port or a raw key past the LAN and vault rules.
#[derive(Debug, Clone)]
pub struct TuyaConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Device host: a private IPv4 literal or a hostname the shell resolves and re-checks.
    pub host: String,
    /// Device port.
    pub port: u16,
    /// Which local protocol revision the device speaks.
    pub version: TuyaVersion,
    /// The device identifier request documents carry, when the firmware wants one.
    pub device_id: Option<String>,
    /// The `uid` member request documents carry, when the firmware wants one.
    pub uid: Option<String>,
    /// The `protocol` member request documents carry, when the firmware wants one.
    pub protocol_field: Option<u8>,
    /// Which data-point query command to use; `None` keeps the revision default.
    pub query_command: Option<u32>,
    /// Which control command to use; `None` keeps the revision default.
    pub control_command: Option<u32>,
    /// The data-point to Totem mapping.
    pub map: DpMap,
    /// CIDRs the adapter may reach.
    pub egress_cidrs: Vec<String>,
    /// Interval between polls; clamped to [`MIN_POLL_INTERVAL`].
    pub poll_interval: Duration,
    /// Interval between heartbeats on an open connection.
    pub heartbeat_interval: Duration,
    /// Per-exchange timeout.
    pub request_timeout: Duration,
    /// Which integrity field a protocol 3.4 negotiation frame carries.
    pub negotiation_integrity: NegotiationIntegrity,
    /// Opaque vault handle holding the device's local key.
    pub secret_handle: String,
}

impl TuyaConfig {
    /// A configuration for one device.
    ///
    /// `secret_handle` must be an opaque `secret://` reference; a raw key is refused here.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] for a malformed secret handle, and whatever
    /// [`TuyaConfig::validate`] reports.
    pub fn new(
        version: TuyaVersion,
        host: impl Into<String>,
        secret_handle: impl Into<String>,
        map: DpMap,
    ) -> SdkResult<Self> {
        let version_name = version.as_str().replace('.', "");
        let config = Self {
            name: format!("tuya-{version_name}"),
            owned_prefix: format!("/tuya-{version_name}"),
            host: host.into(),
            port: net_policy::DEFAULT_TUYA_PORT,
            version,
            device_id: None,
            uid: None,
            protocol_field: None,
            query_command: None,
            control_command: None,
            map,
            egress_cidrs: DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            negotiation_integrity: NegotiationIntegrity::default(),
            secret_handle: secret_handle.into(),
        };
        config.validate()?;
        Ok(config)
    }

    /// Sets the adapter name.
    ///
    /// The default is per revision, not per device, so a second device needs its own name or it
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

    /// Sets the device port.
    #[must_use]
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Declares the device identifier request documents carry.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] when the identifier is not a safe identifier; the message never
    /// echoes the value.
    pub fn with_device_id(mut self, device_id: impl Into<String>) -> SdkResult<Self> {
        let device_id = device_id.into();
        self.codec()?
            .with_device_id(&device_id)
            .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;
        self.device_id = Some(device_id);
        Ok(self)
    }

    /// Declares the `uid` member request documents carry.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] under the same rules as [`TuyaConfig::with_device_id`].
    pub fn with_uid(mut self, uid: impl Into<String>) -> SdkResult<Self> {
        let uid = uid.into();
        self.codec()?
            .with_uid(&uid)
            .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;
        self.uid = Some(uid);
        Ok(self)
    }

    /// Declares the `protocol` member request documents carry.
    #[must_use]
    pub fn with_protocol_field(mut self, protocol: Option<u8>) -> Self {
        self.protocol_field = protocol;
        self
    }

    /// Uses another command for data-point queries.
    #[must_use]
    pub fn with_query_command(mut self, query_command: Option<u32>) -> Self {
        self.query_command = query_command;
        self
    }

    /// Uses another command for control documents.
    #[must_use]
    pub fn with_control_command(mut self, control_command: Option<u32>) -> Self {
        self.control_command = control_command;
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

    /// Sets the heartbeat interval.
    #[must_use]
    pub fn with_heartbeat_interval(mut self, interval: Duration) -> Self {
        self.heartbeat_interval = interval;
        self
    }

    /// Sets the per-exchange timeout.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Declares which integrity field a protocol 3.4 negotiation frame carries.
    #[must_use]
    pub fn with_negotiation_integrity(mut self, integrity: NegotiationIntegrity) -> Self {
        self.negotiation_integrity = integrity;
        self
    }

    /// Re-checks every rule [`TuyaConfig::new`] enforces.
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
        validate_secret_handle(&self.secret_handle)?;
        self.codec()?;
        Ok(())
    }

    /// The pure codec this configuration implies.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] when a declared identifier is not a safe identifier.
    pub fn codec(&self) -> SdkResult<TuyaCodec> {
        let mut codec =
            TuyaCodec::new(self.version, self.map.clone()).with_protocol_field(self.protocol_field);
        if let Some(device_id) = self.device_id.as_deref() {
            codec = codec
                .with_device_id(device_id)
                .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;
        }
        if let Some(uid) = self.uid.as_deref() {
            codec = codec
                .with_uid(uid)
                .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;
        }
        if let Some(query_command) = self.query_command {
            codec = codec.with_query_command(query_command);
        }
        if let Some(control_command) = self.control_command {
            codec = codec.with_control_command(control_command);
        }
        Ok(codec)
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

/// Requires an opaque, well-formed vault handle rather than raw key material.
fn validate_secret_handle(handle: &str) -> SdkResult<()> {
    let Some(name) = handle.strip_prefix(SECRET_SCHEME) else {
        return Err(SdkError::handler(
            "invalid_secret_handle",
            "secret_handle must be an opaque secret:// vault reference; raw keys are forbidden",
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

/// Descriptor for `outlet@1` (retained, [`SafetyClass::Standard`]).
#[must_use]
pub fn outlet_schema() -> Schema {
    totem_adapter_sdk::schemas::outlet_schema()
}

/// Descriptor for `color@1` (retained, [`SafetyClass::Standard`]).
#[must_use]
pub fn color_schema() -> Schema {
    totem_adapter_sdk::schemas::color_schema()
}

/// Descriptor for `fan@1` (retained, [`SafetyClass::Standard`]).
#[must_use]
pub fn fan_schema() -> Schema {
    totem_adapter_sdk::schemas::fan_schema()
}

/// Descriptor for `blind@1`: the shared definition, `0.0` fully closed to `1.0` fully open.
#[must_use]
pub fn blind_schema() -> Schema {
    totem_adapter_sdk::schemas::blind_schema()
}

/// Descriptor for `power@1` (retained, [`SafetyClass::Standard`]).
#[must_use]
pub fn power_schema() -> Schema {
    totem_adapter_sdk::schemas::power_schema()
}

/// The descriptor one surface registers.
#[must_use]
pub fn surface_schema(surface: TotemSurface) -> Schema {
    match surface {
        TotemSurface::Switch => schemas::switch_schema(),
        TotemSurface::Outlet => outlet_schema(),
        TotemSurface::Brightness => schemas::brightness_schema(),
        TotemSurface::Color => color_schema(),
        TotemSurface::ColorTemp => schemas::color_temp_schema(),
        TotemSurface::Blind => blind_schema(),
        TotemSurface::Fan => fan_schema(),
        TotemSurface::Power => power_schema(),
    }
}

/// Every surface a mapping projects, in a stable order.
#[must_use]
pub fn mapped_surfaces(map: &DpMap) -> Vec<TotemSurface> {
    let mut surfaces: Vec<TotemSurface> = map
        .bindings()
        .iter()
        .map(|binding| binding.surface)
        .collect();
    surfaces.sort_unstable();
    surfaces.dedup();
    surfaces
}

/// The descriptors for a set of surfaces.
///
/// A host registers only what its mapping projects, so a device without a blind data point never
/// shows a blind.
#[must_use]
pub fn schemas_for_surfaces(surfaces: &[TotemSurface]) -> Vec<Schema> {
    surfaces
        .iter()
        .map(|surface| surface_schema(*surface))
        .collect()
}

/// Every schema this adapter can emit and accept, for a host that wants the full set.
#[must_use]
pub fn tuya_schemas() -> Vec<Schema> {
    schemas_for_surfaces(&TotemSurface::ALL)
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

fn schema_name(tag: &str) -> SdkResult<SchemaName> {
    SchemaName::parse(tag)
        .map_err(|err| SdkError::Protocol(format!("invalid schema tag {tag}: {err}")))
}

fn schema_tag(name: &SchemaName) -> SdkResult<SchemaTag> {
    SchemaTag::new(name.as_str()).map_err(|err| SdkError::Protocol(err.to_string()))
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

fn random_bytes<const N: usize>() -> SdkResult<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out)
        .map_err(|err| SdkError::Protocol(format!("OS CSPRNG failure: {err}")))?;
    Ok(out)
}

/// One resolved endpoint plus everything the shell needs to talk to it.
struct Link {
    host: String,
    port: u16,
    cidrs: Vec<String>,
    timeout: Duration,
    heartbeat_interval: Duration,
    version: TuyaVersion,
    local_key: [u8; LOCAL_KEY_LEN],
    negotiation_integrity: NegotiationIntegrity,
}

impl Link {
    fn new(config: &TuyaConfig, local_key: [u8; LOCAL_KEY_LEN]) -> Self {
        Self {
            host: config.host.clone(),
            port: config.port,
            cidrs: config.egress_cidrs.clone(),
            timeout: config.request_timeout,
            heartbeat_interval: config.heartbeat_interval,
            version: config.version,
            local_key,
            negotiation_integrity: config.negotiation_integrity,
        }
    }
}

/// One exchange's outcome: the reply plus every status frame that arrived before it.
struct Exchange {
    reply: session::Opened,
    pushes: Vec<session::Opened>,
}

/// One open connection, its sequence counter and its negotiated keys.
struct Session {
    stream: TcpStream,
    sequence: u32,
    keys: SessionKeys,
    buffer: Vec<u8>,
    last_heartbeat: Instant,
}

impl Session {
    async fn connect(link: &Link) -> SdkResult<Self> {
        let addr = resolve_lan_addr(&link.host, link.port, &link.cidrs).await?;
        let stream = tokio::time::timeout(link.timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| SdkError::Timeout(format!("connect to {addr} timed out")))?
            .map_err(SdkError::Io)?;
        Ok(Self {
            stream,
            sequence: 0,
            keys: SessionKeys::new(link.local_key),
            buffer: Vec::with_capacity(1024),
            last_heartbeat: Instant::now(),
        })
    }

    fn next_sequence(&mut self) -> u32 {
        self.sequence = self.sequence.wrapping_add(1);
        self.sequence
    }

    async fn write_all(&mut self, link: &Link, bytes: &[u8]) -> SdkResult<()> {
        tokio::time::timeout(link.timeout, async {
            self.stream.write_all(bytes).await?;
            self.stream.flush().await
        })
        .await
        .map_err(|_| SdkError::Timeout("write timed out".to_string()))?
        .map_err(SdkError::Io)
    }

    /// Sends one data frame, sealing it for the revision in use.
    async fn send(&mut self, link: &Link, command: u32, payload: &[u8]) -> SdkResult<()> {
        let sequence = self.next_sequence();
        let iv = random_bytes::<IV_LEN>()?;
        let bytes = session::seal_request(
            link.version,
            &self.keys,
            sequence,
            command,
            payload,
            Some(&iv),
        )
        .map_err(|err| SdkError::Protocol(err.to_string()))?;
        self.write_all(link, &bytes).await
    }

    /// Reads one whole frame, returning its command and its bytes.
    async fn read_frame(&mut self, link: &Link) -> SdkResult<(u32, Vec<u8>)> {
        let deadline = tokio::time::Instant::now() + link.timeout;
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(envelope) = frame::peek_envelope(&self.buffer)
                .map_err(|err| SdkError::Protocol(err.to_string()))?
            {
                if self.buffer.len() >= envelope.total_len {
                    let bytes = self.buffer[..envelope.total_len].to_vec();
                    self.buffer.drain(..envelope.total_len);
                    return Ok((envelope.command, bytes));
                }
            }
            let read = tokio::time::timeout_at(deadline, self.stream.read(&mut chunk))
                .await
                .map_err(|_| SdkError::Timeout("device response timed out".to_string()))?
                .map_err(SdkError::Io)?;
            if read == 0 {
                return Err(SdkError::HttpTransport(
                    "the device closed the connection".to_string(),
                ));
            }
            self.buffer.extend_from_slice(&chunk[..read]);
            if self.buffer.len() > frame::MAX_FRAME_BYTES * 2 {
                return Err(SdkError::PayloadTooLarge {
                    limit: frame::MAX_FRAME_BYTES * 2,
                    actual: Some(self.buffer.len()),
                });
            }
        }
    }

    /// Performs the three-message session-key negotiation protocol 3.4 and 3.5 require.
    async fn negotiate(&mut self, link: &Link) -> SdkResult<()> {
        if !link.version.requires_session_key() {
            return Ok(());
        }

        let client_nonce = random_bytes::<NONCE_LEN>()?;
        let iv = random_bytes::<IV_LEN>()?;
        let start = session::seal_negotiation(
            link.version,
            &link.local_key,
            self.next_sequence(),
            command::SESS_KEY_NEG_START,
            &session::negotiation_start_payload(&client_nonce),
            Some(&iv),
            link.negotiation_integrity,
        )
        .map_err(|err| SdkError::handler("session_negotiation_failed", err.to_string()))?;
        self.write_all(link, &start).await?;

        let mut response: Option<Vec<u8>> = None;
        for _ in 0..MAX_FRAMES_PER_EXCHANGE {
            let (command, bytes) = self.read_frame(link).await?;
            if command == command::SESS_KEY_NEG_RESP {
                let opened = session::open_negotiation(
                    link.version,
                    &link.local_key,
                    &bytes,
                    link.negotiation_integrity,
                )
                .map_err(|err| SdkError::handler("session_negotiation_failed", err.to_string()))?;
                response = Some(opened.payload);
                break;
            }
        }
        let payload = response.ok_or_else(|| {
            SdkError::handler(
                "session_negotiation_failed",
                "the device never answered the session-key negotiation",
            )
        })?;

        let device_nonce =
            session::negotiation_device_nonce(&link.local_key, &client_nonce, &payload)
                .map_err(|err| SdkError::handler("session_negotiation_failed", err.to_string()))?;

        let iv = random_bytes::<IV_LEN>()?;
        let finish = session::seal_negotiation(
            link.version,
            &link.local_key,
            self.next_sequence(),
            command::SESS_KEY_NEG_FINISH,
            &session::negotiation_finish_payload(&link.local_key, &device_nonce),
            Some(&iv),
            link.negotiation_integrity,
        )
        .map_err(|err| SdkError::handler("session_negotiation_failed", err.to_string()))?;
        self.write_all(link, &finish).await?;

        self.keys.session_key = Some(session::derive_session_key(
            link.version,
            &link.local_key,
            &client_nonce,
            &device_nonce,
        ));
        Ok(())
    }

    /// Whether a heartbeat is due on this connection.
    fn heartbeat_due(&self, interval: Duration) -> bool {
        self.last_heartbeat.elapsed() >= interval
    }

    /// Sends one heartbeat frame.
    ///
    /// The reply is not read here: the next exchange skips any heartbeat frame it meets, so a
    /// device that answers immediately does not cost a round trip.
    async fn heartbeat(&mut self, link: &Link) -> SdkResult<()> {
        self.send(link, command::HEART_BEAT, &[]).await?;
        self.last_heartbeat = Instant::now();
        Ok(())
    }

    /// Sends one request and reads until its reply arrives.
    async fn exchange(&mut self, link: &Link, request: &WireRequest) -> SdkResult<Exchange> {
        self.send(link, request.command, &request.payload).await?;

        let mut pushes = Vec::new();
        for _ in 0..MAX_FRAMES_PER_EXCHANGE {
            let (command, bytes) = self.read_frame(link).await?;
            if command == command::HEART_BEAT {
                continue;
            }
            let opened = session::open_frame(link.version, &self.keys, &bytes, true)
                .map_err(|err| SdkError::Protocol(err.to_string()))?;

            let is_reply = match request.purpose {
                RequestPurpose::Status => command == request.command || command == command::STATUS,
                RequestPurpose::Command => {
                    command == request.command
                        || command == command::CONTROL
                        || command == command::CONTROL_NEW
                }
            };
            if is_reply {
                return Ok(Exchange {
                    reply: opened,
                    pushes,
                });
            }
            pushes.push(opened);
        }

        Err(SdkError::Timeout(
            "the device sent no reply to the request".to_string(),
        ))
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

/// Shared shell state: the codec's state behind a lock, the connection behind an async lock, plus
/// the link and the codec.
struct Shared {
    state: Mutex<TuyaState>,
    session: tokio::sync::Mutex<Option<Session>>,
    link: Link,
    codec: TuyaCodec,
    prefix: String,
}

impl Shared {
    fn reduce(&self, input: TuyaInput) -> Vec<TuyaEffect> {
        let mut guard = self.state.lock();
        let (next, effects) = self.codec.reduce(&guard, input);
        *guard = next;
        effects
    }

    fn bus_path(&self, key: &ThingKey) -> String {
        format!("{}/{}", self.prefix, key.as_str())
    }

    /// Performs the effects of a poll: mounts, Facts and diagnostics.
    fn apply_poll_effects(&self, rt: &AdapterRuntime, effects: Vec<TuyaEffect>) {
        for effect in effects {
            match effect {
                TuyaEffect::MountThing {
                    key,
                    emitted,
                    accepted,
                } => {
                    let path = self.bus_path(&key);
                    if rt.thing(&path).is_some() {
                        continue;
                    }
                    let emitted = names(&emitted);
                    let accepted = names(&accepted);
                    if let Err(err) = rt.mount_thing(&path, emitted, accepted) {
                        tracing::warn!(path = %path, error = %err, "Could not add a Tuya device to the hub");
                    }
                }
                TuyaEffect::EmitFact {
                    key,
                    schema,
                    payload,
                } => {
                    let path = self.bus_path(&key);
                    match rt.thing(&path) {
                        Some(handle) => {
                            if let Ok(name) = schema_name(schema.as_str()) {
                                if let Err(err) = handle.emit(name, payload) {
                                    tracing::warn!(path = %path, error = %err, "Could not publish a Tuya reading");
                                }
                            }
                        }
                        None => {
                            tracing::debug!(path = %path, "no mounted thing for a Tuya fact")
                        }
                    }
                }
                TuyaEffect::RemoveThing { key } => {
                    // Totem's adapter API has no unmount, so a vanished channel is reported rather
                    // than silently forgotten; the codec keeps describing the removal so a host
                    // that can unmount is able to.
                    tracing::info!(path = %self.bus_path(&key), "A Tuya device no longer reports one of its parts");
                }
                TuyaEffect::Diagnostic { code, message } => {
                    tracing::warn!(code = %code, message = %message, "The Tuya device reported a problem");
                }
                TuyaEffect::Rejected { code, message } => {
                    tracing::warn!(code = %code, message = %message, "unexpected rejection during a poll");
                }
                TuyaEffect::SendRequest { .. } | TuyaEffect::Respond { .. } => {
                    tracing::debug!("ignoring a command effect during a poll");
                }
            }
        }
    }

    /// What the device answered as, when it does not report what it was set up with.
    fn answered_otherwise(&self) -> Option<String> {
        let missing = self.codec.unreported_dps(&self.state.lock());
        let listed = missing.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
        (!missing.is_empty()).then(|| {
            format!(
                "It answered, but does not report data point {listed} it was set up with, so its controls cannot work: check that the device ID is this device's"
            )
        })
    }

    /// Whether the device has answered at least once.
    fn has_answered(&self) -> bool {
        self.state.lock().polled
    }

    /// Opens a connection and negotiates a session key when none is open.
    async fn ensure_session(&self, slot: &mut Option<Session>) -> SdkResult<()> {
        if slot.is_some() {
            return Ok(());
        }
        let mut fresh = Session::connect(&self.link).await?;
        fresh.negotiate(&self.link).await?;
        *slot = Some(fresh);
        Ok(())
    }

    fn fold_transport_failure(&self, rt: &AdapterRuntime, purpose: RequestPurpose, err: &SdkError) {
        let effects = self.reduce(TuyaInput::TransportFailed {
            purpose,
            message: err.to_string(),
        });
        self.apply_poll_effects(rt, effects);
    }

    /// Performs one full poll and reports whether every exchange succeeded.
    async fn poll_once(&self, rt: &AdapterRuntime) -> bool {
        let mut failure: Option<String> = None;
        let mut slot = self.session.lock().await;

        if let Err(err) = self.ensure_session(&mut slot).await {
            self.fold_transport_failure(rt, RequestPurpose::Status, &err);
            rt.not_connected(&err);
            return false;
        }

        for request in self.codec.poll_requests(now_s()) {
            let outcome = match slot.as_mut() {
                Some(session) => {
                    if session.heartbeat_due(self.link.heartbeat_interval) {
                        if let Err(err) = session.heartbeat(&self.link).await {
                            tracing::debug!(error = %err, "a Tuya heartbeat failed");
                        }
                    }
                    session.exchange(&self.link, &request).await
                }
                None => Err(SdkError::Protocol("no open session".to_string())),
            };

            match outcome {
                Ok(exchange) => {
                    for push in exchange.pushes {
                        let effects = self.reduce(TuyaInput::Poll {
                            purpose: RequestPurpose::Status,
                            body: push.payload,
                        });
                        self.apply_poll_effects(rt, effects);
                    }
                    let effects = self.reduce(TuyaInput::Poll {
                        purpose: request.purpose,
                        body: exchange.reply.payload,
                    });
                    self.apply_poll_effects(rt, effects);
                }
                Err(err) => {
                    failure.get_or_insert_with(|| err.to_string());
                    // Any failure drops the connection: a Tuya session key lives as long as the
                    // socket, so the next poll reconnects and renegotiates.
                    *slot = None;
                    self.fold_transport_failure(rt, request.purpose, &err);
                }
            }
        }

        match failure {
            None => {
                match self.answered_otherwise() {
                    Some(sentence) => rt.answered_otherwise(sentence),
                    None => rt.connected(),
                }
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
    if !shared.has_answered() {
        return Err(SdkError::handler("not_connected", "the device has not answered yet"));
    }
    let schema = schema_tag(req.schema())?;
    let effects = shared.reduce(TuyaInput::Command {
        key: key.clone(),
        schema,
        payload: req.payload().clone(),
        now_s: now_s(),
    });

    let mut plan: Option<CommandPlan> = None;
    for effect in effects {
        match effect {
            TuyaEffect::SendRequest { plan: next } => plan = Some(next),
            TuyaEffect::Rejected { code, message } => {
                return Err(SdkError::handler(code, message));
            }
            other => tracing::debug!(effect = ?other, "ignoring an unexpected command effect"),
        }
    }
    let plan = plan.ok_or_else(|| {
        SdkError::Protocol("the codec produced no request for this command".to_string())
    })?;

    let exchange = {
        let mut slot = shared.session.lock().await;
        shared.ensure_session(&mut slot).await?;
        let outcome = match slot.as_mut() {
            Some(session) => session.exchange(&shared.link, &plan.request).await,
            None => Err(SdkError::Protocol("no open session".to_string())),
        };
        match outcome {
            Ok(exchange) => exchange,
            Err(err) => {
                *slot = None;
                return Err(err);
            }
        }
    };

    for push in exchange.pushes {
        let effects = shared.reduce(TuyaInput::Poll {
            purpose: RequestPurpose::Status,
            body: push.payload,
        });
        shared.apply_poll_effects(&req.runtime, effects);
    }

    let effects = shared.reduce(TuyaInput::CommandReply {
        plan,
        retcode: exchange.reply.retcode,
        body: exchange.reply.payload,
    });

    let mut response: Option<HandlerResponse> = None;
    for effect in effects {
        match effect {
            TuyaEffect::EmitFact {
                key: fact_key,
                schema,
                payload,
            } => {
                let name = schema_name(schema.as_str())?;
                if fact_key == key {
                    req.emit_fact_caused_by(name, payload)?;
                } else if let Some(handle) = req.runtime.thing(shared.bus_path(&fact_key)) {
                    handle.emit(name, payload)?;
                }
            }
            TuyaEffect::Respond {
                schema, payload, ..
            } => {
                response = Some(HandlerResponse::with_schema(
                    schema_name(schema.as_str())?,
                    payload,
                ));
            }
            TuyaEffect::Rejected { code, message } => {
                return Err(SdkError::handler(code, message));
            }
            TuyaEffect::Diagnostic { code, message } => {
                tracing::warn!(code = %code, message = %message, "A Tuya command ran into a problem");
            }
            other => tracing::debug!(effect = ?other, "ignoring an unexpected reply effect"),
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
/// [`VaultStore`]. Because that vault holds no sealed secret, every device fails closed with
/// `credentials_unavailable` rather than leaking a key. Real deployments must pass their
/// host-owned vault to [`build_tuya_adapter_with_vault`].
///
/// # Errors
///
/// [`SdkError`] from [`TuyaConfig::validate`], from schema validation, or from building the
/// adapter app.
pub fn build_tuya_adapter(config: TuyaConfig) -> SdkResult<Arc<AdapterApp>> {
    build_tuya_adapter_with_vault(config, Arc::new(VaultStore::in_memory()))
}

/// Mounts the codec against a vault the caller owns.
///
/// # Errors
///
/// [`SdkError`] from [`TuyaConfig::validate`], from schema validation, from resolving the declared
/// secret handle, or from building the adapter app.
pub fn build_tuya_adapter_with_vault(
    config: TuyaConfig,
    vault: Arc<VaultStore>,
) -> SdkResult<Arc<AdapterApp>> {
    config.validate()?;

    let surfaces = mapped_surfaces(&config.map);
    let registered = schemas_for_surfaces(&surfaces);
    validate_schemas(&registered)?;

    let local_key = resolve_local_key(&config, &vault)?;
    let codec = config.codec()?;
    let prefix = config.owned_prefix.trim_end_matches('/').to_string();
    let glob = format!("{prefix}/**");
    let shared = Arc::new(Shared {
        state: Mutex::new(TuyaState::default()),
        session: tokio::sync::Mutex::new(None),
        link: Link::new(&config, local_key),
        codec,
        prefix,
    });

    let mut builder = AdapterApp::builder(&config.name, &config.owned_prefix)?
        .version(env!("CARGO_PKG_VERSION"))
        .register_schemas(registered)
        .egress_local_only(config.egress_cidrs.clone());

    for surface in &surfaces {
        builder = builder.emit_schema(schema_name(surface.schema_tag())?);
    }
    for surface in surfaces.iter().filter(|surface| surface.is_commandable()) {
        let name = schema_name(surface.schema_tag())?;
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
                // The device the person entered exists from the start, under the name they
                // gave it, whether or not it answers.
                shared.apply_poll_effects(&rt, shared.codec.entered_mounts());
                // A device that is offline at start-up must not stop the adapter from becoming
                // ready: the poll loop retries with backoff and the operator sees a diagnostic.
                if !shared.poll_once(&rt).await {
                    tracing::warn!(
                        "initial Tuya poll did not complete; retrying on the poll interval"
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

/// Resolves the device's local key from the declared vault handle.
///
/// The error a caller sees never echoes the sealed value.
fn resolve_local_key(
    config: &TuyaConfig,
    vault: &Arc<VaultStore>,
) -> SdkResult<[u8; LOCAL_KEY_LEN]> {
    let name = normalize_secret_name(&config.secret_handle)
        .map_err(|err| SdkError::handler("invalid_secret_handle", err.to_string()))?;
    let principal = PrincipalId::new(format!("/adapters/{}", config.name))
        .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;
    let entry = vault
        .get(&principal, name)
        .map_err(|err| {
            tracing::debug!(error = %err, "the Tuya local key could not be read");
            SdkError::for_people(LOCAL_KEY_UNREADABLE)
        })?
        .ok_or_else(|| SdkError::for_people(LOCAL_KEY_MISSING))?;
    let raw = entry
        .value
        .as_str()
        .map_err(|_| SdkError::for_people(LOCAL_KEY_WRONG))?;
    session::parse_local_key(raw).ok_or_else(|| SdkError::for_people(LOCAL_KEY_WRONG))
}

/// Shown when the saved local key is not one a device can use.
const LOCAL_KEY_WRONG: &str = "The saved local key is not one the device can use. Enter the 16-character local key from the Tuya developer site again in the integration's settings";

/// Shown when no local key is saved for the device.
const LOCAL_KEY_MISSING: &str = "The device's local key is missing from the hub's vault. Enter the 16-character local key again in the integration's settings";

/// Shown when the hub could not read the saved local key.
const LOCAL_KEY_UNREADABLE: &str = "The hub could not read the device's saved local key. Enter the 16-character local key again in the integration's settings";

/// Listens for Tuya announcements on one UDP port and collects the replies.
///
/// Call it once per port in [`discovery::ANNOUNCEMENT_PORTS`]; a protocol 3.1 device announces in
/// the clear on 6666 and later devices announce encrypted on 6667, and
/// [`discovery::parse_any_announcement`] reads both. Every reply is decoded before it is returned,
/// so this function yields device documents rather than raw bytes.
///
/// # Errors
///
/// [`SdkError::Io`] when the socket cannot be bound or a datagram cannot be read.
pub async fn discover_tuya_devices(
    port: u16,
    timeout: Duration,
    max_devices: usize,
) -> SdkResult<Vec<(SocketAddr, DiscoveredDevice)>> {
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    let socket = UdpSocket::bind(bind).await?;
    let mut found: Vec<(SocketAddr, DiscoveredDevice)> = Vec::new();
    let mut buffer = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + timeout;

    while found.len() < max_devices {
        let received = match tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await
        {
            Ok(Ok(received)) => received,
            Ok(Err(err)) => return Err(SdkError::Io(err)),
            Err(_) => break,
        };
        let (read, source) = received;
        let Ok(device) = discovery::parse_any_announcement(&buffer[..read]) else {
            continue;
        };
        if found.iter().any(|(known, _)| *known == source) {
            continue;
        }
        found.push((source, device));
    }
    Ok(found)
}

/// Sends one protocol 3.5 discovery solicitation to `target`.
///
/// `local_ip` is the address the device should answer; it must be a canonical IPv4 literal.
///
/// # Errors
///
/// [`SdkError::Io`] when the socket cannot be bound or the datagram cannot be sent, and
/// [`SdkError::Protocol`] when the address or the packet cannot be built.
pub async fn send_solicitation(target: SocketAddr, local_ip: &str) -> SdkResult<()> {
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let socket = UdpSocket::bind(bind).await?;
    let _ = socket.set_broadcast(true);
    let iv = random_bytes::<IV_LEN>()?;
    let packet = discovery::solicitation_packet(local_ip, 1, &iv)
        .map_err(|err| SdkError::Protocol(err.to_string()))?;
    socket.send_to(&packet, target).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapping::DpBinding;

    fn map() -> DpMap {
        DpMap::new(vec![DpBinding {
            dp: 1,
            surface: TotemSurface::Switch,
            field: None,
            channel: 0,
            scale: None,
            invert: false,
        }])
        .expect("a valid mapping")
    }

    fn config() -> TuyaConfig {
        TuyaConfig::new(
            TuyaVersion::V33,
            "192.168.0.20",
            "secret://tuya-local-key",
            map(),
        )
        .expect("a valid configuration")
    }

    /// The reason a person reads when the saved local key cannot be used.
    fn key_failure(sealed: Option<&str>) -> String {
        let config = config();
        let vault = Arc::new(VaultStore::in_memory());
        if let Some(sealed) = sealed {
            vault
                .put(totem_adapter_vault::SecretEntry::new(
                    PrincipalId::new(format!("/adapters/{}", config.name)).unwrap(),
                    "tuya-local-key",
                    Vec::new(),
                    totem_adapter_vault::SecretKind::StaticToken,
                    totem_adapter_vault::SecretValue::from_utf8(sealed),
                    None,
                ))
                .unwrap();
        }
        resolve_local_key(&config, &vault).unwrap_err().to_string()
    }

    #[test]
    fn a_local_key_the_device_cannot_use_is_explained_in_plain_words() {
        let wrong = key_failure(Some("not-a-key"));
        let missing = key_failure(None);
        for (reason, says) in [(&wrong, "Enter the 16-character local key"), (&missing, "is missing")] {
            assert!(reason.contains(says), "{reason}");
            for jargon in ["sealed", "handler", "credentials_unavailable", "hexadecimal", "16-byte", "handle"] {
                assert!(!reason.to_ascii_lowercase().contains(jargon), "{reason}");
            }
        }
        assert!(!wrong.contains("not-a-key"), "the saved value is never shown");
    }

    #[test]
    fn defaults_validate_and_name_the_revision() {
        let config = config();
        assert_eq!(config.name, "tuya-33");
        assert_eq!(config.owned_prefix, "/tuya-33");
        assert_eq!(config.port, net_policy::DEFAULT_TUYA_PORT);
        assert_eq!(config.version, TuyaVersion::V33);
        assert_eq!(config.poll_interval, DEFAULT_POLL_INTERVAL);
    }

    #[test]
    fn a_public_host_or_zero_port_is_refused() {
        assert!(TuyaConfig::new(
            TuyaVersion::V33,
            "203.0.113.5",
            "secret://tuya-local-key",
            map()
        )
        .is_err());
        assert!(TuyaConfig::new(
            TuyaVersion::V33,
            "192.168.0.20:6668",
            "secret://tuya-local-key",
            map()
        )
        .is_err());
        assert!(config().with_port(0).validate().is_err());
        assert!(config()
            .with_egress_cidrs(Vec::<String>::new())
            .validate()
            .is_err());
    }

    #[test]
    fn a_raw_key_is_refused_as_a_secret_handle() {
        assert!(TuyaConfig::new(TuyaVersion::V33, "192.168.0.20", "abcdef", map()).is_err());
        assert!(
            TuyaConfig::new(TuyaVersion::V33, "192.168.0.20", "secret://bad name", map()).is_err()
        );
        assert!(TuyaConfig::new(
            TuyaVersion::V33,
            "192.168.0.20",
            "secret://tuya-local-key",
            map()
        )
        .is_ok());
    }

    #[test]
    fn schemas_cover_every_tag_and_keep_barriers_critical() {
        let registered = tuya_schemas();
        validate_schemas(&registered).unwrap();
        let names: Vec<String> = registered
            .iter()
            .map(|schema| schema.name.as_str().to_string())
            .collect();
        for surface in TotemSurface::ALL {
            let tag = surface.schema_tag();
            assert!(
                names.iter().any(|name| name == tag),
                "{tag} must be registered"
            );
        }
        assert_eq!(
            mapped_surfaces(&map()),
            vec![TotemSurface::Switch],
            "a switch-only mapping claims one surface"
        );
        assert_eq!(schemas_for_surfaces(&mapped_surfaces(&map())).len(), 1);
        assert_eq!(
            registered
                .iter()
                .find(|schema| schema.name.as_str() == "blind@1")
                .map(|schema| schema.safety),
            Some(SafetyClass::Standard),
            "a blind shades a window; it is not a barrier"
        );

        let downgraded = Schema::new(
            SchemaName::parse("cover@1").unwrap(),
            serde_json::json!({ "type": "object" }),
        )
        .with_safety(SafetyClass::Standard);
        assert!(validate_schemas(&[downgraded]).is_err());
    }

    #[test]
    fn a_codec_key_becomes_a_bus_path_under_the_prefix() {
        let config = config().with_owned_prefix("/tuya/bench");
        let key = ThingKey::new("channel/0").unwrap();
        assert_eq!(config.bus_path(&key), "/tuya/bench/channel/0");
        assert_eq!(
            relative_key("/tuya/bench/channel/0", "/tuya/bench").unwrap(),
            key
        );
        assert!(relative_key("/elsewhere/channel/0", "/tuya/bench").is_err());
    }

    #[test]
    fn the_codec_follows_the_configuration() {
        let config = config()
            .with_device_id("abc123")
            .unwrap()
            .with_uid("uid-1")
            .unwrap()
            .with_protocol_field(Some(5))
            .with_query_command(Some(command::DP_QUERY_NEW))
            .with_control_command(Some(command::CONTROL_NEW));
        let codec = config.codec().unwrap();
        assert_eq!(codec.version(), TuyaVersion::V33);
        assert_eq!(codec.query_command(), command::DP_QUERY_NEW);
        assert_eq!(codec.control_command(), command::CONTROL_NEW);
        assert_eq!(codec.request_shape().protocol_field, Some(5));
        assert_eq!(codec.request_shape().uid.as_deref(), Some("uid-1"));

        let request = &codec.poll_requests(1_700_000_000)[0];
        let document: serde_json::Value = serde_json::from_slice(&request.payload).unwrap();
        assert_eq!(document["devId"], serde_json::json!("abc123"));
        assert_eq!(document["protocol"], serde_json::json!(5));
    }

    #[test]
    fn an_invalid_identifier_is_refused_without_being_echoed() {
        let err = config().with_device_id("bad id").unwrap_err();
        assert!(!err.to_string().contains("bad id"));
        assert!(config().with_uid("").is_err());
    }
}
