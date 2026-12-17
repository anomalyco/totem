//! The thin imperative shell around the pure Cast codec.
//!
//! Everything a value cannot express lives here, and nothing else does:
//!
//! - the socket — plain TCP for a loopback test double, `rustls` TLS for a real receiver, both
//!   through the SDK's connectors so the egress policy and the pinned-certificate verifier are
//!   the ones the rest of Wrath uses;
//! - the frame loop: reading bytes, handing them to
//!   [`frame::split_frame`](crate::frame::split_frame), and writing back whatever the reducer
//!   asked for;
//! - the heartbeat, the reconnect backoff and the adapter's manifest;
//! - mounting things and turning [`ThingDelta`]s into bus facts.
//!
//! No protocol parsing, no state reduction and no command encoding happens here: this module
//! decides *when* to do something, never *what* it means. Every message it writes was planned by
//! [`crate::codec`], and every message it reads is folded by [`crate::codec`].
//!
//! # Egress
//!
//! Every connection is checked against the adapter's own
//! [`EgressPolicy`](wrath_adapter_sdk::http::EgressPolicy) before a socket is opened, and the
//! host itself is validated by the pure [`endpoint`](crate::endpoint) module at configuration
//! time. A configuration naming a public host or a link-local metadata address is refused at
//! build time, so the shell never has to decide whether a target is safe.
//!
//! # Transport
//!
//! A Cast receiver presents a self-signed certificate, so a real device is reached over TLS with
//! the SDK's pinned-certificate verifier. A **plaintext** connection is accepted only for a
//! loopback host, which is where a test double lives: [`CastConfig::validate`] refuses a
//! plaintext endpoint anywhere else, so a misconfiguration cannot silently downgrade a household
//! device to an unauthenticated socket.
//!
//! # Taint
//!
//! Titles, artists, application names and status text are written by whoever controls the
//! receiver. Every fact this shell emits therefore carries `Origin::ExternalUntrusted`, so vendor
//! text can never be laundered into trustworthy local state.
//!
//! # `cast.announce@1` is Critical
//!
//! An announcement interrupts whatever a household is listening to and can sound like a doorbell
//! or an intercom. Its schema is therefore
//! [`SafetyClass::Critical`](wrath_adapter_sdk::wrath_core::SafetyClass::Critical), which means a
//! receiver thing that must be able to announce has to be pinned by the host: an unpinned
//! path-glob `Allow` on a newly mounted Critical thing is downgraded to `Ask`, and an `Ask` on an
//! emit cannot suspend.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::MissedTickBehavior;
use wrath_adapter_media::schema::MediaCommand;
use wrath_adapter_sdk::app::{
    AdapterApp, AdapterAppBuilder, AdapterRuntime, HandlerResponse, RequestContext,
};
use wrath_adapter_sdk::error::{SdkError, SdkResult};
use wrath_adapter_sdk::http::EgressPolicy;
use wrath_adapter_sdk::pure::{AlgebraError, PureReducer, SchemaTag, ThingDelta, ThingKey};
use wrath_adapter_sdk::tcp_json::{
    AsyncStream, StreamConnector, TcpConnector, TlsConnector, TlsConnectorConfig,
};
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterContext, AdapterManifest, CoreError, Event, Origin, SafetyClass, Schema,
    SchemaName, SchemaPattern,
};

use crate::codec::{
    self, AnnounceCommand, AnnouncementId, CastCodec, CastInput, CastOutput, CastState, CastStep,
    ControlCommand, SessionRef,
};
use crate::endpoint;
use crate::frame;
use crate::namespace;
use crate::schema;

/// Default adapter name, also the last segment of its derived principal.
pub const DEFAULT_NAME: &str = "cast";
/// Default prefix this adapter owns on the bus.
pub const DEFAULT_OWNED_PREFIX: &str = "/cast";
/// Default interval between heartbeats.
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
/// Shortest heartbeat interval accepted.
pub const MIN_HEARTBEAT_INTERVAL: Duration = Duration::from_millis(100);
/// Default connect and handshake timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default backoff before the first reconnect.
pub const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
/// Longest backoff between reconnect attempts.
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(30);
/// Most bytes read from a socket in one call.
pub const MAX_READ_BYTES: usize = 64 * 1024;
/// Most outbound messages queued for one receiver.
pub const MAX_OUTBOUND_QUEUE: usize = 64;
/// Longest an announcement waits for a media session to appear.
pub const MAX_SESSION_WAIT: Duration = Duration::from_secs(10);
/// How often a waiting announcement looks for that session.
pub const SESSION_POLL_INTERVAL: Duration = Duration::from_millis(50);
/// Egress CIDRs a local Cast household typically lives on.
///
/// `192.168.0.0/16` is one of the three RFC 1918 private blocks and is never a real host address,
/// so a host that starts from this placeholder gets a manifest that validates and still cannot
/// reach the public internet. A deployment should narrow it to its own subnet.
pub const DEFAULT_DEVICE_CIDRS: &[&str] = &["192.168.0.0/16"];

/// Descriptor for `media_player@1` (retained, [`SafetyClass::Standard`]).
///
/// This is byte-for-byte the descriptor `wrath-adapter-media` registers, because the core refuses
/// a second registration of one schema name that disagrees with the first. `tests/` asserts the
/// two stay identical.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn media_player_schema() -> SdkResult<Schema> {
    Ok(Schema::new(
        media_player_schema_name()?,
        schema::media_player_json_schema(),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized media player state and control"))
}

/// Descriptor for `cast.announce@1` (retained, **[`SafetyClass::Critical`]**).
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn announce_schema() -> SdkResult<Schema> {
    Ok(
        Schema::new(announce_schema_name()?, schema::announce_json_schema())
            .with_retained(true)
            .with_safety(SafetyClass::Critical)
            .with_description(
                "Announcement lifecycle facts and requests to cast one audio URL (SafetyClass::Critical)",
            ),
    )
}

/// Descriptor for `cast.control@1` (non-retained, [`SafetyClass::Standard`]).
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn control_schema() -> SdkResult<Schema> {
    Ok(
        Schema::new(control_schema_name()?, schema::control_json_schema())
            .with_retained(false)
            .with_safety(SafetyClass::Standard)
            .with_description(
                "Cast transport extensions: seek, load a URI, launch an app and stop an app",
            ),
    )
}

/// Descriptor for `cast.status@1` (retained, [`SafetyClass::Standard`]).
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn status_schema() -> SdkResult<Schema> {
    Ok(
        Schema::new(status_schema_name()?, schema::status_json_schema())
            .with_retained(true)
            .with_safety(SafetyClass::Standard)
            .with_description("The Cast adapter's own receivers, connections and announcements"),
    )
}

/// Every schema this adapter registers, in a stable order.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects one of this crate's constant schema tags.
pub fn cast_schemas() -> SdkResult<Vec<Schema>> {
    Ok(vec![
        media_player_schema()?,
        announce_schema()?,
        control_schema()?,
        status_schema()?,
    ])
}

/// Parsed schema name for `media_player@1`.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn media_player_schema_name() -> SdkResult<SchemaName> {
    schema_name(schema::MEDIA_PLAYER_SCHEMA_TAG)
}

/// Parsed schema name for `cast.announce@1`.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn announce_schema_name() -> SdkResult<SchemaName> {
    schema_name(schema::ANNOUNCE_SCHEMA_TAG)
}

/// Parsed schema name for `cast.control@1`.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn control_schema_name() -> SdkResult<SchemaName> {
    schema_name(schema::CONTROL_SCHEMA_TAG)
}

/// Parsed schema name for `cast.status@1`.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn status_schema_name() -> SdkResult<SchemaName> {
    schema_name(schema::STATUS_SCHEMA_TAG)
}

/// How one receiver is reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CastTransport {
    /// Plaintext TCP, accepted only for a loopback host.
    Plain,
    /// TLS, optionally pinned to one certificate the operator supplied.
    Tls {
        /// The name the certificate is expected to carry.
        server_name: String,
        /// A PEM certificate to pin, when the deployment has one.
        pinned_cert_pem: Option<Vec<u8>>,
    },
}

/// One receiver the adapter talks to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CastDeviceEndpoint {
    /// The device identifier, which is also its thing key segment.
    pub id: String,
    /// The receiver's host, validated as local by [`CastConfig::validate`].
    pub host: String,
    /// The CastV2 port, normally [`endpoint::DEFAULT_CAST_PORT`].
    pub port: u16,
    /// How the connection is secured.
    pub transport: CastTransport,
}

impl CastDeviceEndpoint {
    /// Creates a TLS endpoint on the default Cast port, named after its host.
    #[must_use]
    pub fn tls(id: impl Into<String>, host: impl Into<String>) -> Self {
        let host = host.into();
        Self {
            id: id.into(),
            transport: CastTransport::Tls {
                server_name: host.clone(),
                pinned_cert_pem: None,
            },
            host,
            port: endpoint::DEFAULT_CAST_PORT,
        }
    }

    /// Creates a plaintext endpoint on the default Cast port.
    ///
    /// [`CastConfig::validate`] refuses this anywhere but loopback.
    #[must_use]
    pub fn plain(id: impl Into<String>, host: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            host: host.into(),
            port: endpoint::DEFAULT_CAST_PORT,
            transport: CastTransport::Plain,
        }
    }

    /// Sets the port.
    #[must_use]
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Sets the name a TLS certificate is expected to carry.
    #[must_use]
    pub fn with_server_name(mut self, server_name: impl Into<String>) -> Self {
        if let CastTransport::Tls {
            server_name: current,
            ..
        } = &mut self.transport
        {
            *current = server_name.into();
        }
        self
    }

    /// Pins one PEM certificate for this endpoint's TLS connection.
    #[must_use]
    pub fn with_pinned_cert_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        if let CastTransport::Tls {
            pinned_cert_pem: current,
            ..
        } = &mut self.transport
        {
            *current = Some(pem.into());
        }
        self
    }

    /// The validated `host:port` this endpoint dials.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when the host or port is refused by the pure validator.
    pub fn socket_address(&self) -> SdkResult<String> {
        endpoint::socket_address(&self.host, self.port)
            .map_err(|err| SdkError::Protocol(err.to_string()))
    }
}

/// The usual Cast deployment, expressed as one value.
///
/// Every field is host policy: the adapter's name, the prefix it owns, the receivers it may
/// reach, how often it heartbeats, how it backs off, and which extra hosts an announcement or
/// `load` request may name. The codec sees none of it.
#[derive(Debug, Clone)]
pub struct CastConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// The receivers this instance talks to.
    pub devices: Vec<CastDeviceEndpoint>,
    /// The sender identity this adapter signs its messages with.
    pub sender_id: String,
    /// Interval between heartbeats.
    pub heartbeat_interval: Duration,
    /// Connect and handshake timeout.
    pub connect_timeout: Duration,
    /// Backoff before the first reconnect.
    pub initial_backoff: Duration,
    /// Longest backoff between reconnect attempts.
    pub max_backoff: Duration,
    /// Extra hosts an announcement or `load` URI may name beyond local ones.
    pub allowed_uri_hosts: Vec<String>,
    /// Egress CIDRs declared in the manifest and enforced on every connection.
    pub egress_cidrs: Vec<String>,
}

impl CastConfig {
    /// Creates a configuration for a set of receivers with Cast defaults.
    ///
    /// Defaults: name [`DEFAULT_NAME`], owned prefix [`DEFAULT_OWNED_PREFIX`], sender
    /// [`namespace::DEFAULT_SENDER_ID`], a five second heartbeat, a five second connect timeout,
    /// a 250 ms initial backoff capped at 30 s, no extra URI hosts and [`DEFAULT_DEVICE_CIDRS`].
    ///
    /// # Errors
    ///
    /// Whatever [`CastConfig::validate`] reports.
    pub fn new<I: IntoIterator<Item = CastDeviceEndpoint>>(devices: I) -> SdkResult<Self> {
        let config = Self {
            name: DEFAULT_NAME.to_owned(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_owned(),
            devices: devices.into_iter().collect(),
            sender_id: namespace::DEFAULT_SENDER_ID.to_owned(),
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            allowed_uri_hosts: Vec::new(),
            egress_cidrs: DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_owned())
                .collect(),
        };
        config.validate()?;
        Ok(config)
    }

    /// Sets the adapter name and, with it, the derived principal.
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

    /// Adds one receiver.
    #[must_use]
    pub fn with_device(mut self, device: CastDeviceEndpoint) -> Self {
        self.devices.push(device);
        self
    }

    /// Sets the sender identity this adapter signs its messages with.
    #[must_use]
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = sender_id.into();
        self
    }

    /// Sets the heartbeat interval, clamped to at least [`MIN_HEARTBEAT_INTERVAL`].
    #[must_use]
    pub fn with_heartbeat_interval(mut self, interval: Duration) -> Self {
        self.heartbeat_interval = interval.max(MIN_HEARTBEAT_INTERVAL);
        self
    }

    /// Sets the connect and handshake timeout.
    #[must_use]
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Sets the reconnect backoff bounds.
    #[must_use]
    pub fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.initial_backoff = initial;
        self.max_backoff = max.max(initial);
        self
    }

    /// Allows one extra host in an announcement or `load` URI.
    #[must_use]
    pub fn with_allowed_uri_host(mut self, host: impl Into<String>) -> Self {
        self.allowed_uri_hosts.push(host.into());
        self
    }

    /// Replaces the egress CIDRs declared in the manifest.
    #[must_use]
    pub fn with_egress_cidrs<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.egress_cidrs = cidrs.into_iter().map(Into::into).collect();
        self
    }

    /// Re-checks every rule [`CastConfig::new`] enforces.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when there is no receiver, when a device identifier, host or port is
    /// refused by the pure validator, when two receivers share an identifier, when a plaintext
    /// endpoint is not loopback, when the sender identity is not a safe token, or when the adapter
    /// name or owned prefix is not a usable path.
    pub fn validate(&self) -> SdkResult<()> {
        if self.name.trim().is_empty() {
            return Err(SdkError::Protocol(
                "adapter name must not be empty".to_owned(),
            ));
        }
        if !self.owned_prefix.starts_with('/') {
            return Err(SdkError::Protocol(
                "owned_prefix must start with '/'".to_owned(),
            ));
        }
        if self.devices.is_empty() {
            return Err(SdkError::Protocol(
                "at least one receiver must be configured".to_owned(),
            ));
        }
        namespace::validate_endpoint_id(&self.sender_id)
            .map_err(|err| SdkError::Protocol(err.to_string()))?;

        let mut seen: BTreeMap<&str, ()> = BTreeMap::new();
        for device in &self.devices {
            codec::validate_device_id(&device.id)
                .map_err(|err| SdkError::Protocol(err.to_string()))?;
            endpoint::validate_host(&device.host)
                .map_err(|err| SdkError::Protocol(err.to_string()))?;
            endpoint::validate_port(device.port)
                .map_err(|err| SdkError::Protocol(err.to_string()))?;
            if seen.insert(device.id.as_str(), ()).is_some() {
                return Err(SdkError::Protocol(
                    "two receivers share one device id".to_owned(),
                ));
            }
            if device.transport == CastTransport::Plain && !endpoint::is_loopback_host(&device.host)
            {
                return Err(SdkError::Protocol(
                    "a plaintext cast connection is only accepted for a loopback host".to_owned(),
                ));
            }
        }
        if self.egress_cidrs.is_empty() {
            return Err(SdkError::Protocol(
                "egress_cidrs must not be empty for a network adapter".to_owned(),
            ));
        }
        Ok(())
    }
}

/// One message queued for a receiver's socket.
struct Outbound {
    bytes: Vec<u8>,
    ack: Option<oneshot::Sender<SdkResult<()>>>,
}

/// The stream type both transports are erased to.
type BoxStream = Box<dyn AsyncStream>;
/// The write half of one erased stream.
type BoxWriter = WriteHalf<BoxStream>;
/// The read half of one erased stream.
type BoxReader = ReadHalf<BoxStream>;

/// Everything the shell needs at run time.
struct Shell {
    codec: CastCodec,
    state: Mutex<CastState>,
    endpoints: BTreeMap<String, CastDeviceEndpoint>,
    senders: Mutex<BTreeMap<String, mpsc::Sender<Outbound>>>,
    policy: EgressPolicy,
    owned_prefix: String,
    accepted: Vec<SchemaName>,
    allowed_uri_hosts: Vec<String>,
    heartbeat_interval: Duration,
    connect_timeout: Duration,
    initial_backoff: Duration,
    max_backoff: Duration,
}

impl Shell {
    /// Locks the pure state.
    fn lock_state(&self) -> std::sync::MutexGuard<'_, CastState> {
        self.state.lock().unwrap_or_else(|err| err.into_inner())
    }

    /// Locks the per-receiver outbound senders.
    fn lock_senders(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, mpsc::Sender<Outbound>>> {
        self.senders.lock().unwrap_or_else(|err| err.into_inner())
    }

    /// The endpoint of one receiver.
    fn endpoint(&self, id: &str) -> SdkResult<&CastDeviceEndpoint> {
        self.endpoints
            .get(id)
            .ok_or_else(|| SdkError::Protocol(format!("unknown receiver '{id}'")))
    }
}

/// A runnable Cast adapter.
///
/// It is an [`Adapter`] over the SDK's [`AdapterApp`]: the manifest, schema registration, thing
/// mounting and request dispatch come from the SDK, and the I/O this crate owns is wired in
/// through `on_run` hooks.
pub struct CastAdapter {
    app: AdapterApp<Arc<Shell>>,
    config: CastConfig,
}

impl CastAdapter {
    /// The configuration this adapter was built from.
    #[must_use]
    pub fn config(&self) -> &CastConfig {
        &self.config
    }

    /// Waits until schemas are registered, things are mounted and startup finished.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when startup failed, [`SdkError::Disconnected`] when the adapter
    /// stopped first.
    pub async fn wait_ready(&self) -> SdkResult<()> {
        self.app.wait_ready().await
    }
}

#[async_trait]
impl Adapter for CastAdapter {
    fn manifest(&self) -> &AdapterManifest {
        self.app.manifest()
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        self.app.run(ctx, shutdown).await
    }
}

/// Builds the adapter from a configuration.
///
/// # Errors
///
/// [`SdkError::Protocol`] for a configuration [`CastConfig::validate`] refuses, and any
/// [`SdkError`] from building the SDK app (an unusable name, prefix or schema).
pub fn build_cast_adapter(config: CastConfig) -> SdkResult<CastAdapter> {
    config.validate()?;

    let codec = CastCodec::with_sender(config.sender_id.clone())
        .map_err(|err| SdkError::Protocol(err.to_string()))?;
    let policy = EgressPolicy::local_only(config.egress_cidrs.clone());

    let accepted = vec![
        media_player_schema_name()?,
        announce_schema_name()?,
        control_schema_name()?,
    ];
    let emitted = accepted.clone();

    let endpoints: BTreeMap<String, CastDeviceEndpoint> = config
        .devices
        .iter()
        .map(|device| (device.id.clone(), device.clone()))
        .collect();

    // Every configured receiver exists in the pure state before a connection does, so a request
    // for one that is not connected yet fails with "not connected" rather than "unknown thing".
    let mut initial = CastState::default();
    for device in &config.devices {
        let (next, _outputs) = codec.step(
            &initial,
            CastInput::Configured {
                device: device.id.clone(),
            },
        );
        initial = next;
    }

    let shell = Arc::new(Shell {
        codec,
        state: Mutex::new(initial),
        endpoints,
        senders: Mutex::new(BTreeMap::new()),
        policy,
        owned_prefix: config.owned_prefix.clone(),
        accepted: accepted.clone(),
        allowed_uri_hosts: config.allowed_uri_hosts.clone(),
        heartbeat_interval: config.heartbeat_interval,
        connect_timeout: config.connect_timeout,
        initial_backoff: config.initial_backoff,
        max_backoff: config.max_backoff,
    });

    let mut builder: AdapterAppBuilder<Arc<Shell>> =
        AdapterApp::builder(config.name.clone(), config.owned_prefix.clone())?
            .version(env!("CARGO_PKG_VERSION"))
            .egress_local_only(config.egress_cidrs.clone())
            .with_state(Arc::clone(&shell));

    for descriptor in cast_schemas()? {
        builder = builder.register_schema(descriptor);
    }
    for name in [
        media_player_schema_name()?,
        announce_schema_name()?,
        status_schema_name()?,
    ] {
        builder = builder.emit_schema(name);
    }
    for name in accepted.clone() {
        builder = builder.accept_schema(name);
    }

    // Receivers and the adapter's own status exist before readiness, so a Critical announcement
    // thing is declared up front rather than discovered by a connection.
    for device in &config.devices {
        let key = codec::device_key(&device.id).map_err(algebra)?;
        builder = builder.mount_thing(
            format!("{}/{}", config.owned_prefix, key.as_str()),
            emitted.clone(),
            accepted.clone(),
        )?;
    }
    builder = builder.mount_thing(
        format!("{}/{}", config.owned_prefix, codec::STATUS_KEY),
        vec![status_schema_name()?],
        Vec::new(),
    )?;

    let device_glob = format!("{}/devices/*", config.owned_prefix);
    builder = builder
        .on_request_json(
            device_glob.clone(),
            SchemaPattern::Exact(media_player_schema_name()?),
            handle_media_request,
        )?
        .on_request_json(
            device_glob.clone(),
            SchemaPattern::Exact(announce_schema_name()?),
            handle_announce_request,
        )?
        .on_request_json(
            device_glob,
            SchemaPattern::Exact(control_schema_name()?),
            handle_control_request,
        )?;

    for device in config.devices.iter().map(|device| device.id.clone()) {
        let run_shell = Arc::clone(&shell);
        builder = builder.on_run(move |runtime: AdapterRuntime<Arc<Shell>>| {
            let shell = Arc::clone(&run_shell);
            let device = device.clone();
            async move { run_device(shell, runtime, device).await }
        });
    }

    Ok(CastAdapter {
        app: builder.build()?,
        config,
    })
}

/// Handles a `media_player@1` request.
async fn handle_media_request(req: RequestContext<Arc<Shell>>) -> SdkResult<HandlerResponse> {
    let shell = Arc::clone(req.state());
    let runtime = req.runtime.clone();
    let key = relative_key(req.path().as_str(), &shell.owned_prefix)?;
    let command: MediaCommand = serde_json::from_value(req.payload().clone()).map_err(|_| {
        SdkError::handler("invalid_command", "payload is not a media_player@1 command")
    })?;

    let steps = {
        let state = shell.lock_state();
        shell
            .codec
            .plan_media_command(&state, &key, &command)
            .map_err(algebra)?
    };
    let device = codec::device_id_of(&key)
        .ok_or_else(|| SdkError::handler("unknown_thing", "request path is not a receiver"))?
        .to_owned();

    let performed = send_steps(&shell, &runtime, &device, steps, None).await?;
    Ok(HandlerResponse::json(json!({
        "ok": true,
        "device": device,
        "messages": performed,
    })))
}

/// Handles a `cast.control@1` request.
async fn handle_control_request(req: RequestContext<Arc<Shell>>) -> SdkResult<HandlerResponse> {
    let shell = Arc::clone(req.state());
    let runtime = req.runtime.clone();
    let key = relative_key(req.path().as_str(), &shell.owned_prefix)?;
    let command: ControlCommand = serde_json::from_value(req.payload().clone()).map_err(|_| {
        SdkError::handler("invalid_command", "payload is not a cast.control@1 command")
    })?;

    let steps = {
        let state = shell.lock_state();
        shell
            .codec
            .plan_control(&state, &key, &command, &shell.allowed_uri_hosts)
            .map_err(algebra)?
    };
    let device = codec::device_id_of(&key)
        .ok_or_else(|| SdkError::handler("unknown_thing", "request path is not a receiver"))?
        .to_owned();

    let performed = send_steps(&shell, &runtime, &device, steps, None).await?;
    Ok(HandlerResponse::json(json!({
        "ok": true,
        "device": device,
        "messages": performed,
    })))
}

/// Handles a `cast.announce@1` request: prepare, load, hold, restore.
async fn handle_announce_request(req: RequestContext<Arc<Shell>>) -> SdkResult<HandlerResponse> {
    let shell = Arc::clone(req.state());
    let runtime = req.runtime.clone();
    let key = relative_key(req.path().as_str(), &shell.owned_prefix)?;
    let command: AnnounceCommand = serde_json::from_value(req.payload().clone()).map_err(|_| {
        SdkError::handler(
            "invalid_command",
            "payload is not a cast.announce@1 command",
        )
    })?;

    // Plan and claim the receiver together so competing handlers cannot share a token.
    let (plan, id, outputs) = {
        let mut state = shell.lock_state();
        let plan = shell
            .codec
            .plan_announce(&state, &key, &command, &shell.allowed_uri_hosts)
            .map_err(algebra)?;
        let start = codec::announcement_started_input(plan.device(), plan.announcement())
            .map_err(algebra)?;
        let (next, outputs) = shell.codec.step(&state, start);
        let id = next
            .active_announcement(plan.device())
            .ok_or_else(announcement_interrupted)?;
        *state = next;
        (plan, id, outputs)
    };
    let device = plan.device().to_owned();
    publish_outputs(&shell, &runtime, outputs)?;

    let mut failure: Option<String> = None;
    let prepare = plan.prepare_steps().to_vec();
    if let Err(err) = send_steps(&shell, &runtime, &device, prepare, Some(id)).await {
        failure = Some(err.to_string());
    }

    let session: Option<SessionRef> = {
        let state = shell.lock_state();
        state
            .devices()
            .get(&device)
            .and_then(codec::primary_session)
    };
    let session = match session.filter(|session| plan.accepts_session(session)) {
        Some(session) => Some(session),
        None if failure.is_none() && plan.waits_for_session() => {
            let waited = wait_for_session(&shell, &device, MAX_SESSION_WAIT).await;
            if waited.is_none() {
                failure = Some(
                    "no media session appeared after launching the receiver's media player"
                        .to_owned(),
                );
            }
            waited
        }
        None => None,
    };

    if failure.is_none() {
        match session.as_ref() {
            Some(session) => {
                let request_id = shell
                    .lock_state()
                    .announcement_request_id(&device, id)
                    .ok_or_else(announcement_interrupted)?;
                match shell.codec.announce_load_steps(
                    &device,
                    session,
                    plan.announcement(),
                    request_id,
                ) {
                    Ok(steps) => {
                        if let Err(err) =
                            send_steps(&shell, &runtime, &device, steps, Some(id)).await
                        {
                            failure = Some(err.to_string());
                        }
                    }
                    Err(err) => failure = Some(err.to_string()),
                }
            }
            None => {
                failure = Some("this receiver has no media session to cast onto".to_owned());
            }
        }
    }

    tokio::time::sleep(Duration::from_millis(plan.announcement().duration_ms())).await;

    let request_id = shell
        .lock_state()
        .announcement_request_id(&device, id)
        .ok_or_else(announcement_interrupted)?;
    let outcome = if plan.announcement().restore() {
        let steps = shell.codec.announce_restore_steps(
            &device,
            plan.snapshot(),
            session.as_ref(),
            request_id,
        );
        let sent = match steps {
            Ok(steps) => send_steps(&shell, &runtime, &device, steps, Some(id))
                .await
                .is_ok(),
            Err(_) => false,
        };
        if failure.is_none() && sent {
            codec::RestoreOutcome::Restored
        } else {
            codec::RestoreOutcome::Failed
        }
    } else if failure.is_none() {
        codec::RestoreOutcome::NotRequested
    } else {
        codec::RestoreOutcome::Failed
    };

    fold(
        &shell,
        &runtime,
        vec![codec::announcement_finished_input(&device, id, outcome).map_err(algebra)?],
    )?;

    if let Some(message) = failure {
        return Err(SdkError::handler("announce_failed", message));
    }
    Ok(HandlerResponse::json(json!({
        "ok": true,
        "device": device,
        "kind": plan.announcement().kind().as_str(),
        "volume": plan.announcement().volume(),
        "duration_ms": plan.announcement().duration_ms(),
        "restored": outcome == codec::RestoreOutcome::Restored,
    })))
}

fn announcement_interrupted() -> SdkError {
    SdkError::handler(
        "announce_failed",
        "the receiver disconnected during the announcement",
    )
}

/// Waits until a receiver reports a media session, or the deadline passes.
async fn wait_for_session(
    shell: &Arc<Shell>,
    device: &str,
    timeout: Duration,
) -> Option<SessionRef> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        {
            let state = shell.lock_state();
            if let Some(session) = state.devices().get(device).and_then(codec::primary_session) {
                return Some(session);
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(SESSION_POLL_INTERVAL).await;
    }
}

/// Folds inputs into the pure state, publishes the deltas and returns the steps to perform.
fn fold(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    inputs: Vec<CastInput>,
) -> SdkResult<Vec<CastStep>> {
    let outputs = {
        let mut state = shell.lock_state();
        let mut all: Vec<CastOutput> = Vec::new();
        for input in inputs {
            let (next, produced) = shell.codec.step(&state, input);
            *state = next;
            all.extend(produced);
        }
        all
    };
    publish_outputs(shell, runtime, outputs)
}

fn publish_outputs(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    outputs: Vec<CastOutput>,
) -> SdkResult<Vec<CastStep>> {
    let mut steps: Vec<CastStep> = Vec::new();
    for output in outputs {
        match output {
            CastOutput::Delta(delta) => publish_delta(shell, runtime, delta)?,
            CastOutput::Send(step) => steps.push(step),
        }
    }
    Ok(steps)
}

/// Turns one delta into a mounted thing and a bus fact.
fn publish_delta(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    delta: ThingDelta,
) -> SdkResult<()> {
    match delta {
        ThingDelta::Upsert {
            key,
            schemas,
            state,
        } => {
            let Some(primary) = schemas.first().cloned() else {
                return Ok(());
            };
            let handle = ensure_mounted(shell, runtime, &key, &schemas)?;
            emit_fact(runtime, &handle, schema_name(primary.as_str())?, state)?;
        }
        ThingDelta::Emit {
            key,
            schema,
            payload,
        } => {
            let handle = ensure_mounted(shell, runtime, &key, std::slice::from_ref(&schema))?;
            emit_fact(runtime, &handle, schema_name(schema.as_str())?, payload)?;
        }
        // The public core API exposes no unmount, so a removed thing keeps its path and its last
        // retained fact; it simply stops receiving new ones.
        ThingDelta::Remove { .. } => {}
    }
    Ok(())
}

/// Mounts a thing under the owned prefix, or returns the handle already mounted there.
fn ensure_mounted(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    key: &ThingKey,
    schemas: &[SchemaTag],
) -> SdkResult<wrath_adapter_sdk::ThingHandle> {
    let path = format!("{}/{}", shell.owned_prefix, key.as_str());
    if let Some(handle) = runtime.thing(&path) {
        return Ok(handle);
    }
    let emitted = schemas
        .iter()
        .map(|tag| schema_name(tag.as_str()))
        .collect::<SdkResult<Vec<SchemaName>>>()?;
    runtime.mount_thing(path, emitted, shell.accepted.clone())
}

/// Emits one fact, always stamped as external untrusted data.
fn emit_fact(
    runtime: &AdapterRuntime<Arc<Shell>>,
    handle: &wrath_adapter_sdk::ThingHandle,
    schema: SchemaName,
    payload: Value,
) -> SdkResult<()> {
    let event = Event::fact(
        handle.id(),
        handle.path().clone(),
        schema,
        payload,
        runtime.principal().clone(),
        Origin::ExternalUntrusted,
    );
    runtime.ctx().emit(event)?;
    Ok(())
}

/// Writes planned steps to one receiver and waits until they are on the socket.
async fn send_steps(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    device: &str,
    steps: Vec<CastStep>,
    announcement: Option<AnnouncementId>,
) -> SdkResult<usize> {
    if steps.is_empty() {
        return Ok(0);
    }
    let sender = {
        let guard = shell.lock_senders();
        guard.get(device).cloned()
    };
    let sender = sender
        .ok_or_else(|| SdkError::handler("not_connected", "no open connection to that receiver"))?;

    // Check after pinning the socket's sender. A reconnect after this point can only
    // close that channel; these steps cannot reach the replacement socket.
    if let Some(id) = announcement {
        if shell.lock_state().active_announcement(device) != Some(id) {
            return Err(announcement_interrupted());
        }
    }
    let count = steps.len();
    for step in steps {
        let bytes = frame::encode_framed(&step.message).map_err(algebra)?;
        let (ack_tx, ack_rx) = oneshot::channel();
        sender
            .send(Outbound {
                bytes,
                ack: Some(ack_tx),
            })
            .await
            .map_err(|_| {
                SdkError::handler("not_connected", "the connection to that receiver closed")
            })?;
        ack_rx
            .await
            .map_err(|_| {
                SdkError::Disconnected("the connection to that receiver closed".to_owned())
            })?
            .map_err(|err| SdkError::Protocol(err.to_string()))?;
    }

    let _ = fold(
        shell,
        runtime,
        vec![CastInput::RequestsIssued {
            device: device.to_owned(),
            count: count as u64,
        }],
    );
    Ok(count)
}

/// Keeps one receiver connected until shutdown.
async fn run_device(
    shell: Arc<Shell>,
    runtime: AdapterRuntime<Arc<Shell>>,
    device: String,
) -> SdkResult<()> {
    let mut shutdown = runtime.shutdown();
    let mut backoff = shell.initial_backoff;

    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        let endpoint = match shell.endpoint(&device) {
            Ok(endpoint) => endpoint.clone(),
            Err(_) => return Ok(()),
        };

        let connected = tokio::select! {
            changed = shutdown.changed() => {
                let _ = changed;
                return Ok(());
            }
            result = connect(&endpoint, &shell.policy, shell.connect_timeout) => result,
        };

        match connected {
            Ok(stream) => {
                runtime.device_connected(&device);
                backoff = shell.initial_backoff;
                if let Err(err) = session(&shell, &runtime, &device, stream).await {
                    tracing::warn!(device = %device, error = %err, "cast session ended");
                    runtime.device_not_connected(&device, &err);
                }
            }
            Err(err) => {
                tracing::warn!(device = %device, error = %err, "cast connection failed; backing off");
                runtime.device_not_connected(&device, &err);
                let _ = fold(
                    &shell,
                    &runtime,
                    vec![CastInput::ConnectFailed {
                        device: device.clone(),
                    }],
                );
            }
        }

        tokio::select! {
            changed = shutdown.changed() => {
                let _ = changed;
                return Ok(());
            }
            _ = tokio::time::sleep(backoff) => {}
        }
        backoff = backoff.saturating_mul(2).min(shell.max_backoff);
    }
}

/// Opens one connection to a receiver, honouring the adapter's egress policy.
async fn connect(
    endpoint: &CastDeviceEndpoint,
    policy: &EgressPolicy,
    timeout: Duration,
) -> SdkResult<BoxStream> {
    let address = endpoint.socket_address()?;
    policy
        .check_host_only(&endpoint.host)
        .map_err(|err| SdkError::EgressDenied(err.to_string()))?;

    match &endpoint.transport {
        CastTransport::Plain => {
            let connector = TcpConnector::new(address)
                .with_timeout(timeout)
                .with_egress_policy(policy.clone());
            Ok(Box::new(connector.connect().await?))
        }
        CastTransport::Tls {
            server_name,
            pinned_cert_pem,
        } => {
            let mut config = TlsConnectorConfig::new(address, server_name.clone())
                .with_timeout(timeout)
                .with_egress_policy(policy.clone());
            if let Some(pem) = pinned_cert_pem {
                config = config.pin_only_custom_ca(pem.clone());
            }
            let connector = TlsConnector::new(config)?;
            Ok(Box::new(connector.connect().await?))
        }
    }
}

/// Runs one connection: handshake, heartbeat, read loop, and whatever the reducer asks for.
async fn session(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    device: &str,
    stream: BoxStream,
) -> SdkResult<()> {
    let (mut reader, mut writer): (BoxReader, BoxWriter) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<Outbound>(MAX_OUTBOUND_QUEUE);
    {
        let mut guard = shell.lock_senders();
        guard.insert(device.to_owned(), tx.clone());
    }

    let mut result: SdkResult<()> = Ok(());
    let handshake = fold(
        shell,
        runtime,
        vec![CastInput::Connected {
            device: device.to_owned(),
        }],
    )?;
    if let Err(err) = write_steps(&mut writer, &handshake).await {
        result = Err(err);
    }

    if result.is_ok() {
        let mut buffer: Vec<u8> = Vec::new();
        let mut chunk = vec![0u8; MAX_READ_BYTES];
        let mut ticker = tokio::time::interval(shell.heartbeat_interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // The first tick of a fresh interval fires immediately: consume it, so a receiver is not
        // heartbeaten the moment it connects.
        ticker.tick().await;
        let mut shutdown = runtime.shutdown();

        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    let _ = changed;
                    break;
                }
                _ = ticker.tick() => {
                    let ping = namespace::message(
                        shell.codec.sender_id(),
                        namespace::DEFAULT_RECEIVER_ID,
                        namespace::HEARTBEAT_NAMESPACE,
                        &namespace::ping_payload(),
                    )
                    .map_err(algebra)?;
                    let bytes = frame::encode_framed(&ping).map_err(algebra)?;
                    match write_frame(&mut writer, &bytes).await {
                        Ok(()) => {
                            let _ = fold(
                                shell,
                                runtime,
                                vec![CastInput::HeartbeatSent { device: device.to_owned() }],
                            );
                        }
                        Err(err) => {
                            result = Err(err);
                            break;
                        }
                    }
                }
                maybe = rx.recv() => {
                    let Some(outbound) = maybe else {
                        break;
                    };
                    let outcome = write_frame(&mut writer, &outbound.bytes).await;
                    if let Some(ack) = outbound.ack {
                        let _ = ack.send(match &outcome {
                            Ok(()) => Ok(()),
                            Err(err) => Err(SdkError::Protocol(err.to_string())),
                        });
                    }
                    if let Err(err) = outcome {
                        result = Err(err);
                        break;
                    }
                }
                read = reader.read(&mut chunk) => {
                    match read {
                        Ok(0) => break,
                        Ok(read) => {
                            buffer.extend_from_slice(&chunk[..read]);
                            match drain_frames(shell, runtime, device, &mut buffer) {
                                Ok(steps) => {
                                    if let Err(err) = write_steps(&mut writer, &steps).await {
                                        result = Err(err);
                                        break;
                                    }
                                }
                                Err(err) => {
                                    result = Err(err);
                                    break;
                                }
                            }
                        }
                        Err(err) => {
                            result = Err(SdkError::Io(err));
                            break;
                        }
                    }
                }
            }
        }
    }

    // Best effort: tell the receiver the virtual connection is going away.
    if let Ok(close) = namespace::message(
        shell.codec.sender_id(),
        namespace::DEFAULT_RECEIVER_ID,
        namespace::CONNECTION_NAMESPACE,
        &namespace::close_payload(),
    ) {
        if let Ok(bytes) = frame::encode_framed(&close) {
            let _ = write_frame(&mut writer, &bytes).await;
        }
    }

    {
        let mut guard = shell.lock_senders();
        guard.remove(device);
    }
    drop(tx);
    drop(rx);
    let _ = fold(
        shell,
        runtime,
        vec![CastInput::Disconnected {
            device: device.to_owned(),
        }],
    );
    result
}

/// Splits every whole frame out of `buffer`, folding each one into the pure state.
fn drain_frames(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    device: &str,
    buffer: &mut Vec<u8>,
) -> SdkResult<Vec<CastStep>> {
    let mut steps: Vec<CastStep> = Vec::new();
    loop {
        match frame::split_frame(buffer, frame::MAX_FRAME_BYTES) {
            Ok(None) => return Ok(steps),
            Ok(Some((body, consumed))) => {
                buffer.drain(..consumed);
                let input = match frame::decode_message(&body) {
                    Ok(message) => CastInput::Frame {
                        device: device.to_owned(),
                        message,
                    },
                    Err(_) => CastInput::FrameRejected {
                        device: device.to_owned(),
                    },
                };
                steps.extend(fold(shell, runtime, vec![input])?);
            }
            Err(err) => return Err(SdkError::Protocol(err.to_string())),
        }
    }
}

/// Writes planned steps to one socket.
async fn write_steps(writer: &mut BoxWriter, steps: &[CastStep]) -> SdkResult<()> {
    for step in steps {
        let bytes = frame::encode_framed(&step.message).map_err(algebra)?;
        write_frame(writer, &bytes).await?;
    }
    Ok(())
}

/// Writes one framed message and flushes it.
async fn write_frame(writer: &mut BoxWriter, bytes: &[u8]) -> SdkResult<()> {
    writer.write_all(bytes).await.map_err(SdkError::Io)?;
    writer.flush().await.map_err(SdkError::Io)?;
    Ok(())
}

/// Strips the owned prefix from a bus path and validates the remainder as a thing key.
fn relative_key(path: &str, owned_prefix: &str) -> SdkResult<ThingKey> {
    let trimmed = path.trim_start_matches('/');
    let prefix = owned_prefix.trim_matches('/');
    let rest = trimmed
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('/'))
        .ok_or_else(|| SdkError::handler("unknown_thing", "path is outside this adapter"))?;
    ThingKey::new(rest).map_err(algebra)
}

/// Parses a schema tag into a core schema name.
fn schema_name(tag: &str) -> SdkResult<SchemaName> {
    SchemaName::parse(tag).map_err(SdkError::Core)
}

/// Maps a pure-algebra error onto the SDK error a handler reports.
fn algebra(err: AlgebraError) -> SdkError {
    match err {
        AlgebraError::UnknownThing { .. } => SdkError::handler("unknown_thing", err.to_string()),
        AlgebraError::UnsupportedCommand { .. } => {
            SdkError::handler("unsupported_command", err.to_string())
        }
        AlgebraError::InvalidKey { .. } | AlgebraError::InvalidSchemaTag { .. } => {
            SdkError::handler("invalid_key", err.to_string())
        }
        other => SdkError::Protocol(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device() -> CastDeviceEndpoint {
        CastDeviceEndpoint::tls("abc123", "192.168.1.10")
    }

    #[test]
    fn schema_descriptors_carry_the_documented_flags() {
        let player = media_player_schema().expect("descriptor");
        assert!(player.retained);
        assert_eq!(player.safety, SafetyClass::Standard);

        let announce = announce_schema().expect("descriptor");
        assert!(announce.retained);
        assert_eq!(
            announce.safety,
            SafetyClass::Critical,
            "an announcement interrupts playback and can sound like a doorbell"
        );

        let control = control_schema().expect("descriptor");
        assert!(!control.retained, "a command schema is not retained");
        assert_eq!(control.safety, SafetyClass::Standard);

        let status = status_schema().expect("descriptor");
        assert!(status.retained);
        assert_eq!(status.safety, SafetyClass::Standard);

        assert_eq!(cast_schemas().expect("descriptors").len(), 4);
    }

    #[test]
    fn a_default_configuration_validates() {
        let config = CastConfig::new([device()]).expect("valid");
        assert_eq!(config.name, DEFAULT_NAME);
        assert_eq!(config.owned_prefix, DEFAULT_OWNED_PREFIX);
        assert_eq!(config.sender_id, namespace::DEFAULT_SENDER_ID);
        assert_eq!(config.heartbeat_interval, DEFAULT_HEARTBEAT_INTERVAL);
        assert_eq!(config.egress_cidrs, DEFAULT_DEVICE_CIDRS);
        assert_eq!(
            config
                .clone()
                .with_heartbeat_interval(Duration::from_millis(1))
                .heartbeat_interval,
            MIN_HEARTBEAT_INTERVAL
        );
        assert_eq!(
            config
                .with_backoff(Duration::from_millis(10), Duration::from_millis(5))
                .max_backoff,
            Duration::from_millis(10)
        );
    }

    #[test]
    fn a_configuration_refuses_unsafe_receivers_and_hosts() {
        assert!(CastConfig::new(Vec::new()).is_err(), "no receivers");

        let public = CastConfig::new([CastDeviceEndpoint::tls("abc123", "8.8.8.8")]);
        assert!(public.is_err(), "a public host is refused");

        let metadata = CastConfig::new([CastDeviceEndpoint::tls("abc123", "169.254.169.254")]);
        assert!(metadata.is_err(), "a metadata address is refused");

        let traversal = CastConfig::new([CastDeviceEndpoint::tls("../etc", "192.168.1.10")]);
        assert!(traversal.is_err(), "an unsafe identifier is refused");

        let zero_port = CastConfig::new([device().with_port(0)]);
        assert!(zero_port.is_err(), "port 0 is refused");

        let duplicate = CastConfig::new([device(), device()]);
        assert!(duplicate.is_err(), "two receivers share one id");

        let bad_sender = CastConfig::new([device()])
            .expect("valid")
            .with_sender_id("bad sender");
        assert!(bad_sender.validate().is_err());

        let no_egress = CastConfig::new([device()])
            .expect("valid")
            .with_egress_cidrs(Vec::<String>::new());
        assert!(no_egress.validate().is_err());

        let bad_prefix = CastConfig::new([device()])
            .expect("valid")
            .with_owned_prefix("cast");
        assert!(bad_prefix.validate().is_err());
    }

    #[test]
    fn a_plaintext_connection_is_confined_to_loopback() {
        assert!(CastConfig::new([CastDeviceEndpoint::plain("abc123", "127.0.0.1")]).is_ok());
        assert!(CastConfig::new([CastDeviceEndpoint::plain("abc123", "::1")]).is_ok());
        assert!(
            CastConfig::new([CastDeviceEndpoint::plain("abc123", "192.168.1.10")]).is_err(),
            "a household receiver must not be reached in plaintext"
        );
    }

    #[test]
    fn endpoint_addresses_are_built_from_validated_parts() {
        let endpoint = device();
        assert_eq!(
            endpoint.socket_address().expect("address"),
            "192.168.1.10:8009"
        );
        let hostile = CastDeviceEndpoint::tls("abc123", "8.8.8.8");
        assert!(hostile.socket_address().is_err());
        assert!(device().with_port(0).socket_address().is_err());
    }

    #[test]
    fn tls_endpoints_carry_their_server_name_and_pin() {
        let endpoint = device()
            .with_server_name("kitchen.local")
            .with_pinned_cert_pem(b"-----BEGIN CERTIFICATE-----".to_vec());
        match endpoint.transport {
            CastTransport::Tls {
                server_name,
                pinned_cert_pem,
            } => {
                assert_eq!(server_name, "kitchen.local");
                assert!(pinned_cert_pem.is_some());
            }
            CastTransport::Plain => panic!("expected a tls endpoint"),
        }

        // The setters are inert on a plaintext endpoint.
        let plain = CastDeviceEndpoint::plain("abc123", "127.0.0.1")
            .with_server_name("kitchen.local")
            .with_pinned_cert_pem(b"x".to_vec());
        assert_eq!(plain.transport, CastTransport::Plain);
    }

    #[test]
    fn bus_paths_are_reduced_to_relative_thing_keys() {
        assert_eq!(
            relative_key("/cast/devices/abc123", "/cast")
                .expect("key")
                .as_str(),
            "devices/abc123"
        );
        assert!(relative_key("/other/devices/abc123", "/cast").is_err());
        assert!(relative_key("/cast", "/cast").is_err());
        assert!(relative_key("/cast/devices/../etc", "/cast").is_err());
    }

    #[test]
    fn building_an_adapter_needs_no_runtime() {
        let config = CastConfig::new([device()]).expect("valid");
        let adapter = build_cast_adapter(config).expect("adapter builds");
        let manifest = adapter.manifest();
        assert_eq!(manifest.name, DEFAULT_NAME);
        assert_eq!(manifest.owned_prefix.as_str(), DEFAULT_OWNED_PREFIX);
        assert!(manifest
            .schemas_emitted
            .iter()
            .any(|name| name.as_str() == "cast.announce@1"));
        assert!(manifest
            .schemas_accepted
            .iter()
            .any(|name| name.as_str() == "cast.control@1"));
        assert!(manifest
            .schemas_emitted
            .iter()
            .any(|name| name.as_str() == "media_player@1"));
        assert_eq!(adapter.config().devices.len(), 1);
    }

    #[test]
    fn a_loopback_configuration_builds_too() {
        let config = CastConfig::new([CastDeviceEndpoint::plain("abc123", "127.0.0.1")])
            .expect("valid")
            .with_egress_cidrs(["127.0.0.0/8"]);
        assert!(build_cast_adapter(config).is_ok());
    }
}
