//! Imperative shell for the Govee LAN UDP adapter.
//!
//! Everything here is effect: binding a UDP socket, sending the multicast scan, sending command
//! datagrams, waiting for a reply under a bounded retry budget, mounting Things and publishing
//! facts. Every decision — the JSON codec, which paths exist, which schemas a Thing publishes,
//! what a Request puts on the wire and what a reply means — comes from [`crate::codec`]. This
//! module holds no second copy of the Govee model and never encodes or parses a datagram itself.
//!
//! # No credentials, zero cloud
//!
//! The Govee LAN protocol has no authentication: any host on the same link can talk to a device
//! that has LAN control enabled, and no cloud round trip is involved at any point. This adapter
//! therefore declares no secret capability at all and only `EgressRule::LocalOnly` egress. Belt
//! and braces: the pure core refuses to record or send to any address that is not a private,
//! loopback or link-local literal, so a scan reply from a public address never becomes a
//! destination this adapter will talk to.
//!
//! # One socket, one loop
//!
//! A single [`UdpSocket`] is bound once and shared. Exactly one task owns the receive loop, the
//! periodic scan and the periodic refresh, so reducer steps are serialised by construction rather
//! than by a lock held across I/O. A Request handler sends the device command and then a
//! `devStatus` query; it waits on a one-shot channel that the receive loop resolves with the
//! device's own report, which is why a command is confirmed from the device instead of from an
//! optimistic guess.
//!
//! # Late replies never overwrite a confirmation
//!
//! A `devStatus` reply does not say which query it answers. If a refresh query went out before a
//! command and its reply arrives after the reply that confirmed the command (a reordered or
//! delayed datagram), it describes the device *before* the command. The shell records when each
//! uncorrelated status query was sent; once a command is confirmed, and for as long as a query
//! sent before it could still be answered (`request_timeout`, the same bound a command attempt
//! uses), replies go to the codec as [`GoveeInput::FencedStatusReply`], which drops one that
//! contradicts the confirmed state instead of publishing the light bouncing back.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, watch, OnceCell};
use totem_adapter_sdk::schemas::{BrightnessState, ColorTempState, SwitchState};
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult, ThingHandle,
};
use totem_adapter_sdk::totem_core::{is_strictly_local_cidr, SchemaName};

use crate::codec::{
    decode_datagram, CommandFailure, CommandIntent, CommandTicket, GoveeCodec, GoveeDatagram,
    GoveeEffect, GoveeFact, GoveeInput, GoveeSchema,
};
use crate::net_policy::{
    self, validate_bind_host, validate_scan_target_host, GoveeEndpoint, GOVEE_COMMAND_PORT,
    MAX_DATAGRAM_BYTES,
};
use crate::schemas::{color, govee_schema_names, govee_schemas, validate_schemas, ColorState};

/// Default strictly local CIDRs permitted for Govee LAN communication.
pub const DEFAULT_LOCAL_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
];

/// Default address the adapter's UDP socket binds to: every interface on the listen port.
pub const DEFAULT_BIND_ADDR: &str = "0.0.0.0:4002";
/// Default destination of the discovery scan.
pub const DEFAULT_MULTICAST_ADDR: &str = "239.255.255.250:4001";
/// Default interval between discovery scans.
pub const DEFAULT_DISCOVERY_INTERVAL: Duration = Duration::from_secs(30);
/// Default interval between state refreshes of every known device.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(15);
/// Default time a command waits for its status reply before it is retried.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(1_000);
/// Default bound on how long startup waits for the first device before reporting readiness.
pub const DEFAULT_DISCOVERY_WAIT: Duration = Duration::from_secs(3);
/// Default number of *extra* status queries before a command is declared failed.
pub const DEFAULT_MAX_RETRIES: u8 = 2;
/// Hard ceiling on the retry budget, so a misconfiguration cannot stall a Request forever.
pub const MAX_RETRY_LIMIT: u8 = 8;
/// Upper bound on simultaneously in-flight commands, so a Request flood cannot grow the
/// correlation table without bound.
pub const MAX_PENDING_COMMANDS: usize = 64;
/// Upper bound on devices whose status-query timing is remembered; the oldest is forgotten first.
const MAX_STATUS_FENCES: usize = 256;

/// Configuration for [`GoveeAdapter`].
///
/// Every field is public because host code reads it, so [`GoveeAdapter::build`] validates the
/// whole value again. Mutating a field after construction therefore cannot smuggle a public host
/// or a zero port past the LAN rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoveeAdapterConfig {
    /// Adapter name; also the leaf of its principal (`/adapters/<name>`).
    pub adapter_name: String,
    /// Path prefix this adapter owns.
    pub owned_prefix: String,
    /// Address the UDP socket binds to.
    pub bind_addr: String,
    /// Destination of the multicast discovery scan.
    pub multicast_addr: String,
    /// UDP port a device accepts commands on.
    pub command_port: u16,
    /// Extra unicast scan destinations probed in addition to the multicast group.
    pub static_targets: Vec<String>,
    /// Interval between discovery scans.
    pub discovery_interval: Duration,
    /// Interval between state refreshes.
    pub poll_interval: Duration,
    /// How long a command waits for its status reply before it is retried.
    pub request_timeout: Duration,
    /// Extra status queries of a command before it is declared failed.
    pub max_retries: u8,
    /// How long startup waits for the first device before reporting readiness.
    pub discovery_wait: Duration,
    /// CIDRs declared as the adapter's only permitted egress.
    pub allowed_cidrs: Vec<String>,
}

impl Default for GoveeAdapterConfig {
    fn default() -> Self {
        Self {
            adapter_name: "govee".to_string(),
            owned_prefix: "/govee".to_string(),
            bind_addr: DEFAULT_BIND_ADDR.to_string(),
            multicast_addr: DEFAULT_MULTICAST_ADDR.to_string(),
            command_port: GOVEE_COMMAND_PORT,
            static_targets: Vec::new(),
            discovery_interval: DEFAULT_DISCOVERY_INTERVAL,
            poll_interval: DEFAULT_POLL_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_retries: DEFAULT_MAX_RETRIES,
            discovery_wait: DEFAULT_DISCOVERY_WAIT,
            allowed_cidrs: DEFAULT_LOCAL_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

impl GoveeAdapterConfig {
    /// Returns the default configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the adapter name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.adapter_name = name.into();
        self
    }

    /// Overrides the owned path prefix.
    #[must_use]
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into().trim_end_matches('/').to_string();
        self
    }

    /// Overrides the address the UDP socket binds to.
    #[must_use]
    pub fn with_bind_addr(mut self, addr: impl Into<String>) -> Self {
        self.bind_addr = addr.into();
        self
    }

    /// Overrides the discovery scan destination.
    #[must_use]
    pub fn with_multicast_addr(mut self, addr: impl Into<String>) -> Self {
        self.multicast_addr = addr.into();
        self
    }

    /// Overrides the UDP port commands are sent to.
    #[must_use]
    pub fn with_command_port(mut self, port: u16) -> Self {
        self.command_port = port;
        self
    }

    /// Adds unicast scan destinations probed in addition to the multicast group.
    #[must_use]
    pub fn with_static_targets<I, S>(mut self, targets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.static_targets = targets.into_iter().map(Into::into).collect();
        self
    }

    /// Overrides the discovery and refresh intervals.
    #[must_use]
    pub fn with_intervals(mut self, discovery: Duration, poll: Duration) -> Self {
        self.discovery_interval = discovery;
        self.poll_interval = poll;
        self
    }

    /// Overrides the per-attempt reply timeout and the retry budget.
    #[must_use]
    pub fn with_request_budget(mut self, timeout: Duration, max_retries: u8) -> Self {
        self.request_timeout = timeout;
        self.max_retries = max_retries;
        self
    }

    /// Overrides how long startup waits for the first device.
    #[must_use]
    pub fn with_discovery_wait(mut self, wait: Duration) -> Self {
        self.discovery_wait = wait;
        self
    }

    /// Overrides the CIDRs declared as permitted egress.
    #[must_use]
    pub fn with_allowed_cidrs<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_cidrs = cidrs.into_iter().map(Into::into).collect();
        self
    }

    fn validate(&self) -> SdkResult<()> {
        if self.adapter_name.trim().is_empty() {
            return Err(SdkError::Protocol(
                "govee adapter_name must not be empty".to_string(),
            ));
        }
        if !self.owned_prefix.starts_with('/') || self.owned_prefix.trim() == "/" {
            return Err(SdkError::Protocol(
                "govee owned_prefix must be an absolute non-root path".to_string(),
            ));
        }
        let bind = parse_socket_addr(&self.bind_addr)?;
        validate_bind_host(&bind.ip().to_string())
            .map_err(|err| SdkError::Protocol(format!("invalid bind address: {err}")))?;
        let scan = parse_socket_addr(&self.multicast_addr)?;
        validate_scan_target_host(&scan.ip().to_string())
            .map_err(|err| SdkError::Protocol(format!("invalid scan target: {err}")))?;
        net_policy::validate_port(scan.port())
            .map_err(|err| SdkError::Protocol(format!("invalid scan port: {err}")))?;
        net_policy::validate_port(self.command_port)
            .map_err(|err| SdkError::Protocol(format!("invalid command port: {err}")))?;
        if self.max_retries > MAX_RETRY_LIMIT {
            return Err(SdkError::Protocol(format!(
                "govee max_retries {} exceeds the limit of {MAX_RETRY_LIMIT}",
                self.max_retries
            )));
        }
        if self.request_timeout.is_zero() {
            return Err(SdkError::Protocol(
                "govee request_timeout must be greater than zero".to_string(),
            ));
        }
        if self.discovery_interval.is_zero() || self.poll_interval.is_zero() {
            return Err(SdkError::Protocol(
                "govee discovery_interval and poll_interval must be greater than zero".to_string(),
            ));
        }
        if self.allowed_cidrs.is_empty() {
            return Err(SdkError::Protocol(
                "govee allowed_cidrs must not be empty".to_string(),
            ));
        }
        for cidr in &self.allowed_cidrs {
            if !is_strictly_local_cidr(cidr) {
                return Err(SdkError::Protocol(format!(
                    "govee allowed CIDR '{cidr}' is not a strictly local range"
                )));
            }
        }
        for raw in &self.static_targets {
            parse_static_target(raw)?;
        }
        Ok(())
    }
}

fn parse_socket_addr(raw: &str) -> SdkResult<SocketAddr> {
    raw.parse::<SocketAddr>()
        .map_err(|err| SdkError::Protocol(format!("invalid socket address '{raw}': {err}")))
}

fn parse_static_target(raw: &str) -> SdkResult<GoveeEndpoint> {
    let addr = parse_socket_addr(raw)?;
    let endpoint = GoveeEndpoint::new(addr.ip().to_string(), addr.port());
    if !endpoint.is_permitted_target() {
        return Err(SdkError::Protocol(format!(
            "static Govee target '{raw}' is neither a local address nor a multicast group"
        )));
    }
    Ok(endpoint)
}

/// Resolves a pure endpoint to a socket address without ever consulting a resolver.
///
/// The host is already a literal by the time the pure core produced it, so a name lookup here
/// would only add a way for a device-supplied string to point somewhere else.
fn socket_addr_of(endpoint: &GoveeEndpoint) -> SdkResult<SocketAddr> {
    let ip = endpoint.host.parse::<IpAddr>().map_err(|err| {
        SdkError::Protocol(format!(
            "invalid Govee endpoint host '{}': {err}",
            endpoint.host
        ))
    })?;
    Ok(SocketAddr::new(ip, endpoint.port))
}

/// What a command's reply resolved to.
enum CommandOutcome {
    /// The device confirmed the command with this fact.
    Confirmed(GoveeFact),
    /// The command failed with this code and message.
    Rejected { code: String, message: String },
}

/// One in-flight command awaiting its status reply.
struct PendingCommand {
    id: u64,
    host: String,
    ticket: CommandTicket,
    slot: Arc<Mutex<Option<oneshot::Sender<CommandOutcome>>>>,
}

/// When one device was last asked for its state without a correlation, and what that means for
/// the replies that follow its latest command.
///
/// Every method takes `now` so the rule is a plain function of the times it is given.
#[derive(Debug, Clone, PartialEq)]
struct StatusFence {
    host: String,
    /// When the latest uncorrelated status query to this device was sent.
    last_query: Option<Instant>,
    /// `last_query` as it stood once the latest command had gone out.
    query_before_command: Option<Instant>,
    /// The latest confirmed command and the instant after which no query sent before it can
    /// still be answered.
    confirmed: Option<(CommandIntent, Instant)>,
}

impl StatusFence {
    fn new(host: &str) -> Self {
        Self {
            host: host.to_string(),
            last_query: None,
            query_before_command: None,
            confirmed: None,
        }
    }

    /// An uncorrelated status query is about to be sent.
    fn query_sent(&mut self, now: Instant) {
        self.last_query = Some(now);
    }

    /// A command's datagram has been sent: every query recorded so far went out before it, and
    /// an earlier command's fence no longer describes the latest command.
    fn command_sent(&mut self) {
        self.query_before_command = self.last_query;
        self.confirmed = None;
    }

    /// The latest command was confirmed as `intent`. A fence is kept only while a query sent
    /// before the command could still be answered: a reply later than `window` counts as lost,
    /// exactly as it does for a command attempt.
    fn command_confirmed(&mut self, intent: &CommandIntent, window: Duration, now: Instant) {
        self.confirmed = self
            .query_before_command
            .and_then(|sent| sent.checked_add(window))
            .filter(|until| *until > now)
            .map(|until| (intent.clone(), until));
    }

    /// The confirmed intent a status reply arriving `now` must be fenced by, if any.
    fn fence(&mut self, now: Instant) -> Option<CommandIntent> {
        match &self.confirmed {
            Some((intent, until)) if *until > now => Some(intent.clone()),
            Some(_) => {
                self.confirmed = None;
                None
            }
            None => None,
        }
    }
}

/// The result of performing one reducer step's effects.
enum Applied {
    /// Effects were performed and nothing needs answering.
    None,
    /// A Request was confirmed with this fact.
    Confirmed(GoveeFact),
    /// A Request was rejected with this code and message.
    Rejected { code: String, message: String },
}

/// Who is performing a step's effects.
#[derive(Clone, Copy)]
enum ApplyMode {
    /// A Request handler: a status query is sent and its reply awaited.
    Handler,
    /// The receive loop: datagrams are fire-and-forget, because awaiting one here would deadlock
    /// the only task that can receive it.
    Loop,
}

/// Shared effect state: the pure codec plus the transport it drives.
struct GoveeShell {
    config: GoveeAdapterConfig,
    codec: RwLock<GoveeCodec>,
    socket: OnceCell<Arc<UdpSocket>>,
    pending: Mutex<Vec<PendingCommand>>,
    fences: Mutex<Vec<StatusFence>>,
    next_command_id: AtomicU64,
    static_targets: Vec<GoveeEndpoint>,
    discovered_tx: watch::Sender<bool>,
}

impl GoveeShell {
    fn new(
        config: GoveeAdapterConfig,
        static_targets: Vec<GoveeEndpoint>,
        discovered_tx: watch::Sender<bool>,
    ) -> Self {
        let codec = GoveeCodec::new(config.owned_prefix.clone(), config.command_port);
        Self {
            config,
            codec: RwLock::new(codec),
            socket: OnceCell::new(),
            pending: Mutex::new(Vec::new()),
            fences: Mutex::new(Vec::new()),
            next_command_id: AtomicU64::new(1),
            static_targets,
            discovered_tx,
        }
    }

    fn reduce(&self, input: GoveeInput) -> Vec<GoveeEffect> {
        self.codec.write().reduce(input)
    }

    fn mark_discovered(&self) {
        let _ = self.discovered_tx.send(true);
    }

    /// Binds the shared socket on first use and returns it.
    async fn socket(&self) -> SdkResult<Arc<UdpSocket>> {
        let socket = self
            .socket
            .get_or_try_init(|| async {
                let addr = parse_socket_addr(&self.config.bind_addr)?;
                let socket = UdpSocket::bind(addr).await?;
                socket.set_broadcast(true)?;
                Ok::<Arc<UdpSocket>, SdkError>(Arc::new(socket))
            })
            .await?;
        Ok(Arc::clone(socket))
    }

    /// Every destination one discovery step probes.
    fn discovery_endpoints(&self) -> Vec<GoveeEndpoint> {
        let mut endpoints = Vec::with_capacity(self.static_targets.len().saturating_add(1));
        if let Ok(addr) = self.config.multicast_addr.parse::<SocketAddr>() {
            endpoints.push(GoveeEndpoint::new(addr.ip().to_string(), addr.port()));
        }
        endpoints.extend(self.static_targets.iter().cloned());
        endpoints
    }

    fn register_pending(
        &self,
        host: &str,
        ticket: CommandTicket,
        slot: Arc<Mutex<Option<oneshot::Sender<CommandOutcome>>>>,
    ) -> SdkResult<u64> {
        let mut guard = self.pending.lock();
        if guard.len() >= MAX_PENDING_COMMANDS {
            return Err(SdkError::Protocol(
                "too many in-flight Govee commands".to_string(),
            ));
        }
        let id = self.next_command_id.fetch_add(1, Ordering::Relaxed);
        guard.push(PendingCommand {
            id,
            host: host.to_string(),
            ticket,
            slot,
        });
        Ok(id)
    }

    fn remove_pending(&self, id: u64) {
        self.pending.lock().retain(|pending| pending.id != id);
    }

    /// Claims the in-flight command a status datagram answers, if any.
    fn take_pending(&self, host: &str) -> Option<PendingCommand> {
        let mut guard = self.pending.lock();
        let index = guard.iter().position(|pending| pending.host == host)?;
        Some(guard.remove(index))
    }

    /// Runs `step` on the status-query record of `host`, creating it if needed.
    fn with_fence<T>(&self, host: &str, step: impl FnOnce(&mut StatusFence) -> T) -> T {
        let mut guard = self.fences.lock();
        let index = match guard.iter().position(|fence| fence.host == host) {
            Some(index) => index,
            None => {
                if guard.len() >= MAX_STATUS_FENCES {
                    guard.remove(0);
                }
                guard.push(StatusFence::new(host));
                guard.len().saturating_sub(1)
            }
        };
        match guard.get_mut(index) {
            Some(fence) => step(fence),
            None => step(&mut StatusFence::new(host)),
        }
    }

    /// Returns a copy of the ticket of the in-flight command for `host`, if any.
    fn pending_ticket(&self, host: &str) -> Option<CommandTicket> {
        self.pending
            .lock()
            .iter()
            .find(|pending| pending.host == host)
            .map(|pending| pending.ticket.clone())
    }
}

/// Configured Govee local LAN Adapter wrapping a runnable [`AdapterApp`].
pub struct GoveeAdapter {
    app: Arc<AdapterApp>,
    discovered_rx: watch::Receiver<bool>,
}

impl GoveeAdapter {
    /// Builds a validated [`GoveeAdapter`] and its underlying [`AdapterApp`].
    ///
    /// # Errors
    ///
    /// [`SdkError`] from configuration validation, schema validation or app construction.
    pub fn build(config: GoveeAdapterConfig) -> SdkResult<Self> {
        config.validate()?;

        let mut static_targets = Vec::with_capacity(config.static_targets.len());
        for raw in &config.static_targets {
            static_targets.push(parse_static_target(raw)?);
        }

        let prefix = config.owned_prefix.trim_end_matches('/').to_string();
        let request_glob = format!("{prefix}/**");
        let (discovered_tx, discovered_rx) = watch::channel(false);
        let shell = Arc::new(GoveeShell::new(
            config.clone(),
            static_targets,
            discovered_tx,
        ));

        let registered = govee_schemas();
        validate_schemas(&registered)?;
        let names = govee_schema_names();

        let mut builder = AdapterApp::builder(config.adapter_name.clone(), &prefix)?
            .egress_local_only(config.allowed_cidrs.clone())
            .register_schemas(registered)
            .emit_schemas(names.clone())
            .accept_schemas(names)
            .allow_mount(&request_glob)?;

        {
            let shell = Arc::clone(&shell);
            builder = builder.on_request_typed::<SwitchState, _, _>(
                &request_glob,
                move |req, desired| {
                    let shell = Arc::clone(&shell);
                    async move {
                        let input = GoveeInput::TurnRequest {
                            path: req.path().as_str().to_string(),
                            on: desired.on,
                        };
                        handle_request(req, input, &shell).await
                    }
                },
            )?;
        }

        {
            let shell = Arc::clone(&shell);
            builder = builder.on_request_typed::<BrightnessState, _, _>(
                &request_glob,
                move |req, desired| {
                    let shell = Arc::clone(&shell);
                    async move {
                        let input = GoveeInput::BrightnessRequest {
                            path: req.path().as_str().to_string(),
                            level: desired.level,
                        };
                        handle_request(req, input, &shell).await
                    }
                },
            )?;
        }

        {
            let shell = Arc::clone(&shell);
            builder = builder.on_request_typed::<ColorState, _, _>(
                &request_glob,
                move |req, desired| {
                    let shell = Arc::clone(&shell);
                    async move {
                        let input = GoveeInput::ColorRequest {
                            path: req.path().as_str().to_string(),
                            hue: desired.hue,
                            saturation: desired.saturation,
                        };
                        handle_request(req, input, &shell).await
                    }
                },
            )?;
        }

        {
            let shell = Arc::clone(&shell);
            builder = builder.on_request_typed::<ColorTempState, _, _>(
                &request_glob,
                move |req, desired| {
                    let shell = Arc::clone(&shell);
                    async move {
                        let input = GoveeInput::ColorTempRequest {
                            path: req.path().as_str().to_string(),
                            kelvin: desired.kelvin,
                        };
                        handle_request(req, input, &shell).await
                    }
                },
            )?;
        }

        let app = builder
            .on_init(move |rt| {
                let shell = Arc::clone(&shell);
                async move { run_init(rt, shell).await }
            })
            .build()?;

        Ok(Self {
            app: Arc::new(app),
            discovered_rx,
        })
    }

    /// Returns the underlying runnable [`AdapterApp`] for mounting on a supervisor or
    /// [`TestHarness`](totem_adapter_sdk::TestHarness).
    #[must_use]
    pub fn app(&self) -> Arc<AdapterApp> {
        Arc::clone(&self.app)
    }

    /// Waits until at least one device has been discovered and mounted.
    ///
    /// # Errors
    ///
    /// [`SdkError::Disconnected`] if the adapter stops before discovering a device.
    pub async fn wait_discovered(&self) -> SdkResult<()> {
        let mut rx = self.discovered_rx.clone();
        loop {
            if *rx.borrow() {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                return Err(SdkError::Disconnected(
                    "govee adapter stopped before discovering a device".to_string(),
                ));
            }
        }
    }
}

fn schema_name(schema: GoveeSchema) -> SchemaName {
    match schema {
        GoveeSchema::Switch => totem_adapter_sdk::schemas::switch(),
        GoveeSchema::Brightness => totem_adapter_sdk::schemas::brightness(),
        GoveeSchema::Color => color(),
        GoveeSchema::ColorTemp => totem_adapter_sdk::schemas::color_temp(),
    }
}

fn emit_fact(handle: &ThingHandle, path: &str, fact: &GoveeFact) {
    let outcome = match fact {
        GoveeFact::Switch(state) => handle.emit_typed(state),
        GoveeFact::Brightness(state) => handle.emit_typed(state),
        GoveeFact::Color(state) => handle.emit_typed(state),
        GoveeFact::ColorTemp(state) => handle.emit_typed(state),
    };
    if let Err(err) = outcome {
        tracing::warn!(path = %path, error = %err, "Could not publish a Govee reading");
    }
}

fn confirm(req: &RequestContext, fact: &GoveeFact) -> SdkResult<HandlerResponse> {
    match fact {
        GoveeFact::Switch(state) => {
            let _ = req.emit_typed_fact_caused_by(state);
            HandlerResponse::typed(state)
        }
        GoveeFact::Brightness(state) => {
            let _ = req.emit_typed_fact_caused_by(state);
            HandlerResponse::typed(state)
        }
        GoveeFact::Color(state) => {
            let _ = req.emit_typed_fact_caused_by(state);
            HandlerResponse::typed(state)
        }
        GoveeFact::ColorTemp(state) => {
            let _ = req.emit_typed_fact_caused_by(state);
            HandlerResponse::typed(state)
        }
    }
}

async fn send_datagram(
    socket: &UdpSocket,
    endpoint: &GoveeEndpoint,
    bytes: &[u8],
) -> SdkResult<()> {
    let addr = socket_addr_of(endpoint)?;
    socket.send_to(bytes, addr).await?;
    Ok(())
}

/// Performs one reducer step's effects, in order.
///
/// No codec lock is held across any of this. One failed mount is isolated: it is logged, the
/// codec is told to forget that path so it stops believing the Thing is mounted, and the rest of
/// the batch still runs.
async fn apply_effects(
    shell: &GoveeShell,
    rt: &AdapterRuntime,
    mode: ApplyMode,
    effects: Vec<GoveeEffect>,
) -> SdkResult<Applied> {
    for effect in effects {
        match effect {
            GoveeEffect::MountThing { path, schemas } => {
                let names: Vec<SchemaName> = schemas.into_iter().map(schema_name).collect();
                match rt.mount_thing(&path, names.clone(), names) {
                    Ok(_) => shell.mark_discovered(),
                    Err(err) => {
                        tracing::warn!(
                            path = %path,
                            error = %err,
                            "Could not add a Govee device to the hub; skipping it"
                        );
                        let _ = shell.reduce(GoveeInput::Forget { path });
                    }
                }
            }
            GoveeEffect::EmitFact { path, fact } => match rt.thing(&path) {
                Some(handle) => emit_fact(&handle, &path, &fact),
                None => tracing::warn!(
                    path = %path,
                    "A Govee reading has no device in the hub; skipping it"
                ),
            },
            GoveeEffect::SendDatagram {
                endpoint,
                bytes,
                command,
                status_query,
            } => match (mode, command) {
                (ApplyMode::Handler, Some(ticket)) => {
                    return run_command(shell, rt, &endpoint, &bytes, ticket).await;
                }
                (_, command) => {
                    if command.is_some() {
                        tracing::warn!(
                            "Govee command datagram outside a Request context; sending without awaiting a reply"
                        );
                    }
                    let socket = shell.socket().await?;
                    if status_query && command.is_none() {
                        // Recorded before the send, so a reply can never precede its record.
                        shell.with_fence(&endpoint.host, |fence| fence.query_sent(Instant::now()));
                    }
                    if let Err(err) = send_datagram(&socket, &endpoint, &bytes).await {
                        tracing::warn!(
                            endpoint = %endpoint.key(),
                            error = %err,
                            "failed to send Govee datagram"
                        );
                    }
                }
            },
            GoveeEffect::Confirmed { fact } => return Ok(Applied::Confirmed(fact)),
            GoveeEffect::Rejected { code, message } => {
                return Ok(Applied::Rejected { code, message })
            }
        }
    }
    Ok(Applied::None)
}

/// Sends one status query and waits for the device's own reply, retrying within the configured
/// budget.
///
/// The reply is never awaited by this task: the receive loop reduces it and resolves the one-shot
/// slot, so a device that answers is confirmed by what it actually reported.
async fn run_command(
    shell: &GoveeShell,
    rt: &AdapterRuntime,
    endpoint: &GoveeEndpoint,
    bytes: &[u8],
    ticket: CommandTicket,
) -> SdkResult<Applied> {
    let socket = shell.socket().await?;
    // The command datagram itself went out just before this status query.
    shell.with_fence(&endpoint.host, StatusFence::command_sent);
    let (tx, mut rx) = oneshot::channel::<CommandOutcome>();
    let slot = Arc::new(Mutex::new(Some(tx)));
    let id = shell.register_pending(&endpoint.host, ticket.clone(), Arc::clone(&slot))?;

    let mut attempt = 0u8;
    let outcome = loop {
        if let Err(err) = send_datagram(&socket, endpoint, bytes).await {
            tracing::warn!(
                endpoint = %endpoint.key(),
                error = %err,
                "failed to send a Govee status query"
            );
        }
        match tokio::time::timeout(shell.config.request_timeout, &mut rx).await {
            Ok(Ok(outcome)) => break Some(outcome),
            Ok(Err(_)) => break None,
            Err(_) => {
                attempt = attempt.saturating_add(1);
                if attempt > shell.config.max_retries {
                    break None;
                }
            }
        }
    };
    shell.remove_pending(id);

    if let Some(outcome) = outcome {
        return Ok(match outcome {
            CommandOutcome::Confirmed(fact) => Applied::Confirmed(fact),
            CommandOutcome::Rejected { code, message } => Applied::Rejected { code, message },
        });
    }

    let effects = shell.reduce(GoveeInput::CommandFailed {
        path: ticket.path.clone(),
        intent: ticket.intent.clone(),
        reason: CommandFailure::Timeout,
    });
    // Boxed: `apply_effects` calls this function, so the cycle needs one level of indirection.
    Box::pin(apply_effects(shell, rt, ApplyMode::Loop, effects)).await
}

/// Reduces one received datagram and performs whatever it means.
async fn handle_datagram(shell: &GoveeShell, rt: &AdapterRuntime, bytes: &[u8], from: SocketAddr) {
    let decoded = match decode_datagram(bytes) {
        Ok(decoded) => decoded,
        Err(err) => {
            tracing::debug!(error = %err, "ignoring unparseable Govee datagram");
            return;
        }
    };
    let endpoint = GoveeEndpoint::new(from.ip().to_string(), from.port());
    if !endpoint.is_local() {
        tracing::warn!(
            endpoint = %endpoint.key(),
            "ignoring a Govee datagram from a non-local address"
        );
        return;
    }

    let effects = match decoded {
        GoveeDatagram::Scan(reply) => shell.reduce(GoveeInput::ScanReply { endpoint, reply }),
        GoveeDatagram::Status(status) => {
            if let Some(ticket) = shell.pending_ticket(&endpoint.host) {
                let effects = shell.reduce(GoveeInput::CommandReply {
                    path: ticket.path.clone(),
                    intent: ticket.intent.clone(),
                    status,
                });
                let outcome = match apply_effects(shell, rt, ApplyMode::Loop, effects).await {
                    // A Govee status reply confirms a command only when it reports the requested
                    // state. An older reply is dropped and the handler keeps waiting for the
                    // status query it sent after the command.
                    Ok(Applied::None) => return,
                    Ok(Applied::Confirmed(fact)) => CommandOutcome::Confirmed(fact),
                    Ok(Applied::Rejected { code, message }) => {
                        CommandOutcome::Rejected { code, message }
                    }
                    Err(err) => CommandOutcome::Rejected {
                        code: err.error_code().to_string(),
                        message: err.to_string(),
                    },
                };
                if let Some(pending) = shell.take_pending(&endpoint.host) {
                    if matches!(outcome, CommandOutcome::Confirmed(_)) {
                        let window = shell.config.request_timeout;
                        shell.with_fence(&endpoint.host, |fence| {
                            fence.command_confirmed(&pending.ticket.intent, window, Instant::now());
                        });
                    }
                    let mut slot = pending.slot.lock();
                    if let Some(sender) = slot.take() {
                        let _ = sender.send(outcome);
                    }
                }
                return;
            }
            match shell.with_fence(&endpoint.host, |fence| fence.fence(Instant::now())) {
                Some(confirmed) => shell.reduce(GoveeInput::FencedStatusReply {
                    endpoint,
                    status,
                    confirmed,
                }),
                None => shell.reduce(GoveeInput::StatusReply { endpoint, status }),
            }
        }
        GoveeDatagram::Unknown => return,
    };

    if let Err(err) = apply_effects(shell, rt, ApplyMode::Loop, effects).await {
        tracing::warn!(error = %err, "failed to apply Govee effects");
    }
}

/// The single task owning the socket: receive, scan and refresh.
async fn run_io_loop(rt: AdapterRuntime, shell: Arc<GoveeShell>) -> SdkResult<()> {
    let socket = shell.socket().await?;
    let mut buffer = vec![0u8; MAX_DATAGRAM_BYTES];
    let discovery_period = shell.config.discovery_interval;
    let poll_period = shell.config.poll_interval;
    // `interval` fires its first tick immediately; startup already scanned once, so both loops
    // start after a full period to avoid a duplicate probe racing the first Request.
    let mut discovery = tokio::time::interval_at(
        tokio::time::Instant::now() + discovery_period,
        discovery_period,
    );
    let mut poll = tokio::time::interval_at(tokio::time::Instant::now() + poll_period, poll_period);
    discovery.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut shutdown = rt.shutdown();
    let mut quiet = totem_adapter_sdk::QuietPolls::default();

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = discovery.tick() => {
                let effects = shell.reduce(GoveeInput::Discover {
                    endpoints: shell.discovery_endpoints(),
                });
                if let Err(err) = apply_effects(&shell, &rt, ApplyMode::Loop, effects).await {
                    tracing::warn!(error = %err, "Govee discovery step failed");
                }
            }
            _ = poll.tick() => {
                if quiet.polled() {
                    rt.not_connected("no device answered");
                }
                let effects = shell.reduce(GoveeInput::PollTick);
                if let Err(err) = apply_effects(&shell, &rt, ApplyMode::Loop, effects).await {
                    tracing::warn!(error = %err, "Govee refresh step failed");
                }
            }
            received = socket.recv_from(&mut buffer) => {
                match received {
                    Ok((len, from)) => {
                        let Some(bytes) = buffer.get(..len) else {
                            continue;
                        };
                        quiet.heard();
                        rt.connected();
                        handle_datagram(&shell, &rt, bytes, from).await;
                    }
                    Err(err) => {
                        rt.not_connected(&err);
                        tracing::warn!(error = %err, "Govee socket receive failed");
                    }
                }
            }
        }
    }
    Ok(())
}

/// Startup: bind, start the receive loop, scan once, then wait a bounded time for a device.
async fn run_init(rt: AdapterRuntime, shell: Arc<GoveeShell>) -> SdkResult<()> {
    shell.socket().await?;

    let loop_rt = rt.clone();
    let loop_shell = Arc::clone(&shell);
    tokio::spawn(async move {
        let report_rt = loop_rt.clone();
        if let Err(err) = run_io_loop(loop_rt, loop_shell).await {
            tracing::warn!(error = %err, "The connection to Govee devices stopped with an error");
            report_rt.not_connected(&err);
        }
    });

    let effects = shell.reduce(GoveeInput::Discover {
        endpoints: shell.discovery_endpoints(),
    });
    apply_effects(&shell, &rt, ApplyMode::Loop, effects).await?;

    let mut discovered = shell.discovered_tx.subscribe();
    let wait = shell.config.discovery_wait;
    let mut shutdown = rt.shutdown();
    tokio::select! {
        _ = tokio::time::timeout(wait, async {
            loop {
                if *discovered.borrow() {
                    break;
                }
                if discovered.changed().await.is_err() {
                    break;
                }
            }
        }) => {}
        changed = shutdown.changed() => {
            let _ = changed;
        }
    }
    Ok(())
}

async fn handle_request(
    req: RequestContext,
    input: GoveeInput,
    shell: &GoveeShell,
) -> SdkResult<HandlerResponse> {
    let effects = shell.reduce(input);
    match apply_effects(shell, &req.runtime, ApplyMode::Handler, effects).await? {
        Applied::Confirmed(fact) => confirm(&req, &fact),
        Applied::Rejected { code, message } => Err(SdkError::handler(code, message)),
        Applied::None => Err(SdkError::Protocol(
            "govee request produced no confirmation".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_adapter_sdk::totem_core::{Adapter, EgressRule, SandboxCapability};

    #[test]
    fn manifest_declares_local_egress_and_no_secret() {
        let adapter = GoveeAdapter::build(GoveeAdapterConfig::new()).expect("builds");
        let app = adapter.app();
        let manifest = app.manifest();
        assert_eq!(manifest.name, "govee");
        assert_eq!(manifest.owned_prefix.as_str(), "/govee");
        assert!(manifest
            .sandbox
            .iter()
            .any(|cap| matches!(cap, SandboxCapability::Egress(EgressRule::LocalOnly { .. }))));
        assert!(
            !manifest
                .sandbox
                .iter()
                .any(|cap| matches!(cap, SandboxCapability::Secret(_))),
            "the Govee LAN protocol has no credential to declare"
        );
    }

    #[test]
    fn manifest_declares_the_four_schemas_it_owns() {
        let adapter = GoveeAdapter::build(GoveeAdapterConfig::new()).expect("builds");
        let app = adapter.app();
        let manifest = app.manifest();
        for list in [&manifest.schemas_emitted, &manifest.schemas_accepted] {
            let names: Vec<&str> = list.iter().map(|name| name.as_str()).collect();
            for expected in ["switch@1", "brightness@1", "color@1", "color_temp@1"] {
                assert!(names.contains(&expected), "missing {expected}");
            }
        }
    }

    #[test]
    fn rejects_invalid_configuration() {
        assert!(GoveeAdapter::build(GoveeAdapterConfig::new().with_name("  ")).is_err());
        assert!(GoveeAdapter::build(GoveeAdapterConfig::new().with_owned_prefix("govee")).is_err());
        assert!(GoveeAdapter::build(GoveeAdapterConfig::new().with_owned_prefix("/")).is_err());
        assert!(
            GoveeAdapter::build(GoveeAdapterConfig::new().with_bind_addr("not-an-address"))
                .is_err()
        );
        assert!(GoveeAdapter::build(GoveeAdapterConfig::new().with_command_port(0)).is_err());
        assert!(GoveeAdapter::build(
            GoveeAdapterConfig::new().with_request_budget(Duration::from_millis(10), 99)
        )
        .is_err());
        assert!(GoveeAdapter::build(
            GoveeAdapterConfig::new().with_request_budget(Duration::ZERO, 1)
        )
        .is_err());
        assert!(GoveeAdapter::build(
            GoveeAdapterConfig::new().with_allowed_cidrs(Vec::<String>::new())
        )
        .is_err());
        assert!(
            GoveeAdapter::build(GoveeAdapterConfig::new().with_allowed_cidrs(["0.0.0.0/0"]))
                .is_err(),
            "a public egress CIDR is refused"
        );
    }

    #[test]
    fn a_public_static_target_is_refused() {
        assert!(GoveeAdapter::build(
            GoveeAdapterConfig::new().with_static_targets(["203.0.113.9:4001"])
        )
        .is_err());
    }

    #[test]
    fn static_targets_and_the_multicast_group_are_accepted() {
        let adapter = GoveeAdapter::build(
            GoveeAdapterConfig::new().with_static_targets(["127.0.0.1:4001", "192.168.1.9:4001"]),
        )
        .expect("builds");
        assert_eq!(adapter.app().manifest().name, "govee");
    }

    #[test]
    fn a_fence_covers_a_query_sent_before_the_command_until_it_counts_as_lost() {
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let window = Duration::from_millis(1_000);
        let off = CommandIntent::Switch { on: false };
        let mut fence = StatusFence::new("192.168.1.44");

        fence.query_sent(at(0));
        fence.command_sent();
        fence.command_confirmed(&off, window, at(40));
        assert_eq!(fence.fence(at(50)), Some(off.clone()));
        assert_eq!(fence.fence(at(999)), Some(off.clone()));
        assert_eq!(
            fence.fence(at(1_000)),
            None,
            "that query's reply now counts as lost"
        );
        assert_eq!(fence.fence(at(50)), None, "an expired fence is forgotten");
    }

    #[test]
    fn no_fence_without_a_recent_query_before_the_command() {
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let window = Duration::from_millis(1_000);
        let off = CommandIntent::Switch { on: false };

        let mut never_queried = StatusFence::new("192.168.1.44");
        never_queried.command_sent();
        never_queried.command_confirmed(&off, window, at(10));
        assert_eq!(never_queried.fence(at(20)), None);

        let mut long_ago = StatusFence::new("192.168.1.44");
        long_ago.query_sent(at(0));
        long_ago.command_sent();
        long_ago.command_confirmed(&off, window, at(5_000));
        assert_eq!(long_ago.fence(at(5_010)), None);

        // A query sent after the command answers with the commanded state; it needs no fence.
        let mut after = StatusFence::new("192.168.1.44");
        after.command_sent();
        after.query_sent(at(5));
        after.command_confirmed(&off, window, at(10));
        assert_eq!(after.fence(at(20)), None);
    }

    #[test]
    fn the_next_command_replaces_the_previous_fence() {
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let window = Duration::from_millis(1_000);
        let mut fence = StatusFence::new("192.168.1.44");
        fence.query_sent(at(0));
        fence.command_sent();
        fence.command_confirmed(&CommandIntent::Switch { on: false }, window, at(10));
        fence.command_sent();
        assert_eq!(fence.fence(at(20)), None);
        fence.command_confirmed(&CommandIntent::Switch { on: true }, window, at(30));
        assert_eq!(
            fence.fence(at(40)),
            Some(CommandIntent::Switch { on: true })
        );
    }

    #[test]
    fn a_public_scan_target_is_refused() {
        assert!(GoveeAdapter::build(
            GoveeAdapterConfig::new().with_multicast_addr("203.0.113.5:4001")
        )
        .is_err());
    }
}
