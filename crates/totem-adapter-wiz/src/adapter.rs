//! Imperative shell for the WiZ LAN UDP adapter.
//!
//! Everything here is effect: binding a UDP socket, broadcasting the discovery question, sending
//! command datagrams, waiting for a reply under a bounded retry budget, mounting Things and
//! publishing facts. Every decision comes from [`crate::codec`]; this module never encodes or
//! interprets a datagram itself.
//!
//! # No credentials, zero cloud
//!
//! The WiZ LAN protocol has no authentication: any host on the same link can talk to a device,
//! and no cloud round trip is involved. The adapter declares no secret and only
//! `EgressRule::LocalOnly` egress, and the pure core refuses to record or send to any address
//! that is not private, loopback or link-local (the discovery broadcast aside).
//!
//! # One socket, one loop
//!
//! One [`UdpSocket`] on an ephemeral port is bound once and shared, with broadcast allowed. A
//! device answers the port a question came from, so nothing else on the computer needs to give
//! up a fixed port. Exactly one task owns the receive loop, the periodic discovery and the
//! periodic refresh. A Request handler sends the `setPilot` change and a `getPilot` question, and
//! waits on a one-shot channel the receive loop resolves with the device's own state, so a
//! command is confirmed by what the device reports, not by an optimistic guess. Each attempt
//! sends both again, so a lost change is retried as well as a lost answer.
//!
//! # Late replies never overwrite a confirmation
//!
//! A `getPilot` reply does not say which question it answers. If a refresh went out before a
//! command and its reply arrives after the reply that confirmed the command, it describes the
//! device before the command. The shell records when each uncorrelated question was sent; once
//! a command is confirmed, and for as long as a question sent before it could still be answered
//! (`request_timeout`), replies go to the codec as [`WizInput::FencedPilotReply`], which drops one
//! that contradicts the confirmed state.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, watch, OnceCell};
use totem_adapter_sdk::schemas::{BrightnessState, ColorRequest, ColorTempState, SwitchState};
use totem_adapter_sdk::totem_core::{is_strictly_local_cidr, SchemaName};
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult, ThingHandle,
};

use crate::codec::{
    decode_datagram, CommandFailure, CommandIntent, CommandTicket, WizCodec, WizDatagram,
    WizEffect, WizFact, WizInput, WizSchema,
};
use crate::net_policy::{
    validate_bind_host, validate_broadcast_host, validate_port, WizEndpoint, MAX_DATAGRAM_BYTES,
};
use crate::schemas::{color, validate_schemas, wiz_schema_names, wiz_schemas};

/// Default strictly local CIDRs permitted for WiZ LAN communication.
pub const DEFAULT_LOCAL_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
];

/// Default address the UDP socket binds to: every interface, on a port the system picks.
pub const DEFAULT_BIND_ADDR: &str = "0.0.0.0:0";
/// Default destination of the discovery question.
pub const DEFAULT_BROADCAST_ADDR: &str = "255.255.255.255:38899";
/// Default interval between discovery questions.
pub const DEFAULT_DISCOVERY_INTERVAL: Duration = Duration::from_secs(30);
/// Default interval between state refreshes of every known device.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(15);
/// Default time a command waits for its state reply before it is retried.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(750);
/// Default bound on how long startup waits for the first device.
pub const DEFAULT_DISCOVERY_WAIT: Duration = Duration::from_secs(2);
/// Default number of *extra* attempts before a command is declared failed.
pub const DEFAULT_MAX_RETRIES: u8 = 2;
/// Hard ceiling on the retry budget.
pub const MAX_RETRY_LIMIT: u8 = 8;
/// Upper bound on simultaneously in-flight commands.
pub const MAX_PENDING_COMMANDS: usize = 64;
/// Upper bound on devices whose question timing is remembered; the oldest is forgotten first.
const MAX_STATUS_FENCES: usize = 256;
/// Upper bound on lights the person may enter.
pub const MAX_ENTERED_LIGHTS: usize = 256;

/// Configuration for [`WizAdapter`].
///
/// Every field is public, so [`WizAdapter::build`] validates the whole value again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WizAdapterConfig {
    /// Adapter name; also the leaf of its principal (`/adapters/<name>`).
    pub adapter_name: String,
    /// Path prefix this adapter owns.
    pub owned_prefix: String,
    /// Address the UDP socket binds to.
    pub bind_addr: String,
    /// Destination of the discovery question.
    pub broadcast_addr: String,
    /// Extra unicast destinations asked in addition to the broadcast.
    pub static_targets: Vec<String>,
    /// Lights the person entered, as the id each is kept by and its `address:port`: each is
    /// listed from the start under `<owned_prefix>/<id>`, before it answers, and asked directly.
    pub entered_lights: Vec<(String, String)>,
    /// Interval between discovery questions.
    pub discovery_interval: Duration,
    /// Interval between state refreshes.
    pub poll_interval: Duration,
    /// How long a command waits for its state reply before it is retried.
    pub request_timeout: Duration,
    /// Extra attempts of a command before it is declared failed.
    pub max_retries: u8,
    /// How long startup waits for the first device.
    pub discovery_wait: Duration,
    /// CIDRs declared as the adapter's only permitted egress.
    pub allowed_cidrs: Vec<String>,
}

impl Default for WizAdapterConfig {
    fn default() -> Self {
        Self {
            adapter_name: "wiz".to_string(),
            owned_prefix: "/wiz".to_string(),
            bind_addr: DEFAULT_BIND_ADDR.to_string(),
            broadcast_addr: DEFAULT_BROADCAST_ADDR.to_string(),
            static_targets: Vec::new(),
            entered_lights: Vec::new(),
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

impl WizAdapterConfig {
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

    /// Overrides the discovery destination.
    #[must_use]
    pub fn with_broadcast_addr(mut self, addr: impl Into<String>) -> Self {
        self.broadcast_addr = addr.into();
        self
    }

    /// Adds unicast destinations asked in addition to the broadcast.
    #[must_use]
    pub fn with_static_targets<I, S>(mut self, targets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.static_targets = targets.into_iter().map(Into::into).collect();
        self
    }

    /// Lights the person entered, as `(id, "address:port")`.
    #[must_use]
    pub fn with_entered_lights<I>(mut self, lights: I) -> Self
    where
        I: IntoIterator<Item = (String, String)>,
    {
        self.entered_lights = lights.into_iter().collect();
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
        let fail = |message: String| Err(SdkError::Protocol(message));
        if self.adapter_name.trim().is_empty() {
            return fail("wiz adapter_name must not be empty".to_string());
        }
        if !self.owned_prefix.starts_with('/') || self.owned_prefix.trim() == "/" {
            return fail("wiz owned_prefix must be an absolute non-root path".to_string());
        }
        let bind = parse_socket_addr(&self.bind_addr)?;
        if let Err(err) = validate_bind_host(&bind.ip().to_string()) {
            return fail(format!("invalid bind address: {err}"));
        }
        let broadcast = parse_socket_addr(&self.broadcast_addr)?;
        if let Err(err) = validate_broadcast_host(&broadcast.ip().to_string()) {
            return fail(format!("invalid broadcast address: {err}"));
        }
        if let Err(err) = validate_port(broadcast.port()) {
            return fail(format!("invalid broadcast port: {err}"));
        }
        if self.max_retries > MAX_RETRY_LIMIT {
            return fail(format!(
                "wiz max_retries {} exceeds the limit of {MAX_RETRY_LIMIT}",
                self.max_retries
            ));
        }
        if self.request_timeout.is_zero() {
            return fail("wiz request_timeout must be greater than zero".to_string());
        }
        if self.discovery_interval.is_zero() || self.poll_interval.is_zero() {
            return fail(
                "wiz discovery_interval and poll_interval must be greater than zero".to_string(),
            );
        }
        if self.allowed_cidrs.is_empty() {
            return fail("wiz allowed_cidrs must not be empty".to_string());
        }
        for cidr in &self.allowed_cidrs {
            if !is_strictly_local_cidr(cidr) {
                return fail(format!(
                    "wiz allowed CIDR '{cidr}' is not a strictly local range"
                ));
            }
        }
        for raw in &self.static_targets {
            parse_static_target(raw)?;
        }
        if self.entered_lights.len() > MAX_ENTERED_LIGHTS {
            return fail(format!(
                "wiz lists at most {MAX_ENTERED_LIGHTS} entered lights"
            ));
        }
        for (_, raw) in &self.entered_lights {
            parse_light_target(raw)?;
        }
        Ok(())
    }
}

fn parse_socket_addr(raw: &str) -> SdkResult<SocketAddr> {
    raw.trim()
        .parse::<SocketAddr>()
        .map_err(|err| SdkError::Protocol(format!("invalid socket address '{raw}': {err}")))
}

fn parse_static_target(raw: &str) -> SdkResult<WizEndpoint> {
    let addr = parse_socket_addr(raw)?;
    let endpoint = WizEndpoint::new(addr.ip().to_string(), addr.port());
    if !endpoint.is_permitted_target() {
        return Err(SdkError::Protocol(format!(
            "static WiZ target '{raw}' is neither a local address nor the broadcast address"
        )));
    }
    Ok(endpoint)
}

fn parse_light_target(raw: &str) -> SdkResult<WizEndpoint> {
    let addr = parse_socket_addr(raw)?;
    let endpoint = WizEndpoint::new(addr.ip().to_string(), addr.port());
    if !endpoint.is_local() {
        return Err(SdkError::Protocol(format!(
            "entered WiZ light '{raw}' is not one local address"
        )));
    }
    Ok(endpoint)
}

/// Resolves a pure endpoint to a socket address without ever consulting a resolver.
fn socket_addr_of(endpoint: &WizEndpoint) -> SdkResult<SocketAddr> {
    let ip = endpoint.host.parse::<IpAddr>().map_err(|err| {
        SdkError::Protocol(format!(
            "invalid WiZ endpoint host '{}': {err}",
            endpoint.host
        ))
    })?;
    Ok(SocketAddr::new(ip, endpoint.port))
}

/// What a command's reply resolved to.
enum CommandOutcome {
    Confirmed(WizFact),
    Rejected { code: String, message: String },
}

/// One in-flight command awaiting its reply.
struct PendingCommand {
    id: u64,
    key: String,
    ticket: CommandTicket,
    slot: Arc<Mutex<Option<oneshot::Sender<CommandOutcome>>>>,
}

/// When one device was last asked for its state without a correlation, and what that means for
/// the replies that follow its latest command. Every method takes `now`, so the rule is a plain
/// function of the times it is given.
#[derive(Debug, Clone, PartialEq)]
struct StatusFence {
    key: String,
    last_query: Option<Instant>,
    query_before_command: Option<Instant>,
    confirmed: Option<(CommandIntent, Instant)>,
}

impl StatusFence {
    fn new(key: &str) -> Self {
        Self {
            key: key.to_string(),
            last_query: None,
            query_before_command: None,
            confirmed: None,
        }
    }

    fn query_sent(&mut self, now: Instant) {
        self.last_query = Some(now);
    }

    fn command_sent(&mut self) {
        self.query_before_command = self.last_query;
        self.confirmed = None;
    }

    fn command_confirmed(&mut self, intent: &CommandIntent, window: Duration, now: Instant) {
        self.confirmed = self
            .query_before_command
            .and_then(|sent| sent.checked_add(window))
            .filter(|until| *until > now)
            .map(|until| (intent.clone(), until));
    }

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
    None,
    Confirmed(WizFact),
    Rejected { code: String, message: String },
}

/// Who is performing a step's effects.
#[derive(Clone, Copy)]
enum ApplyMode {
    /// A Request handler: a command is sent and its reply awaited.
    Handler,
    /// The receive loop: nothing is awaited, because this task is the one that receives.
    Loop,
}

struct WizShell {
    config: WizAdapterConfig,
    codec: RwLock<WizCodec>,
    socket: OnceCell<Arc<UdpSocket>>,
    pending: Mutex<Vec<PendingCommand>>,
    fences: Mutex<Vec<StatusFence>>,
    next_command_id: AtomicU64,
    discovery_targets: Vec<WizEndpoint>,
    entered: Vec<(String, WizEndpoint)>,
    discovered_tx: watch::Sender<bool>,
}

impl WizShell {
    fn reduce(&self, input: WizInput) -> Vec<WizEffect> {
        self.codec.write().reduce(input)
    }

    fn mark_discovered(&self) {
        let _ = self.discovered_tx.send(true);
    }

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

    fn register_pending(
        &self,
        key: &str,
        ticket: CommandTicket,
        slot: Arc<Mutex<Option<oneshot::Sender<CommandOutcome>>>>,
    ) -> SdkResult<u64> {
        let mut guard = self.pending.lock();
        if guard.len() >= MAX_PENDING_COMMANDS {
            return Err(SdkError::Protocol(
                "too many in-flight WiZ commands".to_string(),
            ));
        }
        let id = self.next_command_id.fetch_add(1, Ordering::Relaxed);
        guard.push(PendingCommand {
            id,
            key: key.to_string(),
            ticket,
            slot,
        });
        Ok(id)
    }

    fn remove_pending(&self, id: u64) {
        self.pending.lock().retain(|pending| pending.id != id);
    }

    fn take_pending(&self, key: &str) -> Option<PendingCommand> {
        let mut guard = self.pending.lock();
        let index = guard.iter().position(|pending| pending.key == key)?;
        Some(guard.remove(index))
    }

    fn pending_ticket(&self, key: &str) -> Option<CommandTicket> {
        self.pending
            .lock()
            .iter()
            .find(|pending| pending.key == key)
            .map(|pending| pending.ticket.clone())
    }

    fn with_fence<T>(&self, key: &str, step: impl FnOnce(&mut StatusFence) -> T) -> T {
        let mut guard = self.fences.lock();
        let index = match guard.iter().position(|fence| fence.key == key) {
            Some(index) => index,
            None => {
                if guard.len() >= MAX_STATUS_FENCES {
                    guard.remove(0);
                }
                guard.push(StatusFence::new(key));
                guard.len().saturating_sub(1)
            }
        };
        match guard.get_mut(index) {
            Some(fence) => step(fence),
            None => step(&mut StatusFence::new(key)),
        }
    }

    /// Resolves the in-flight command for `key` with `outcome`, fencing on a confirmation.
    fn resolve(&self, key: &str, outcome: CommandOutcome) {
        if let Some(pending) = self.take_pending(key) {
            if matches!(outcome, CommandOutcome::Confirmed(_)) {
                let window = self.config.request_timeout;
                self.with_fence(key, |fence| {
                    fence.command_confirmed(&pending.ticket.intent, window, Instant::now());
                });
            }
            if let Some(sender) = pending.slot.lock().take() {
                let _ = sender.send(outcome);
            }
        }
    }
}

/// Configured WiZ LAN adapter wrapping a runnable [`AdapterApp`].
pub struct WizAdapter {
    app: Arc<AdapterApp>,
    discovered_rx: watch::Receiver<bool>,
}

impl WizAdapter {
    /// Builds a validated [`WizAdapter`] and its underlying [`AdapterApp`].
    ///
    /// # Errors
    ///
    /// [`SdkError`] from configuration validation, schema validation or app construction.
    pub fn build(config: WizAdapterConfig) -> SdkResult<Self> {
        config.validate()?;

        let mut discovery_targets = Vec::new();
        let broadcast = parse_socket_addr(&config.broadcast_addr)?;
        discovery_targets.push(WizEndpoint::new(
            broadcast.ip().to_string(),
            broadcast.port(),
        ));
        for raw in &config.static_targets {
            let endpoint = parse_static_target(raw)?;
            if !discovery_targets.contains(&endpoint) {
                discovery_targets.push(endpoint);
            }
        }
        // A light entered by its address is asked directly, as well as found on its own.
        let mut entered = Vec::with_capacity(config.entered_lights.len());
        for (id, raw) in &config.entered_lights {
            let endpoint = parse_light_target(raw)?;
            if !discovery_targets.contains(&endpoint) {
                discovery_targets.push(endpoint.clone());
            }
            entered.push((id.trim().to_string(), endpoint));
        }

        let prefix = config.owned_prefix.trim_end_matches('/').to_string();
        let request_glob = format!("{prefix}/**");
        let (discovered_tx, discovered_rx) = watch::channel(false);
        let shell = Arc::new(WizShell {
            codec: RwLock::new(WizCodec::new(prefix.clone())),
            config: config.clone(),
            socket: OnceCell::new(),
            pending: Mutex::new(Vec::new()),
            fences: Mutex::new(Vec::new()),
            next_command_id: AtomicU64::new(1),
            discovery_targets,
            entered,
            discovered_tx,
        });

        let registered = wiz_schemas();
        validate_schemas(&registered)?;
        let names = wiz_schema_names();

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
                        let input = WizInput::TurnRequest {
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
                        let input = WizInput::BrightnessRequest {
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
            builder = builder.on_request_typed::<ColorRequest, _, _>(
                &request_glob,
                move |req, desired| {
                    let shell = Arc::clone(&shell);
                    async move {
                        let path = req.path().as_str().to_string();
                        let (cur_hue, cur_sat) = shell.codec.read().state().current_color_hs(&path);
                        let input = WizInput::ColorRequest {
                            path,
                            hue: desired.hue.unwrap_or(cur_hue),
                            saturation: desired.saturation.unwrap_or(cur_sat),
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
                        let input = WizInput::ColorTempRequest {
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

    /// Returns the underlying runnable [`AdapterApp`].
    #[must_use]
    pub fn app(&self) -> Arc<AdapterApp> {
        Arc::clone(&self.app)
    }

    /// Waits until at least one device has been mounted (an entered light counts).
    ///
    /// # Errors
    ///
    /// [`SdkError::Disconnected`] if the adapter stops before that.
    pub async fn wait_discovered(&self) -> SdkResult<()> {
        let mut rx = self.discovered_rx.clone();
        loop {
            if *rx.borrow() {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                return Err(SdkError::Disconnected(
                    "wiz adapter stopped before finding a device".to_string(),
                ));
            }
        }
    }
}

fn schema_name(schema: WizSchema) -> SchemaName {
    match schema {
        WizSchema::Switch => totem_adapter_sdk::schemas::switch(),
        WizSchema::Brightness => totem_adapter_sdk::schemas::brightness(),
        WizSchema::Color => color(),
        WizSchema::ColorTemp => totem_adapter_sdk::schemas::color_temp(),
    }
}

fn emit_fact(handle: &ThingHandle, path: &str, fact: &WizFact) {
    let outcome = match fact {
        WizFact::Switch(state) => handle.emit_typed(state),
        WizFact::Brightness(state) => handle.emit_typed(state),
        WizFact::Color(state) => handle.emit_typed(state),
        WizFact::ColorTemp(state) => handle.emit_typed(state),
    };
    if let Err(err) = outcome {
        tracing::warn!(path = %path, error = %err, "Could not publish a WiZ reading");
    }
}

fn confirm(req: &RequestContext, fact: &WizFact) -> SdkResult<HandlerResponse> {
    match fact {
        WizFact::Switch(state) => {
            let _ = req.emit_typed_fact_caused_by(state);
            HandlerResponse::typed(state)
        }
        WizFact::Brightness(state) => {
            let _ = req.emit_typed_fact_caused_by(state);
            HandlerResponse::typed(state)
        }
        WizFact::Color(state) => {
            let _ = req.emit_typed_fact_caused_by(state);
            HandlerResponse::typed(state)
        }
        WizFact::ColorTemp(state) => {
            let _ = req.emit_typed_fact_caused_by(state);
            HandlerResponse::typed(state)
        }
    }
}

async fn send_datagram(socket: &UdpSocket, endpoint: &WizEndpoint, bytes: &[u8]) -> SdkResult<()> {
    let addr = socket_addr_of(endpoint)?;
    socket.send_to(bytes, addr).await?;
    Ok(())
}

/// Performs one reducer step's effects, in order. No codec lock is held across any of this.
async fn apply_effects(
    shell: &WizShell,
    rt: &AdapterRuntime,
    mode: ApplyMode,
    effects: Vec<WizEffect>,
) -> SdkResult<Applied> {
    for effect in effects {
        match effect {
            WizEffect::MountThing { path, schemas } => {
                // A light entered by its address was listed before it answered.
                if rt.thing(&path).is_some() {
                    shell.mark_discovered();
                    continue;
                }
                let names: Vec<SchemaName> = schemas.into_iter().map(schema_name).collect();
                match rt.mount_thing(&path, names.clone(), names) {
                    Ok(_) => shell.mark_discovered(),
                    Err(err) => {
                        tracing::warn!(
                            path = %path,
                            error = %err,
                            "Could not add a WiZ device to the hub; skipping it"
                        );
                        let _ = shell.reduce(WizInput::Forget { path });
                    }
                }
            }
            WizEffect::EmitFact { path, fact } => match rt.thing(&path) {
                Some(handle) => emit_fact(&handle, &path, &fact),
                None => tracing::warn!(
                    path = %path,
                    "A WiZ reading has no device in the hub; skipping it"
                ),
            },
            WizEffect::SendDatagram {
                endpoint,
                bytes,
                status_query,
            } => {
                let socket = shell.socket().await?;
                if status_query {
                    // Recorded before the send, so a reply can never precede its record.
                    shell.with_fence(&endpoint.key(), |fence| fence.query_sent(Instant::now()));
                }
                if let Err(err) = send_datagram(&socket, &endpoint, &bytes).await {
                    tracing::debug!(
                        endpoint = %endpoint.key(),
                        error = %err,
                        "failed to send a WiZ datagram"
                    );
                }
            }
            WizEffect::SendCommand {
                endpoint,
                command,
                query,
                ticket,
            } => match mode {
                ApplyMode::Handler => {
                    return run_command(shell, rt, &endpoint, &command, &query, ticket).await;
                }
                ApplyMode::Loop => {
                    tracing::warn!("WiZ command outside a Request; sending without waiting");
                    let socket = shell.socket().await?;
                    let _ = send_datagram(&socket, &endpoint, &command).await;
                }
            },
            WizEffect::Confirmed { fact } => return Ok(Applied::Confirmed(fact)),
            WizEffect::Rejected { code, message } => {
                return Ok(Applied::Rejected { code, message })
            }
        }
    }
    Ok(Applied::None)
}

/// Sends the change and the state question, and waits for the device's own reply, retrying both
/// within the configured budget.
async fn run_command(
    shell: &WizShell,
    rt: &AdapterRuntime,
    endpoint: &WizEndpoint,
    command: &[u8],
    query: &[u8],
    ticket: CommandTicket,
) -> SdkResult<Applied> {
    let socket = shell.socket().await?;
    let key = endpoint.key();
    shell.with_fence(&key, StatusFence::command_sent);
    let (tx, mut rx) = oneshot::channel::<CommandOutcome>();
    let slot = Arc::new(Mutex::new(Some(tx)));
    let id = shell.register_pending(&key, ticket.clone(), Arc::clone(&slot))?;

    let mut attempt = 0u8;
    let outcome = loop {
        for bytes in [command, query] {
            if let Err(err) = send_datagram(&socket, endpoint, bytes).await {
                tracing::debug!(endpoint = %key, error = %err, "failed to send a WiZ command");
            }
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
    let effects = shell.reduce(WizInput::CommandFailed {
        path: ticket.path,
        reason: CommandFailure::Timeout,
    });
    // Boxed: `apply_effects` calls this function, so the cycle needs one level of indirection.
    Box::pin(apply_effects(shell, rt, ApplyMode::Loop, effects)).await
}

/// Reduces one received datagram and performs whatever it means.
async fn handle_datagram(shell: &WizShell, rt: &AdapterRuntime, bytes: &[u8], from: SocketAddr) {
    let decoded = match decode_datagram(bytes) {
        Ok(decoded) => decoded,
        Err(err) => {
            tracing::debug!(error = %err, "ignoring an unreadable WiZ datagram");
            return;
        }
    };
    let endpoint = WizEndpoint::new(from.ip().to_string(), from.port());
    if !endpoint.is_local() {
        tracing::debug!(endpoint = %endpoint.key(), "ignoring a WiZ datagram from a non-local address");
        return;
    }
    let key = endpoint.key();
    if let Some(message) = decoded.refusal() {
        refuse(shell, rt, &key, message).await;
        return;
    }

    let effects = match decoded {
        WizDatagram::SystemConfig(config) => {
            shell.reduce(WizInput::SystemConfigReply { endpoint, config })
        }
        WizDatagram::Registration { mac } => {
            shell.reduce(WizInput::RegistrationReply { endpoint, mac })
        }
        WizDatagram::Pilot { mac, pilot } => {
            if let Some(ticket) = shell.pending_ticket(&key) {
                let effects = shell.reduce(WizInput::CommandReply {
                    path: ticket.path.clone(),
                    intent: ticket.intent.clone(),
                    pilot,
                });
                let outcome = match apply_effects(shell, rt, ApplyMode::Loop, effects).await {
                    // Read before the change was applied: keep waiting for a later reply.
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
                shell.resolve(&key, outcome);
                return;
            }
            match shell.with_fence(&key, |fence| fence.fence(Instant::now())) {
                Some(confirmed) => shell.reduce(WizInput::FencedPilotReply {
                    endpoint,
                    mac,
                    pilot,
                    confirmed,
                }),
                None => shell.reduce(WizInput::PilotReply {
                    endpoint,
                    mac,
                    pilot,
                }),
            }
        }
        WizDatagram::SetPilotAck { .. } | WizDatagram::Error { .. } | WizDatagram::Unknown => {
            return
        }
    };

    if let Err(err) = apply_effects(shell, rt, ApplyMode::Loop, effects).await {
        tracing::warn!(error = %err, "failed to apply WiZ effects");
    }
}

/// A device refused the change of the command in flight for `key`.
async fn refuse(shell: &WizShell, rt: &AdapterRuntime, key: &str, message: String) {
    let Some(ticket) = shell.pending_ticket(key) else {
        return;
    };
    let effects = shell.reduce(WizInput::CommandRefused {
        path: ticket.path,
        message,
    });
    if let Ok(Applied::Rejected { code, message }) =
        apply_effects(shell, rt, ApplyMode::Loop, effects).await
    {
        shell.resolve(key, CommandOutcome::Rejected { code, message });
    }
}

/// The single task owning the socket: receive, discover and refresh.
async fn run_io_loop(rt: AdapterRuntime, shell: Arc<WizShell>) -> SdkResult<()> {
    let socket = shell.socket().await?;
    let mut buffer = vec![0u8; MAX_DATAGRAM_BYTES.saturating_add(1)];
    let discovery_period = shell.config.discovery_interval;
    let poll_period = shell.config.poll_interval;
    // Startup already asked once, so both loops start after a full period.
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
                let effects = shell.reduce(WizInput::Discover {
                    endpoints: shell.discovery_targets.clone(),
                });
                if let Err(err) = apply_effects(&shell, &rt, ApplyMode::Loop, effects).await {
                    tracing::warn!(error = %err, "WiZ discovery step failed");
                }
            }
            _ = poll.tick() => {
                if quiet.polled() {
                    rt.not_connected("no device answered");
                }
                let effects = shell.reduce(WizInput::PollTick);
                if let Err(err) = apply_effects(&shell, &rt, ApplyMode::Loop, effects).await {
                    tracing::warn!(error = %err, "WiZ refresh step failed");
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
                        // A refused send on some platforms surfaces here; keep listening.
                        tracing::debug!(error = %err, "WiZ socket receive failed");
                    }
                }
            }
        }
    }
    Ok(())
}

/// Startup: list the entered lights, bind, start the receive loop, ask once, then wait a bounded
/// time for a device.
async fn run_init(rt: AdapterRuntime, shell: Arc<WizShell>) -> SdkResult<()> {
    for (id, endpoint) in &shell.entered {
        let effects = shell.reduce(WizInput::Enter {
            id: id.clone(),
            endpoint: endpoint.clone(),
        });
        if effects.is_empty() {
            tracing::warn!(id = %id, "A WiZ light was entered with an id that cannot be a path; skipping it");
        }
        apply_effects(&shell, &rt, ApplyMode::Loop, effects).await?;
    }
    shell.socket().await?;

    let loop_rt = rt.clone();
    let loop_shell = Arc::clone(&shell);
    tokio::spawn(async move {
        let report_rt = loop_rt.clone();
        if let Err(err) = run_io_loop(loop_rt, loop_shell).await {
            tracing::warn!(error = %err, "The connection to WiZ devices stopped with an error");
            report_rt.not_connected(&err);
        }
    });

    let effects = shell.reduce(WizInput::Discover {
        endpoints: shell.discovery_targets.clone(),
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
    input: WizInput,
    shell: &WizShell,
) -> SdkResult<HandlerResponse> {
    let effects = shell.reduce(input);
    match apply_effects(shell, &req.runtime, ApplyMode::Handler, effects).await? {
        Applied::Confirmed(fact) => confirm(&req, &fact),
        Applied::Rejected { code, message } => Err(SdkError::handler(code, message)),
        Applied::None => Err(SdkError::Protocol(
            "wiz request produced no confirmation".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_adapter_sdk::totem_core::{Adapter, EgressRule, SandboxCapability};

    #[test]
    fn manifest_declares_local_egress_and_no_secret() {
        let adapter = WizAdapter::build(WizAdapterConfig::new()).expect("builds");
        let app = adapter.app();
        let manifest = app.manifest();
        assert_eq!(manifest.name, "wiz");
        assert_eq!(manifest.owned_prefix.as_str(), "/wiz");
        assert!(manifest
            .sandbox
            .iter()
            .any(|cap| matches!(cap, SandboxCapability::Egress(EgressRule::LocalOnly { .. }))));
        assert!(!manifest
            .sandbox
            .iter()
            .any(|cap| matches!(cap, SandboxCapability::Secret(_))));
        for list in [&manifest.schemas_emitted, &manifest.schemas_accepted] {
            let names: Vec<&str> = list.iter().map(|name| name.as_str()).collect();
            for expected in ["switch@1", "brightness@1", "color@1", "color_temp@1"] {
                assert!(names.contains(&expected), "missing {expected}");
            }
        }
    }

    #[test]
    fn the_default_socket_takes_a_port_the_system_picks() {
        let addr: SocketAddr = DEFAULT_BIND_ADDR.parse().expect("address");
        assert_eq!(addr.port(), 0);
        let broadcast: SocketAddr = DEFAULT_BROADCAST_ADDR.parse().expect("address");
        assert_eq!(broadcast.port(), crate::net_policy::WIZ_PORT);
    }

    #[test]
    fn rejects_invalid_configuration() {
        let bad = [
            WizAdapterConfig::new().with_name("  "),
            WizAdapterConfig::new().with_owned_prefix("wiz"),
            WizAdapterConfig::new().with_owned_prefix("/"),
            WizAdapterConfig::new().with_bind_addr("not-an-address"),
            WizAdapterConfig::new().with_bind_addr("203.0.113.1:0"),
            WizAdapterConfig::new().with_broadcast_addr("203.0.113.255:38899"),
            WizAdapterConfig::new().with_broadcast_addr("255.255.255.255:0"),
            WizAdapterConfig::new().with_request_budget(Duration::from_millis(10), 99),
            WizAdapterConfig::new().with_request_budget(Duration::ZERO, 1),
            WizAdapterConfig::new().with_intervals(Duration::ZERO, Duration::from_secs(1)),
            WizAdapterConfig::new().with_allowed_cidrs(Vec::<String>::new()),
            WizAdapterConfig::new().with_allowed_cidrs(["0.0.0.0/0"]),
            WizAdapterConfig::new().with_static_targets(["8.8.8.8:38899"]),
            WizAdapterConfig::new()
                .with_entered_lights([("porch".to_string(), "8.8.8.8:38899".to_string())]),
            WizAdapterConfig::new().with_entered_lights([(
                "everyone".to_string(),
                "255.255.255.255:38899".to_string(),
            )]),
        ];
        for config in bad {
            assert!(WizAdapter::build(config.clone()).is_err(), "{config:?}");
        }
    }

    #[test]
    fn local_targets_and_entered_lights_are_accepted() {
        let adapter = WizAdapter::build(
            WizAdapterConfig::new()
                .with_static_targets(["192.168.1.255:38899", "10.0.0.9:38899"])
                .with_entered_lights([("porch".to_string(), "192.168.1.40:38899".to_string())]),
        )
        .expect("builds");
        assert_eq!(adapter.app().manifest().name, "wiz");
    }

    #[test]
    fn a_fence_covers_a_query_sent_before_the_command_until_it_counts_as_lost() {
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let window = Duration::from_millis(1_000);
        let off = CommandIntent::Switch { on: false };
        let mut fence = StatusFence::new("192.168.1.44:38899");
        fence.query_sent(at(0));
        fence.command_sent();
        fence.command_confirmed(&off, window, at(40));
        assert_eq!(fence.fence(at(50)), Some(off.clone()));
        assert_eq!(fence.fence(at(1_000)), None);
        assert_eq!(fence.fence(at(50)), None, "an expired fence is forgotten");

        let mut after = StatusFence::new("192.168.1.44:38899");
        after.command_sent();
        after.query_sent(at(5));
        after.command_confirmed(&off, window, at(10));
        assert_eq!(
            after.fence(at(20)),
            None,
            "a question after the command needs no fence"
        );
    }
}
