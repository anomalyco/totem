//! The imperative shell: one task that performs the pure core's effects.
//!
//! Everything here is effect — dialling the console, awaiting a response, mounting Things,
//! publishing facts, keeping the updates socket alive. Every decision comes from
//! [`crate::pure_codec`]: this module holds no second copy of the UniFi model, never parses a
//! body or a frame, and never builds a path.
//!
//! # One task, no lock held across I/O
//!
//! A single task owns the poll timer, the updates socket and the reducer. Reducer steps are
//! therefore serialised by construction rather than by a lock held across an await, and the
//! order of effects is exactly the order the pure core produced.
//!
//! # Push or pull is hidden
//!
//! The Network client table is polled and Protect pushes over a socket, but a flow cannot
//! tell: both arrive as facts on the same paths. A console that stops answering is reported
//! through `availability@1` on the console Thing after
//! [`AVAILABILITY_FAILURE_THRESHOLD`](crate::pure_codec::AVAILABILITY_FAILURE_THRESHOLD)
//! consecutive failures, and `up` again on recovery.
//!
//! # No secret ever leaves the credential
//!
//! The manifest declares a `secret://` handle; the header is built inside
//! [`crate::transport`] from the resolved secret and dropped. No error, log line or fact
//! carries the secret, a response body or a network address.

use wrath_adapter_sdk::schemas::CameraEventHistory;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use wrath_adapter_sdk::{AdapterApp, AdapterRuntime, SdkError, SdkResult, ThingHandle};
use wrath_adapter_sdk::wrath_core::SchemaName;

use crate::network::MacAddress;
use crate::pure_codec::{
    is_local_host, is_valid_owned_prefix, is_valid_secret_handle, is_valid_site, FailureKind,
    RequestPurpose, UnifiAuthKind, UnifiEffect, UnifiFact, UnifiInput, UnifiPolicy, UnifiReducer,
    MAX_SECRET_HANDLE_LEN,
};
use crate::schemas::{schema_name, unifi_schema_names, unifi_schemas_with_history};
use crate::transport::{
    HttpsUnifiTransport, UnifiCredential, UnifiError, UnifiTransport, UnifiTransportConfig, UnifiUpdateStream,
};

/// Default strictly local/private CIDRs permitted for console communication.
pub const DEFAULT_LOCAL_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fd00::/8",
    "::1/128",
];

/// Default adapter name, which is also the leaf of its principal (`/adapters/<name>`).
pub const DEFAULT_ADAPTER_NAME: &str = "unifi";

/// Default path prefix this adapter owns.
pub const DEFAULT_OWNED_PREFIX: &str = "/unifi";

/// Default UniFi Network site name.
pub const DEFAULT_SITE: &str = "default";

/// Default interval between polls of the Network client table.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(15);

/// Default per-request timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Default connect timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default bound on how long startup waits for a valid primary console response.
pub const DEFAULT_STARTUP_WAIT: Duration = Duration::from_secs(10);

/// How many update messages may be buffered between the socket and the reducer.
const STREAM_BACKLOG: usize = 64;

/// How many outbound action frames may be buffered.
const ACTION_BACKLOG: usize = 8;

/// One tracked client and the person it represents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedClientSpec {
    /// The client MAC address, in any spelling [`MacAddress::parse`] accepts.
    pub mac: String,
    /// The person slug the presence Thing is mounted under.
    pub person_slug: String,
}

impl TrackedClientSpec {
    /// Builds a specification.
    pub fn new(mac: impl Into<String>, person_slug: impl Into<String>) -> Self {
        Self {
            mac: mac.into(),
            person_slug: person_slug.into(),
        }
    }
}

/// Configuration for [`UnifiAdapter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiAdapterConfig {
    /// Adapter name; also the leaf of its principal (`/adapters/<name>`).
    pub adapter_name: String,
    /// Path prefix this adapter owns.
    pub owned_prefix: String,
    /// Console host: a local address literal or a `.local` name, never a port.
    pub console_host: String,
    /// Console port.
    pub console_port: u16,
    /// UniFi Network site name.
    pub site: String,
    /// `true` for a self-hosted Network application without the UniFi OS proxy prefix.
    pub legacy_network_api: bool,
    /// Poll local UniFi OS integration v1 resources using an API key.
    pub integration_api: bool,
    /// Whether the Network client table is polled.
    pub network_enabled: bool,
    /// Whether Protect bootstrap and updates are used.
    pub protect_enabled: bool,
    /// The clients whose presence is tracked.
    pub tracked_clients: Vec<TrackedClientSpec>,
    /// How long a client must stay visible before it counts as home.
    pub join_confirm: Duration,
    /// How long a client must be missing before it counts as away.
    pub leave_after: Duration,
    /// Interval between polls.
    pub poll_interval: Duration,
    /// Per-request timeout.
    pub request_timeout: Duration,
    /// Connect timeout.
    pub connect_timeout: Duration,
    /// How long startup waits for a valid primary console response.
    pub startup_wait: Duration,
    /// Cap on one response body, in bytes.
    pub max_response_bytes: usize,
    /// CIDRs declared as the adapter's only permitted egress.
    pub allowed_cidrs: Vec<String>,
    /// PEM certificate(s) pinned as the only TLS trust anchor.
    pub pinned_ca_pem: Option<Vec<u8>>,
    /// Name to verify the console certificate against instead of the host.
    pub tls_server_name: Option<String>,
    /// Whether cleartext is permitted, which is only ever allowed to loopback.
    pub allow_cleartext_loopback: bool,
    /// Whether `detection@1` and `doorbell.ring@1` are kept in history: the hub's one rule,
    /// the same for every integration that reports them. Live only by default.
    pub event_history: CameraEventHistory,
    /// Opt-in client action frames sent after the updates socket opens.
    pub subscribe_items: Vec<String>,
}

impl Default for UnifiAdapterConfig {
    fn default() -> Self {
        Self {
            adapter_name: DEFAULT_ADAPTER_NAME.to_string(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_string(),
            console_host: String::new(),
            console_port: crate::discovery::UNIFI_DEFAULT_HTTPS_PORT,
            site: DEFAULT_SITE.to_string(),
            legacy_network_api: false,
            integration_api: false,
            network_enabled: true,
            protect_enabled: true,
            tracked_clients: Vec::new(),
            join_confirm: Duration::from_millis(
                crate::pure_codec::DEFAULT_JOIN_CONFIRM_MS.max(0) as u64
            ),
            leave_after: Duration::from_millis(
                crate::pure_codec::DEFAULT_LEAVE_AFTER_MS.max(0) as u64
            ),
            poll_interval: DEFAULT_POLL_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            startup_wait: DEFAULT_STARTUP_WAIT,
            max_response_bytes: crate::transport::DEFAULT_MAX_RESPONSE_BYTES,
            allowed_cidrs: DEFAULT_LOCAL_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
            pinned_ca_pem: None,
            tls_server_name: None,
            allow_cleartext_loopback: false,
            event_history: CameraEventHistory::default(),
            subscribe_items: Vec::new(),
        }
    }
}

impl UnifiAdapterConfig {
    /// Returns the default configuration, which still needs a console host.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the adapter name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.adapter_name = name.into();
        self
    }

    /// Overrides the owned path prefix.
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into().trim_end_matches('/').to_string();
        self
    }

    /// Sets the console host and port.
    pub fn with_console(mut self, host: impl Into<String>, port: u16) -> Self {
        self.console_host = host.into();
        self.console_port = port;
        self
    }

    /// Overrides the UniFi Network site name.
    pub fn with_site(mut self, site: impl Into<String>) -> Self {
        self.site = site.into();
        self
    }

    /// Selects the self-hosted Network API shape.
    pub fn with_legacy_network_api(mut self, legacy: bool) -> Self {
        self.legacy_network_api = legacy;
        self
    }

    /// Enables or disables the Network client table.
    pub fn with_network(mut self, enabled: bool) -> Self {
        self.network_enabled = enabled;
        self
    }

    /// Enables or disables Protect bootstrap and updates.
    pub fn with_protect(mut self, enabled: bool) -> Self {
        self.protect_enabled = enabled;
        self
    }

    /// Tracks one client as one person.
    pub fn with_tracked_client(
        mut self,
        mac: impl Into<String>,
        person_slug: impl Into<String>,
    ) -> Self {
        self.tracked_clients
            .push(TrackedClientSpec::new(mac, person_slug));
        self
    }

    /// Overrides the join and leave hysteresis windows.
    pub fn with_hysteresis(mut self, join_confirm: Duration, leave_after: Duration) -> Self {
        self.join_confirm = join_confirm;
        self.leave_after = leave_after;
        self
    }

    /// Overrides the poll interval and the startup wait.
    pub fn with_intervals(mut self, poll: Duration, startup_wait: Duration) -> Self {
        self.poll_interval = poll;
        self.startup_wait = startup_wait;
        self
    }

    /// Overrides the connect and request timeouts and the response cap.
    pub fn with_budgets(
        mut self,
        connect_timeout: Duration,
        request_timeout: Duration,
        max_response_bytes: usize,
    ) -> Self {
        self.connect_timeout = connect_timeout;
        self.request_timeout = request_timeout;
        self.max_response_bytes = max_response_bytes.max(1);
        self
    }

    /// Overrides the CIDRs declared as permitted egress.
    pub fn with_allowed_cidrs<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_cidrs = cidrs.into_iter().map(Into::into).collect();
        self
    }

    /// Pins `pem` as the only TLS trust anchor.
    pub fn with_pinned_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.pinned_ca_pem = Some(pem.into());
        self
    }

    /// Verifies the console certificate against `name` instead of the host.
    pub fn with_tls_server_name(mut self, name: impl Into<String>) -> Self {
        self.tls_server_name = Some(name.into());
        self
    }

    /// Permits cleartext to a loopback console, which exists so a simulated console can be
    /// exercised without a certificate.
    pub fn with_cleartext_loopback(mut self, allow: bool) -> Self {
        self.allow_cleartext_loopback = allow;
        self
    }

    /// Follows the hub's rule for whether detections and doorbell rings are kept in history.
    pub fn with_event_history(mut self, history: CameraEventHistory) -> Self {
        self.event_history = history;
        self
    }

    /// Names the opt-in client action frames sent after the updates socket opens.
    pub fn with_subscribe_items<I, S>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.subscribe_items = items.into_iter().map(Into::into).collect();
        self
    }

    /// Refuses a configuration that could leave the LAN, build a bad path or stall a request.
    pub fn validate(&self) -> SdkResult<()> {
        if self.adapter_name.trim().is_empty() || self.adapter_name.chars().any(char::is_control) {
            return Err(SdkError::Protocol(
                "unifi adapter_name must not be empty or carry a control character".to_string(),
            ));
        }
        if !is_valid_owned_prefix(&self.owned_prefix) {
            return Err(SdkError::Protocol(format!(
                "unifi owned_prefix '{}' must be an absolute path of safe segments",
                self.owned_prefix
            )));
        }
        if !is_local_host(&self.console_host) {
            return Err(SdkError::Protocol(
                "unifi console_host must be a local address literal or a .local name".to_string(),
            ));
        }
        if self.console_port == 0 {
            return Err(SdkError::Protocol(
                "unifi console_port must not be zero".to_string(),
            ));
        }
        if !is_valid_site(&self.site) {
            return Err(SdkError::Protocol(
                "unifi site must be 1 to 64 characters of [A-Za-z0-9_-]".to_string(),
            ));
        }
        if self.allowed_cidrs.is_empty() {
            return Err(SdkError::Protocol(
                "unifi allowed_cidrs must not be empty".to_string(),
            ));
        }
        if self.max_response_bytes == 0 {
            return Err(SdkError::Protocol(
                "unifi max_response_bytes must be greater than zero".to_string(),
            ));
        }
        if self.poll_interval.is_zero()
            || self.request_timeout.is_zero()
            || self.connect_timeout.is_zero()
            || self.startup_wait.is_zero()
        {
            return Err(SdkError::Protocol(
                "unifi intervals and timeouts must be greater than zero".to_string(),
            ));
        }
        self.transport_config().validate().map_err(|err| SdkError::Protocol(err.to_string()))
    }

    /// Projects this configuration onto the pure policy, validating it on the way.
    pub fn policy(&self) -> SdkResult<UnifiPolicy> {
        let mut policy = UnifiPolicy::new(self.owned_prefix.trim_end_matches('/'))
            .with_site(self.site.clone())
            .with_legacy_network_api(self.legacy_network_api)
            .with_network(self.network_enabled)
            .with_protect(self.protect_enabled)
            .with_hysteresis(
                duration_ms(self.join_confirm),
                duration_ms(self.leave_after),
            )
            .with_subscribe_items(self.subscribe_items.clone());
        policy.integration_api = self.integration_api;
        for tracked in &self.tracked_clients {
            let mac = MacAddress::parse(&tracked.mac)
                .map_err(|err| SdkError::Protocol(format!("unifi tracked client: {err}")))?;
            policy = policy.with_tracked_client(mac, tracked.person_slug.clone());
        }
        policy
            .validate()
            .map_err(|err| SdkError::Protocol(format!("unifi policy: {err}")))?;
        Ok(policy)
    }

    /// Projects this configuration onto the transport configuration.
    pub fn transport_config(&self) -> UnifiTransportConfig {
        let mut config = UnifiTransportConfig::new(
            self.console_host.clone(),
            self.console_port,
            self.allowed_cidrs.clone(),
        )
        .with_budgets(
            self.connect_timeout,
            self.request_timeout,
            self.max_response_bytes,
        )
        .with_cleartext_loopback(self.allow_cleartext_loopback);
        if let Some(pem) = self.pinned_ca_pem.clone() {
            config = config.with_pinned_ca_pem(pem);
        }
        if let Some(name) = self.tls_server_name.clone() {
            config = config.with_tls_server_name(name);
        }
        config
    }
}

fn duration_ms(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// One message from the updates socket reader task.
enum StreamEvent {
    /// One binary update message.
    Message(Vec<u8>),
    /// The socket closed or failed.
    Closed,
}

/// Task-owned effect state: the pure reducer plus the transport it drives.
struct UnifiShell {
    config: UnifiAdapterConfig,
    reducer: UnifiReducer,
    transport: Arc<dyn UnifiTransport>,
    mounted: watch::Sender<bool>,
    startup: Option<oneshot::Sender<SdkResult<()>>>,
}

impl UnifiShell {
    fn reduce(&mut self, input: UnifiInput) -> Vec<UnifiEffect> {
        self.reducer.reduce(input)
    }
}

fn emit_fact(handle: &ThingHandle, path: &str, fact: &UnifiFact) {
    let outcome = match fact {
        UnifiFact::Presence(state) => handle.emit_typed(state),
        UnifiFact::Motion(event) => handle.emit_typed(event),
        UnifiFact::Detection(detection) => handle.emit_typed(detection),
        UnifiFact::DoorbellRing(ring) => handle.emit_typed(ring),
        UnifiFact::CameraStatus(status) => handle.emit_typed(status),
        UnifiFact::Availability(availability) => handle.emit_typed(availability),
    };
    if let Err(err) = outcome {
        tracing::warn!(path = %path, error = %err, "Could not publish a UniFi reading");
    }
}

fn spawn_stream_reader(
    mut stream: Box<dyn UnifiUpdateStream>,
    mut outbound: mpsc::Receiver<Vec<u8>>,
    inbound: mpsc::Sender<StreamEvent>,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                frame = outbound.recv() => {
                    match frame {
                        Some(bytes) => {
                            if stream.send_frame(bytes).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                message = stream.next_message() => {
                    match message {
                        Ok(Some(bytes)) => {
                            if inbound.send(StreamEvent::Message(bytes)).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        }
        let _ = inbound.send(StreamEvent::Closed).await;
    });
}

/// Performs one reducer step's effects, in order.
///
/// Mounts in a batch are applied before everything else in it. A step can plan a request and a
/// mount together, and the request's own answer can produce a fact for the Thing that is only
/// mounted later in the same batch; applying mounts first means a fact is never published for a
/// Thing that does not exist yet.
///
/// One failed mount is isolated: it is logged, the
/// reducer is told to forget that path so it stops believing the Thing is mounted, and the
/// rest of the batch still runs.
async fn apply_effects(
    shell: &mut UnifiShell,
    rt: &AdapterRuntime,
    effects: Vec<UnifiEffect>,
    outbound: &mut Option<mpsc::Sender<Vec<u8>>>,
    inbound: &mpsc::Sender<StreamEvent>,
) {
    // Paginated scans may need many requests. Use a work stack instead of nesting futures.
    let enqueue = |stack: &mut Vec<_>, mut batch: Vec<UnifiEffect>| {
        batch.sort_by_key(|effect| !matches!(effect, UnifiEffect::MountThing { .. }));
        stack.extend(batch.into_iter().rev());
    };
    let mut stack = Vec::new();
    enqueue(&mut stack, effects);
    while let Some(effect) = stack.pop() {
        match effect {
            UnifiEffect::MountThing { path, schemas } => {
                let names: Vec<SchemaName> = schemas.into_iter().map(schema_name).collect();
                match rt.mount_thing(&path, names, Vec::new()) {
                    Ok(_) => {
                        let _ = shell.mounted.send(true);
                    }
                    Err(err) => {
                        tracing::warn!(
                            path = %path,
                            error = %err,
                            "Could not add a UniFi device to the hub; skipping it"
                        );
                        let _ = shell.reduce(UnifiInput::Forget { path });
                    }
                }
            }
            UnifiEffect::EmitFact { path, fact } => match rt.thing(&path) {
                Some(handle) => emit_fact(&handle, &path, &fact),
                None => tracing::warn!(
                    path = %path,
                    "A UniFi reading has no device in the hub; skipping it"
                ),
            },
            UnifiEffect::HttpGet { request } => {
                let fetched = shell.transport.fetch(&request).await;
                // When both applications are enabled only Network owns console health.
                let primary = request.purpose == RequestPurpose::NetworkClients || !shell.config.network_enabled;
                let fetched = if primary { rt.track(fetched) } else { fetched };
                let input = match fetched {
                    Ok(body) => match request.purpose {
                        RequestPurpose::NetworkClients => UnifiInput::NetworkBody {
                            body,
                            at_ms: now_ms(),
                        },
                        RequestPurpose::ProtectBootstrap => UnifiInput::ProtectBootstrapBody {
                            body,
                            at_ms: now_ms(),
                        },
                        // The updates socket is not fetched over HTTPS.
                        RequestPurpose::ProtectUpdates => continue,
                    },
                    Err(err) => {
                        // Once startup times out, only runtime health owns failures.
                        if primary && matches!(err, UnifiError::Tls | UnifiError::Unauthorized { .. })
                            && shell.startup.take().is_some_and(|tx| {
                                tx.send(Err(SdkError::Protocol(err.to_string()))).is_ok()
                            })
                        {
                            return;
                        }
                        tracing::warn!(
                            purpose = ?request.purpose,
                            kind = ?err.failure_kind(),
                            "unifi console request failed"
                        );
                        match request.purpose {
                            RequestPurpose::NetworkClients => UnifiInput::NetworkFailure {
                                at_ms: now_ms(),
                                kind: err.failure_kind(),
                            },
                            _ => UnifiInput::ProtectFailure {
                                at_ms: now_ms(),
                                kind: err.failure_kind(),
                            },
                        }
                    }
                };
                let next = shell.reduce(input);
                // Site lookup and intermediate pages do not establish readiness.
                if shell.reducer.state().console_available() == Some(true) {
                    if let Some(tx) = shell.startup.take() {
                        let _ = tx.send(Ok(()));
                    }
                }
                enqueue(&mut stack, next);
            }
            UnifiEffect::OpenUpdates { request } => {
                // The socket handshake itself has no timeout of its own, so one is applied
                // here: a console that accepts a connection and then says nothing must not
                // stall the rest of this batch.
                let opened = tokio::time::timeout(
                    shell.config.connect_timeout,
                    shell.transport.open_updates(&request),
                )
                .await;
                match opened {
                    Ok(Ok(stream)) => {
                        let (frame_tx, frame_rx) = mpsc::channel::<Vec<u8>>(ACTION_BACKLOG);
                        *outbound = Some(frame_tx);
                        spawn_stream_reader(stream, frame_rx, inbound.clone());
                        let next = shell.reduce(UnifiInput::ProtectStreamState {
                            at_ms: now_ms(),
                            open: true,
                        });
                        enqueue(&mut stack, next);
                    }
                    Ok(Err(err)) => {
                        tracing::warn!(
                            kind = ?err.failure_kind(),
                            "unifi updates socket could not be opened"
                        );
                        if !shell.config.network_enabled {
                            rt.not_connected(&err);
                        }
                        *outbound = None;
                        let next = shell.reduce(UnifiInput::ProtectFailure {
                            at_ms: now_ms(),
                            kind: err.failure_kind(),
                        });
                        enqueue(&mut stack, next);
                    }
                    Err(_) => {
                        tracing::warn!("unifi updates socket handshake timed out");
                        if !shell.config.network_enabled {
                            rt.not_connected("the console did not answer in time");
                        }
                        *outbound = None;
                        let next = shell.reduce(UnifiInput::ProtectFailure {
                            at_ms: now_ms(),
                            kind: FailureKind::Timeout,
                        });
                        enqueue(&mut stack, next);
                    }
                }
            }
            UnifiEffect::SendActionFrame { bytes } => {
                if let Some(sender) = outbound.as_ref() {
                    if sender.try_send(bytes).is_err() {
                        tracing::warn!("unifi action frame could not be queued; dropping it");
                    }
                }
            }
        }
    }
}

/// The single task owning the poll timer, the updates socket and the reducer.
async fn run_io_loop(rt: AdapterRuntime, mut shell: UnifiShell) {
    let mut poll = tokio::time::interval(shell.config.poll_interval);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut shutdown = rt.shutdown();

    let (inbound_tx, mut inbound_rx) = mpsc::channel::<StreamEvent>(STREAM_BACKLOG);
    let mut outbound: Option<mpsc::Sender<Vec<u8>>> = None;

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = poll.tick() => {
                let effects = shell.reduce(UnifiInput::PollTick { at_ms: now_ms() });
                apply_effects(&mut shell, &rt, effects, &mut outbound, &inbound_tx).await;
            }
            event = inbound_rx.recv() => {
                let input = match event {
                    Some(StreamEvent::Message(bytes)) => UnifiInput::ProtectPacket {
                        bytes,
                        at_ms: now_ms(),
                    },
                    Some(StreamEvent::Closed) | None => {
                        outbound = None;
                        UnifiInput::ProtectStreamState {
                            at_ms: now_ms(),
                            open: false,
                        }
                    }
                };
                let effects = shell.reduce(input);
                apply_effects(&mut shell, &rt, effects, &mut outbound, &inbound_tx).await;
            }
        }
    }
}

/// A configured presence Thing can mount before the console has answered.
async fn run_init(rt: AdapterRuntime, mut shell: UnifiShell) -> SdkResult<()> {
    let (tx, mut startup) = oneshot::channel();
    shell.startup = Some(tx);
    let wait = shell.config.startup_wait;
    let mut shutdown = rt.shutdown();
    let task = tokio::spawn(run_io_loop(rt, shell));
    let result = tokio::select! {
        result = &mut startup => result.map_err(|err| SdkError::Disconnected(err.to_string()))?,
        _ = tokio::time::sleep(wait) => {
            // Honor an error already sent as the deadline fired. Later failures
            // stay with the poll loop, which sees a closed receiver.
            startup.close();
            startup.try_recv().unwrap_or(Ok(()))
        }
        _ = shutdown.changed() => {
            task.abort();
            return Ok(());
        }
    };
    if result.is_err() {
        task.abort();
    }
    result
}

/// Configured UniFi OS Network & Protect local adapter wrapping a runnable [`AdapterApp`].
pub struct UnifiAdapter {
    app: Arc<AdapterApp>,
    ready_rx: watch::Receiver<bool>,
}

impl UnifiAdapter {
    /// Builds a validated [`UnifiAdapter`] that talks to a real console.
    pub fn build(config: UnifiAdapterConfig, credential: UnifiCredential) -> SdkResult<Self> {
        config.validate()?;
        if !is_valid_secret_handle(credential.handle()) {
            return Err(SdkError::Protocol(format!(
                "unifi credential handle must be a secret:// reference of at most {MAX_SECRET_HANDLE_LEN} bytes"
            )));
        }
        let transport = HttpsUnifiTransport::new(config.transport_config(), credential.clone())
            .map_err(|err| SdkError::Protocol(err.to_string()))?;
        Self::build_with_transport(config, credential, Arc::new(transport))
    }

    /// Builds a validated [`UnifiAdapter`] on an explicit transport.
    ///
    /// This is the seam a simulated console plugs into: the adapter, the reducer and the bus
    /// are all real, and only the socket is replaced.
    pub fn build_with_transport(
        config: UnifiAdapterConfig,
        credential: UnifiCredential,
        transport: Arc<dyn UnifiTransport>,
    ) -> SdkResult<Self> {
        config.validate()?;
        if !is_valid_secret_handle(credential.handle()) {
            return Err(SdkError::Protocol(format!(
                "unifi credential handle must be a secret:// reference of at most {MAX_SECRET_HANDLE_LEN} bytes"
            )));
        }
        if config.integration_api && (config.legacy_network_api || credential.kind() != UnifiAuthKind::ApiKey) {
            return Err(SdkError::Protocol("UniFi integration v1 needs a UniFi OS console and API key".into()));
        }
        let policy = config.policy()?;
        let prefix = config.owned_prefix.trim_end_matches('/').to_string();
        let mount_glob = format!("{prefix}/**");
        let (ready_tx, ready_rx) = watch::channel(false);

        let mut builder = AdapterApp::builder(config.adapter_name.clone(), &prefix)?
            .egress_local_only(config.allowed_cidrs.clone())
            .register_schemas(unifi_schemas_with_history(config.event_history))
            .emit_schemas(unifi_schema_names())
            .allow_mount(&mount_glob)?;
        builder = if credential.is_direct() {
            builder.secret_direct_local(credential.handle())
        } else {
            builder.secret_opaque(credential.handle())
        };

        let app = builder
            .on_init(move |rt| {
                let shell = UnifiShell {
                    config: config.clone(),
                    reducer: UnifiReducer::new(policy.clone()),
                    transport: transport.clone(),
                    mounted: ready_tx.clone(),
                    startup: None,
                };
                async move { run_init(rt, shell).await }
            })
            .build()?;

        Ok(Self {
            app: Arc::new(app),
            ready_rx,
        })
    }

    /// Returns the underlying runnable [`AdapterApp`] for mounting on a supervisor or
    /// [`TestHarness`](wrath_adapter_sdk::TestHarness).
    pub fn app(&self) -> Arc<AdapterApp> {
        Arc::clone(&self.app)
    }

    /// Waits until at least one Thing has been mounted.
    pub async fn wait_ready(&self) -> SdkResult<()> {
        let mut rx = self.ready_rx.clone();
        loop {
            if *rx.borrow() {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                return Err(SdkError::Disconnected(
                    "unifi adapter stopped before mounting a Thing".to_string(),
                ));
            }
        }
    }
}

/// Returns `true` when `host` may be dialled as a local console.
pub fn is_permitted_console_host(host: &str) -> bool {
    is_local_host(host)
}

/// The credential kinds this adapter can present.
pub const SUPPORTED_AUTH_KINDS: [UnifiAuthKind; 3] = [
    UnifiAuthKind::ApiKey,
    UnifiAuthKind::SessionCookie,
    UnifiAuthKind::Bearer,
];

/// Re-exported so a caller can build a credential without naming the transport module.
pub use crate::transport::UnifiCredential as Credential;
/// Re-exported so a caller can build a credential without naming the transport module.
pub use crate::transport::UnifiError as TransportError;
/// Re-exported so a caller can build a credential without naming the transport module.
pub use crate::transport::UnifiSecretResolver as SecretResolver;

#[cfg(test)]
mod tests {
    use super::*;
    use wrath_adapter_sdk::wrath_core::{Adapter, EgressRule, SandboxCapability, SecretMode};

    fn config() -> UnifiAdapterConfig {
        UnifiAdapterConfig::new().with_console("127.0.0.1", 443).with_cleartext_loopback(true)
    }

    fn credential() -> UnifiCredential {
        UnifiCredential::from_token("secret://unifi/api-key", UnifiAuthKind::ApiKey, "tok")
    }

    #[test]
    fn manifest_declares_local_egress_and_the_credential_handle() {
        let adapter = UnifiAdapter::build(config(), credential()).expect("builds");
        let app = adapter.app();
        let manifest = app.manifest();
        assert_eq!(manifest.name, "unifi");
        assert_eq!(manifest.owned_prefix.as_str(), "/unifi");
        assert!(manifest
            .sandbox
            .iter()
            .any(|cap| matches!(cap, SandboxCapability::Egress(EgressRule::LocalOnly { .. }))));
        assert!(manifest.sandbox.contains(&SandboxCapability::Secret(
            SecretMode::DirectLocalOnly {
                handle: "secret://unifi/api-key".to_string()
            }
        )));
    }

    #[test]
    fn manifest_declares_the_six_schemas_it_emits() {
        let adapter = UnifiAdapter::build(config(), credential()).expect("builds");
        let app = adapter.app();
        let manifest = app.manifest();
        let emitted: Vec<&str> = manifest
            .schemas_emitted
            .iter()
            .map(|name| name.as_str())
            .collect();
        for expected in [
            "presence@1",
            "motion@1",
            "detection@1",
            "doorbell.ring@1",
            "camera.status@1",
            "availability@1",
        ] {
            assert!(emitted.contains(&expected), "missing {expected}");
        }
        assert!(
            manifest.schemas_accepted.is_empty(),
            "this adapter is read-only and accepts no Request"
        );
    }

    #[test]
    fn an_opaque_credential_declares_an_opaque_handle() {
        let resolver = Arc::new(crate::transport::StaticUnifiSecretResolver::new("tok"));
        let credential = UnifiCredential::opaque_handle(
            "secret://unifi/api-key",
            UnifiAuthKind::ApiKey,
            resolver,
        );
        let adapter = UnifiAdapter::build(config(), credential).expect("builds");
        let app = adapter.app();
        let manifest = app.manifest();
        assert!(manifest
            .sandbox
            .contains(&SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: "secret://unifi/api-key".to_string()
            })));
    }

    #[test]
    fn rejects_invalid_configuration() {
        let unpinned = UnifiAdapterConfig::new().with_console("192.168.1.1", 443);
        assert!(unpinned.validate().unwrap_err().to_string().contains("certificate is not pinned"));
        assert!(UnifiAdapter::build(config().with_name("  "), credential()).is_err());
        assert!(UnifiAdapter::build(config().with_owned_prefix("unifi"), credential()).is_err());
        assert!(UnifiAdapter::build(config().with_console("8.8.8.8", 443), credential()).is_err());
        assert!(
            UnifiAdapter::build(config().with_console("example.com", 443), credential()).is_err()
        );
        assert!(
            UnifiAdapter::build(config().with_console("192.168.1.1", 0), credential()).is_err()
        );
        assert!(UnifiAdapter::build(config().with_site("bad/site"), credential()).is_err());
        assert!(UnifiAdapter::build(
            config().with_allowed_cidrs(Vec::<String>::new()),
            credential()
        )
        .is_err());
        assert!(UnifiAdapter::build(
            config().with_intervals(Duration::ZERO, Duration::from_secs(1)),
            credential()
        )
        .is_err());
        assert!(
            UnifiAdapter::build(config().with_tracked_client("nope", "ada"), credential()).is_err()
        );
        assert!(UnifiAdapter::build(
            config().with_tracked_client("aa:bb:cc:dd:ee:ff", "Ada"),
            credential()
        )
        .is_err());
        assert!(UnifiAdapter::build(
            config(),
            UnifiCredential::from_token("raw-token", UnifiAuthKind::ApiKey, "tok")
        )
        .is_err());
        assert!(UnifiAdapter::build(
            config().with_network(false).with_protect(false),
            credential()
        )
        .is_err());
    }

    #[test]
    fn a_cleartext_console_must_be_loopback() {
        let cleartext = config()
            .with_console("192.168.1.1", 80)
            .with_cleartext_loopback(true);
        assert!(UnifiAdapter::build(cleartext, credential()).is_err());

        let loopback = UnifiAdapterConfig::new()
            .with_console("127.0.0.1", 80)
            .with_cleartext_loopback(true)
            .with_allowed_cidrs(["127.0.0.0/8"]);
        assert!(UnifiAdapter::build(loopback, credential()).is_ok());
    }

    #[test]
    fn a_tracked_client_becomes_a_policy_entry() {
        let policy = config()
            .with_tracked_client("AA-BB-CC-DD-EE-FF", "ada")
            .policy()
            .expect("policy");
        assert_eq!(policy.tracked_clients.len(), 1);
        assert_eq!(
            policy.tracked_clients[0].mac.to_canonical(),
            "aa:bb:cc:dd:ee:ff"
        );
        assert_eq!(policy.tracked_clients[0].person_slug, "ada");
    }

    #[test]
    fn the_transport_config_carries_the_pin_and_the_server_name() {
        let transport = config()
            .with_cleartext_loopback(false)
            .with_pinned_ca_pem(b"-----BEGIN CERTIFICATE-----".to_vec())
            .with_tls_server_name("unifi.local")
            .transport_config();
        assert!(transport.pinned_ca_pem.is_some());
        assert_eq!(transport.tls_server_name.as_deref(), Some("unifi.local"));
        assert!(transport.use_tls);
    }
}
