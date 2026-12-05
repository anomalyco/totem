//! The imperative shell: one task that performs the pure core's effects.
//!
//! Everything here is effect — dialling the source, awaiting an answer, mounting Things,
//! publishing facts, keeping a Reolink session alive. Every decision comes from
//! [`crate::pure_codec`]: this module holds no second copy of the Frigate or Reolink model,
//! never parses a document and never builds a path.
//!
//! # One task, no lock held across I/O
//!
//! A single task owns the poll timer, the MQTT inbox and the reducer. Reducer steps are
//! therefore serialised by construction rather than by a lock held across an await, and the
//! order of effects is exactly the order the pure core produced. The Reolink session is the one
//! piece of mutable state that survives between steps; it is *taken out* of its lock for the
//! duration of an exchange and put back afterwards, so no guard is ever held across an await.
//!
//! # Push or pull is hidden
//!
//! A Frigate source is polled over HTTP and may also be fed MQTT messages; a Reolink source is
//! polled. A flow cannot tell: both arrive as facts on the same paths. A source that stops
//! answering is reported through `availability@1` on the source Thing after
//! [`AVAILABILITY_FAILURE_THRESHOLD`](crate::pure_codec::AVAILABILITY_FAILURE_THRESHOLD)
//! consecutive failures, and `up` again on recovery.
//!
//! # MQTT is a seam, not a client
//!
//! This crate adds no MQTT client dependency. [`FrigateAdapter::ingest_mqtt`] is the seam: any
//! MQTT transport — including `totem-adapter-mqtt` — can hand a topic and payload in, and the
//! pure core decodes and reduces it. A message that arrives while the inbox is full is dropped
//! with a warning rather than blocking the caller.
//!
//! # No secret ever leaves the credential
//!
//! The credential is resolved once, here, and attached to a request here. No error, log line or
//! fact carries it, a response body or a network address.

use totem_adapter_sdk::schemas::CameraEventHistory;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::{mpsc, watch};
use totem_adapter_sdk::totem_core::SchemaName;
use totem_adapter_sdk::{AdapterApp, AdapterRuntime, SdkError, SdkResult, ThingHandle};

use crate::credential::{CredentialKind, ResolvedSecret};
use crate::discovery::{FRIGATE_INTERNAL_PORT, REOLINK_HTTP_PORT};
use crate::net_policy::is_local_host;
use crate::pure_codec::{
    is_valid_owned_prefix, Backend, FrigateEffect, FrigateFact, FrigateInput, FrigatePolicy,
    FrigateReducer, MAX_CAMERA_ALLOWLIST,
};
use crate::schemas::{frigate_schema_names, frigate_schemas_with_history, schema_name};
use crate::transport::{
    frigate_exchange, reolink_exchange, DeviceCredential, HttpLink, ReolinkSession,
    DEFAULT_MAX_RESPONSE_BYTES,
};
use crate::wire::RequestPurpose;

/// Default adapter name, which is also the leaf of its principal (`/adapters/<name>`).
pub const DEFAULT_ADAPTER_NAME: &str = "frigate";

/// Default path prefix this adapter owns.
pub const DEFAULT_OWNED_PREFIX: &str = "/frigate";

/// Default interval between polls.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(10);

/// Smallest poll interval this adapter will run, whatever a configuration asks for.
pub const MIN_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Default per-request timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Default connect timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default bound on how long startup waits for the first Thing before reporting readiness.
pub const DEFAULT_STARTUP_WAIT: Duration = Duration::from_secs(10);

/// Default strictly local CIDRs permitted for device communication.
pub const DEFAULT_LOCAL_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fd00::/8",
    "::1/128",
];

/// How many MQTT messages may be buffered between a caller and the reducer.
pub const MQTT_BACKLOG: usize = 64;

/// Configuration for [`FrigateAdapter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrigateAdapterConfig {
    /// Adapter name; also the leaf of its principal (`/adapters/<name>`).
    pub adapter_name: String,
    /// Path prefix this adapter owns.
    pub owned_prefix: String,
    /// Which device family is addressed.
    pub backend: Backend,
    /// Device host: a local address literal or a `.local` name, never a port.
    pub host: String,
    /// Device port.
    pub port: u16,
    /// Reolink channel index; ignored for Frigate.
    pub channel: u32,
    /// Camera ids to track. Empty means every camera the source names.
    pub camera_allowlist: Vec<String>,
    /// The MQTT topic prefix Frigate publishes under.
    pub topic_prefix: String,
    /// How far back an event poll looks.
    pub event_lookback: Duration,
    /// How many events one poll asks for.
    pub max_events_per_poll: u32,
    /// Interval between polls; clamped to [`MIN_POLL_INTERVAL`] at run time.
    pub poll_interval: Duration,
    /// Connect timeout.
    pub connect_timeout: Duration,
    /// Per-request timeout.
    pub request_timeout: Duration,
    /// How long startup waits for the first Thing.
    pub startup_wait: Duration,
    /// Cap on one response body, in bytes.
    pub max_response_bytes: usize,
    /// CIDRs declared as the adapter's only permitted egress.
    pub allowed_cidrs: Vec<String>,
    /// Whether `detection@1` and `doorbell.ring@1` are kept in history: the hub's one rule,
    /// the same for every integration that reports them. Live only by default.
    pub event_history: CameraEventHistory,
}

impl Default for FrigateAdapterConfig {
    fn default() -> Self {
        Self {
            adapter_name: DEFAULT_ADAPTER_NAME.to_string(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_string(),
            backend: Backend::Frigate,
            host: String::new(),
            port: FRIGATE_INTERNAL_PORT,
            channel: 0,
            camera_allowlist: Vec::new(),
            topic_prefix: crate::frigate::DEFAULT_TOPIC_PREFIX.to_string(),
            event_lookback: Duration::from_secs(
                crate::pure_codec::DEFAULT_LOOKBACK_SECS.max(1) as u64
            ),
            max_events_per_poll: crate::pure_codec::DEFAULT_MAX_EVENTS_PER_POLL,
            poll_interval: DEFAULT_POLL_INTERVAL,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            startup_wait: DEFAULT_STARTUP_WAIT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            allowed_cidrs: DEFAULT_LOCAL_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
            event_history: CameraEventHistory::default(),
        }
    }
}

impl FrigateAdapterConfig {
    /// Returns the default configuration, which still needs a host.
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

    /// Addresses a Frigate NVR on its internal port.
    #[must_use]
    pub fn with_frigate(mut self, host: impl Into<String>, port: u16) -> Self {
        self.backend = Backend::Frigate;
        self.host = host.into();
        self.port = port;
        self
    }

    /// Addresses one Reolink channel on its cleartext HTTP port.
    #[must_use]
    pub fn with_reolink(mut self, host: impl Into<String>, channel: u32) -> Self {
        self.backend = Backend::Reolink;
        self.host = host.into();
        self.port = REOLINK_HTTP_PORT;
        self.channel = channel;
        self
    }

    /// Overrides the device host and port without changing the backend.
    #[must_use]
    pub fn with_host(mut self, host: impl Into<String>, port: u16) -> Self {
        self.host = host.into();
        self.port = port;
        self
    }

    /// Overrides the Reolink channel index.
    #[must_use]
    pub fn with_channel(mut self, channel: u32) -> Self {
        self.channel = channel;
        self
    }

    /// Tracks only the named cameras.
    #[must_use]
    pub fn with_camera_allowlist<I, S>(mut self, ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.camera_allowlist = ids.into_iter().map(Into::into).collect();
        self
    }

    /// Overrides the MQTT topic prefix Frigate publishes under.
    #[must_use]
    pub fn with_topic_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.topic_prefix = prefix.into();
        self
    }

    /// Overrides the event lookback window.
    #[must_use]
    pub fn with_lookback(mut self, lookback: Duration) -> Self {
        self.event_lookback = lookback;
        self
    }

    /// Overrides how many events one poll asks for.
    #[must_use]
    pub fn with_max_events_per_poll(mut self, limit: u32) -> Self {
        self.max_events_per_poll = limit;
        self
    }

    /// Overrides the poll interval and the startup wait.
    #[must_use]
    pub fn with_intervals(mut self, poll: Duration, startup_wait: Duration) -> Self {
        self.poll_interval = poll;
        self.startup_wait = startup_wait;
        self
    }

    /// Overrides the connect and request timeouts and the response cap.
    #[must_use]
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
    #[must_use]
    pub fn with_allowed_cidrs<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_cidrs = cidrs.into_iter().map(Into::into).collect();
        self
    }

    /// Follows the hub's rule for whether detections and doorbell rings are kept in history.
    #[must_use]
    pub fn with_event_history(mut self, history: CameraEventHistory) -> Self {
        self.event_history = history;
        self
    }

    /// Refuses a configuration that could leave the LAN, build a bad path or stall a request.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] naming the refused field. No message echoes a credential.
    pub fn validate(&self) -> SdkResult<()> {
        if self.adapter_name.trim().is_empty() || self.adapter_name.chars().any(char::is_control) {
            return Err(SdkError::Protocol(
                "adapter_name must not be empty or carry a control character".to_string(),
            ));
        }
        if !is_valid_owned_prefix(&self.owned_prefix) {
            return Err(SdkError::Protocol(format!(
                "owned_prefix '{}' must be an absolute path of safe segments",
                self.owned_prefix
            )));
        }
        if !is_local_host(&self.host) {
            return Err(SdkError::Protocol(
                "host must be a local address literal or a .local name".to_string(),
            ));
        }
        if self.port == 0 {
            return Err(SdkError::Protocol("port must not be zero".to_string()));
        }
        if self.allowed_cidrs.is_empty() {
            return Err(SdkError::Protocol(
                "allowed_cidrs must not be empty".to_string(),
            ));
        }
        if self.max_response_bytes == 0 {
            return Err(SdkError::Protocol(
                "max_response_bytes must be greater than zero".to_string(),
            ));
        }
        if self.poll_interval.is_zero()
            || self.request_timeout.is_zero()
            || self.connect_timeout.is_zero()
            || self.startup_wait.is_zero()
            || self.event_lookback.is_zero()
        {
            return Err(SdkError::Protocol(
                "intervals, lookback and timeouts must be greater than zero".to_string(),
            ));
        }
        if self.camera_allowlist.len() > MAX_CAMERA_ALLOWLIST {
            return Err(SdkError::Protocol(format!(
                "camera_allowlist must name at most {MAX_CAMERA_ALLOWLIST} cameras"
            )));
        }
        Ok(())
    }

    /// Projects this configuration onto the pure policy, validating it on the way.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when the pure policy refuses the projection.
    pub fn policy(&self, snapshot_requires_auth: bool) -> SdkResult<FrigatePolicy> {
        let policy = FrigatePolicy::new(self.owned_prefix.trim_end_matches('/'))
            .with_backend(self.backend)
            .with_channel(self.channel)
            .with_camera_allowlist(self.camera_allowlist.clone())
            .with_topic_prefix(self.topic_prefix.clone())
            .with_lookback_secs(duration_secs(self.event_lookback))
            .with_max_events_per_poll(self.max_events_per_poll)
            .with_snapshot_requires_auth(snapshot_requires_auth);
        policy
            .validate()
            .map_err(|err| SdkError::Protocol(format!("policy: {err}")))?;
        Ok(policy)
    }

    /// Projects this configuration onto the transport link.
    ///
    /// # Errors
    ///
    /// [`SdkError`] from [`HttpLink::new`].
    pub fn link(&self) -> SdkResult<HttpLink> {
        HttpLink::new(
            self.host.clone(),
            self.port,
            self.allowed_cidrs.clone(),
            self.connect_timeout,
            self.request_timeout,
            self.max_response_bytes,
        )
    }
}

fn duration_secs(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// One MQTT message handed in by a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttInbound {
    /// The topic it arrived on.
    pub topic: String,
    /// The raw payload.
    pub payload: Vec<u8>,
}

/// Shared effect state: the pure reducer, the link, the credential and the session.
struct Shell {
    config: FrigateAdapterConfig,
    reducer: Mutex<FrigateReducer>,
    link: HttpLink,
    secret: ResolvedSecret,
    session: Mutex<ReolinkSession>,
    ready_tx: watch::Sender<bool>,
    /// The MQTT inbox, taken once by the loop that starts first.
    mqtt_rx: Mutex<Option<mpsc::Receiver<MqttInbound>>>,
    /// Held so the MQTT inbox stays open for as long as the shell does, whatever happens to the
    /// [`FrigateAdapter`] handle a host keeps.
    _mqtt_keepalive: mpsc::Sender<MqttInbound>,
}

impl Shell {
    fn step(&self, input: FrigateInput) -> Vec<FrigateEffect> {
        self.reducer.lock().reduce(input)
    }

    fn mark_ready(&self) {
        let _ = self.ready_tx.send(true);
    }

    /// What the source answered as, in one sentence starting with "It", when its last answer
    /// is not one the type entered gives.
    fn answered_otherwise(&self) -> Option<String> {
        let entered = match self.config.backend {
            Backend::Frigate => "a Frigate recorder",
            Backend::Reolink => "a Reolink camera",
        };
        self.reducer.lock().state().answered_otherwise().then(|| {
            format!("It answered, but not as {entered}: check its type in the integration's settings")
        })
    }

    /// Performs one request and returns the input its answer becomes.
    async fn perform(
        &self,
        rt: &AdapterRuntime,
        purpose: RequestPurpose,
        request: &crate::wire::WireRequest,
    ) -> FrigateInput {
        let at_ms = now_ms();
        let outcome = match self.config.backend {
            Backend::Frigate => frigate_exchange(&self.link, &self.secret, request).await,
            Backend::Reolink => {
                // The session is taken out of its lock for the exchange and put back
                // afterwards, so no guard is ever held across an await.
                let mut session = std::mem::take(&mut *self.session.lock());
                let outcome =
                    reolink_exchange(&self.link, &self.secret, request, &mut session, at_ms).await;
                *self.session.lock() = session;
                outcome
            }
        };
        if let Err(err) = &outcome {
            rt.not_connected(err);
        }
        match outcome {
            Ok(body) => match purpose {
                RequestPurpose::FrigateConfig => FrigateInput::FrigateConfigBody { body, at_ms },
                RequestPurpose::FrigateStats => FrigateInput::FrigateStatsBody { body, at_ms },
                RequestPurpose::FrigateEvents => FrigateInput::FrigateEventsBody { body, at_ms },
                RequestPurpose::ReolinkPoll => FrigateInput::ReolinkBody { body, at_ms },
            },
            Err(err) => {
                tracing::warn!(
                    purpose = %purpose,
                    kind = ?err.failure_kind(),
                    "camera source request failed"
                );
                FrigateInput::Failure {
                    purpose: Some(purpose),
                    kind: err.failure_kind(),
                    at_ms,
                }
            }
        }
    }
}

fn emit_fact(handle: &ThingHandle, path: &str, fact: &FrigateFact) {
    let outcome = match fact {
        FrigateFact::Motion(event) => handle.emit_typed(event),
        FrigateFact::Detection(detection) => handle.emit_typed(detection),
        FrigateFact::DoorbellRing(ring) => handle.emit_typed(ring),
        FrigateFact::Snapshot(snapshot) => handle.emit_typed(snapshot),
        FrigateFact::Availability(availability) => handle.emit_typed(availability),
    };
    if let Err(err) = outcome {
        tracing::warn!(path = %path, error = %err, "Could not publish a camera reading");
    }
}

/// Performs one reducer step's effects, in order.
///
/// Mounts in a batch are applied before everything else in it. A step can plan a request and a
/// mount together, and the request's own answer can produce a fact for the Thing that is only
/// mounted later in the same batch; applying mounts first means a fact is never published for a
/// Thing that does not exist yet.
///
/// No reducer lock is held across any of this. One failed mount is isolated: it is logged, the
/// reducer is told to forget that path so it stops believing the Thing is mounted, and the rest
/// of the batch still runs.
async fn apply_effects(
    shell: &Shell,
    rt: &AdapterRuntime,
    effects: Vec<FrigateEffect>,
) -> SdkResult<()> {
    let (mounts, rest): (Vec<FrigateEffect>, Vec<FrigateEffect>) = effects
        .into_iter()
        .partition(|effect| matches!(effect, FrigateEffect::MountThing { .. }));

    for effect in mounts.into_iter().chain(rest) {
        match effect {
            FrigateEffect::MountThing { path, schemas } => {
                let names: Vec<SchemaName> = schemas.into_iter().map(schema_name).collect();
                match rt.mount_thing(&path, names, Vec::new()) {
                    Ok(_) => shell.mark_ready(),
                    Err(err) => {
                        tracing::warn!(
                            path = %path,
                            error = %err,
                            "Could not add a camera to the hub; skipping it"
                        );
                        let _ = shell.step(FrigateInput::Forget { path });
                    }
                }
            }
            FrigateEffect::EmitFact { path, fact } => match rt.thing(&path) {
                Some(handle) => emit_fact(&handle, &path, &fact),
                None => tracing::warn!(
                    path = %path,
                    "A camera reading has no device in the hub; skipping it"
                ),
            },
            FrigateEffect::SendRequest { request } => {
                let purpose = request.purpose;
                let input = shell.perform(rt, purpose, &request).await;
                let answered = !matches!(input, FrigateInput::Failure { .. });
                let next = shell.step(input);
                // It answered: whether as what it was entered as is known once its answer is read.
                if answered {
                    match shell.answered_otherwise() {
                        Some(sentence) => rt.answered_otherwise(sentence),
                        None => rt.connected(),
                    }
                }
                // Boxed: this function calls itself, so the cycle needs one level of indirection.
                Box::pin(apply_effects(shell, rt, next)).await?;
            }
            FrigateEffect::Diagnostic { code, message } => {
                tracing::warn!(code = %code, message = %message, "The camera reported a problem");
            }
        }
    }
    Ok(())
}

/// The single task owning the poll timer, the MQTT inbox and the reducer.
async fn run_io_loop(
    rt: AdapterRuntime,
    shell: Arc<Shell>,
    mut mqtt_rx: Option<mpsc::Receiver<MqttInbound>>,
) -> SdkResult<()> {
    let base = shell.config.poll_interval.max(MIN_POLL_INTERVAL);
    let mut shutdown = rt.shutdown();

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            () = tokio::time::sleep(base) => {
                if rt.is_shutdown() {
                    break;
                }
                let effects = shell.step(FrigateInput::PollTick { at_ms: now_ms() });
                if let Err(err) = apply_effects(&shell, &rt, effects).await {
                    tracing::warn!(error = %err, "camera poll step failed");
                }
            }
            message = async {
                match mqtt_rx.as_mut() {
                    Some(receiver) => receiver.recv().await,
                    None => std::future::pending::<Option<MqttInbound>>().await,
                }
            } => {
                let Some(message) = message else {
                    continue;
                };
                let effects = shell.step(FrigateInput::MqttMessage {
                    topic: message.topic,
                    payload: message.payload,
                    at_ms: now_ms(),
                });
                if let Err(err) = apply_effects(&shell, &rt, effects).await {
                    tracing::warn!(error = %err, "camera mqtt step failed");
                }
            }
        }
    }
    Ok(())
}

/// Startup: start the loop, then wait a bounded time for the first Thing.
async fn run_init(rt: AdapterRuntime, shell: Arc<Shell>) -> SdkResult<()> {
    // The recorder or camera the person entered exists from the start, under the name they
    // gave it, whether or not it answers.
    let entered = shell.reducer.lock().entered_mounts();
    apply_effects(&shell, &rt, entered).await?;
    // The inbox is taken out of the shell once; a later generation runs without an MQTT feed
    // rather than stealing the first loop's receiver.
    let mqtt_rx = shell.mqtt_rx.lock().take();
    let loop_rt = rt.clone();
    let loop_shell = Arc::clone(&shell);
    tokio::spawn(async move {
        let report_rt = loop_rt.clone();
        if let Err(err) = run_io_loop(loop_rt, loop_shell, mqtt_rx).await {
            tracing::warn!(error = %err, "The camera connection stopped with an error");
            report_rt.not_connected(&err);
        }
    });

    let mut ready = shell.ready_tx.subscribe();
    let wait = shell.config.startup_wait;
    let mut shutdown = rt.shutdown();
    tokio::select! {
        _ = tokio::time::timeout(wait, async {
            loop {
                if *ready.borrow() {
                    break;
                }
                if ready.changed().await.is_err() {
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

/// Configured Frigate NVR and Reolink local AI camera adapter wrapping a runnable
/// [`AdapterApp`].
pub struct FrigateAdapter {
    app: Arc<AdapterApp>,
    ready_rx: watch::Receiver<bool>,
    mqtt_tx: mpsc::Sender<MqttInbound>,
}

impl FrigateAdapter {
    /// Builds a validated [`FrigateAdapter`].
    ///
    /// The credential is resolved once, here, so a sealed secret that cannot be read or is the
    /// wrong shape fails at start-up rather than at the first poll.
    ///
    /// # Errors
    ///
    /// [`SdkError`] from [`FrigateAdapterConfig::validate`], from the credential, from the pure
    /// policy, from the link, or from building the adapter app.
    pub fn build(config: FrigateAdapterConfig, credential: DeviceCredential) -> SdkResult<Self> {
        config.validate()?;

        let expected = match config.backend {
            Backend::Frigate => CredentialKind::BearerToken,
            Backend::Reolink => CredentialKind::UserPassword,
        };
        if !credential.is_none() && credential.kind() != expected {
            return Err(SdkError::Protocol(format!(
                "a {} source needs a {} credential",
                config.backend.as_str(),
                expected.as_str()
            )));
        }

        let secret = credential.resolve()?;
        let policy = config.policy(!secret.is_empty())?;
        let link = config.link()?;
        let prefix = config.owned_prefix.trim_end_matches('/').to_string();
        let mount_glob = format!("{prefix}/**");
        let (ready_tx, ready_rx) = watch::channel(false);
        let (mqtt_tx, mqtt_rx) = mpsc::channel::<MqttInbound>(MQTT_BACKLOG);
        let shell = Arc::new(Shell {
            config: config.clone(),
            reducer: Mutex::new(FrigateReducer::new(policy)),
            link,
            secret,
            session: Mutex::new(ReolinkSession::new()),
            ready_tx,
            mqtt_rx: Mutex::new(Some(mqtt_rx)),
            _mqtt_keepalive: mqtt_tx.clone(),
        });

        let mut builder = AdapterApp::builder(config.adapter_name.clone(), &prefix)?
            .version(env!("CARGO_PKG_VERSION"))
            .egress_local_only(config.allowed_cidrs.clone())
            .register_schemas(frigate_schemas_with_history(config.event_history))
            .emit_schemas(frigate_schema_names())
            .allow_mount(&mount_glob)?;
        if let Some(handle) = credential.handle() {
            builder = if credential.is_direct() {
                builder.secret_direct_local(handle)
            } else {
                builder.secret_opaque(handle)
            };
        }

        let app = builder
            .on_init(move |rt| {
                let shell = Arc::clone(&shell);
                async move { run_init(rt, shell).await }
            })
            .build()?;

        Ok(Self {
            app: Arc::new(app),
            ready_rx,
            mqtt_tx,
        })
    }

    /// Returns the underlying runnable [`AdapterApp`] for mounting on a supervisor or
    /// [`TestHarness`](totem_adapter_sdk::TestHarness).
    #[must_use]
    pub fn app(&self) -> Arc<AdapterApp> {
        Arc::clone(&self.app)
    }

    /// Waits until at least one Thing has been mounted.
    ///
    /// # Errors
    ///
    /// [`SdkError::Disconnected`] when the adapter stopped before mounting anything.
    pub async fn wait_ready(&self) -> SdkResult<()> {
        let mut rx = self.ready_rx.clone();
        loop {
            if *rx.borrow() {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                return Err(SdkError::Disconnected(
                    "the camera adapter stopped before mounting a Thing".to_string(),
                ));
            }
        }
    }

    /// Hands one MQTT message to the pure core.
    ///
    /// This is the seam any MQTT transport plugs into: the topic and payload are decoded and
    /// reduced by the pure core, and the facts land on the same paths the HTTP poll uses.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] when the inbox is full, which drops the message rather than
    /// blocking the caller.
    pub fn ingest_mqtt(
        &self,
        topic: impl Into<String>,
        payload: impl Into<Vec<u8>>,
    ) -> SdkResult<()> {
        let message = MqttInbound {
            topic: topic.into(),
            payload: payload.into(),
        };
        self.mqtt_tx.try_send(message).map_err(|_| {
            SdkError::handler(
                "mqtt_inbox_full",
                "the camera adapter's MQTT inbox is full; the message was dropped",
            )
        })
    }
}

/// Re-exported so a caller can build a credential without naming the transport module.
pub use crate::transport::DeviceCredential as Credential;
/// Re-exported so a caller can build a resolver without naming the transport module.
pub use crate::transport::SecretResolver as Resolver;
/// Re-exported so a caller can read a host-owned vault without naming the transport module.
pub use crate::transport::VaultSecretResolver as VaultResolver;
/// Re-exported so a caller can name a transport failure without naming the transport module.
pub use crate::transport::TransportError as TransportFailure;

#[cfg(test)]
mod tests {
    use super::*;
    use totem_adapter_sdk::totem_core::{Adapter, EgressRule, SandboxCapability, SecretMode};

    fn config() -> FrigateAdapterConfig {
        FrigateAdapterConfig::new().with_frigate("192.168.1.10", 5000)
    }

    #[test]
    fn the_manifest_declares_local_egress_and_the_schemas_it_emits() {
        let adapter = FrigateAdapter::build(config(), DeviceCredential::none()).expect("builds");
        let app = adapter.app();
        let manifest = app.manifest();
        assert_eq!(manifest.name, "frigate");
        assert_eq!(manifest.owned_prefix.as_str(), "/frigate");
        assert!(manifest
            .sandbox
            .iter()
            .any(|cap| matches!(cap, SandboxCapability::Egress(EgressRule::LocalOnly { .. }))));
        let emitted: Vec<&str> = manifest
            .schemas_emitted
            .iter()
            .map(|name| name.as_str())
            .collect();
        for expected in [
            "motion@1",
            "detection@1",
            "doorbell.ring@1",
            "camera.snapshot@1",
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
        let resolver = Arc::new(crate::transport::StaticSecretResolver::new("tok"));
        let credential = DeviceCredential::opaque(
            "secret://frigate/token",
            CredentialKind::BearerToken,
            resolver,
        )
        .expect("opaque");
        let adapter = FrigateAdapter::build(config(), credential).expect("builds");
        let app = adapter.app();
        let manifest = app.manifest();
        assert!(manifest.sandbox.contains(&SandboxCapability::Secret(
            SecretMode::OpaqueHandle {
                handle: "secret://frigate/token".to_string()
            }
        )));
    }

    #[test]
    fn a_credential_of_the_wrong_kind_is_refused() {
        let wrong = DeviceCredential::direct_user_password("admin", "pw");
        assert!(FrigateAdapter::build(config(), wrong).is_err());

        let right = DeviceCredential::direct_user_password("admin", "pw");
        let reolink = FrigateAdapterConfig::new().with_reolink("192.168.1.11", 0);
        assert!(FrigateAdapter::build(reolink, right).is_ok());
    }

    #[test]
    fn invalid_configuration_is_refused() {
        assert!(FrigateAdapter::build(config().with_name("  "), DeviceCredential::none()).is_err());
        assert!(
            FrigateAdapter::build(config().with_owned_prefix("frigate"), DeviceCredential::none())
                .is_err()
        );
        assert!(FrigateAdapter::build(
            config().with_host("8.8.8.8", 5000),
            DeviceCredential::none()
        )
        .is_err());
        assert!(FrigateAdapter::build(
            config().with_host("example.com", 5000),
            DeviceCredential::none()
        )
        .is_err());
        assert!(
            FrigateAdapter::build(config().with_host("192.168.1.10", 0), DeviceCredential::none())
                .is_err()
        );
        assert!(FrigateAdapter::build(
            config().with_allowed_cidrs(Vec::<String>::new()),
            DeviceCredential::none()
        )
        .is_err());
        assert!(FrigateAdapter::build(
            config().with_intervals(Duration::ZERO, Duration::from_secs(1)),
            DeviceCredential::none()
        )
        .is_err());
        assert!(FrigateAdapter::build(
            config().with_lookback(Duration::ZERO),
            DeviceCredential::none()
        )
        .is_err());
        assert!(FrigateAdapter::build(
            config().with_camera_allowlist(vec!["a"; MAX_CAMERA_ALLOWLIST + 1]),
            DeviceCredential::none()
        )
        .is_err());
    }

    #[test]
    fn a_configuration_projects_onto_a_validated_policy_and_link() {
        let policy = config()
            .with_camera_allowlist(["front_door"])
            .with_topic_prefix("nvr")
            .with_lookback(Duration::from_secs(120))
            .policy(true)
            .expect("policy");
        assert_eq!(policy.owned_prefix, "/frigate");
        assert_eq!(policy.backend, Backend::Frigate);
        assert_eq!(policy.topic_prefix, "nvr");
        assert_eq!(policy.event_lookback_secs, 120);
        assert!(policy.snapshot_requires_auth);

        let link = config().link().expect("link");
        assert_eq!(link.host(), "192.168.1.10");
        assert_eq!(link.port(), 5000);
    }

    #[test]
    fn a_reolink_configuration_selects_the_channel_and_the_http_port() {
        let reolink = FrigateAdapterConfig::new().with_reolink("192.168.1.11", 3);
        assert_eq!(reolink.backend, Backend::Reolink);
        assert_eq!(reolink.port, REOLINK_HTTP_PORT);
        assert_eq!(reolink.channel, 3);
        let policy = reolink.policy(true).expect("policy");
        assert_eq!(policy.channel, 3);
    }

    #[test]
    fn an_mqtt_message_can_be_handed_in_without_blocking() {
        let adapter = FrigateAdapter::build(config(), DeviceCredential::none()).expect("builds");
        let mut accepted = 0usize;
        let mut refused = false;
        for _ in 0..(MQTT_BACKLOG + 8) {
            if adapter
                .ingest_mqtt("frigate/front_door/motion", "ON")
                .is_ok()
            {
                accepted = accepted.saturating_add(1);
            } else {
                refused = true;
                break;
            }
        }
        assert!(refused, "a full inbox drops the message rather than blocking");
        assert!(accepted <= MQTT_BACKLOG);
    }
}
