//! Imperative shell for the local UPS adapter.
//!
//! Everything here is effect: opening a TCP connection to a NUT data server, reading bounded
//! lines from it, writing already-encoded command lines back, waiting on a poll interval,
//! mounting Things and publishing facts. Every decision — which paths exist, which schemas a unit
//! publishes, what goes on the wire and what a reply means — comes from
//! [`crate::pure_codec`]. This module holds no second copy of the NUT model and never encodes or
//! interprets a protocol line itself.
//!
//! # No credentials
//!
//! Read access to `upsd` is anonymous in a default NUT deployment, and this adapter only ever
//! sends the two read-only `LIST` commands. It therefore declares no secret capability at all and
//! only ever declares `EgressRule::LocalOnly` egress. Belt and braces: the pure core refuses to
//! record or dial any address that is not a private, loopback or link-local literal (see
//! [`UpsEndpoint::is_local`]), and this module refuses to resolve a name at all, so nothing a
//! server says can redirect the adapter after configuration time.
//!
//! # One task per endpoint
//!
//! Each endpoint gets one task that owns the socket, its read half and its write half. Outbound
//! lines reach it through a bounded channel, so a reducer step never blocks on a socket and a
//! server that stops reading cannot make the adapter grow a queue without bound. The poll loop is
//! a separate task that only reduces [`UpsInput::PollTick`] and performs the effects that step
//! means, which is why a reconnect and a refresh never race for the same connection.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use totem_adapter_sdk::totem_core::SchemaName;
use totem_adapter_sdk::{AdapterApp, AdapterRuntime, SdkError, SdkResult, ThingHandle};

use crate::nut::{decode_line, MAX_LINE_BYTES};
use crate::pure_codec::{
    ConnectFailure, UpsEffect, UpsEndpoint, UpsFact, UpsInput, UpsReducer, UpsSchema,
};
use crate::schemas::{battery, power, ups_schema_names, ups_schemas, ups_status};

/// Default strictly local/private CIDRs permitted for NUT communication.
///
/// Loopback is included so a simulated server in a test can be reached; a deployment should
/// narrow this to the subnet its data server sits on.
pub const DEFAULT_LOCAL_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fd00::/8",
    "::1/128",
];

/// Default interval between refreshes of every known unit.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(15);

/// Smallest poll interval this adapter will run, whatever a configuration asks for.
pub const MIN_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Largest poll interval this adapter will run.
pub const MAX_POLL_INTERVAL: Duration = Duration::from_secs(600);

/// Default time a dial may take before the attempt is abandoned.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Default bound on how long startup waits for the first unit before reporting readiness.
pub const DEFAULT_DISCOVERY_WAIT: Duration = Duration::from_secs(2);

/// Upper bound on outbound lines queued for one endpoint.
pub const MAX_PENDING_LINES: usize = 64;

/// Configuration for [`UpsAdapter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpsAdapterConfig {
    /// Adapter name; also the leaf of its principal (`/adapters/<name>`).
    pub adapter_name: String,
    /// Path prefix this adapter owns.
    pub owned_prefix: String,
    /// Data servers to dial, each `ip:port` or a bare private IPv4 literal.
    pub static_targets: Vec<String>,
    /// Interval between refreshes.
    pub poll_interval: Duration,
    /// How long a dial may take.
    pub connect_timeout: Duration,
    /// How long startup waits for the first unit.
    pub discovery_wait: Duration,
    /// CIDRs declared as the adapter's only permitted egress.
    pub allowed_cidrs: Vec<String>,
}

impl Default for UpsAdapterConfig {
    fn default() -> Self {
        Self {
            adapter_name: "ups".to_string(),
            owned_prefix: crate::pure_codec::DEFAULT_PREFIX.to_string(),
            static_targets: Vec::new(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            discovery_wait: DEFAULT_DISCOVERY_WAIT,
            allowed_cidrs: DEFAULT_LOCAL_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

impl UpsAdapterConfig {
    /// Returns the default configuration.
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

    /// Sets the data servers to dial.
    ///
    /// Each entry is either `ip:port` or a bare private IPv4 literal, in which case the default
    /// NUT port is used. A name is refused: this adapter never resolves one.
    pub fn with_static_targets<I, S>(mut self, targets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.static_targets = targets.into_iter().map(Into::into).collect();
        self
    }

    /// Overrides the refresh interval.
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    /// Overrides the dial timeout.
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Overrides how long startup waits for the first unit.
    pub fn with_discovery_wait(mut self, wait: Duration) -> Self {
        self.discovery_wait = wait;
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

    fn validate(&self) -> SdkResult<()> {
        if self.adapter_name.trim().is_empty() {
            return Err(SdkError::Protocol(
                "ups adapter_name must not be empty".to_string(),
            ));
        }
        if !self.owned_prefix.starts_with('/') {
            return Err(SdkError::Protocol(format!(
                "ups owned_prefix '{}' must be an absolute path",
                self.owned_prefix
            )));
        }
        if self.poll_interval < MIN_POLL_INTERVAL || self.poll_interval > MAX_POLL_INTERVAL {
            return Err(SdkError::Protocol(format!(
                "ups poll_interval must be between {MIN_POLL_INTERVAL:?} and {MAX_POLL_INTERVAL:?}"
            )));
        }
        if self.connect_timeout.is_zero() {
            return Err(SdkError::Protocol(
                "ups connect_timeout must be greater than zero".to_string(),
            ));
        }
        if self.discovery_wait.is_zero() {
            return Err(SdkError::Protocol(
                "ups discovery_wait must be greater than zero".to_string(),
            ));
        }
        if self.allowed_cidrs.is_empty() {
            return Err(SdkError::Protocol(
                "ups allowed_cidrs must not be empty".to_string(),
            ));
        }
        Ok(())
    }
}

/// Parses one configured target into a pure endpoint, refusing anything that is not local.
fn parse_target(raw: &str) -> SdkResult<UpsEndpoint> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SdkError::Protocol(
            "a upsd target must not be empty".to_string(),
        ));
    }
    let endpoint = if trimmed.contains(':') {
        let addr = trimmed
            .parse::<SocketAddr>()
            .map_err(|err| SdkError::Protocol(format!("invalid upsd target '{trimmed}': {err}")))?;
        UpsEndpoint::new(addr.ip().to_string(), addr.port())
    } else {
        UpsEndpoint::new(trimmed, crate::nut::NUT_DEFAULT_PORT)
    };
    if !endpoint.is_local() {
        return Err(SdkError::Protocol(format!(
            "upsd target '{trimmed}' is not a private, loopback or link-local address"
        )));
    }
    Ok(endpoint)
}

/// Resolves a pure endpoint to a socket address without ever consulting a resolver.
///
/// The host is already a literal by the time the pure core produced it, so a name lookup here
/// would only add a way for a server-supplied string to point somewhere else.
fn socket_addr_of(endpoint: &UpsEndpoint) -> SdkResult<SocketAddr> {
    let ip = endpoint.host.parse::<std::net::IpAddr>().map_err(|err| {
        SdkError::Protocol(format!(
            "invalid upsd endpoint host '{}': {err}",
            endpoint.host
        ))
    })?;
    Ok(SocketAddr::new(ip, endpoint.port))
}

/// One live connection's outbound queue.
struct ConnectionHandle {
    key: String,
    tx: mpsc::Sender<String>,
}

/// Shared effect state: the pure reducer plus the transports it drives.
struct UpsShell {
    config: UpsAdapterConfig,
    targets: Vec<UpsEndpoint>,
    reducer: Arc<RwLock<UpsReducer>>,
    connections: Arc<Mutex<Vec<ConnectionHandle>>>,
    discovered_tx: watch::Sender<bool>,
}

impl UpsShell {
    fn new(
        config: UpsAdapterConfig,
        targets: Vec<UpsEndpoint>,
        discovered_tx: watch::Sender<bool>,
    ) -> Self {
        let reducer = UpsReducer::new(config.owned_prefix.clone());
        Self {
            config,
            targets,
            reducer: Arc::new(RwLock::new(reducer)),
            connections: Arc::new(Mutex::new(Vec::new())),
            discovered_tx,
        }
    }

    fn reduce(&self, input: UpsInput) -> Vec<UpsEffect> {
        self.reducer.write().reduce(input)
    }

    fn mark_discovered(&self) {
        let _ = self.discovered_tx.send(true);
    }

    fn discovery_endpoints(&self) -> Vec<UpsEndpoint> {
        self.targets.clone()
    }

    fn has_connection(&self, key: &str) -> bool {
        self.connections
            .lock()
            .iter()
            .any(|handle| handle.key == key)
    }

    fn register_connection(&self, handle: ConnectionHandle) {
        self.connections.lock().push(handle);
    }

    fn remove_connection(&self, key: &str) {
        self.connections.lock().retain(|handle| handle.key != key);
    }

    fn sender_for(&self, key: &str) -> Option<mpsc::Sender<String>> {
        self.connections
            .lock()
            .iter()
            .find(|handle| handle.key == key)
            .map(|handle| handle.tx.clone())
    }
}

/// Configured local UPS Adapter wrapping a runnable [`AdapterApp`].
pub struct UpsAdapter {
    app: Arc<AdapterApp>,
    discovered_rx: watch::Receiver<bool>,
}

impl UpsAdapter {
    /// Builds a validated [`UpsAdapter`] and its underlying [`AdapterApp`].
    pub fn build(config: UpsAdapterConfig) -> SdkResult<Self> {
        config.validate()?;

        let mut targets = Vec::with_capacity(config.static_targets.len());
        for raw in &config.static_targets {
            targets.push(parse_target(raw)?);
        }

        let prefix = config.owned_prefix.trim_end_matches('/').to_string();
        let mount_glob = format!("{prefix}/**");
        let (discovered_tx, discovered_rx) = watch::channel(false);
        let shell = Arc::new(UpsShell::new(config.clone(), targets, discovered_tx));

        let app = AdapterApp::builder(config.adapter_name.clone(), &prefix)?
            .egress_local_only(config.allowed_cidrs.clone())
            .register_schemas(ups_schemas())
            .emit_schemas(ups_schema_names())
            .allow_mount(&mount_glob)?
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
    pub fn app(&self) -> Arc<AdapterApp> {
        Arc::clone(&self.app)
    }

    /// Waits until at least one unit has been discovered and mounted.
    pub async fn wait_discovered(&self) -> SdkResult<()> {
        let mut rx = self.discovered_rx.clone();
        loop {
            if *rx.borrow() {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                return Err(SdkError::Disconnected(
                    "ups adapter stopped before discovering a unit".to_string(),
                ));
            }
        }
    }
}

/// Builds a validated [`UpsAdapter`].
///
/// A free function so a wiring layer can construct the adapter without naming the struct.
pub fn build_ups_adapter(config: UpsAdapterConfig) -> SdkResult<UpsAdapter> {
    UpsAdapter::build(config)
}

fn schema_name(schema: UpsSchema) -> SchemaName {
    match schema {
        UpsSchema::UpsStatus => ups_status(),
        UpsSchema::Battery => battery(),
        UpsSchema::Power => power(),
    }
}

fn emit_fact(handle: &ThingHandle, path: &str, fact: &UpsFact) {
    let outcome = match fact {
        UpsFact::UpsStatus(state) => handle.emit_typed(state),
        UpsFact::Battery(state) => handle.emit_typed(state),
        UpsFact::Power(state) => handle.emit_typed(state),
    };
    if let Err(err) = outcome {
        tracing::warn!(path = %path, error = %err, "Could not publish a UPS reading");
    }
}

/// Performs one reducer step's effects, in order.
///
/// No reducer lock is held across any of this. One failed mount is isolated: it is logged, the
/// reducer is told to forget that path so it stops believing the Thing is mounted, and the rest of
/// the batch still runs.
async fn apply_effects(
    shell: &Arc<UpsShell>,
    rt: &AdapterRuntime,
    effects: Vec<UpsEffect>,
) -> SdkResult<()> {
    for effect in effects {
        match effect {
            UpsEffect::OpenConnection { endpoint } => open_connection(shell, rt, endpoint),
            UpsEffect::CloseConnection { endpoint } => {
                shell.remove_connection(&endpoint.key());
            }
            UpsEffect::SendLine { endpoint, line, .. } => match shell.sender_for(&endpoint.key()) {
                Some(tx) => {
                    if tx.try_send(line).is_err() {
                        tracing::warn!(
                            endpoint = %endpoint.key(),
                            "outbound queue for this upsd endpoint is full or closed; dropping the line"
                        );
                    }
                }
                None => tracing::warn!(
                    endpoint = %endpoint.key(),
                    "no live connection to this upsd endpoint; dropping the line"
                ),
            },
            UpsEffect::MountThing { path, schemas } => {
                let names: Vec<SchemaName> = schemas.into_iter().map(schema_name).collect();
                match rt.mount_thing(&path, names, Vec::new()) {
                    Ok(_) => shell.mark_discovered(),
                    Err(err) => {
                        tracing::warn!(
                            path = %path,
                            error = %err,
                            "Could not add a UPS to the hub; skipping it"
                        );
                        let _ = shell.reduce(UpsInput::Forget { path });
                    }
                }
            }
            UpsEffect::EmitFact { path, fact } => match rt.thing(&path) {
                Some(handle) => emit_fact(&handle, &path, &fact),
                None => tracing::warn!(
                    path = %path,
                    "A UPS reading has no device in the hub; skipping it"
                ),
            },
            UpsEffect::ReportProblem {
                endpoint,
                unit,
                code,
                message,
            } => {
                tracing::warn!(
                    endpoint = %endpoint.key(),
                    unit = ?unit,
                    code = %code,
                    message = %message,
                    "upsd reported a problem"
                );
            }
        }
    }
    Ok(())
}

/// Spawns the task that owns one endpoint's socket.
fn open_connection(shell: &Arc<UpsShell>, rt: &AdapterRuntime, endpoint: UpsEndpoint) {
    let key = endpoint.key();
    if shell.has_connection(&key) {
        return;
    }
    let (tx, rx) = mpsc::channel::<String>(MAX_PENDING_LINES);
    shell.register_connection(ConnectionHandle { key, tx });
    let shell = Arc::clone(shell);
    let rt = rt.clone();
    tokio::spawn(async move {
        run_connection(rt, shell, endpoint, rx).await;
    });
}

fn line_too_long() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "upsd sent a line longer than this adapter will buffer",
    )
}

/// Reads one newline-terminated line, refusing to buffer more than `limit` bytes.
///
/// Bytes after the newline stay in the reader's buffer, so a server that pipelines a whole
/// response block in one segment loses nothing.
async fn read_bounded_line<R>(reader: &mut R, limit: usize) -> std::io::Result<Option<Vec<u8>>>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let mut out: Vec<u8> = Vec::new();
    loop {
        let mut consumed = 0usize;
        let mut complete = false;
        let mut eof = false;
        {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                eof = true;
            } else {
                let newline = available.iter().position(|byte| *byte == b'\n');
                let take = match newline {
                    Some(index) => index.saturating_add(1),
                    None => available.len(),
                };
                if out.len().saturating_add(take) > limit {
                    return Err(line_too_long());
                }
                if let Some(chunk) = available.get(..take) {
                    out.extend_from_slice(chunk);
                }
                consumed = take;
                complete = newline.is_some();
            }
        }
        if consumed > 0 {
            reader.consume(consumed);
        }
        if complete {
            out.pop();
            return Ok(Some(out));
        }
        if eof {
            return Ok(if out.is_empty() { None } else { Some(out) });
        }
    }
}

/// Dials one endpoint and pumps lines until the socket or the session ends.
async fn run_connection(
    rt: AdapterRuntime,
    shell: Arc<UpsShell>,
    endpoint: UpsEndpoint,
    mut outbound: mpsc::Receiver<String>,
) {
    let addr = match socket_addr_of(&endpoint) {
        Ok(addr) => addr,
        Err(err) => {
            tracing::warn!(endpoint = %endpoint.key(), error = %err, "refusing to dial");
            rt.device_not_connected(&endpoint.key(), &err);
            let effects = shell.reduce(UpsInput::ConnectFailed {
                endpoint: endpoint.clone(),
                reason: ConnectFailure::Unreachable,
            });
            let _ = apply_effects(&shell, &rt, effects).await;
            shell.remove_connection(&endpoint.key());
            return;
        }
    };

    let dial = tokio::time::timeout(shell.config.connect_timeout, TcpStream::connect(addr)).await;
    let stream = match dial {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            tracing::warn!(endpoint = %endpoint.key(), error = %err, "dial to upsd failed");
            rt.device_not_connected(&endpoint.key(), &err);
            let effects = shell.reduce(UpsInput::ConnectFailed {
                endpoint: endpoint.clone(),
                reason: ConnectFailure::Refused,
            });
            let _ = apply_effects(&shell, &rt, effects).await;
            shell.remove_connection(&endpoint.key());
            return;
        }
        Err(_) => {
            tracing::warn!(endpoint = %endpoint.key(), "The UPS server did not answer in time");
            rt.device_not_connected(&endpoint.key(), "the server did not answer in time");
            let effects = shell.reduce(UpsInput::ConnectFailed {
                endpoint: endpoint.clone(),
                reason: ConnectFailure::Timeout,
            });
            let _ = apply_effects(&shell, &rt, effects).await;
            shell.remove_connection(&endpoint.key());
            return;
        }
    };
    let _ = stream.set_nodelay(true);

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    rt.device_connected(&endpoint.key());
    let effects = shell.reduce(UpsInput::Connected {
        endpoint: endpoint.clone(),
    });
    if let Err(err) = apply_effects(&shell, &rt, effects).await {
        tracing::warn!(error = %err, "failed to apply UPS connect effects");
    }

    let mut shutdown = rt.shutdown();
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            queued = outbound.recv() => {
                match queued {
                    Some(line) => {
                        if let Err(err) = write_half.write_all(line.as_bytes()).await {
                            tracing::warn!(endpoint = %endpoint.key(), error = %err, "write to upsd failed");
                            break;
                        }
                    }
                    None => break,
                }
            }
            inbound = read_bounded_line(&mut reader, MAX_LINE_BYTES) => {
                match inbound {
                    Ok(Some(bytes)) => {
                        let text = match std::str::from_utf8(&bytes) {
                            Ok(text) => text,
                            Err(_) => {
                                tracing::debug!(endpoint = %endpoint.key(), "ignoring a non-UTF-8 line from upsd");
                                continue;
                            }
                        };
                        match decode_line(text) {
                            Ok(line) => {
                                let effects = shell.reduce(UpsInput::Line {
                                    endpoint: endpoint.clone(),
                                    line,
                                });
                                if let Err(err) = apply_effects(&shell, &rt, effects).await {
                                    tracing::warn!(error = %err, "failed to apply UPS line effects");
                                }
                            }
                            Err(err) => {
                                tracing::debug!(endpoint = %endpoint.key(), error = %err, "ignoring an unparseable line from upsd");
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        tracing::warn!(endpoint = %endpoint.key(), error = %err, "read from upsd failed");
                        break;
                    }
                }
            }
        }
    }

    shell.remove_connection(&endpoint.key());
    if !rt.is_shutdown() {
        rt.device_not_connected(&endpoint.key(), "the server closed the connection");
    }
    let effects = shell.reduce(UpsInput::Disconnected {
        endpoint: endpoint.clone(),
    });
    if let Err(err) = apply_effects(&shell, &rt, effects).await {
        tracing::warn!(error = %err, "failed to apply UPS disconnect effects");
    }
}

/// The single task owning the poll interval.
async fn run_io_loop(rt: AdapterRuntime, shell: Arc<UpsShell>) -> SdkResult<()> {
    let mut poll = tokio::time::interval(shell.config.poll_interval);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut shutdown = rt.shutdown();

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = poll.tick() => {
                let effects = shell.reduce(UpsInput::PollTick);
                if let Err(err) = apply_effects(&shell, &rt, effects).await {
                    tracing::warn!(error = %err, "UPS poll step failed");
                }
            }
        }
    }
    Ok(())
}

/// Startup: start the poll loop, dial every configured endpoint, then wait a bounded time for the
/// first unit.
async fn run_init(rt: AdapterRuntime, shell: Arc<UpsShell>) -> SdkResult<()> {
    let loop_rt = rt.clone();
    let loop_shell = Arc::clone(&shell);
    tokio::spawn(async move {
        let report_rt = loop_rt.clone();
        if let Err(err) = run_io_loop(loop_rt, loop_shell).await {
            tracing::warn!(error = %err, "UPS poll loop exited with error");
            report_rt.not_connected(&err);
        }
    });

    let effects = shell.reduce(UpsInput::Discover {
        endpoints: shell.discovery_endpoints(),
    });
    apply_effects(&shell, &rt, effects).await?;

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

#[cfg(test)]
mod tests {
    use super::*;
    use totem_adapter_sdk::totem_core::{Adapter, EgressRule, SandboxCapability};

    #[test]
    fn manifest_declares_local_egress_and_no_secret() {
        let adapter = UpsAdapter::build(UpsAdapterConfig::new()).expect("builds");
        let app = adapter.app();
        let manifest = app.manifest();
        assert_eq!(manifest.name, "ups");
        assert_eq!(manifest.owned_prefix.as_str(), "/ups");
        assert!(manifest
            .sandbox
            .iter()
            .any(|cap| matches!(cap, SandboxCapability::Egress(EgressRule::LocalOnly { .. }))));
        assert!(
            !manifest
                .sandbox
                .iter()
                .any(|cap| matches!(cap, SandboxCapability::Secret(_))),
            "read-only NUT access has no credential to declare"
        );
    }

    #[test]
    fn manifest_emits_three_schemas_and_accepts_none() {
        let adapter = UpsAdapter::build(UpsAdapterConfig::new()).expect("builds");
        let app = adapter.app();
        let manifest = app.manifest();
        let emitted: Vec<&str> = manifest
            .schemas_emitted
            .iter()
            .map(|name| name.as_str())
            .collect();
        for expected in ["ups.status@1", "battery@1", "power@1"] {
            assert!(emitted.contains(&expected), "missing {expected}");
        }
        assert!(
            manifest.schemas_accepted.is_empty(),
            "this adapter answers no Request"
        );
    }

    #[test]
    fn rejects_invalid_configuration() {
        assert!(UpsAdapter::build(UpsAdapterConfig::new().with_name("  ")).is_err());
        assert!(UpsAdapter::build(UpsAdapterConfig::new().with_owned_prefix("ups")).is_err());
        assert!(UpsAdapter::build(
            UpsAdapterConfig::new().with_poll_interval(Duration::from_millis(1))
        )
        .is_err());
        assert!(UpsAdapter::build(
            UpsAdapterConfig::new().with_poll_interval(Duration::from_secs(3_600))
        )
        .is_err());
        assert!(
            UpsAdapter::build(UpsAdapterConfig::new().with_connect_timeout(Duration::ZERO))
                .is_err()
        );
        assert!(
            UpsAdapter::build(UpsAdapterConfig::new().with_discovery_wait(Duration::ZERO)).is_err()
        );
        assert!(UpsAdapter::build(
            UpsAdapterConfig::new().with_allowed_cidrs(Vec::<String>::new())
        )
        .is_err());
    }

    #[test]
    fn a_public_or_named_target_is_refused() {
        for hostile in [
            "203.0.113.9:3493",
            "198.51.100.7:3493",
            "upsd.local",
            "upsd.local:3493",
            "192.168.1.256",
            "",
            "   ",
        ] {
            assert!(
                UpsAdapter::build(UpsAdapterConfig::new().with_static_targets([hostile])).is_err(),
                "{hostile:?} must be refused"
            );
        }
    }

    #[test]
    fn local_targets_are_accepted_in_both_spellings() {
        let adapter = UpsAdapter::build(UpsAdapterConfig::new().with_static_targets([
            "127.0.0.1:3493",
            "192.168.1.10",
            "[::1]:3493",
        ]))
        .expect("builds");
        assert_eq!(adapter.app().manifest().name, "ups");
    }

    #[test]
    fn a_bare_target_uses_the_default_nut_port() {
        let endpoint = parse_target("192.168.1.10").expect("parses");
        assert_eq!(endpoint.port, crate::nut::NUT_DEFAULT_PORT);
        assert_eq!(endpoint.key(), "192.168.1.10:3493");
    }

    #[tokio::test]
    async fn the_line_reader_keeps_pipelined_lines_and_never_over_buffers() {
        let mut reader = BufReader::new(&b"one\ntwo\n"[..]);
        let first = read_bounded_line(&mut reader, MAX_LINE_BYTES)
            .await
            .expect("reads")
            .expect("a line");
        assert_eq!(first, b"one".to_vec());
        let second = read_bounded_line(&mut reader, MAX_LINE_BYTES)
            .await
            .expect("reads")
            .expect("a line");
        assert_eq!(second, b"two".to_vec());
        assert!(read_bounded_line(&mut reader, MAX_LINE_BYTES)
            .await
            .expect("reads")
            .is_none());
    }

    #[tokio::test]
    async fn the_line_reader_refuses_an_over_long_line() {
        let mut reader = BufReader::new(&b"aaaaaaaaaa\n"[..]);
        assert!(read_bounded_line(&mut reader, 4).await.is_err());
    }

    #[tokio::test]
    async fn the_line_reader_returns_a_final_line_without_a_newline() {
        let mut reader = BufReader::new(&b"tail"[..]);
        let line = read_bounded_line(&mut reader, MAX_LINE_BYTES)
            .await
            .expect("reads")
            .expect("a line");
        assert_eq!(line, b"tail".to_vec());
    }
}
