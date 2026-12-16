//! Hub-side WebSocket federation server implemented strictly as a Wrath `Adapter`.
//!
//! Accepts outbound WebSocket connections from LAN edge nodes (requiring zero
//! inbound port forwarding on the edge LAN), authenticates each peer via a
//! Hub-issued `StreamCapabilityToken`, binds the link to a live `PrincipalSession`
//! with instant `GrantEpoch` revocation, fails closed unless an explicit
//! [`PeerMountRule`] is configured, and runs [`crate::bridge::run_bridge_session`].

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Grant, GrantEffect, GrantTarget, Path, PathGlob, PrincipalId, PrincipalKind, PrincipalSession,
    RouteFilter, SandboxCapability, SchemaName, SchemaPattern, StreamCapabilityToken,
    SubscriberClass,
};
use tracing::{debug, warn};

use crate::bridge::{
    run_bridge_session, BridgeConfig, BridgeMetrics, BusEndpoint, DEFAULT_MAX_INBOUND_DEADLINE_MS,
    DEFAULT_MAX_INBOUND_HOPS, DEFAULT_MAX_PROXY_THINGS_PER_PEER,
};
use crate::error::FederationError;
use crate::rate::PeerRateLimits;
use crate::remap::PathPrefixMap;
use crate::transport::{PeerReceiver, PeerSender, PeerTransport};
use crate::trust::PeerTrustPolicy;
use crate::wire::{FederationFrame, FEDERATION_PROTOCOL_VERSION};

/// Default WebSocket endpoint path exposed by [`FederationHubAdapter`].
pub const DEFAULT_FEDERATION_WS_PATH: &str = "/v1/federation/ws";

/// Per-peer mounting, routing, and trust configuration on the Hub.
#[derive(Debug, Clone)]
pub struct PeerMountRule {
    pub path_map: PathPrefixMap,
    pub outbound_filter: RouteFilter,
    pub outbound_delivery: DeliveryClass,
    pub trust: PeerTrustPolicy,
    pub allow_inbound_requests: bool,
    pub allow_outbound_requests: bool,
    pub allow_outbound_facts: bool,
    /// When `true`, unknown paths strictly under `trust.allowed_local_prefix` (and within
    /// the peer's token scope and Hub `owned_prefix`) auto-register a bounded local proxy Thing.
    pub auto_register_proxy_things: bool,
    pub max_proxy_things: usize,
    pub max_inflight_requests: usize,
    pub max_inbound_hops: u8,
    pub max_inbound_deadline_ms: u64,
}

impl PeerMountRule {
    /// Fail-safe rule for an untrusted peer scoped strictly to `mount_prefix`:
    /// incoming events are tainted `Origin::ExternalUntrusted` and proxy auto-registration
    /// is disabled by default unless explicitly opted in.
    pub fn untrusted_mount(mount_prefix: Path) -> Self {
        let path_map = PathPrefixMap::new(mount_prefix.clone(), mount_prefix.clone());
        let outbound_filter = RouteFilter::new(
            GrantTarget::PathGlob(path_map.local_glob()),
            SchemaPattern::Any,
        )
        .with_retained(false);
        Self {
            path_map,
            outbound_filter,
            outbound_delivery: DeliveryClass::Latest { capacity: 256 },
            trust: PeerTrustPolicy::untrusted().with_allowed_prefix(mount_prefix),
            allow_inbound_requests: true,
            allow_outbound_requests: true,
            allow_outbound_facts: true,
            auto_register_proxy_things: false,
            max_proxy_things: DEFAULT_MAX_PROXY_THINGS_PER_PEER,
            max_inflight_requests: 64,
            max_inbound_hops: DEFAULT_MAX_INBOUND_HOPS,
            max_inbound_deadline_ms: DEFAULT_MAX_INBOUND_DEADLINE_MS,
        }
    }

    /// Convenience rule for a paired edge node whose Things are mounted under `mount_prefix`
    /// (e.g. `/edge/node-1`), where the edge maps its local subtree to `mount_prefix` on the wire.
    pub fn paired_mount(mount_prefix: Path) -> Self {
        let path_map = PathPrefixMap::new(mount_prefix.clone(), mount_prefix.clone());
        let outbound_filter = RouteFilter::new(
            GrantTarget::PathGlob(path_map.local_glob()),
            SchemaPattern::Any,
        )
        .with_retained(false);
        Self {
            path_map,
            outbound_filter,
            outbound_delivery: DeliveryClass::Latest { capacity: 256 },
            trust: PeerTrustPolicy::paired().with_allowed_prefix(mount_prefix),
            allow_inbound_requests: true,
            allow_outbound_requests: true,
            allow_outbound_facts: true,
            auto_register_proxy_things: true,
            max_proxy_things: DEFAULT_MAX_PROXY_THINGS_PER_PEER,
            max_inflight_requests: 64,
            max_inbound_hops: DEFAULT_MAX_INBOUND_HOPS,
            max_inbound_deadline_ms: DEFAULT_MAX_INBOUND_DEADLINE_MS,
        }
    }

    /// Convenience rule where the Hub itself remaps the edge peer's `remote_prefix` (e.g. `/local`)
    /// into `local_mount_prefix` (e.g. `/edge/garage`) on the Hub bus.
    pub fn paired_remap(local_mount_prefix: Path, remote_prefix: Path) -> Self {
        let path_map = PathPrefixMap::new(local_mount_prefix.clone(), remote_prefix);
        let outbound_filter = RouteFilter::new(
            GrantTarget::PathGlob(path_map.local_glob()),
            SchemaPattern::Any,
        )
        .with_retained(false);
        Self {
            path_map,
            outbound_filter,
            outbound_delivery: DeliveryClass::Latest { capacity: 256 },
            trust: PeerTrustPolicy::paired().with_allowed_prefix(local_mount_prefix),
            allow_inbound_requests: true,
            allow_outbound_requests: true,
            allow_outbound_facts: true,
            auto_register_proxy_things: true,
            max_proxy_things: DEFAULT_MAX_PROXY_THINGS_PER_PEER,
            max_inflight_requests: 64,
            max_inbound_hops: DEFAULT_MAX_INBOUND_HOPS,
            max_inbound_deadline_ms: DEFAULT_MAX_INBOUND_DEADLINE_MS,
        }
    }

    /// Enables or disables auto-registration of local proxy Things under `allowed_local_prefix`.
    pub fn with_auto_register_proxy_things(mut self, allow: bool) -> Self {
        self.auto_register_proxy_things = allow;
        self
    }

    /// Overrides the per-link inbound hop budget.
    pub fn with_max_inbound_hops(mut self, max_hops: u8) -> Self {
        self.max_inbound_hops = max_hops;
        self
    }

    /// Overrides the per-link inbound request deadline cap in milliseconds.
    pub fn with_max_inbound_deadline_ms(mut self, max_ms: u64) -> Self {
        self.max_inbound_deadline_ms = max_ms;
        self
    }

    /// Converts this mount rule into a [`BridgeConfig`].
    pub fn into_bridge_config(&self) -> BridgeConfig {
        BridgeConfig {
            path_map: self.path_map.clone(),
            outbound_filter: self.outbound_filter.clone(),
            outbound_delivery: self.outbound_delivery,
            trust: self.trust.clone(),
            allow_inbound_requests: self.allow_inbound_requests,
            allow_outbound_requests: self.allow_outbound_requests,
            allow_outbound_facts: self.allow_outbound_facts,
            auto_register_proxy_things: self.auto_register_proxy_things,
            max_proxy_things: self.max_proxy_things,
            max_inflight_requests: self.max_inflight_requests,
            max_inbound_hops: self.max_inbound_hops,
            max_inbound_deadline_ms: self.max_inbound_deadline_ms,
        }
    }
}

/// Configuration for [`FederationHubAdapter`].
///
/// Fails closed by default (`default_peer_rule: None`): every connecting peer principal
/// must have an explicit entry in `peer_rules` unless an operator explicitly configures
/// a fallback rule.
#[derive(Debug, Clone)]
pub struct FederationHubConfig {
    pub ws_path: String,
    pub handshake_timeout: Duration,
    pub peer_rules: HashMap<PrincipalId, PeerMountRule>,
    /// Fallback policy for authenticated principals without an explicit entry in `peer_rules`.
    /// Defaults to `None` (fail-closed: returns `403 Forbidden` for unconfigured peers).
    pub default_peer_rule: Option<PeerMountRule>,
}

impl Default for FederationHubConfig {
    fn default() -> Self {
        Self {
            ws_path: DEFAULT_FEDERATION_WS_PATH.to_string(),
            handshake_timeout: Duration::from_secs(5),
            peer_rules: HashMap::new(),
            default_peer_rule: None,
        }
    }
}

impl FederationHubConfig {
    /// Registers an explicit [`PeerMountRule`] for a peer principal.
    pub fn with_peer_rule(mut self, principal: PrincipalId, rule: PeerMountRule) -> Self {
        self.peer_rules.insert(principal, rule);
        self
    }

    /// Sets or clears the fallback rule for authenticated principals not in `peer_rules`.
    pub fn with_default_peer_rule(mut self, rule: Option<PeerMountRule>) -> Self {
        self.default_peer_rule = rule;
        self
    }

    /// Overrides the WebSocket endpoint path (default `/v1/federation/ws`).
    pub fn with_ws_path(mut self, path: impl Into<String>) -> Self {
        self.ws_path = path.into();
        self
    }
}

#[derive(Clone)]
struct HubRouterState {
    rate_limiter: PeerRateLimits,
    ctx: AdapterContext,
    config: Arc<FederationHubConfig>,
    metrics: Arc<BridgeMetrics>,
    connected_peers_tx: Arc<watch::Sender<usize>>,
    shutdown: watch::Receiver<bool>,
}

/// Builds an Axum [`Router`] exposing the Hub WebSocket federation endpoint over
/// a public [`AdapterContext`].
pub fn build_hub_router(
    ctx: AdapterContext,
    config: FederationHubConfig,
    metrics: Arc<BridgeMetrics>,
    connected_peers_tx: Arc<watch::Sender<usize>>,
    shutdown: watch::Receiver<bool>,
) -> Router {
    let ws_path = config.ws_path.clone();
    let state = HubRouterState {
        rate_limiter: PeerRateLimits::default(),
        ctx,
        config: Arc::new(config),
        metrics,
        connected_peers_tx,
        shutdown,
    };
    Router::new()
        .route(&ws_path, get(handle_ws_upgrade))
        .with_state(state)
}

/// Hub-side federation WebSocket server implementing `wrath_adapter_sdk::wrath_core::Adapter`.
pub struct FederationHubAdapter {
    manifest: AdapterManifest,
    config: FederationHubConfig,
    bind_addr: SocketAddr,
    prebound_listener: tokio::sync::Mutex<Option<TcpListener>>,
    bound_addr_tx: watch::Sender<Option<SocketAddr>>,
    bound_addr_rx: watch::Receiver<Option<SocketAddr>>,
    connected_peers_tx: Arc<watch::Sender<usize>>,
    connected_peers_rx: watch::Receiver<usize>,
    metrics: Arc<BridgeMetrics>,
}

impl FederationHubAdapter {
    /// Creates a new Hub federation adapter binding to `bind_addr` on startup.
    pub fn new(bind_addr: SocketAddr, config: FederationHubConfig) -> Self {
        let (bound_addr_tx, bound_addr_rx) = watch::channel(None);
        let (connected_peers_tx, connected_peers_rx) = watch::channel(0usize);
        Self {
            manifest: Self::default_manifest(),
            config,
            bind_addr,
            prebound_listener: tokio::sync::Mutex::new(None),
            bound_addr_tx,
            bound_addr_rx,
            connected_peers_tx: Arc::new(connected_peers_tx),
            connected_peers_rx,
            metrics: Arc::new(BridgeMetrics::default()),
        }
    }

    /// Creates a Hub federation adapter using an already-bound `TcpListener` (ideal for port-0 tests).
    pub fn with_listener(
        listener: TcpListener,
        config: FederationHubConfig,
    ) -> Result<Self, std::io::Error> {
        let local_addr = listener.local_addr()?;
        let (bound_addr_tx, bound_addr_rx) = watch::channel(Some(local_addr));
        let (connected_peers_tx, connected_peers_rx) = watch::channel(0usize);
        Ok(Self {
            manifest: Self::default_manifest(),
            config,
            bind_addr: local_addr,
            prebound_listener: tokio::sync::Mutex::new(Some(listener)),
            bound_addr_tx,
            bound_addr_rx,
            connected_peers_tx: Arc::new(connected_peers_tx),
            connected_peers_rx,
            metrics: Arc::new(BridgeMetrics::default()),
        })
    }

    /// Overrides the adapter manifest (for example, to customize `owned_prefix` or sandbox egress).
    pub fn with_manifest(mut self, manifest: AdapterManifest) -> Self {
        self.manifest = manifest;
        self
    }

    /// Default manifest for the Hub federation adapter, owning `/edge` for federated proxy Things
    /// and active Hub -> Edge request routing.
    pub fn default_manifest() -> AdapterManifest {
        Self::manifest_for_owned_prefix(Path::new("/edge").expect("static /edge prefix valid"))
    }

    /// Builds a Hub federation adapter manifest scoped to `owned_prefix` (e.g. `/edge`).
    pub fn manifest_for_owned_prefix(owned_prefix: Path) -> AdapterManifest {
        let principal = PrincipalId::new("/adapters/federation-hub")
            .expect("static hub federation principal valid");
        let glob = if owned_prefix.as_str() == "/" {
            PathGlob::any()
        } else {
            PathGlob::new(format!("{}/**", owned_prefix.as_str()))
                .expect("valid Path plus /** is a valid PathGlob")
        };
        let target = GrantTarget::PathGlob(glob);
        let bus_grants = vec![
            Grant::new(
                principal.clone(),
                BusAction::Receive,
                target.clone(),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                principal.clone(),
                BusAction::Emit,
                target,
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
        ];

        AdapterManifest {
            name: "wrath-adapter-federation-hub".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal,
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix,
            is_policy_adapter: false,
            schemas_emitted: vec![SchemaName::adapter_health()],
            schemas_accepted: Vec::new(),
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            })],
        }
    }

    /// Returns shared atomic counters for this Hub federation adapter.
    pub fn metrics(&self) -> Arc<BridgeMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Subscribes to the bound socket address once listening begins.
    pub fn bound_addr_watcher(&self) -> watch::Receiver<Option<SocketAddr>> {
        self.bound_addr_rx.clone()
    }

    /// Subscribes to the live count of connected federated edge peers.
    pub fn connected_peers_watcher(&self) -> watch::Receiver<usize> {
        self.connected_peers_rx.clone()
    }
}

#[async_trait]
impl Adapter for FederationHubAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let listener = match self.prebound_listener.lock().await.take() {
            Some(l) => l,
            None => TcpListener::bind(self.bind_addr).await.map_err(|e| {
                CoreError::Adapter(format!("failed to bind {}: {e}", self.bind_addr))
            })?,
        };
        if let Ok(addr) = listener.local_addr() {
            let _ = self.bound_addr_tx.send(Some(addr));
        }

        let app = build_hub_router(
            ctx,
            self.config.clone(),
            Arc::clone(&self.metrics),
            Arc::clone(&self.connected_peers_tx),
            shutdown.clone(),
        );

        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                loop {
                    if *shutdown.borrow() {
                        break;
                    }
                    if shutdown.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
            .map_err(|e| CoreError::Adapter(format!("federation hub server error: {e}")))
    }
}

fn authenticate_peer(
    ctx: &AdapterContext,
    headers: &HeaderMap,
) -> Result<(PrincipalSession, StreamCapabilityToken), (StatusCode, String)> {
    let raw_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                "Authorization: Bearer <token> header is required".to_string(),
            )
        })?;
    let bearer = raw_header
        .strip_prefix("Bearer ")
        .or_else(|| raw_header.strip_prefix("bearer "))
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                "expected Bearer capability token".to_string(),
            )
        })?;
    let token = StreamCapabilityToken::decode_bearer(bearer.trim())
        .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;
    let session = ctx
        .open_session(&token)
        .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;
    Ok((session, token))
}

async fn handle_ws_upgrade(
    State(state): State<HubRouterState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let (session, token) = match authenticate_peer(&state.ctx, &headers) {
        Ok(pair) => pair,
        Err((status, msg)) => return (status, msg).into_response(),
    };

    let rule = match state
        .config
        .peer_rules
        .get(session.principal())
        .cloned()
        .or_else(|| state.config.default_peer_rule.clone())
    {
        Some(r) => r,
        None => {
            return (
                StatusCode::FORBIDDEN,
                format!(
                    "peer '{}' has no configured federation mount rule",
                    session.principal()
                ),
            )
                .into_response();
        }
    };

    ws.on_upgrade(move |socket| handle_peer_socket(socket, session, token, rule, state))
}

struct ConnectedPeerGuard {
    tx: Arc<watch::Sender<usize>>,
}

impl ConnectedPeerGuard {
    fn acquire(tx: Arc<watch::Sender<usize>>) -> Self {
        tx.send_modify(|n| *n = n.saturating_add(1));
        Self { tx }
    }
}

impl Drop for ConnectedPeerGuard {
    fn drop(&mut self) {
        self.tx.send_modify(|n| *n = n.saturating_sub(1));
    }
}

async fn handle_peer_socket(
    socket: WebSocket,
    session: PrincipalSession,
    token: StreamCapabilityToken,
    rule: PeerMountRule,
    state: HubRouterState,
) {
    let mut transport = axum_ws_to_transport(socket);

    // 1. Handshake: receive Hello within timeout.
    let hello = match tokio::time::timeout(
        state.config.handshake_timeout,
        transport.receiver.recv(),
    )
    .await
    {
        Ok(Ok(Some(FederationFrame::Hello {
            protocol_version,
            bus_id,
            ..
        }))) => (protocol_version, bus_id),
        Ok(Ok(Some(_))) => {
            let _ = transport
                .sender
                .send(FederationFrame::Error {
                    code: "expected_hello".to_string(),
                    message: "first frame must be Hello".to_string(),
                    fatal: true,
                })
                .await;
            let _ = transport.sender.close().await;
            return;
        }
        Ok(Ok(None)) | Ok(Err(_)) | Err(_) => {
            let _ = transport.sender.close().await;
            return;
        }
    };

    let (protocol_version, remote_bus_id) = hello;
    if protocol_version != FEDERATION_PROTOCOL_VERSION {
        let _ = transport
            .sender
            .send(FederationFrame::Error {
                code: "unsupported_protocol".to_string(),
                message: format!(
                    "unsupported protocol version {protocol_version}; expected {FEDERATION_PROTOCOL_VERSION}"
                ),
                fatal: true,
            })
            .await;
        let _ = transport.sender.close().await;
        return;
    }

    if &remote_bus_id == state.ctx.bus_id() {
        let _ = transport
            .sender
            .send(FederationFrame::Error {
                code: "loop_detected".to_string(),
                message: format!("remote bus_id '{remote_bus_id}' matches hub bus_id"),
                fatal: true,
            })
            .await;
        let _ = transport.sender.close().await;
        return;
    }

    if let Err(err) = session.verify_active() {
        let _ = transport
            .sender
            .send(FederationFrame::Error {
                code: "epoch_revoked".to_string(),
                message: err.to_string(),
                fatal: true,
            })
            .await;
        let _ = transport.sender.close().await;
        return;
    }

    let welcome = FederationFrame::Welcome {
        protocol_version: FEDERATION_PROTOCOL_VERSION,
        bus_id: state.ctx.bus_id().clone(),
        principal: session.principal().clone(),
        grant_epoch: session.grant_epoch(),
        mount_prefix: rule.trust.allowed_local_prefix.clone(),
    };
    if transport.sender.send(welcome).await.is_err() {
        return;
    }

    let _peer_guard = ConnectedPeerGuard::acquire(Arc::clone(&state.connected_peers_tx));
    let principal = session.principal().clone();
    debug!(%principal, %remote_bus_id, "federation peer connected to hub");

    let endpoint = BusEndpoint::Session {
        session,
        token,
        bus_id: state.ctx.bus_id().clone(),
        hub_ctx: Some(state.ctx),
        rate_limiter: state.rate_limiter,
    };
    let bridge_config = rule.into_bridge_config();

    if let Err(err) = run_bridge_session(
        endpoint,
        remote_bus_id.clone(),
        transport,
        bridge_config,
        Arc::clone(&state.metrics),
        state.shutdown,
    )
    .await
    {
        warn!(%principal, %remote_bus_id, error = %err, "hub federation session ended with error");
    } else {
        debug!(%principal, %remote_bus_id, "federation peer disconnected from hub");
    }
}

struct AxumWsSender {
    sink: SplitSink<WebSocket, Message>,
}

#[async_trait]
impl PeerSender for AxumWsSender {
    async fn send(&mut self, frame: FederationFrame) -> Result<(), FederationError> {
        let text = frame.encode_text()?;
        self.sink
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| FederationError::Transport(format!("ws send failed: {e}")))
    }

    async fn close(&mut self) -> Result<(), FederationError> {
        let _ = self.sink.send(Message::Close(None)).await;
        let _ = self.sink.close().await;
        Ok(())
    }
}

struct AxumWsReceiver {
    stream: SplitStream<WebSocket>,
}

#[async_trait]
impl PeerReceiver for AxumWsReceiver {
    async fn recv(&mut self) -> Result<Option<FederationFrame>, FederationError> {
        loop {
            match self.stream.next().await {
                Some(Ok(Message::Text(text))) => {
                    return FederationFrame::decode_text(text.as_str()).map(Some);
                }
                Some(Ok(Message::Binary(bytes))) => {
                    let text = std::str::from_utf8(&bytes)
                        .map_err(|e| FederationError::Wire(format!("non-utf8 binary frame: {e}")))?;
                    return FederationFrame::decode_text(text).map(Some);
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                Some(Ok(Message::Close(_))) | None => return Ok(None),
                Some(Err(e)) => {
                    return Err(FederationError::Transport(format!("ws recv failed: {e}")));
                }
            }
        }
    }
}

/// Wraps an Axum [`WebSocket`] into a pluggable [`PeerTransport`].
pub fn axum_ws_to_transport(socket: WebSocket) -> PeerTransport {
    let (sink, stream) = socket.split();
    PeerTransport::new(AxumWsSender { sink }, AxumWsReceiver { stream })
}
