//! Edge-side outbound WebSocket federation client implemented strictly as a Totem `Adapter`.
//!
//! Initiates an outbound WebSocket connection from a LAN edge node to a remote Hub
//! (zero inbound port forwarding on the edge LAN), enforces TLS (`wss://` via rustls)
//! for all non-loopback hosts, authenticates using a Hub-issued `StreamCapabilityToken`,
//! automatically reconnects with exponential backoff across LAN/WAN blips, and replays
//! retained Thing states on every reconnect.

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use parking_lot::RwLock;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderValue, AUTHORIZATION};
use tokio_tungstenite::tungstenite::http::Uri;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{
    connect_async_tls_with_config, Connector, MaybeTlsStream, WebSocketStream,
};
use totem_adapter_sdk::totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, BusId, CoreError, DeliveryClass,
    EgressRule, Grant, GrantEffect, GrantEpoch, GrantTarget, Path, PrincipalId, PrincipalKind,
    RouteFilter, SandboxCapability, SchemaName, SchemaPattern, SubscriberClass,
};
use tracing::{debug, warn};

use crate::bridge::{
    run_bridge_session, BridgeConfig, BridgeMetrics, BusEndpoint, DEFAULT_MAX_INBOUND_DEADLINE_MS,
    DEFAULT_MAX_INBOUND_HOPS, DEFAULT_MAX_PROXY_THINGS_PER_PEER,
};
use crate::error::FederationError;
use crate::remap::PathPrefixMap;
use crate::transport::{PeerConnector, PeerReceiver, PeerSender, PeerTransport};
use crate::trust::PeerTrustPolicy;
use crate::wire::{FederationFrame, FEDERATION_PROTOCOL_VERSION};

/// Exponential backoff configuration for outbound edge reconnection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPolicy {
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub backoff_multiplier: u32,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(10),
            backoff_multiplier: 2,
        }
    }
}

/// Live connection state published by [`FederationEdgeAdapter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeConnectionState {
    Disconnected,
    Connecting,
    Connected {
        hub_bus_id: BusId,
        grant_epoch: GrantEpoch,
        session_number: u64,
    },
    Stopped,
}

/// Configuration for [`FederationEdgeAdapter`].
#[derive(Debug, Clone)]
pub struct FederationEdgeConfig {
    /// Bidirectional path prefix mapping (for example `/local` <-> `/edge/node-1`).
    pub path_map: PathPrefixMap,
    /// Standing route filter on the Edge bus selecting local events to send to the Hub.
    pub outbound_filter: RouteFilter,
    /// Delivery class for the Edge's outbound route subscription.
    pub outbound_delivery: DeliveryClass,
    /// Trust policy applied to events arriving from the Hub.
    pub trust: PeerTrustPolicy,
    /// Whether the Hub may submit `Request` events to actuate Things on this Edge bus.
    pub allow_inbound_requests: bool,
    /// Whether this Edge bus forwards local `Request` events to the Hub.
    pub allow_outbound_requests: bool,
    /// Whether this Edge bus forwards local `Fact` events to the Hub.
    pub allow_outbound_facts: bool,
    /// Whether unknown local paths inside `trust.allowed_local_prefix` may auto-register proxy Things.
    pub auto_register_proxy_things: bool,
    pub max_proxy_things: usize,
    /// Maximum concurrent in-flight Hub requests executed on this Edge bus.
    pub max_inflight_requests: usize,
    /// Strict upper bound clamped onto incoming `causality.hop_count`.
    pub max_inbound_hops: u8,
    /// Strict upper bound clamped onto incoming request `deadline_ms`.
    pub max_inbound_deadline_ms: u64,
    /// Exponential backoff policy when the Hub link drops.
    pub reconnect: ReconnectPolicy,
    /// Timeout for the initial `Hello` / `Welcome` handshake after transport connect.
    pub handshake_timeout: Duration,
}

impl FederationEdgeConfig {
    /// Creates a standard Edge configuration exporting `path_map.local_prefix/**`
    /// with retained resync enabled on initial connect and every reconnect.
    pub fn new(path_map: PathPrefixMap) -> Self {
        let outbound_filter = RouteFilter::new(
            GrantTarget::PathGlob(path_map.local_glob()),
            SchemaPattern::Any,
        )
        .with_retained(true);
        let trust = PeerTrustPolicy::paired().with_allowed_prefix(path_map.local_prefix.clone());
        Self {
            path_map,
            outbound_filter,
            outbound_delivery: DeliveryClass::Latest { capacity: 256 },
            trust,
            allow_inbound_requests: true,
            allow_outbound_requests: true,
            allow_outbound_facts: true,
            auto_register_proxy_things: false,
            max_proxy_things: DEFAULT_MAX_PROXY_THINGS_PER_PEER,
            max_inflight_requests: 64,
            max_inbound_hops: DEFAULT_MAX_INBOUND_HOPS,
            max_inbound_deadline_ms: DEFAULT_MAX_INBOUND_DEADLINE_MS,
            reconnect: ReconnectPolicy::default(),
            handshake_timeout: Duration::from_secs(5),
        }
    }

    pub fn with_reconnect(mut self, reconnect: ReconnectPolicy) -> Self {
        self.reconnect = reconnect;
        self
    }

    pub fn with_trust(mut self, trust: PeerTrustPolicy) -> Self {
        self.trust = trust;
        self
    }

    pub fn with_outbound_filter(mut self, filter: RouteFilter) -> Self {
        self.outbound_filter = filter;
        self
    }

    pub fn with_max_inbound_hops(mut self, max_hops: u8) -> Self {
        self.max_inbound_hops = max_hops;
        self
    }

    pub fn with_max_inbound_deadline_ms(mut self, max_ms: u64) -> Self {
        self.max_inbound_deadline_ms = max_ms;
        self
    }

    fn to_bridge_config(&self) -> BridgeConfig {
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

/// Returns `true` ONLY for strict loopback hosts (`localhost`, `127.0.0.0/8`, `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Validates a federation WebSocket URL, enforcing `wss://` (TLS via rustls) for all
/// non-loopback hosts unless `allow_insecure_non_loopback` is explicitly enabled for tests.
pub fn validate_federation_ws_url(
    url: &str,
    allow_insecure_non_loopback: bool,
) -> Result<(), FederationError> {
    let uri: Uri = url
        .parse()
        .map_err(|e| FederationError::Transport(format!("invalid federation ws url: {e}")))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| FederationError::Transport("federation ws url missing scheme".to_string()))?;
    let host = uri
        .host()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| FederationError::Transport("federation ws url missing host".to_string()))?;

    if scheme.eq_ignore_ascii_case("wss") {
        return Ok(());
    }
    if scheme.eq_ignore_ascii_case("ws") {
        if is_loopback_host(host) || allow_insecure_non_loopback {
            return Ok(());
        }
        return Err(FederationError::Auth(format!(
            "refusing insecure plaintext ws:// connection to non-loopback host '{host}'; use wss://"
        )));
    }

    Err(FederationError::Transport(format!(
        "unsupported federation url scheme '{scheme}'; expected 'wss' or loopback 'ws'"
    )))
}

/// The cached `wss://` client configuration for the edge's outbound Hub link.
///
/// `ring` supplies the crypto and `webpki-roots` the trust anchors, both injected explicitly.
/// `ClientConfig::builder()` would instead read the *process-global* default provider and panic
/// when the embedding host never installed one, so an edge binary that links only this crate
/// would fail at the first `wss://` connect. This helper removes that dependency.
fn tls_client_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();

    Arc::clone(CONFIG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("the ring provider supports the default TLS 1.2/1.3 versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

        Arc::new(config)
    }))
}

/// Outbound WebSocket connector using `tokio-tungstenite` (with rustls TLS) and
/// Bearer `StreamCapabilityToken` authentication.
///
/// Refuses plaintext `ws://` for any non-loopback host unless explicitly opted in
/// via [`Self::with_insecure_plaintext_ws_for_tests`].
pub struct TungsteniteWsConnector {
    url: String,
    bearer_token: RwLock<String>,
    allow_insecure_non_loopback_for_tests: bool,
}

impl TungsteniteWsConnector {
    pub fn new(url: impl Into<String>, bearer_token: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            bearer_token: RwLock::new(bearer_token.into()),
            allow_insecure_non_loopback_for_tests: false,
        }
    }

    /// Validating constructor that rejects plaintext non-loopback `ws://` URLs up front.
    pub fn try_new(
        url: impl Into<String>,
        bearer_token: impl Into<String>,
    ) -> Result<Self, FederationError> {
        let url = url.into();
        validate_federation_ws_url(&url, false)?;
        Ok(Self::new(url, bearer_token))
    }

    /// Explicit test-only escape hatch allowing plaintext `ws://` to non-loopback hosts.
    /// NEVER enable in production.
    pub fn with_insecure_plaintext_ws_for_tests(mut self, allow: bool) -> Self {
        self.allow_insecure_non_loopback_for_tests = allow;
        self
    }

    /// Rotates the Bearer capability token used on subsequent reconnect attempts.
    pub fn set_bearer_token(&self, bearer_token: impl Into<String>) {
        *self.bearer_token.write() = bearer_token.into();
    }
}

type ClientWsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct TungsteniteWsSender {
    sink: SplitSink<ClientWsStream, Message>,
}

#[async_trait]
impl PeerSender for TungsteniteWsSender {
    async fn send(&mut self, frame: FederationFrame) -> Result<(), FederationError> {
        let text = frame.encode_text()?;
        self.sink
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| FederationError::Transport(format!("ws client send failed: {e}")))
    }

    async fn close(&mut self) -> Result<(), FederationError> {
        let _ = self.sink.send(Message::Close(None)).await;
        let _ = self.sink.close().await;
        Ok(())
    }
}

struct TungsteniteWsReceiver {
    stream: SplitStream<ClientWsStream>,
}

#[async_trait]
impl PeerReceiver for TungsteniteWsReceiver {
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
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
                Some(Ok(Message::Close(_))) | None => return Ok(None),
                Some(Err(e)) => {
                    return Err(FederationError::Transport(format!(
                        "ws client recv failed: {e}"
                    )));
                }
            }
        }
    }
}

#[async_trait]
impl PeerConnector for TungsteniteWsConnector {
    async fn connect(&self) -> Result<PeerTransport, FederationError> {
        validate_federation_ws_url(&self.url, self.allow_insecure_non_loopback_for_tests)?;

        let mut request = self
            .url
            .as_str()
            .into_client_request()
            .map_err(|e| FederationError::Transport(format!("invalid ws url: {e}")))?;

        let token = self.bearer_token.read().clone();
        let header_val = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|e| FederationError::Auth(format!("invalid bearer token header: {e}")))?;
        request.headers_mut().insert(AUTHORIZATION, header_val);

        let (ws_stream, _resp) = connect_async_tls_with_config(
            request,
            None,
            false,
            Some(Connector::Rustls(tls_client_config())),
        )
        .await
        .map_err(|e| FederationError::Transport(format!("ws connect failed: {e}")))?;
        let (sink, stream) = ws_stream.split();
        Ok(PeerTransport::new(
            TungsteniteWsSender { sink },
            TungsteniteWsReceiver { stream },
        ))
    }
}

/// Edge-side outbound federation client implementing `totem_adapter_sdk::totem_core::Adapter`.
pub struct FederationEdgeAdapter {
    manifest: AdapterManifest,
    connector: Arc<dyn PeerConnector>,
    config: FederationEdgeConfig,
    state_tx: watch::Sender<EdgeConnectionState>,
    state_rx: watch::Receiver<EdgeConnectionState>,
    metrics: Arc<BridgeMetrics>,
}

impl FederationEdgeAdapter {
    /// Creates an outbound WebSocket edge federation adapter connecting to `hub_url`
    /// with the Hub-issued `bearer_token`.
    ///
    /// Enforces `wss://` (TLS via rustls) for all non-loopback hosts on connect.
    pub fn new(
        hub_url: impl Into<String>,
        bearer_token: impl Into<String>,
        config: FederationEdgeConfig,
    ) -> Self {
        let connector = Arc::new(TungsteniteWsConnector::new(hub_url, bearer_token));
        Self::with_connector(connector, config)
    }

    /// Creates an edge federation adapter using any pluggable [`PeerConnector`].
    pub fn with_connector(
        connector: Arc<dyn PeerConnector>,
        config: FederationEdgeConfig,
    ) -> Self {
        let manifest = Self::default_manifest(&config.path_map);
        let (state_tx, state_rx) = watch::channel(EdgeConnectionState::Disconnected);
        Self {
            manifest,
            connector,
            config,
            state_tx,
            state_rx,
            metrics: Arc::new(BridgeMetrics::default()),
        }
    }

    /// Overrides the adapter manifest.
    pub fn with_manifest(mut self, manifest: AdapterManifest) -> Self {
        self.manifest = manifest;
        self
    }

    /// Default manifest granting `Receive`, `Emit`, and `Request` on the edge's
    /// configured local subtree (`path_map.local_glob()`).
    pub fn default_manifest(path_map: &PathPrefixMap) -> AdapterManifest {
        let principal = PrincipalId::new("/adapters/federation-edge")
            .expect("static edge federation principal valid");
        let target = GrantTarget::PathGlob(path_map.local_glob());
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
                target.clone(),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                principal.clone(),
                BusAction::Request,
                target,
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
        ];

        AdapterManifest {
            name: "totem-adapter-federation-edge".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal,
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: Path::new("/adapters/federation-edge")
                .expect("static edge federation prefix valid"),
            is_policy_adapter: false,
            schemas_emitted: vec![SchemaName::adapter_health()],
            schemas_accepted: Vec::new(),
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            })],
        }
    }

    /// Returns shared atomic counters for this Edge federation adapter.
    pub fn metrics(&self) -> Arc<BridgeMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Subscribes to live connection / reconnect state transitions.
    pub fn state_watcher(&self) -> watch::Receiver<EdgeConnectionState> {
        self.state_rx.clone()
    }
}

#[async_trait]
impl Adapter for FederationEdgeAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let mut backoff = self.config.reconnect.initial_backoff;
        let mut session_number = 0u64;

        loop {
            if *shutdown.borrow() {
                break;
            }

            let _ = self.state_tx.send(EdgeConnectionState::Connecting);

            let connect_res = tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                res = self.connector.connect() => res,
            };

            match connect_res {
                Ok(mut transport) => {
                    match perform_edge_handshake(&ctx, &self.config, &mut transport).await {
                        Ok((hub_bus_id, grant_epoch)) => {
                            backoff = self.config.reconnect.initial_backoff;
                            session_number += 1;
                            if session_number > 1 {
                                self.metrics
                                    .reconnects
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }

                            let _ = self.state_tx.send(EdgeConnectionState::Connected {
                                hub_bus_id: hub_bus_id.clone(),
                                grant_epoch,
                                session_number,
                            });
                            debug!(%hub_bus_id, %grant_epoch, session_number, "edge connected to federation hub");

                            let endpoint = BusEndpoint::from_adapter(ctx.clone());
                            let bridge_config = self.config.to_bridge_config();

                            if let Err(err) = run_bridge_session(
                                endpoint,
                                hub_bus_id,
                                transport,
                                bridge_config,
                                Arc::clone(&self.metrics),
                                shutdown.clone(),
                            )
                            .await
                            {
                                debug!(error = %err, "edge federation session closed");
                            }
                        }
                        Err(err) => {
                            warn!(error = %err, "edge federation handshake failed");
                            let _ = transport.sender.close().await;
                        }
                    }
                }
                Err(FederationError::Auth(msg)) => {
                    warn!(error = %msg, "edge federation refused by security/auth policy");
                    let _ = self.state_tx.send(EdgeConnectionState::Stopped);
                    return Err(CoreError::Denied(msg));
                }
                Err(err) => {
                    debug!(error = %err, "edge federation connect failed; will retry");
                }
            }

            if *shutdown.borrow() {
                break;
            }

            let _ = self.state_tx.send(EdgeConnectionState::Disconnected);

            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(backoff) => {}
            }

            let mult = self.config.reconnect.backoff_multiplier.max(1);
            backoff = backoff
                .saturating_mul(mult)
                .min(self.config.reconnect.max_backoff);
        }

        let _ = self.state_tx.send(EdgeConnectionState::Stopped);
        Ok(())
    }
}

async fn perform_edge_handshake(
    ctx: &AdapterContext,
    config: &FederationEdgeConfig,
    transport: &mut PeerTransport,
) -> Result<(BusId, GrantEpoch), FederationError> {
    let hello = FederationFrame::Hello {
        protocol_version: FEDERATION_PROTOCOL_VERSION,
        bus_id: ctx.bus_id().clone(),
        requested_mount: Some(config.path_map.remote_prefix.clone()),
        resync_retained: config.outbound_filter.include_retained,
    };
    transport.sender.send(hello).await?;

    let frame = tokio::time::timeout(config.handshake_timeout, transport.receiver.recv())
        .await
        .map_err(|_| FederationError::Handshake("timed out awaiting Welcome from hub".to_string()))?
        .map_err(|e| FederationError::Handshake(format!("transport error during handshake: {e}")))?
        .ok_or_else(|| FederationError::Handshake("hub closed connection during handshake".to_string()))?;

    match frame {
        FederationFrame::Welcome {
            protocol_version,
            bus_id,
            grant_epoch,
            ..
        } => {
            if protocol_version != FEDERATION_PROTOCOL_VERSION {
                return Err(FederationError::Handshake(format!(
                    "hub protocol version mismatch: got {protocol_version}, expected {FEDERATION_PROTOCOL_VERSION}"
                )));
            }
            if &bus_id == ctx.bus_id() {
                return Err(FederationError::LoopDetected(format!(
                    "hub bus_id '{bus_id}' matches local edge bus_id"
                )));
            }
            Ok((bus_id, grant_epoch))
        }
        FederationFrame::Error { code, message, .. } => Err(FederationError::Handshake(format!(
            "hub rejected handshake ({code}): {message}"
        ))),
        other => Err(FederationError::Handshake(format!(
            "unexpected frame during handshake: {other:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_policy_allows_wss_and_loopback_ws_and_rejects_non_loopback_ws() {
        assert!(validate_federation_ws_url("wss://hub.example.com/v1/federation/ws", false).is_ok());
        assert!(validate_federation_ws_url("wss://192.168.1.50:8443/v1/federation/ws", false).is_ok());
        assert!(validate_federation_ws_url("ws://127.0.0.1:9000/v1/federation/ws", false).is_ok());
        assert!(validate_federation_ws_url("ws://localhost:9000/v1/federation/ws", false).is_ok());
        assert!(validate_federation_ws_url("ws://[::1]:9000/v1/federation/ws", false).is_ok());

        for insecure in [
            "ws://hub.example.com/v1/federation/ws",
            "ws://192.168.1.50:9000/v1/federation/ws",
            "ws://10.0.0.5:9000/v1/federation/ws",
            "ws://0.0.0.0:9000/v1/federation/ws",
            "ws://localhost.evil.test:9000/v1/federation/ws",
        ] {
            let err = validate_federation_ws_url(insecure, false).unwrap_err();
            assert!(
                matches!(err, FederationError::Auth(_)),
                "expected Auth rejection for {insecure}, got {err:?}"
            );
        }

        // Explicit test-only flag allows non-loopback ws:// when intentionally enabled.
        assert!(validate_federation_ws_url("ws://192.168.1.50:9000/v1/federation/ws", true).is_ok());
    }

    #[test]
    fn ring_tls_config_builds_without_a_process_global_provider() {
        let config = tls_client_config();

        // The provider is the explicitly supplied `ring` one, never a process default: an edge
        // binary that links only this crate must still be able to dial `wss://`.
        let expected: Vec<u16> = rustls::crypto::ring::default_provider()
            .cipher_suites
            .iter()
            .map(|suite| u16::from(suite.suite()))
            .collect();
        let actual: Vec<u16> = config
            .crypto_provider()
            .cipher_suites
            .iter()
            .map(|suite| u16::from(suite.suite()))
            .collect();
        assert!(!expected.is_empty(), "the ring provider must offer suites");
        assert_eq!(actual, expected);

        // Cached behind a `OnceLock`, so every reconnect reuses one configuration.
        assert!(Arc::ptr_eq(&config, &tls_client_config()));
    }
}
