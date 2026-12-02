//! Axum router, capability enforcement, and the live pumping loop.
//!
//! Request flow for `GET /streams/{source_id}` (and the HLS segment route):
//!
//! 1. Authenticate from the `Authorization` header only (`401`) *before* the source table is
//!    consulted, so an unauthenticated caller can never learn which `source_id` values exist.
//! 2. Resolve the registered [`MediaSource`]; unknown ids are `403` for an authenticated
//!    caller, indistinguishable from a source outside the token's scope.
//! 3. Prove the token was not forged or expired (`401`), that its `GrantEpoch` is still live
//!    (`403`), that its `(target, schema)` scope covers the Thing (`403`), and that a live
//!    `BusAction::Receive` decision is `Allow` (`403`).
//! 4. Re-validate the upstream URL against egress (defence in depth), then take a concurrency
//!    permit (`503` when saturated), then re-check every live condition once more.
//! 5. Connect with a bounded header timeout, then hand the body to a spawned pump that
//!    re-authorizes continuously and tears the stream down mid-chunk on revocation, expiry,
//!    unregistration, hardware replacement, server shutdown, or a stalled client.
//!
//! # Live re-authorization
//!
//! [`still_authorized`] re-verifies all five live conditions (the registered source entry,
//! `GrantEpoch` + token expiry, Path→Thing resolution, principal registration and a live
//! `Receive` allowance) on a [`MediaProxyConfig::recheck_interval`] tick *and* immediately
//! before every forwarded chunk. A failure sets the shared `aborted` flag, which
//! [`RevocableBodyStream`] observes before it ever looks at the buffered channel, so no
//! chunk queued before the teardown can reach a slow client.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use bytes::Bytes;
use chrono::Utc;
use futures_util::{Stream, StreamExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{Interval, MissedTickBehavior, Sleep};
use totem_adapter_sdk::EgressPolicy;
use totem_core::{
    AdapterContext, BusAction, CoreError, EventBus, Grant, GrantCheck, GrantDecision, GrantEffect,
    GrantEpoch, Path, PrincipalSession, Provenance, StreamCapabilityToken, ThingId,
};
use url::Url;

use crate::error::{MediaProxyError, MediaProxyResult};
use crate::metrics::{ActiveStreamGuard, MediaProxyMetrics, MediaProxyMetricsSnapshot};
use crate::source::{
    resolve_hls_segment_url, validate_hls_segment, MediaSource, MediaSourceRegistry,
    MediaStreamKind,
};
use crate::upstream::build_upstream_client;

/// Default cap on simultaneously pumping streams.
pub const DEFAULT_MAX_CONCURRENT_STREAMS: usize = 64;
/// Default cap on one HLS response body (16 MiB).
pub const DEFAULT_MAX_HLS_SEGMENT_BYTES: usize = 16 * 1024 * 1024;
/// Default bounded channel capacity between the upstream reader and the client body.
pub const DEFAULT_STREAM_CHANNEL_CAPACITY: usize = 16;
/// Smallest accepted channel capacity; every stream keeps room for one in-flight chunk.
pub const MIN_STREAM_CHANNEL_CAPACITY: usize = 1;
/// Largest accepted channel capacity, bounding memory held for a slow client.
pub const MAX_STREAM_CHANNEL_CAPACITY: usize = 64;
/// Default upstream TCP/TLS connect timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default upstream response-header timeout, applied after the connect succeeds.
pub const DEFAULT_UPSTREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Default upstream idle timeout between two body chunks.
pub const DEFAULT_UPSTREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Default time a single chunk may wait for a slow client before the stream is torn down.
pub const DEFAULT_CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Default cadence of the mid-stream re-authorization tick.
pub const DEFAULT_RECHECK_INTERVAL: Duration = Duration::from_millis(200);
/// Longest accepted `multipart/x-mixed-replace` boundary (RFC 2046 caps it at 70).
pub const MAX_MULTIPART_BOUNDARY_LEN: usize = 70;

/// Content type used whenever the upstream sends something outside the allowlist.
const DEFAULT_CONTENT_TYPE: &str = "application/octet-stream";

/// The one media type whose `boundary` parameter is load-bearing for the client.
const MULTIPART_CONTENT_TYPE: &str = "multipart/x-mixed-replace";

/// Wording used by `totem_core::GrantTable::verify_stream_token` when the token's
/// `GrantEpoch` is no longer current. That error is only produced *after* the constant-time
/// HMAC comparison and the expiry check have both passed.
const GRANT_EPOCH_MISMATCH: &str = "grant epoch mismatch";

/// Media types the proxy is willing to echo to a client.
const ALLOWED_CONTENT_TYPES: [&str; 11] = [
    MULTIPART_CONTENT_TYPE,
    "image/jpeg",
    "image/png",
    "image/webp",
    "application/vnd.apple.mpegurl",
    "application/x-mpegurl",
    "application/octet-stream",
    "video/mp2t",
    "video/mp4",
    "video/iso.segment",
    "text/vtt",
];

/// Configuration for one media proxy instance.
#[derive(Debug, Clone)]
pub struct MediaProxyConfig {
    /// Address the adapter-style `bind_configured` helper listens on.
    pub bind_addr: SocketAddr,
    /// Egress policy applied when a source is registered and again before each connection.
    pub egress: EgressPolicy,
    /// Maximum number of streams pumping at once.
    pub max_concurrent_streams: usize,
    /// Maximum bytes accepted for one HLS playlist or segment response.
    pub max_hls_segment_bytes: usize,
    /// Bounded channel capacity between upstream reads and the client body (1 to 64).
    pub stream_channel_capacity: usize,
    /// Upstream connect timeout.
    pub connect_timeout: Duration,
    /// Upstream response-header timeout, measured after the connection is established.
    pub upstream_header_timeout: Duration,
    /// Longest tolerated gap between two upstream body chunks.
    pub upstream_idle_timeout: Duration,
    /// Longest a single chunk may wait for a slow client before the stream is torn down.
    pub client_write_timeout: Duration,
    /// Cadence of the mandatory mid-stream re-authorization tick.
    pub recheck_interval: Duration,
}

impl Default for MediaProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            egress: EgressPolicy::local_only(["127.0.0.1/32"]),
            max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
            max_hls_segment_bytes: DEFAULT_MAX_HLS_SEGMENT_BYTES,
            stream_channel_capacity: DEFAULT_STREAM_CHANNEL_CAPACITY,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            upstream_header_timeout: DEFAULT_UPSTREAM_HEADER_TIMEOUT,
            upstream_idle_timeout: DEFAULT_UPSTREAM_IDLE_TIMEOUT,
            client_write_timeout: DEFAULT_CLIENT_WRITE_TIMEOUT,
            recheck_interval: DEFAULT_RECHECK_INTERVAL,
        }
    }
}

impl MediaProxyConfig {
    /// Sets the listen address used by [`MediaProxyServer::bind_configured`].
    pub fn with_bind_addr(mut self, bind_addr: SocketAddr) -> Self {
        self.bind_addr = bind_addr;
        self
    }

    /// Replaces the egress policy (for example a wider `LocalOnly` CIDR list).
    pub fn with_egress(mut self, egress: EgressPolicy) -> Self {
        self.egress = egress;
        self
    }

    /// Sets the concurrent stream cap; values below 1 are clamped to 1.
    pub fn with_max_concurrent_streams(mut self, max_concurrent_streams: usize) -> Self {
        self.max_concurrent_streams = max_concurrent_streams;
        self
    }

    /// Sets the HLS response byte cap; values below 1 are clamped to 1.
    pub fn with_max_hls_segment_bytes(mut self, max_hls_segment_bytes: usize) -> Self {
        self.max_hls_segment_bytes = max_hls_segment_bytes;
        self
    }

    /// Sets the bounded channel capacity; values are clamped to [`MIN_STREAM_CHANNEL_CAPACITY`]
    /// through [`MAX_STREAM_CHANNEL_CAPACITY`].
    pub fn with_stream_channel_capacity(mut self, stream_channel_capacity: usize) -> Self {
        self.stream_channel_capacity = stream_channel_capacity;
        self
    }

    /// Sets the upstream connect timeout; values below 1ms are clamped to 1ms.
    pub fn with_connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    /// Sets the upstream response-header timeout; values below 1ms are clamped to 1ms.
    pub fn with_upstream_header_timeout(mut self, upstream_header_timeout: Duration) -> Self {
        self.upstream_header_timeout = upstream_header_timeout;
        self
    }

    /// Sets the upstream idle timeout; values below 1ms are clamped to 1ms.
    pub fn with_upstream_idle_timeout(mut self, upstream_idle_timeout: Duration) -> Self {
        self.upstream_idle_timeout = upstream_idle_timeout;
        self
    }

    /// Sets the slow-client write timeout; values below 1ms are clamped to 1ms.
    pub fn with_client_write_timeout(mut self, client_write_timeout: Duration) -> Self {
        self.client_write_timeout = client_write_timeout;
        self
    }

    /// Sets the mid-stream re-authorization cadence; values below 1ms are clamped to 1ms.
    pub fn with_recheck_interval(mut self, recheck_interval: Duration) -> Self {
        self.recheck_interval = recheck_interval;
        self
    }

    fn normalized(mut self) -> Self {
        self.max_concurrent_streams = self.max_concurrent_streams.max(1);
        self.max_hls_segment_bytes = self.max_hls_segment_bytes.max(1);
        self.stream_channel_capacity = self
            .stream_channel_capacity
            .clamp(MIN_STREAM_CHANNEL_CAPACITY, MAX_STREAM_CHANNEL_CAPACITY);
        self.connect_timeout = self.connect_timeout.max(Duration::from_millis(1));
        self.upstream_header_timeout = self.upstream_header_timeout.max(Duration::from_millis(1));
        self.upstream_idle_timeout = self.upstream_idle_timeout.max(Duration::from_millis(1));
        self.client_write_timeout = self.client_write_timeout.max(Duration::from_millis(1));
        self.recheck_interval = self.recheck_interval.max(Duration::from_millis(1));
        self
    }
}

/// Where live authorization questions are answered.
///
/// [`AuthBackend::Adapter`] is the only backend used by [`crate::MediaProxyAdapter`]: it is
/// built strictly from the public [`AdapterContext`] the `Supervisor` hands to an Adapter and
/// never touches the bus directly. [`AuthBackend::Bus`] exists for direct embedding of
/// [`MediaProxyServer::new`] and for standalone server tests.
#[derive(Clone)]
enum AuthBackend {
    /// Boxed because the public context is far larger than a bus handle.
    Adapter(Box<AdapterContext>),
    Bus(Arc<EventBus>),
}

impl AuthBackend {
    /// Authenticates the request credential, mapping failure to the honest HTTP status.
    ///
    /// The credential is verified before any source lookup happens, so an unauthenticated
    /// caller can never enumerate registered camera names.
    fn authenticate(&self, headers: &HeaderMap) -> Result<AuthzSession, AuthFailure> {
        let raw = bearer_credential(headers).ok_or(AuthFailure::Unauthorized)?;
        let token =
            StreamCapabilityToken::decode_bearer(raw).map_err(|_| AuthFailure::Unauthorized)?;
        match self {
            // `open_session` verifies the HMAC tag, the expiry and the live `GrantEpoch`, and
            // every later question is asked through capability-checked session methods only.
            Self::Adapter(ctx) => {
                let session = ctx
                    .open_session(&token)
                    .map_err(|err| token_failure(&err))?;
                let epoch = session.watch_epoch();
                Ok(AuthzSession {
                    token,
                    epoch,
                    kind: SessionKind::Adapter(session),
                })
            }
            Self::Bus(bus) => {
                bus.grants()
                    .verify_stream_token(&token)
                    .map_err(|err| token_failure(&err))?;
                let epoch = bus.grants().watch_epoch(&token.principal);
                Ok(AuthzSession {
                    token,
                    epoch,
                    kind: SessionKind::Bus {
                        bus: Arc::clone(bus),
                    },
                })
            }
        }
    }
}

/// Maps a token verification error to `403` only for a genuine, unexpired token whose
/// `GrantEpoch` moved on; everything else is an unauthenticated `401`.
fn token_failure(err: &CoreError) -> AuthFailure {
    match err {
        CoreError::InvalidToken(message) if message.contains(GRANT_EPOCH_MISMATCH) => {
            AuthFailure::Forbidden
        }
        _ => AuthFailure::Unauthorized,
    }
}

/// The concrete principal handle a live stream re-checks itself against.
#[derive(Clone)]
enum SessionKind {
    Adapter(PrincipalSession),
    Bus { bus: Arc<EventBus> },
}

/// An authenticated request, plus the `GrantEpoch` watch opened *before* any upstream work.
#[derive(Clone)]
struct AuthzSession {
    token: StreamCapabilityToken,
    epoch: watch::Receiver<GrantEpoch>,
    kind: SessionKind,
}

impl AuthzSession {
    fn token(&self) -> &StreamCapabilityToken {
        &self.token
    }

    /// A fresh receiver over the same `GrantEpoch` channel, used by the pumping task so a
    /// revocation wakes the `select!` immediately instead of waiting for the next tick.
    fn watch_epoch(&self) -> watch::Receiver<GrantEpoch> {
        self.epoch.clone()
    }

    fn current_epoch(&self) -> GrantEpoch {
        *self.epoch.borrow()
    }

    fn resolve_path(&self, path: &Path) -> Option<ThingId> {
        match &self.kind {
            SessionKind::Adapter(session) => session.resolve_path(path),
            SessionKind::Bus { bus } => bus.paths().resolve(path),
        }
    }

    /// Condition 4 of [`still_authorized`]: the principal must still be registered.
    ///
    /// The bus handle answers exactly; a `PrincipalSession` deliberately exposes no
    /// registration query, so it relies on the stronger guarantee the `Supervisor` provides:
    /// a principal is only ever unregistered *after* every grant it holds has been revoked,
    /// which advances its `GrantEpoch` and therefore already fails condition 2.
    fn principal_registered(&self) -> bool {
        match &self.kind {
            SessionKind::Adapter(_) => true,
            SessionKind::Bus { bus } => bus
                .grants()
                .registered_subscriber_class(&self.token.principal)
                .is_some(),
        }
    }

    /// Condition 5 of [`still_authorized`]: a live `BusAction::Receive` allowance.
    fn receive_allowed(&self, source: &MediaSource) -> bool {
        match &self.kind {
            SessionKind::Adapter(session) => adapter_receive_allowed(session, source),
            SessionKind::Bus { bus } => bus_receive_allowed(bus, &self.token, source),
        }
    }

    /// Verifies the credential is still genuine and unexpired (the epoch is checked by
    /// [`still_authorized`], which also covers registry, Path and Grant conditions).
    fn verify_active(&self) -> bool {
        match &self.kind {
            SessionKind::Adapter(session) => session.verify_active().is_ok(),
            SessionKind::Bus { bus } => bus.grants().verify_stream_token(&self.token).is_ok(),
        }
    }
}

/// Full live authorization through the public `PrincipalSession` surface.
///
/// `list_paths()` already runs core's complete `GrantCheck` evaluation (ancestor chain,
/// ephemeral/Storage/Agent blocks, safety class, mount time) for every Path the token covers,
/// and `list_grants()` supplies the exact `(action, target, schema)` match so a non-revoking
/// `Deny` and exact schema coverage are both enforced without touching the bus directly.
fn adapter_receive_allowed(session: &PrincipalSession, source: &MediaSource) -> bool {
    let Ok(records) = session.list_paths() else {
        return false;
    };
    let mounted = records.iter().any(|record| {
        record.thing_id == source.thing_id
            && (record.primary_path == source.path
                || record.aliases.iter().any(|alias| alias == &source.path))
            && record
                .schemas_emitted
                .iter()
                .any(|schema| schema == &source.schema)
    });
    if !mounted {
        return false;
    }

    let Ok(grants) = session.list_grants() else {
        return false;
    };
    live_receive_grant_allows(&grants, source)
}

/// Full live authorization through the bus handle (`MediaProxyServer::new` embedding).
fn bus_receive_allowed(
    bus: &Arc<EventBus>,
    token: &StreamCapabilityToken,
    source: &MediaSource,
) -> bool {
    let grants = bus.grants();
    let check = GrantCheck {
        principal: &token.principal,
        subscriber_class: grants.subscriber_class(&token.principal),
        action: BusAction::Receive,
        thing_id: source.thing_id,
        path: &source.path,
        schema: &source.schema,
        schema_ephemeral: bus.schemas().is_ephemeral(&source.schema),
        schema_safety: bus.schemas().safety_class(&source.schema),
        thing_mounted_at: bus.paths().mounted_at(source.thing_id, &source.path),
        provenance: Provenance::from_origin(grants.principal_kind(&token.principal).origin()),
        hop_count: 1,
        now: Utc::now(),
    };
    matches!(grants.evaluate(&check), GrantDecision::Allow { .. })
}

/// Applies a principal's own grants to `(Receive, thing, path, schema)`.
///
/// A matching `Deny` always wins (monotone deny), and at least one matching, unexpired
/// `Allow` must exist. `Ask` never authorizes a live media stream.
fn live_receive_grant_allows(grants: &[Grant], source: &MediaSource) -> bool {
    let now = Utc::now();
    let mut allowed = false;
    for grant in grants {
        if grant.action != BusAction::Receive || grant.is_expired(now) {
            continue;
        }
        if !grant.target.matches(source.thing_id, &source.path) {
            continue;
        }
        if !grant.schema.matches(&source.schema) {
            continue;
        }
        match grant.effect {
            GrantEffect::Deny => return false,
            GrantEffect::Allow => allowed = true,
            GrantEffect::Ask => {}
        }
    }
    allowed
}

/// Re-verifies **every** live condition that made a stream legitimate.
///
/// All five must hold on every tick and before every forwarded chunk:
///
/// 1. the registered source still exists with an identical `(thing_id, path, schema)`;
/// 2. the token's `GrantEpoch` is current and the token has not expired;
/// 3. the Path still resolves to exactly the same `ThingId`;
/// 4. the principal is still registered;
/// 5. a live `BusAction::Receive` evaluation, including Grant TTLs, non-revoking `Deny`
///    grants, ephemeral/agent/storage blocks and ancestor grants, still returns `Allow`.
fn still_authorized(
    state: &MediaProxyState,
    source: &MediaSource,
    token: &StreamCapabilityToken,
    session: &AuthzSession,
) -> bool {
    // 1. The source table is still the one this stream was opened against.
    if !state.registry.registration_unchanged(source) {
        return false;
    }
    // 2. The capability token is still live and bound to the current epoch.
    if session.current_epoch() != token.grant_epoch || Utc::now() >= token.expires_at {
        return false;
    }
    // 3. The Path still resolves to the exact same Thing (no rename, unmount or swap).
    if session.resolve_path(&source.path) != Some(source.thing_id) {
        return false;
    }
    // 4. The principal is still a registered principal.
    if !session.principal_registered() {
        return false;
    }
    // 5. The live Grant table still allows this Receive.
    session.receive_allowed(source)
}

/// Shared state behind every media proxy route.
#[derive(Clone)]
pub struct MediaProxyState {
    auth: AuthBackend,
    registry: Arc<MediaSourceRegistry>,
    metrics: Arc<MediaProxyMetrics>,
    semaphore: Arc<Semaphore>,
    upstream: reqwest::Client,
    config: Arc<MediaProxyConfig>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

impl MediaProxyState {
    /// Returns the registry of registered media sources.
    pub fn registry(&self) -> Arc<MediaSourceRegistry> {
        Arc::clone(&self.registry)
    }

    /// Returns a metrics snapshot.
    pub fn metrics(&self) -> MediaProxyMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Returns the effective configuration.
    pub fn config(&self) -> &MediaProxyConfig {
        &self.config
    }

    /// Subscribes to (or clones a subscription to) the shared shutdown flag.
    ///
    /// Every pumping stream watches this receiver, so signalling `true` terminates every
    /// in-flight stream immediately instead of waiting for the listener to drain.
    pub fn shutdown_watch(&self) -> watch::Receiver<bool> {
        self.shutdown_rx.clone()
    }

    /// Returns `true` once the proxy has been told to stop serving.
    pub fn is_shutdown(&self) -> bool {
        *self.shutdown_rx.borrow()
    }
}

/// Media proxy server: builds the router and binds listeners.
pub struct MediaProxyServer {
    state: Arc<MediaProxyState>,
}

impl MediaProxyServer {
    /// Builds a proxy over `bus` with an empty source registry.
    ///
    /// This is the direct-embedding constructor: it answers live authorization questions
    /// straight from the bus's Grant table. An Adapter mounted on a `Supervisor` should use
    /// [`Self::from_context`] instead and never see the bus.
    pub fn new(bus: Arc<EventBus>, config: MediaProxyConfig) -> MediaProxyResult<Self> {
        Self::build(AuthBackend::Bus(bus), config, None)
    }

    /// Builds a proxy from the public [`AdapterContext`] the `Supervisor` hands an Adapter.
    ///
    /// Every authorization question is then answered through `AdapterContext` and
    /// `PrincipalSession`, so the proxy holds no direct bus handle at all.
    pub fn from_context(ctx: AdapterContext, config: MediaProxyConfig) -> MediaProxyResult<Self> {
        Self::build(AuthBackend::Adapter(Box::new(ctx)), config, None)
    }

    /// Builds a proxy reusing an existing registry (its egress policy wins).
    pub fn with_registry(
        bus: Arc<EventBus>,
        config: MediaProxyConfig,
        registry: Arc<MediaSourceRegistry>,
    ) -> MediaProxyResult<Self> {
        Self::build(AuthBackend::Bus(bus), config, Some(registry))
    }

    fn build(
        auth: AuthBackend,
        config: MediaProxyConfig,
        registry: Option<Arc<MediaSourceRegistry>>,
    ) -> MediaProxyResult<Self> {
        let config = config.normalized();
        let registry = registry
            .unwrap_or_else(|| Arc::new(MediaSourceRegistry::new(Arc::new(config.egress.clone()))));
        let upstream = build_upstream_client(Arc::clone(registry.egress()), config.connect_timeout)
            .map_err(|_| MediaProxyError::UpstreamClient)?;
        let semaphore = Arc::new(Semaphore::new(config.max_concurrent_streams));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Ok(Self {
            state: Arc::new(MediaProxyState {
                auth,
                registry,
                metrics: Arc::new(MediaProxyMetrics::new()),
                semaphore,
                upstream,
                config: Arc::new(config),
                shutdown_tx,
                shutdown_rx,
            }),
        })
    }

    /// Returns the shared state (cheap clone).
    pub fn state(&self) -> Arc<MediaProxyState> {
        Arc::clone(&self.state)
    }

    /// Returns the registry of registered media sources.
    pub fn registry(&self) -> Arc<MediaSourceRegistry> {
        self.state.registry()
    }

    /// Returns a metrics snapshot.
    pub fn metrics(&self) -> MediaProxyMetricsSnapshot {
        self.state.metrics()
    }

    /// Returns the configured listen address.
    pub fn bind_addr(&self) -> SocketAddr {
        self.state.config.bind_addr
    }

    /// Builds the Axum router, ready to serve or to compose into a larger surface.
    pub fn router(&self) -> Router {
        Router::new()
            .route("/streams/{source_id}", get(handle_stream))
            .route(
                "/streams/{source_id}/hls/{*segment}",
                get(handle_hls_segment),
            )
            .with_state(Arc::clone(&self.state))
    }

    /// Binds `addr` and serves until [`BoundMediaProxy::shutdown`] is called.
    pub async fn bind(&self, addr: SocketAddr) -> std::io::Result<BoundMediaProxy> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let app = self.router();
        let mut shutdown_rx = self.state.shutdown_watch();
        let task = tokio::spawn(async move {
            let served = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    while !*shutdown_rx.borrow() {
                        if shutdown_rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
            if let Err(err) = served {
                tracing::warn!(error = %err, "media proxy listener stopped");
            }
        });
        Ok(BoundMediaProxy {
            local_addr,
            state: Arc::clone(&self.state),
            task: tokio::sync::Mutex::new(Some(task)),
        })
    }

    /// Binds the configured `bind_addr` and serves until shutdown.
    pub async fn bind_configured(&self) -> std::io::Result<BoundMediaProxy> {
        self.bind(self.state.config.bind_addr).await
    }
}

impl std::fmt::Debug for MediaProxyServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaProxyServer")
            .field("bind_addr", &self.state.config.bind_addr)
            .field("sources", &self.state.registry.len())
            .field("metrics", &self.state.metrics())
            .finish()
    }
}

/// A running media proxy listener.
pub struct BoundMediaProxy {
    local_addr: SocketAddr,
    state: Arc<MediaProxyState>,
    task: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

impl BoundMediaProxy {
    /// Returns the bound address (useful for `127.0.0.1:0` tests).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the shared state.
    pub fn state(&self) -> Arc<MediaProxyState> {
        Arc::clone(&self.state)
    }

    /// Returns the registry so callers can add or remove sources.
    pub fn registry(&self) -> Arc<MediaSourceRegistry> {
        self.state.registry()
    }

    /// Returns a metrics snapshot.
    pub fn metrics(&self) -> MediaProxyMetricsSnapshot {
        self.state.metrics()
    }

    /// Subscribes to the shared shutdown flag every live stream also watches.
    pub fn shutdown_watch(&self) -> watch::Receiver<bool> {
        self.state.shutdown_watch()
    }

    /// Returns `true` once shutdown has been signalled.
    pub fn is_shutdown(&self) -> bool {
        self.state.is_shutdown()
    }

    /// Registers a source using the proxy's egress policy.
    pub async fn register_source(&self, source: MediaSource) -> MediaProxyResult<()> {
        self.state.registry.register_source(source).await
    }

    /// Stops the listener **and every in-flight stream**.
    ///
    /// The shared shutdown flag is set first, so each pumping task aborts mid-chunk, marks its
    /// body stream terminated and releases its permit before the listener drains. Only then is
    /// the listener waited on (with a short grace period, then aborted).
    pub async fn shutdown(&self) {
        let _ = self.state.shutdown_tx.send(true);
        let handle = self.task.lock().await.take();
        if let Some(handle) = handle {
            let abort = handle.abort_handle();
            if tokio::time::timeout(Duration::from_millis(750), handle)
                .await
                .is_err()
            {
                abort.abort();
            }
        }
    }
}

impl std::fmt::Debug for BoundMediaProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundMediaProxy")
            .field("local_addr", &self.local_addr)
            .field("metrics", &self.state.metrics())
            .finish()
    }
}

/// Why a request failed authentication or authorization.
#[derive(Debug, Clone, Copy)]
enum AuthFailure {
    Unauthorized,
    Forbidden,
}

async fn handle_stream(
    State(state): State<Arc<MediaProxyState>>,
    AxumPath(source_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if state.is_shutdown() {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "media proxy is shutting down",
        );
    }
    // Authenticate BEFORE the source table is consulted: an unauthenticated caller therefore
    // always receives `401`, whatever `source_id` it guessed.
    let session = match state.auth.authenticate(&headers) {
        Ok(session) => session,
        Err(failure) => return rejection(&state, failure),
    };
    // A valid credential that names an unknown or out-of-scope source is `403`, so even an
    // authenticated caller cannot probe for unregistered camera names.
    let Some(source) = state.registry.get(&source_id) else {
        return rejection(&state, AuthFailure::Forbidden);
    };
    if let Err(failure) = authorize(&session, &source) {
        return rejection(&state, failure);
    }
    let max_bytes = match source.kind {
        MediaStreamKind::Hls => state.config.max_hls_segment_bytes as u64,
        MediaStreamKind::Mjpeg | MediaStreamKind::HttpChunked => u64::MAX,
    };
    let url = source.upstream_url.clone();
    proxy_stream(&state, &session, &source, url, max_bytes).await
}

async fn handle_hls_segment(
    State(state): State<Arc<MediaProxyState>>,
    AxumPath((source_id, segment)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if state.is_shutdown() {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "media proxy is shutting down",
        );
    }
    let session = match state.auth.authenticate(&headers) {
        Ok(session) => session,
        Err(failure) => return rejection(&state, failure),
    };
    let Some(source) = state.registry.get(&source_id) else {
        return rejection(&state, AuthFailure::Forbidden);
    };
    if let Err(failure) = authorize(&session, &source) {
        return rejection(&state, failure);
    }
    // A registered source that is not an HLS source is indistinguishable from an unknown one.
    if !source.kind.is_hls() {
        return rejection(&state, AuthFailure::Forbidden);
    }
    if validate_hls_segment(&segment).is_err() {
        return plain(StatusCode::BAD_REQUEST, "invalid HLS segment name");
    }
    let Ok(url) = resolve_hls_segment_url(&source, &segment) else {
        return plain(StatusCode::BAD_REQUEST, "invalid HLS segment name");
    };
    let max_bytes = state.config.max_hls_segment_bytes as u64;
    proxy_stream(&state, &session, &source, url, max_bytes).await
}

/// Applies the token's `(target, schema)` scope and the live grant table to one source.
fn authorize(session: &AuthzSession, source: &MediaSource) -> Result<(), AuthFailure> {
    if !session
        .token()
        .allows_event(source.thing_id, &source.path, &source.schema)
    {
        return Err(AuthFailure::Forbidden);
    }
    // The registered source is only valid while its Thing is still mounted at that Path.
    // A hardware replacement mints a new ThingId, so old access never transfers to it.
    if session.resolve_path(&source.path) != Some(source.thing_id) {
        return Err(AuthFailure::Forbidden);
    }
    if !session.verify_active() {
        return Err(AuthFailure::Forbidden);
    }
    if !session.receive_allowed(source) {
        return Err(AuthFailure::Forbidden);
    }
    Ok(())
}

/// Extracts a Bearer credential from the `Authorization` header only.
fn bearer_credential(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, credential) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let credential = credential.trim();
    if credential.is_empty() {
        None
    } else {
        Some(credential)
    }
}

/// Opens the upstream stream and hands it to a pump that enforces the live Grant.
async fn proxy_stream(
    state: &Arc<MediaProxyState>,
    session: &AuthzSession,
    source: &MediaSource,
    url: Url,
    max_bytes: u64,
) -> Response {
    // Re-validate egress immediately before connecting (defence in depth against a source
    // table mutated after registration).
    if state
        .registry
        .egress()
        .validate_url(url.as_str())
        .await
        .is_err()
    {
        return plain(StatusCode::BAD_GATEWAY, "upstream media source unavailable");
    }

    // M7: the concurrency slot is taken only after the request is authenticated and its
    // destination is known to satisfy the egress policy.
    let Ok(permit) = Arc::clone(&state.semaphore).try_acquire_owned() else {
        return unavailable(state);
    };

    // Everything a revocation could have changed since `authorize` is checked once more,
    // now that a slot is ours and before a single upstream byte is requested.
    if !still_authorized(state, source, session.token(), session) {
        return rejection(state, AuthFailure::Forbidden);
    }
    if state.is_shutdown() {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "media proxy is shutting down",
        );
    }

    let token = session.token().clone();
    let mut request = state.upstream.get(url);
    for (name, value) in &source.upstream_headers {
        request = request.header(name, value);
    }

    let upstream = match send_with_deadline(state, session, &token, request).await {
        Ok(response) => response,
        Err(response) => return response,
    };

    if !upstream.status().is_success() {
        // `redirect::Policy::none()` surfaces a 3xx here instead of following it.
        tracing::warn!(
            status = upstream.status().as_u16(),
            source = %source.source_id,
            "upstream media source refused the request"
        );
        return plain(StatusCode::BAD_GATEWAY, "upstream media source unavailable");
    }

    let content_type = match sanitized_content_type(upstream.headers()) {
        Ok(value) => value,
        // A `multipart/x-mixed-replace` body without a usable boundary can never be parsed by
        // a client, so the proxy refuses to relay it rather than inventing one.
        Err(()) => {
            tracing::warn!(
                source = %source.source_id,
                "upstream multipart stream has no valid boundary"
            );
            return plain(StatusCode::BAD_GATEWAY, "upstream media source unavailable");
        }
    };

    let (tx, rx) =
        mpsc::channel::<Result<Bytes, std::io::Error>>(state.config.stream_channel_capacity);
    let guard = ActiveStreamGuard::start(Arc::clone(&state.metrics));
    let (pump, aborted) = Pump::new(state, source, session.clone(), upstream, tx, max_bytes);

    tokio::spawn(async move {
        let _permit = permit;
        let _guard = guard;
        pump.run().await;
    });

    let mut response = Response::new(Body::from_stream(RevocableBodyStream {
        rx,
        aborted,
        terminated: false,
    }));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, content_type);
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// Sends the upstream request, racing a header deadline against revocation and shutdown.
///
/// On failure the fully built [`Response`] is returned as `Err`, so the caller can hand it
/// straight back to the client.
async fn send_with_deadline(
    state: &Arc<MediaProxyState>,
    session: &AuthzSession,
    token: &StreamCapabilityToken,
    request: reqwest::RequestBuilder,
) -> Result<reqwest::Response, Response> {
    let pending = request.send();
    tokio::pin!(pending);
    let header_deadline = tokio::time::sleep(state.config.upstream_header_timeout);
    tokio::pin!(header_deadline);
    let mut epoch_rx = session.watch_epoch();
    let mut shutdown_rx = state.shutdown_watch();

    loop {
        tokio::select! {
            biased;
            // Stopping the server must abort a connection that has not produced headers yet.
            _ = shutdown_rx.changed() => {
                return Err(plain(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "media proxy is shutting down",
                ));
            }
            changed = epoch_rx.changed() => {
                if changed.is_err() || *epoch_rx.borrow() != token.grant_epoch {
                    return Err(rejection(state, AuthFailure::Forbidden));
                }
            }
            () = &mut header_deadline => {
                tracing::warn!(
                    source = %session.token().principal,
                    "upstream media source sent no response headers in time"
                );
                return Err(plain(
                    StatusCode::BAD_GATEWAY,
                    "upstream media source unavailable",
                ));
            }
            result = &mut pending => {
                return result.map_err(|err| {
                    // `without_url` strips the camera URL (and any private query token).
                    tracing::warn!(
                        error = %err.without_url(),
                        "upstream media connection failed"
                    );
                    plain(StatusCode::BAD_GATEWAY, "upstream media source unavailable")
                });
            }
        }
    }
}

/// Why a pump stopped, used to decide which counter to advance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopReason {
    /// The server or Adapter is stopping.
    ShuttingDown,
    /// A live authorization condition stopped holding.
    Revoked,
    /// The capability token's own expiry elapsed.
    Expired,
    /// The upstream body produced a transport error.
    UpstreamFailed,
    /// The upstream stopped producing chunks for longer than the idle timeout.
    UpstreamIdle,
    /// The configured byte cap for one response was exceeded.
    UpstreamTooLarge,
    /// A chunk could not be handed to the client within the write timeout.
    SlowClient,
}

/// One live stream's pump: owns the upstream body and tears it down on any teardown signal.
struct Pump {
    state: Arc<MediaProxyState>,
    source: MediaSource,
    token: StreamCapabilityToken,
    session: AuthzSession,
    epoch: watch::Receiver<GrantEpoch>,
    shutdown: watch::Receiver<bool>,
    /// Shared with [`RevocableBodyStream`]; set the instant the stream must not deliver more.
    aborted: Arc<AtomicBool>,
    tx: mpsc::Sender<Result<Bytes, std::io::Error>>,
    metrics: Arc<MediaProxyMetrics>,
    upstream: Pin<Box<dyn Stream<Item = reqwest::Result<Bytes>> + Send>>,
    expiry: Pin<Box<Sleep>>,
    idle: Pin<Box<Sleep>>,
    recheck: Interval,
    sent: u64,
    max_bytes: u64,
}

impl Pump {
    /// Builds the pump and returns it with the teardown flag its client body shares.
    fn new(
        state: &Arc<MediaProxyState>,
        source: &MediaSource,
        session: AuthzSession,
        upstream: reqwest::Response,
        tx: mpsc::Sender<Result<Bytes, std::io::Error>>,
        max_bytes: u64,
    ) -> (Self, Arc<AtomicBool>) {
        let token = session.token().clone();
        let aborted = Arc::new(AtomicBool::new(false));
        let remaining = token.expires_at.signed_duration_since(Utc::now());
        let expiry = Box::pin(tokio::time::sleep(
            remaining.to_std().unwrap_or(Duration::ZERO),
        ));
        let idle = Box::pin(tokio::time::sleep(state.config.upstream_idle_timeout));
        let mut recheck = tokio::time::interval(state.config.recheck_interval);
        recheck.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let pump = Self {
            epoch: session.watch_epoch(),
            shutdown: state.shutdown_watch(),
            aborted: Arc::clone(&aborted),
            metrics: Arc::clone(&state.metrics),
            upstream: Box::pin(upstream.bytes_stream()),
            expiry,
            idle,
            recheck,
            sent: 0,
            max_bytes,
            state: Arc::clone(state),
            source: source.clone(),
            token,
            session,
            tx,
        };
        (pump, aborted)
    }

    fn authorized(&self) -> bool {
        still_authorized(&self.state, &self.source, &self.token, &self.session)
    }

    /// Distinguishes an expired token from a stream torn down for any other reason.
    fn auth_stop_reason(&self) -> StopReason {
        if Utc::now() >= self.token.expires_at {
            StopReason::Expired
        } else {
            StopReason::Revoked
        }
    }

    /// Records the teardown and latches the `aborted` flag so no buffered chunk is delivered.
    fn stop(&mut self, reason: StopReason) {
        match reason {
            StopReason::Revoked => self.metrics.record_revoked_mid_stream(),
            StopReason::Expired => self.metrics.record_expired_mid_stream(),
            StopReason::ShuttingDown
            | StopReason::UpstreamFailed
            | StopReason::UpstreamIdle
            | StopReason::UpstreamTooLarge
            | StopReason::SlowClient => {}
        }
        // Latching this flag is what stops buffered chunks from reaching the client.
        self.aborted.store(true, Ordering::Release);
    }

    async fn run(mut self) {
        loop {
            let Some(chunk) = self.read_chunk().await else {
                break;
            };
            // C1: re-authorize before forwarding every single chunk, not only on the tick.
            if !self.authorized() {
                let reason = self.auth_stop_reason();
                self.stop(reason);
                break;
            }
            self.sent = self.sent.saturating_add(chunk.len() as u64);
            if self.sent > self.max_bytes {
                self.stop(StopReason::UpstreamTooLarge);
                break;
            }
            if !self.forward(chunk).await {
                break;
            }
        }

        // The upstream body is dropped before the channel closes, so a half-read camera
        // connection is torn down immediately instead of lingering until the client leaves.
        let Pump { upstream, tx, .. } = self;
        drop(upstream);
        drop(tx);
    }

    /// Waits for the next upstream chunk, watching every teardown signal while it waits.
    async fn read_chunk(&mut self) -> Option<Bytes> {
        // A shutdown that landed between the pre-connect check and this task starting must
        // still end the stream immediately.
        if *self.shutdown.borrow() {
            self.stop(StopReason::ShuttingDown);
            return None;
        }
        loop {
            tokio::select! {
                biased;
                // H1: stopping the server or Adapter terminates every in-flight stream.
                _ = self.shutdown.changed() => {
                    self.stop(StopReason::ShuttingDown);
                    return None;
                }
                changed = self.epoch.changed() => {
                    if changed.is_err() || *self.epoch.borrow() != self.token.grant_epoch {
                        self.stop(StopReason::Revoked);
                        return None;
                    }
                }
                () = &mut self.expiry => {
                    self.stop(StopReason::Expired);
                    return None;
                }
                // C1: the periodic sweep catches every non-epoch-bumping bypass.
                _ = self.recheck.tick() => {
                    if !self.authorized() {
                        let reason = self.auth_stop_reason();
                        self.stop(reason);
                        return None;
                    }
                }
                () = &mut self.idle => {
                    tracing::warn!(
                        source = %self.source.source_id,
                        "upstream media stream stopped producing chunks"
                    );
                    self.stop(StopReason::UpstreamIdle);
                    return None;
                }
                maybe_chunk = self.upstream.next() => {
                    return match maybe_chunk {
                        Some(Ok(chunk)) => {
                            // Only a real chunk restarts the idle clock.
                            self.idle.as_mut().reset(
                                tokio::time::Instant::now() + self.state.config.upstream_idle_timeout,
                            );
                            Some(chunk)
                        }
                        Some(Err(err)) => {
                            tracing::warn!(
                                error = %err.without_url(),
                                "upstream media stream failed"
                            );
                            self.stop(StopReason::UpstreamFailed);
                            None
                        }
                        // Clean end of body: let the client see a normal EOF.
                        None => None,
                    };
                }
            }
        }
    }

    /// Hands one chunk to the client with backpressure, never blocking a teardown signal.
    ///
    /// `reserve()` is cancel safe, so a revocation, expiry, shutdown or stall that wins the
    /// race leaves the chunk unsent and the channel untouched.
    async fn forward(&mut self, chunk: Bytes) -> bool {
        // A cloned sender keeps the select's `reserve()` future from borrowing `self`, so a
        // teardown handler can still mutate the pump's own state.
        let tx = self.tx.clone();
        let stall = tokio::time::sleep(self.state.config.client_write_timeout);
        tokio::pin!(stall);
        loop {
            tokio::select! {
                biased;
                _ = self.shutdown.changed() => {
                    self.stop(StopReason::ShuttingDown);
                    return false;
                }
                changed = self.epoch.changed() => {
                    if changed.is_err() || *self.epoch.borrow() != self.token.grant_epoch {
                        self.stop(StopReason::Revoked);
                        return false;
                    }
                }
                () = &mut self.expiry => {
                    self.stop(StopReason::Expired);
                    return false;
                }
                _ = self.recheck.tick() => {
                    if !self.authorized() {
                        let reason = self.auth_stop_reason();
                        self.stop(reason);
                        return false;
                    }
                }
                // A client that cannot accept one chunk in time gets an error, never a
                // silent truncation that looks like a clean end of stream.
                () = &mut stall => {
                    self.stop(StopReason::SlowClient);
                    return false;
                }
                permit = tx.reserve() => {
                    return match permit {
                        Ok(permit) => {
                            permit.send(Ok(chunk));
                            true
                        }
                        // The client dropped the body; there is nobody left to deliver to.
                        Err(_) => false,
                    };
                }
            }
        }
    }
}

/// Client-facing body that refuses to deliver anything after the stream is revoked.
///
/// It checks the shared `aborted` flag *before* touching the channel, so chunks that were
/// already buffered when the Grant was revoked, the token expired or the server stopped are
/// closed away and never reach a slow reader.
struct RevocableBodyStream {
    rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
    aborted: Arc<AtomicBool>,
    terminated: bool,
}

impl RevocableBodyStream {
    /// Closes and drains the channel, then reports termination once.
    fn terminate(&mut self) -> Poll<Option<Result<Bytes, std::io::Error>>> {
        self.rx.close();
        while self.rx.try_recv().is_ok() {}
        if self.terminated {
            Poll::Ready(None)
        } else {
            self.terminated = true;
            Poll::Ready(Some(Err(stream_error("stream terminated"))))
        }
    }
}

impl Stream for RevocableBodyStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.as_mut().get_mut();
        if this.aborted.load(Ordering::Acquire) {
            return this.terminate();
        }
        match this.rx.poll_recv(cx) {
            Poll::Ready(Some(Ok(bytes))) => {
                // Latch re-check: a chunk that was in flight when the teardown landed is
                // dropped rather than handed to the client.
                if this.aborted.load(Ordering::Acquire) {
                    return this.terminate();
                }
                Poll::Ready(Some(Ok(bytes)))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Builds the error a client body sees when a stream is torn down mid-flight.
fn stream_error(message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::PermissionDenied, message)
}

/// Keeps only an allowlisted media type and preserves a validated multipart boundary.
///
/// `Err(())` means the upstream announced `multipart/x-mixed-replace` without a boundary a
/// client could possibly parse; the caller answers `502` instead of guessing one.
fn sanitized_content_type(headers: &HeaderMap) -> Result<HeaderValue, ()> {
    let Some(raw) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
    else {
        return Ok(HeaderValue::from_static(DEFAULT_CONTENT_TYPE));
    };
    let mut parts = raw.split(';');
    let media_type = parts.next().unwrap_or_default().trim().to_ascii_lowercase();
    let Some(allowed) = ALLOWED_CONTENT_TYPES
        .iter()
        .copied()
        .find(|candidate| *candidate == media_type)
    else {
        return Ok(HeaderValue::from_static(DEFAULT_CONTENT_TYPE));
    };
    if allowed != MULTIPART_CONTENT_TYPE {
        return Ok(HeaderValue::from_static(allowed));
    }
    let boundary = parts
        .find_map(|parameter| {
            let (name, value) = parameter.split_once('=')?;
            if !name.trim().eq_ignore_ascii_case("boundary") {
                return None;
            }
            Some(value.trim())
        })
        .ok_or(())?;
    let boundary = validate_boundary(boundary).ok_or(())?;
    HeaderValue::from_str(&format!("{MULTIPART_CONTENT_TYPE}; boundary={boundary}")).map_err(|_| ())
}

/// Validates an RFC 2046 boundary: 1 to 70 characters of `bcharsnospace`.
///
/// No CR, LF, semicolon, quote, space or other separator can survive, so the value can be
/// echoed back into a header verbatim and cannot smuggle a second header or parameter.
fn validate_boundary(raw: &str) -> Option<&str> {
    let unquoted = match raw
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        Some(inner) => inner,
        None => raw,
    };
    if unquoted.is_empty() || unquoted.len() > MAX_MULTIPART_BOUNDARY_LEN {
        return None;
    }
    let valid = unquoted.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '\'' | '(' | ')' | '+' | '_' | ',' | '-' | '.' | '/' | ':' | '=' | '?'
            )
    });
    if valid {
        Some(unquoted)
    } else {
        None
    }
}

/// Builds an error response with cache and sniffing protection.
fn plain(status: StatusCode, message: &'static str) -> Response {
    let mut response = Response::new(Body::from(message));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn rejection(state: &MediaProxyState, failure: AuthFailure) -> Response {
    match failure {
        AuthFailure::Unauthorized => {
            state.metrics.record_unauthorized();
            let mut response = plain(StatusCode::UNAUTHORIZED, "unauthorized");
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            response
        }
        AuthFailure::Forbidden => {
            state.metrics.record_denied();
            plain(StatusCode::FORBIDDEN, "forbidden")
        }
    }
}

/// Answers a saturated proxy with `503` and counts the denial.
fn unavailable(state: &MediaProxyState) -> Response {
    state.metrics.record_denied();
    plain(
        StatusCode::SERVICE_UNAVAILABLE,
        "too many concurrent streams",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn content_type(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_str(value).expect("test header value is valid"),
        );
        headers
    }

    #[test]
    fn multipart_boundary_is_preserved_verbatim() {
        let headers = content_type("multipart/x-mixed-replace; boundary=frame");
        let value = sanitized_content_type(&headers).expect("boundary is valid");
        assert_eq!(
            value.to_str().expect("header value is ASCII"),
            "multipart/x-mixed-replace; boundary=frame"
        );
    }

    #[test]
    fn multipart_boundary_keeps_standard_characters_and_quoting() {
        for (raw, expected) in [
            (
                "multipart/x-mixed-replace; boundary=--myBoundary_1.2",
                "multipart/x-mixed-replace; boundary=--myBoundary_1.2",
            ),
            (
                "Multipart/X-Mixed-Replace; charset=binary; boundary=\"a/b:c=d?e\"",
                "multipart/x-mixed-replace; boundary=a/b:c=d?e",
            ),
        ] {
            let value = sanitized_content_type(&content_type(raw)).expect("boundary is valid");
            assert_eq!(value.to_str().expect("header value is ASCII"), expected);
        }
    }

    #[test]
    fn multipart_without_a_valid_boundary_is_refused() {
        assert!(sanitized_content_type(&content_type("multipart/x-mixed-replace")).is_err());
        assert!(
            sanitized_content_type(&content_type("multipart/x-mixed-replace; boundary=")).is_err()
        );
        assert!(sanitized_content_type(&content_type(
            "multipart/x-mixed-replace; boundary=has space"
        ))
        .is_err());
        assert!(sanitized_content_type(&content_type(
            "multipart/x-mixed-replace; boundary=\"a;b\""
        ))
        .is_err());
        assert!(sanitized_content_type(&content_type(
            "multipart/x-mixed-replace; boundary=\"unbalanced"
        ))
        .is_err());
        assert!(sanitized_content_type(&content_type(&format!(
            "multipart/x-mixed-replace; boundary={}",
            "a".repeat(MAX_MULTIPART_BOUNDARY_LEN + 1)
        )))
        .is_err());
    }

    #[test]
    fn boundary_validation_rejects_header_smuggling() {
        for bad in [
            "a\r\nX-Injected: 1",
            "a\nb",
            "a b",
            "a;b",
            "a\"b",
            "\ttab",
            "",
        ] {
            assert!(
                validate_boundary(bad).is_none(),
                "boundary {bad:?} must be rejected"
            );
        }
        assert!(validate_boundary("frame").is_some());
        assert!(validate_boundary(&"a".repeat(MAX_MULTIPART_BOUNDARY_LEN)).is_some());
        assert!(validate_boundary(&"a".repeat(MAX_MULTIPART_BOUNDARY_LEN + 1)).is_none());
    }

    #[test]
    fn unknown_and_non_multipart_types_are_sanitised() {
        let unknown = sanitized_content_type(&content_type("text/html; charset=utf-8"))
            .expect("unknown types fall back");
        assert_eq!(unknown.to_str().expect("ASCII"), DEFAULT_CONTENT_TYPE);

        let jpeg = sanitized_content_type(&content_type("image/jpeg; q=1"))
            .expect("allowlisted types pass");
        assert_eq!(jpeg.to_str().expect("ASCII"), "image/jpeg");

        let missing = sanitized_content_type(&HeaderMap::new()).expect("missing header falls back");
        assert_eq!(missing.to_str().expect("ASCII"), DEFAULT_CONTENT_TYPE);
    }

    #[tokio::test]
    async fn aborted_body_discards_every_buffered_chunk() {
        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
        for index in 0..3 {
            tx.send(Ok(Bytes::from(format!("buffered-{index}"))))
                .await
                .expect("chunk queues");
        }
        let aborted = Arc::new(AtomicBool::new(false));
        let mut body = RevocableBodyStream {
            rx,
            aborted: Arc::clone(&aborted),
            terminated: false,
        };

        // While authorized, the client sees the queued chunks in order.
        let first = body.next().await.expect("chunk").expect("chunk reads");
        assert_eq!(first, Bytes::from_static(b"buffered-0"));

        // Revoking discards everything still buffered instead of draining it.
        aborted.store(true, Ordering::Release);
        let terminal = body
            .next()
            .await
            .expect("termination surfaces")
            .expect_err("termination is an error, never a clean EOF");
        assert_eq!(terminal.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(terminal.to_string(), "stream terminated");
        assert!(body.next().await.is_none(), "the body ends after the error");
        drop(tx);
    }
}
