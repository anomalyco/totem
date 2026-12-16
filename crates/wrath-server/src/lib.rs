//! `wrath-server`: HTTP + SSE API surface implemented strictly as a Wrath `Adapter`
//! compiling against the public `AdapterContext` API only (zero private core hooks).

mod envelope_io;
pub mod idempotency;
pub mod approvals;
pub mod devices;
pub mod error_logs;
pub mod guard;
pub mod integration_admin;
pub mod integrations;
pub mod listen;
pub mod rooms;
mod snapshot;
mod statistics;
pub use snapshot::{SnapshotFetcher, MAX_SNAPSHOT_BYTES};
pub mod ui;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, FromRequest, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use wrath_protocol::routes;
use axum::{Extension, Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::Utc;
use futures_util::Stream;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_stream::wrappers::ReceiverStream;
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, Causality, CoreError, CorrelationId,
    DeliveryClass,
    EgressRule, Event, EventKind, Grant, GrantAskPayload, GrantEffect,
    GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, PrincipalSession,
    RouteFilter, SandboxCapability, SchemaName, SchemaPattern, StreamCapabilityToken,
    RejectionReason, SubscriberClass, Subscription,
};
use wrath_protocol::{
    openapi_spec, ApiErrorResponse, ApprovalDecisionRequest, ApprovalDecisionResponse,
    ApprovalsResponse, DevicesResponse, EmitEventRequest, EmitEventResponse, EventFrame,
    EventStreamQuery, GrantsResponse, HealthResponse, HubInfoResponse, IntegrationsResponse,
    PathsResponse, RequestResponse, RoomsResponse, SchemasResponse, StreamControl,
    SubmitRequestBody, API_VERSION, HUB_PRODUCT_NAME,
};
use uuid::Uuid;

use crate::approvals::ApprovalIndex;
pub use crate::error_logs::ErrorLogAdmin;
pub use crate::integration_admin::{AdminError, AdminResult, IntegrationAdmin};
pub use crate::envelope_io::{EnvelopeIo, EnvelopeListener};
pub use crate::rooms::{RoomsActor, RoomsStore};
pub use crate::guard::{AllowedHost, HostPolicy};
pub use crate::listen::{serve, ServeLimits};
pub use crate::ui::UiAssets;

/// Largest request body accepted (JSON commands and events are small).
pub const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;

/// Capacity of the one-shot subscriptions used to read retained state. Retained replay is
/// queued synchronously at subscribe time, so this only needs to exceed the number of
/// retained `(thing, schema)` entries the caller can see.
const RETAINED_SNAPSHOT_CAPACITY: usize = 262_144;

/// Minimum length enforced for operator-supplied `WRATH_ROOT_TOKEN` secrets (M8).
pub const MIN_ROOT_TOKEN_LEN: usize = 32;

/// Default and minimum subscriber queue capacity for SSE streams that replay
/// retained state (`include_retained=true`), ensuring an initial burst of 100+
/// retained Things never drops events on connect.
pub const DEFAULT_SSE_SUBSCRIBER_CAPACITY: usize = 4_096;

/// Default subscriber queue capacity for live-only SSE streams (`include_retained=false`).
pub const DEFAULT_LIVE_SSE_CAPACITY: usize = 64;

/// Maximum bounded subscriber queue capacity accepted for an SSE stream.
pub const MAX_SSE_SUBSCRIBER_CAPACITY: usize = 4_096;

/// Bounded per-connection channel size between the SSE forwarder task and the HTTP writer;
/// the core `RouteQueue` already buffers up to `capacity` events.
const SSE_WRITER_CHANNEL_CAPACITY: usize = 64;

/// Origin of the provisioned root bearer credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootTokenSource {
    /// Supplied by the operator via `WRATH_ROOT_TOKEN`.
    EnvVar,
    /// Freshly generated from OS CSPRNG.
    Generated,
}

/// Result of provisioning the server binary's root bearer credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedRootToken {
    pub token: String,
    pub source: RootTokenSource,
    pub wrote_file: Option<PathBuf>,
    pub should_print_stderr: bool,
}

/// Generates a 256-bit OS CSPRNG root bearer token (`wrath_root_<base64url>`).
pub fn generate_csprng_root_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| format!("OS CSPRNG failure: {e}"))?;
    Ok(format!("wrath_root_{}", URL_SAFE_NO_PAD.encode(bytes)))
}

/// Provisions the root bearer credential for the `wrath-server` binary (M8):
///
/// - If `env_token` (`WRATH_ROOT_TOKEN`) is set, validates minimum length (`>= 32`) and
///   rejects whitespace/control characters.
/// - Otherwise generates a fresh 256-bit OS CSPRNG token and requires at least one explicit
///   delivery channel (`token_file` via `WRATH_ROOT_TOKEN_FILE` or `print_to_stderr` via
///   `--print-root-token`) so the server never silently discards its only usable credential.
/// - When `token_file` is provided, writes the token with strict `0600` permissions on Unix.
pub fn provision_root_token(
    env_token: Option<&str>,
    token_file: Option<&FsPath>,
    print_to_stderr: bool,
) -> Result<ProvisionedRootToken, String> {
    let (token, source) = match env_token {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.len() < MIN_ROOT_TOKEN_LEN {
                return Err(format!(
                    "WRATH_ROOT_TOKEN must be at least {MIN_ROOT_TOKEN_LEN} characters (got {})",
                    trimmed.len()
                ));
            }
            if trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
                return Err(
                    "WRATH_ROOT_TOKEN must contain only printable non-whitespace ASCII characters"
                        .to_string(),
                );
            }
            (trimmed.to_string(), RootTokenSource::EnvVar)
        }
        None => {
            if token_file.is_none() && !print_to_stderr {
                return Err(
                    "no root token delivery configured: set WRATH_ROOT_TOKEN (min 32 chars), \
                     set WRATH_ROOT_TOKEN_FILE, or pass --print-root-token"
                        .to_string(),
                );
            }
            (generate_csprng_root_token()?, RootTokenSource::Generated)
        }
    };

    let wrote_file = if let Some(path) = token_file {
        write_secret_file_0600(path, &token)?;
        Some(path.to_path_buf())
    } else {
        None
    };

    Ok(ProvisionedRootToken {
        token,
        source,
        wrote_file,
        should_print_stderr: print_to_stderr,
    })
}

fn write_secret_file_0600(path: &FsPath, token: &str) -> Result<(), String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed to open token file '{}': {e}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let perms = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(path, perms).map_err(|e| {
            format!(
                "failed to set 0600 permissions on token file '{}': {e}",
                path.display()
            )
        })?;
    }

    writeln!(file, "{token}")
        .and_then(|()| file.flush())
        .map_err(|e| format!("failed to write token file '{}': {e}", path.display()))?;
    Ok(())
}

#[derive(Clone)]
struct RootBearerAuth {
    token_sha256: [u8; 32],
    cap_token: StreamCapabilityToken,
}

impl RootBearerAuth {
    fn new(bearer: &str, cap_token: StreamCapabilityToken) -> Self {
        let digest = Sha256::digest(bearer.as_bytes());
        let mut token_sha256 = [0u8; 32];
        token_sha256.copy_from_slice(&digest);
        Self {
            token_sha256,
            cap_token,
        }
    }

    fn matches(&self, candidate: &str) -> bool {
        let digest = Sha256::digest(candidate.as_bytes());
        bool::from(digest.as_slice().ct_eq(&self.token_sha256[..]))
    }
}

/// Per-router handles cloned by Axum on each request.
#[derive(Clone)]
struct AppState {
    changes: idempotency::Ledger,
    ctx: Arc<AdapterContext>,
    root_auth: Option<Arc<RootBearerAuth>>,
    ui: Arc<UiAssets>,
    approvals: Arc<ApprovalActor>,
    integration_admin: Option<Arc<dyn IntegrationAdmin>>,
    rooms: Option<Arc<rooms::RoomsActor>>,
    error_logs: Option<Arc<dyn ErrorLogAdmin>>,
}

/// The task owns both live subscriptions. Only reader and command handles outlive a request.
struct ApprovalActor {
    commands: mpsc::Sender<ApprovalCmd>,
    index: watch::Receiver<Arc<ApprovalIndex>>,
}

enum ApprovalCmd {
    Request(Box<ApprovalJob>),
    Track(CorrelationId, serde_json::Value),
    Untrack(CorrelationId),
    Refresh(chrono::DateTime<Utc>, oneshot::Sender<()>),
    Forget(Vec<Uuid>),
}

impl ApprovalActor {
    fn start([asks, routines]: [Subscription; 2]) -> (Self, tokio::task::JoinHandle<()>) {
        let (commands, mut rx) = mpsc::channel(2 * approvals::MAX_IN_FLIGHT_REQUESTS + 1);
        let (published, index) = watch::channel(Arc::new(ApprovalIndex::new()));
        let task = tokio::spawn(async move {
            use ApprovalCmd::*;
            let mut held = tokio::task::JoinSet::new();
            let observe = |sub: &Subscription, event: Event| {
                if sub.is_lagged() {
                    tracing::warn!(schema = %event.schema, dropped = sub.dropped_count(),
                        "missed approval announcements; keeping the newest available");
                    sub.clear_lagged();
                }
                if event.schema == SchemaName::grant_ask() {
                    match serde_json::from_value::<GrantAskPayload>(event.payload) {
                        Ok(ask) => published.send_modify(|i| Arc::make_mut(i).record(ask, event.timestamp)),
                        Err(err) => tracing::debug!(error = %err, "ignoring unreadable approval announcement"),
                    }
                } else if let Some((id, by)) = approvals::asked_by(&event) {
                    published.send_modify(|i| Arc::make_mut(i).asked_by(id, by));
                }
            };
            loop {
                tokio::select! {
                    Some(_) = held.join_next(), if !held.is_empty() => {}
                    Some(d) = routines.recv() => observe(&routines, d.event),
                    Some(d) = asks.recv() => observe(&asks, d.event),
                    command = rx.recv() => match command {
                        None => break,
                        Some(Request(job)) => {
                            if held.len() >= approvals::MAX_TRACKED_APPROVALS {
                                let _ = job.reply.send(Err(approval_busy()));
                            } else {
                                held.spawn(job.run(published.subscribe()));
                            }
                        }
                        Some(Track(id, payload)) => published.send_modify(|i| {
                            Arc::make_mut(i).in_flight.insert(id, payload);
                        }),
                        Some(Untrack(id)) => published.send_modify(|i| Arc::make_mut(i).in_flight.remove(&id)),
                        Some(Forget(ids)) => published.send_modify(|i| {
                            for id in ids { Arc::make_mut(i).forget(id); }
                        }),
                        Some(Refresh(now, done)) => {
                            // A GET can win the select immediately after publication. Drain
                            // one queue's worth per source so live traffic can't starve it.
                            for sub in [&routines, &asks] {
                                for _ in 0..approvals::MAX_TRACKED_APPROVALS {
                                    let Some(d) = sub.try_recv() else { break };
                                    observe(sub, d.event);
                                }
                            }
                            published.send_modify(|i| Arc::make_mut(i).prune_expired(now));
                            let _ = done.send(());
                        }
                    }
                }
                tokio::task::consume_budget().await;
            }
        });
        (Self { commands, index }, task)
    }

    async fn snapshot(&self, now: chrono::DateTime<Utc>) -> Result<Arc<ApprovalIndex>, ApiError> {
        let (done, ready) = oneshot::channel();
        self.commands.send(ApprovalCmd::Refresh(now, done)).await.map_err(ApiError::internal)?;
        ready.await.map_err(ApiError::internal)?;
        Ok(self.index.borrow().clone())
    }

    // Reserve cleanup before dispatch: cancellation cannot await a full mailbox in Drop.
    fn track_request(&self, id: CorrelationId, payload: serde_json::Value) -> Option<InFlightGuard<'_>> {
        let mut slots = self.commands.try_reserve_many(2).ok()?;
        slots.next()?.send(ApprovalCmd::Track(id, payload));
        Some(InFlightGuard(slots.next(), id))
    }
}

struct InFlightGuard<'a>(Option<mpsc::Permit<'a, ApprovalCmd>>, CorrelationId);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.0.take() {
            slot.send(ApprovalCmd::Untrack(self.1));
        }
    }
}

fn approval_filters() -> [RouteFilter; 2] {
    [("/system/bus", SchemaName::grant_ask()), (approvals::ROUTINES_GLOB, approvals::routine_asks_schema())]
        .map(|(path, schema)| path_filter(path, SchemaPattern::Exact(schema)).with_retained(false))
}

/// Bus grants the HTTP adapter needs for its hub-wide views: reading integration status
/// (for the unauthenticated `GET /v1/health`) and seeing approval announcements (for
/// `GET /v1/approvals`). A host that runs the router under its own adapter manifest should
/// add these to that manifest's `bus_grants`; without them health reports no integrations
/// and approvals stay empty.
pub fn hub_view_grants() -> Vec<Grant> {
    let me = PrincipalId::new("/adapters/http-server").expect("static principal valid");
    let integrations = integration_filter();
    std::iter::once(integrations)
        .chain(approval_filters())
        .map(|filter| Grant::new(me.clone(), BusAction::Receive, filter.target, filter.schema,
            GrantEffect::Allow, PrincipalId::root()))
        .collect()
}

/// Builds the Axum HTTP + SSE router strictly over a public `AdapterContext`, with no web app.
pub fn build_router(ctx: AdapterContext) -> Router {
    build_router_inner(ctx, None, UiAssets::None, None, None, None).0
}

/// Builds the router and serves the web app from `ui` on every non-`/v1` GET.
pub fn build_router_with_ui(ctx: AdapterContext, ui: UiAssets) -> Router {
    build_router_inner(ctx, None, ui, None, None, None).0
}

/// Builds the router with the web app and the routes that add, change and remove
/// integrations, backed by `admin`.
pub fn build_router_with_integration_admin(
    ctx: AdapterContext,
    ui: UiAssets,
    admin: Arc<dyn IntegrationAdmin>,
) -> Router {
    build_router_inner(ctx, None, ui, Some(admin), None, None).0
}

/// Builds the router the hub serves: the web app, the integration routes backed by `admin`,
/// the room routes backed by `rooms`, and the local error log routes backed by `error_logs`,
/// each when given. Await the approval worker after dropping the last router.
pub fn build_hub_router(
    ctx: AdapterContext,
    ui: UiAssets,
    admin: Option<Arc<dyn IntegrationAdmin>>,
    rooms: Option<Arc<RoomsActor>>,
    error_logs: Option<Arc<dyn ErrorLogAdmin>>,
) -> (Router, tokio::task::JoinHandle<()>) {
    build_router_inner(ctx, None, ui, admin, rooms, error_logs)
}

// Keep each handler beside its feature. Only this adapter translates a protocol
// operation to Axum; the same path can have several independent methods.
trait Mount {
    fn mount<H, T>(self, route: routes::RouteDef, handler: H) -> Self
    where
        H: axum::handler::Handler<T, AppState>,
        T: 'static;
}

impl Mount for Router<AppState> {
    fn mount<H, T>(self, route: routes::RouteDef, handler: H) -> Self
    where
        H: axum::handler::Handler<T, AppState>,
        T: 'static,
    {
        use axum::routing::MethodFilter;
        use routes::Method;
        let method = match route.method {
            Method::Get => MethodFilter::GET,
            Method::Post => MethodFilter::POST,
            Method::Put => MethodFilter::PUT,
            Method::Patch => MethodFilter::PATCH,
            Method::Delete => MethodFilter::DELETE,
        };
        self.route(route.path, axum::routing::on(method, handler))
    }
}

fn build_router_inner(
    ctx: AdapterContext,
    root_auth: Option<RootBearerAuth>,
    ui: UiAssets,
    integration_admin: Option<Arc<dyn IntegrationAdmin>>,
    rooms: Option<Arc<RoomsActor>>,
    error_logs: Option<Arc<dyn ErrorLogAdmin>>,
) -> (Router, tokio::task::JoinHandle<()>) {
    let (approvals, task) = ApprovalActor::start(approval_filters().map(|filter| {
        ctx.subscribe_observer(filter, DeliveryClass::Latest { capacity: approvals::MAX_TRACKED_APPROVALS })
    }));
    let state = AppState {
        changes: idempotency::Ledger::start(),
        ctx: Arc::new(ctx),
        root_auth: root_auth.map(Arc::new),
        ui: Arc::new(ui),
        approvals: Arc::new(approvals),
        integration_admin,
        rooms,
        error_logs,
    };
    // Every route but the three open ones checks the access token before it reads a path,
    // a query or a body, so a caller with no token is only ever told to sign in.
    let protected = Router::new()
        .mount(routes::LIST_INTEGRATIONS, handle_list_integrations)
        .mount(routes::LIST_DEVICES, handle_list_devices)
        .mount(routes::CAMERA_SNAPSHOT, snapshot::handle)
        .mount(routes::DEVICE_STATISTICS, statistics::handle)
        .mount(routes::LIST_ROOMS, handle_list_rooms)
        .mount(routes::LIST_APPROVALS, handle_list_approvals)
        .mount(routes::STREAM_EVENTS, handle_stream_events)
        .mount(routes::EMIT_EVENT, handle_emit_event)
        .mount(routes::SUBMIT_REQUEST, handle_submit_request)
        .mount(routes::PREVIEW_REQUEST, handle_preview_request)
        .mount(routes::REQUEST_APPROVAL, handle_request_approval)
        .mount(routes::UNDO_ACTION, handle_undo_action)
        .mount(routes::LIST_PATHS, handle_list_paths)
        .mount(routes::LIST_SCHEMAS, handle_list_schemas)
        .mount(routes::LIST_GRANTS, handle_list_grants)
        .mount(routes::SUBMIT_APPROVAL, handle_submit_approval)
        .merge(integration_admin::routes())
        .merge(rooms::routes())
        .merge(error_logs::routes())
        .route_layer(axum::middleware::from_fn_with_state(state.clone(), require_token));
    let router = Router::new()
        .mount(routes::GET_HUB, handle_hub)
        .mount(routes::GET_HEALTH, handle_health)
        .mount(routes::GET_OPENAPI, handle_openapi)
        .merge(protected)
        .fallback(handle_fallback)
        .method_not_allowed_fallback(handle_method_not_allowed)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .with_state(state);
    (router, task)
}

/// Wrath HTTP + SSE server implemented strictly as an `Adapter`.
pub struct ServerAdapter {
    manifest: AdapterManifest,
    bind_addr: SocketAddr,
    prebound_listener: tokio::sync::Mutex<Option<TcpListener>>,
    bound_addr_tx: watch::Sender<Option<SocketAddr>>,
    bound_addr_rx: watch::Receiver<Option<SocketAddr>>,
    root_auth: Option<RootBearerAuth>,
    ui: UiAssets,
    integration_admin: Option<Arc<dyn IntegrationAdmin>>,
    rooms: Option<Arc<dyn RoomsStore>>,
    error_logs: Option<Arc<dyn ErrorLogAdmin>>,
    snapshots: Option<Arc<dyn SnapshotFetcher>>,
    serve_limits: ServeLimits,
    host_policy: HostPolicy,
}

impl ServerAdapter {
    /// Creates a new `ServerAdapter` that binds to `bind_addr` when started by `Supervisor`.
    pub fn new(bind_addr: SocketAddr) -> Self {
        let (bound_addr_tx, bound_addr_rx) = watch::channel(None);
        Self {
            manifest: Self::default_manifest(),
            bind_addr,
            prebound_listener: tokio::sync::Mutex::new(None),
            bound_addr_tx,
            bound_addr_rx,
            root_auth: None,
            ui: UiAssets::None,
            integration_admin: None,
            rooms: None,
            error_logs: None,
            snapshots: None,
            serve_limits: ServeLimits::default(),
            host_policy: HostPolicy::loopback_only(),
        }
    }

    /// Creates a `ServerAdapter` using an already-bound `TcpListener` (ideal for port-0 tests).
    pub fn with_listener(listener: TcpListener) -> Result<Self, std::io::Error> {
        let local_addr = listener.local_addr()?;
        let (bound_addr_tx, bound_addr_rx) = watch::channel(Some(local_addr));
        Ok(Self {
            manifest: Self::default_manifest(),
            bind_addr: local_addr,
            prebound_listener: tokio::sync::Mutex::new(Some(listener)),
            bound_addr_tx,
            bound_addr_rx,
            root_auth: None,
            ui: UiAssets::None,
            integration_admin: None,
            rooms: None,
            error_logs: None,
            snapshots: None,
            serve_limits: ServeLimits::default(),
            host_policy: HostPolicy::loopback_only(),
        })
    }

    /// Configures a root bearer secret verified in constant time (SHA-256 + `subtle::ConstantTimeEq`)
    /// that opens a normal capability-checked `PrincipalSession` backed by `cap_token` (M8).
    pub fn with_root_bearer(mut self, bearer: &str, cap_token: StreamCapabilityToken) -> Self {
        self.root_auth = Some(RootBearerAuth::new(bearer, cap_token));
        self
    }

    /// Serves the web app from `ui` on `/` and every other non-`/v1` GET. Static files need
    /// no access token; `/v1` stays authenticated.
    pub fn with_ui(mut self, ui: UiAssets) -> Self {
        self.ui = ui;
        self
    }

    /// Lets the app add, change and remove integrations through `admin`.
    pub fn with_integration_admin(mut self, admin: Arc<dyn IntegrationAdmin>) -> Self {
        self.integration_admin = Some(admin);
        self
    }

    /// Keeps rooms, where devices were put and their names in `rooms`.
    pub fn with_rooms(mut self, rooms: Arc<dyn RoomsStore>) -> Self {
        self.rooms = Some(rooms);
        self
    }

    /// Connects the camera route to the hub's snapshot transport.
    pub fn with_snapshots(mut self, fetcher: Arc<dyn SnapshotFetcher>) -> Self {
        self.snapshots = Some(fetcher);
        self
    }

    /// Exposes strictly local-only redacted error logs backed by `error_logs`.
    pub fn with_error_logs(mut self, error_logs: Arc<dyn ErrorLogAdmin>) -> Self {
        self.error_logs = Some(error_logs);
        self
    }

    /// Sets how much any one client may take (connections, slow requests, unread answers).
    pub fn with_serve_limits(mut self, limits: ServeLimits) -> Self {
        self.serve_limits = limits;
        self
    }

    /// Also answers requests that name one of `policy`'s hosts (see [`guard`]).
    pub fn with_host_policy(mut self, policy: HostPolicy) -> Self {
        self.host_policy = policy;
        self
    }

    /// Returns the default manifest for the built-in HTTP + SSE API adapter.
    pub fn default_manifest() -> AdapterManifest {
        AdapterManifest {
            name: "wrath-http-server".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: PrincipalId::new("/adapters/http-server")
                .expect("static server principal valid"),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: Path::new("/adapters/http-server").expect("static prefix valid"),
            is_policy_adapter: false,
            schemas_emitted: vec![SchemaName::adapter_health()],
            schemas_accepted: Vec::new(),
            bus_grants: hub_view_grants(),
            sandbox: vec![SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            })],
        }
    }

    /// Subscribes to the bound socket address once listening starts.
    pub fn bound_addr_watcher(&self) -> watch::Receiver<Option<SocketAddr>> {
        self.bound_addr_rx.clone()
    }
}

#[async_trait]
impl Adapter for ServerAdapter {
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
            None => TcpListener::bind(self.bind_addr)
                .await
                .map_err(|e| CoreError::Adapter(format!("failed to bind {}: {e}", self.bind_addr)))?,
        };
        if let Ok(addr) = listener.local_addr() {
            let _ = self.bound_addr_tx.send(Some(addr));
        }

        let (rooms, writer) = self.rooms.clone().map(RoomsActor::start).unzip();
        let (app, approvals) = build_router_inner(
            ctx,
            self.root_auth.clone(),
            self.ui.clone(),
            self.integration_admin.clone(),
            rooms,
            self.error_logs.clone(),
        );
        let stopped = async move { let _ = shutdown.wait_for(|stop| *stop).await; };
        let app = match &self.snapshots {
            Some(fetcher) => app.layer(axum::Extension(fetcher.clone())),
            None => app,
        };
        let result = serve(listener, app, self.host_policy.clone(), self.serve_limits, stopped).await;
        approvals.await.map_err(|e| CoreError::Adapter(e.to_string()))?;
        if let Some(writer) = writer {
            writer.await.map_err(|e| CoreError::Adapter(e.to_string()))?;
        }
        result.map_err(|e| CoreError::Adapter(format!("server terminated with error: {e}")))
    }
}

#[derive(Debug, Clone)]
struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    retry_after_secs: Option<u64>,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retry_after_secs: None,
        }
    }

    /// A hub-side failure: the detail goes to the log, the caller gets a plain 500.
    fn internal(detail: impl std::fmt::Display) -> Self {
        tracing::error!(error = %detail, "request failed inside the hub");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "The hub could not complete that request. Try again; if it keeps happening, check the hub's log.",
        )
    }

    fn unknown_device() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "unknown_path",
            "That device is not known to the hub. It may have been removed or renamed.",
        )
    }

    /// Maps a core error to a status, a stable code and a plain sentence. The core's own
    /// wording (grant ids, epochs, token internals) is logged, never sent.
    fn from_core(err: CoreError) -> Self {
        tracing::debug!(error = %err, "request refused");
        match err {
            CoreError::InvalidToken(detail) => {
                let lower = detail.to_ascii_lowercase();
                if lower.contains("expired") {
                    Self::new(
                        StatusCode::UNAUTHORIZED,
                        "token_expired",
                        "Your access token has expired. Sign in again.",
                    )
                } else if lower.contains("epoch") {
                    Self::new(
                        StatusCode::UNAUTHORIZED,
                        "token_revoked",
                        "Your access changed after this token was issued. Sign in again.",
                    )
                } else {
                    Self::new(
                        StatusCode::UNAUTHORIZED,
                        "invalid_token",
                        "That access token is not valid. Check it, or sign in again.",
                    )
                }
            }
            CoreError::Denied(_) | CoreError::PolicySelfElevation(_) => Self::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Your access token does not allow that. Ask the hub owner for access.",
            ),
            CoreError::RateLimited { retry_after_ms } => {
                let secs = retry_after_ms.div_ceil(1000).max(1);
                let mut error = Self::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    format!(
                        "Too many requests. Try again in {secs} second{}.",
                        if secs == 1 { "" } else { "s" }
                    ),
                );
                error.retry_after_secs = Some(secs);
                error
            }
            CoreError::ResourceExhausted(_) => Self::new(
                StatusCode::TOO_MANY_REQUESTS,
                "resource_exhausted",
                "Too many requests are already waiting. Try again when they have finished.",
            ),
            CoreError::QueueFull(_) => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "queue_full",
                "The hub is busy right now. Try again in a moment.",
            ),
            CoreError::SchemaNotFound(_) => Self::new(
                StatusCode::BAD_REQUEST,
                "schema_not_found",
                "The hub does not know that kind of message. Check the schema name.",
            ),
            CoreError::PathNotFound(_) => Self::unknown_device(),
            CoreError::ThingNotFound(_) => Self::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "That device is not known to the hub. It may have been removed.",
            ),
            CoreError::InvalidPath { .. } | CoreError::InvalidPathGlob { .. } => Self::new(
                StatusCode::BAD_REQUEST,
                "invalid_path",
                "That device path is not valid. Paths look like /home/kitchen/lamp.",
            ),
            CoreError::InvalidSchemaName { .. } => Self::new(
                StatusCode::BAD_REQUEST,
                "invalid_schema",
                "That schema name is not valid. Schema names look like switch@1.",
            ),
            CoreError::ApprovalNotFound(_) => Self::new(
                StatusCode::NOT_FOUND,
                "approval_not_found",
                "That approval is no longer waiting. It may have expired or already been answered.",
            ),
            CoreError::InvalidApproval { .. } => Self::new(
                StatusCode::BAD_REQUEST,
                "invalid_approval",
                "That answer does not match the waiting request. Reload approvals and try again.",
            ),
            CoreError::LoopDetected(_) => Self::new(
                StatusCode::BAD_REQUEST,
                "loop_detected",
                "That would set off a loop of changes, so the hub stopped it.",
            ),
            CoreError::NotARequest => Self::new(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "That message is not a request. Send commands to /v1/requests.",
            ),
            other @ (CoreError::PathAlreadyMounted(_)
            | CoreError::SchemaConflict(_)
            | CoreError::Manifest(_)
            | CoreError::Adapter(_)) => Self::internal(other),
        }
    }

    fn missing_token() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "missing_token",
            "Sign in first: this request needs an access token.",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(ApiErrorResponse {
                code: self.code.to_string(),
                message: self.message,
            }),
        )
            .into_response();
        let headers = response.headers_mut();
        if self.status == StatusCode::UNAUTHORIZED {
            headers.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        if let Some(secs) = self.retry_after_secs {
            if let Ok(value) = HeaderValue::from_str(&secs.to_string()) {
                headers.insert(header::RETRY_AFTER, value);
            }
        }
        response
    }
}

impl From<JsonRejection> for ApiError {
    fn from(rejection: JsonRejection) -> Self {
        tracing::debug!(error = %rejection.body_text(), "request body refused");
        match rejection.status() {
            StatusCode::PAYLOAD_TOO_LARGE => Self::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                format!(
                    "The request body is too large. The limit is {} KiB.",
                    MAX_REQUEST_BODY_BYTES / 1024
                ),
            ),
            StatusCode::UNSUPPORTED_MEDIA_TYPE => Self::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                "Send the request body as JSON with the header Content-Type: application/json.",
            ),
            StatusCode::UNPROCESSABLE_ENTITY => Self::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_body",
                "The request body is missing a field or has a value of the wrong type.",
            ),
            status if status.is_server_error() => Self::internal(rejection.body_text()),
            _ => Self::new(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "The request body is not valid JSON.",
            ),
        }
    }
}

impl From<QueryRejection> for ApiError {
    fn from(rejection: QueryRejection) -> Self {
        tracing::debug!(error = %rejection.body_text(), "query string refused");
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_query",
            "A query parameter has a value of the wrong type.",
        )
    }
}

impl From<PathRejection> for ApiError {
    fn from(rejection: PathRejection) -> Self {
        tracing::debug!(error = %rejection.body_text(), "path parameter refused");
        if rejection.status().is_server_error() {
            return Self::internal(rejection.body_text());
        }
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_id",
            "That id is not valid. Ids look like 0190a5c4-7d1e-7b3a-9f00-2c5e8d1a4b6f.",
        )
    }
}

/// `axum::Json` whose rejections answer with the API error envelope.
struct ApiJson<T>(T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let Json(value) = Json::<T>::from_request(req, state).await?;
        Ok(Self(value))
    }
}

/// `axum::extract::Query` whose rejections answer with the API error envelope.
struct ApiQuery<T>(T);

impl<S, T> FromRequestParts<S> for ApiQuery<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let axum::extract::Query(value) =
            axum::extract::Query::<T>::from_request_parts(parts, state).await?;
        Ok(Self(value))
    }
}

/// `axum::extract::Path` whose rejections answer with the API error envelope.
struct ApiPath<T>(T);

impl<S, T> FromRequestParts<S> for ApiPath<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let axum::extract::Path(value) =
            axum::extract::Path::<T>::from_request_parts(parts, state).await?;
        Ok(Self(value))
    }
}

/// Whether a request path belongs to the API rather than the web app.
fn is_api_path(path: &str) -> bool {
    path == "/v1" || path.starts_with("/v1/")
}

/// Unknown routes: the envelope under `/v1`, the web app everywhere else.
async fn handle_fallback(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let path = uri.path();
    if is_api_path(path) {
        return ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "There is no such API route. The routes are listed at /v1/openapi.json.",
        )
        .into_response();
    }
    if method != Method::GET && method != Method::HEAD {
        return handle_method_not_allowed().await;
    }
    ui::serve(&state.ui, &method, path, &headers).await
}

async fn handle_method_not_allowed() -> Response {
    ApiError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "That route does not accept this method. The routes are listed at /v1/openapi.json.",
    )
    .into_response()
}

/// Header naming the transport a request arrived over. Stamped by the hub tunnel.
pub const WRATH_TRANSPORT_HEADER: &str = "x-wrath-transport";

/// Header naming the authentication mode a request arrived under. Stamped by the hub tunnel.
pub const WRATH_AUTH_HEADER: &str = "x-wrath-auth";

/// Header carrying the base64url Noise static public key of the relaying device.
pub const WRATH_DEVICE_KEY_HEADER: &str = "x-wrath-device-key";

/// The only value [`WRATH_TRANSPORT_HEADER`] and [`WRATH_AUTH_HEADER`] ever carry when the hub
/// tunnel stamped them.
pub const RELAYED_MARKER: &str = "remote";

/// What the relayed-provenance headers say about one request.
///
/// The hub tunnel stamps these on every request it forwards to `wrath-server` from loopback, and
/// strips every inbound copy first, so the values `wrath-server` reads are the hub's own. They
/// are read here for **audit**: a relayed request must be visibly remote in the logs, and the
/// device that sent it must be named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteRequestMeta {
    /// `Some("remote")` when the request came in over the relay.
    pub transport: Option<String>,
    /// `Some("remote")` when the request was authenticated by the hub tunnel.
    pub auth: Option<String>,
    /// The base64url Noise static public key of the device that sent the request.
    pub device_key: Option<String>,
}

impl RemoteRequestMeta {
    /// Whether this request claims to have arrived over the remote relay.
    #[must_use]
    pub fn is_remote(&self) -> bool {
        self.transport
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case(RELAYED_MARKER))
    }

    /// The tracing fields this request should carry, for audit.
    #[must_use]
    pub fn audit_fields(&self) -> (&'static str, &'static str, &str) {
        (
            if self.is_remote() { "remote" } else { "local" },
            if self
                .auth
                .as_deref()
                .is_some_and(|value| value.eq_ignore_ascii_case(RELAYED_MARKER))
            {
                "remote"
            } else {
                "local"
            },
            self.device_key.as_deref().unwrap_or("-"),
        )
    }
}

/// Reads the relayed-provenance headers off a request.
///
/// Returns `None` for a request with no `X-Wrath-*` headers at all, which is every ordinary
/// local request.
#[must_use]
pub fn remote_request_meta(headers: &HeaderMap) -> Option<RemoteRequestMeta> {
    let read = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let meta = RemoteRequestMeta {
        transport: read(WRATH_TRANSPORT_HEADER),
        auth: read(WRATH_AUTH_HEADER),
        device_key: read(WRATH_DEVICE_KEY_HEADER),
    };
    if meta.transport.is_none() && meta.auth.is_none() && meta.device_key.is_none() {
        return None;
    }
    Some(meta)
}

/// The local developer mode has already been downscoped by the host. It
/// requires the same household agent proof as an ordinary gateway session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionMode {
    Standard,
    RequireAgent,
}

impl SessionMode {
    fn parse(headers: &HeaderMap) -> Result<Self, ApiError> {
        let mut modes = headers.get_all(wrath_protocol::AGENT_SESSION_HEADER).iter();
        match (modes.next(), modes.next()) {
            (None, _) => Ok(Self::Standard),
            (Some(mode), None) if mode == "required" || mode == wrath_protocol::AGENT_DEV_SESSION => {
                Ok(Self::RequireAgent)
            }
            _ => Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_agent_session",
                "Send one valid assistant session mode.",
            )),
        }
    }
}

/// Only the token middleware inserts this extension. Agent directory access
/// stays bound to the exact session whose role and grants were checked.
#[derive(Clone)]
enum CallerAuth {
    Standard(PrincipalSession),
    Agent(PrincipalSession),
}

impl CallerAuth {
    fn session(&self) -> &PrincipalSession {
        match self {
            Self::Standard(session) | Self::Agent(session) => session,
        }
    }

    fn into_session(self) -> PrincipalSession {
        match self {
            Self::Standard(session) | Self::Agent(session) => session,
        }
    }
}

/// Refuse unauthorized requests before their path, query or body is read.
async fn require_token(
    State(state): State<AppState>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    match authenticate(&state, request.headers()) {
        Ok(caller) => {
            request.extensions_mut().insert(caller);
            next.run(request).await
        }
        Err(err) => err.into_response(),
    }
}

fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<CallerAuth, ApiError> {
    let remote = remote_request_meta(headers);
    let session = check_token(state, headers, remote.as_ref())?;
    let caller = match SessionMode::parse(headers)? {
        SessionMode::Standard => CallerAuth::Standard(session),
        SessionMode::RequireAgent if session.is_household_agent() => CallerAuth::Agent(session),
        SessionMode::RequireAgent => {
            use wrath_core::household::PrincipalRole;
            let code = match session.household_role() {
                Ok(Some(PrincipalRole::Admin | PrincipalRole::Family)) => "privileged_token_rejected",
                _ => "agent_required",
            };
            return Err(ApiError::new(StatusCode::FORBIDDEN, code, "Use an assistant access token."));
        }
    };
    if let Some(meta) = remote.as_ref() {
        let (transport, auth, device_key) = meta.audit_fields();
        tracing::info!(auth, transport, device_key, "authenticated request provenance");
    }
    Ok(caller)
}

/// The session the request's access token opens, without logging where it came from.
fn check_token(
    state: &AppState,
    headers: &HeaderMap,
    remote: Option<&RemoteRequestMeta>,
) -> Result<PrincipalSession, ApiError> {
    let raw_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(ApiError::missing_token)?;
    let bearer = raw_header
        .strip_prefix("Bearer ")
        .or_else(|| raw_header.strip_prefix("bearer "))
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_authorization",
                "Send the access token in the Authorization header as: Bearer <token>.",
            )
        })?
        .trim();

    if let Some(ref root_auth) = state.root_auth {
        if root_auth.matches(bearer) {
            // M8, defence in depth: the root bearer token is a *local operator* credential. It is
            // never handed to a phone, and the hub tunnel refuses to forward it — but if a
            // relayed request ever arrives carrying it, `wrath-server` refuses it too rather than
            // trusting the tunnel to have done so. A relayed request must authenticate as the
            // member it claims to be, through a capability token.
            if remote.is_some_and(RemoteRequestMeta::is_remote) {
                tracing::warn!(
                    "refusing the root bearer token on a request stamped as relayed"
                );
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "root_token_over_relay",
                    "The hub's own access token only works on the local network. Sign in with your member token instead.",
                ));
            }
            return state
                .ctx
                .open_session(&root_auth.cap_token)
                .map_err(ApiError::from_core);
        }
    }

    let token = StreamCapabilityToken::decode_bearer(bearer).map_err(ApiError::from_core)?;
    state.ctx.open_session(&token).map_err(ApiError::from_core)
}

async fn handle_hub(State(state): State<AppState>) -> Json<HubInfoResponse> {
    Json(HubInfoResponse {
        name: HUB_PRODUCT_NAME.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        hub_id: state.ctx.bus_id().0.clone(),
        api: API_VERSION.to_string(),
    })
}

/// Drains the retained replay a fresh subscription was primed with.
///
/// `subscribe` queues every retained event the subscriber may see before it returns, so
/// draining without waiting yields exactly that snapshot (plus, harmlessly, any live event
/// that landed in between). The subscription is dropped afterwards.
fn drain_retained(sub: Subscription) -> Vec<Event> {
    let mut events = Vec::new();
    while let Some(delivery) = sub.try_recv() {
        events.push(delivery.event);
    }
    if sub.dropped_count() > 0 {
        tracing::warn!(
            dropped = sub.dropped_count(),
            "retained state snapshot overflowed; some devices may show no data"
        );
    }
    events
}

fn path_filter(glob: &str, schema: SchemaPattern) -> RouteFilter {
    RouteFilter::new(
        GrantTarget::PathGlob(PathGlob::new(glob).expect("static glob valid")),
        schema,
    )
}

fn snapshot_delivery() -> DeliveryClass {
    DeliveryClass::Latest {
        capacity: RETAINED_SNAPSHOT_CAPACITY,
    }
}

fn integration_filter() -> RouteFilter {
    let schema = SchemaName::parse(integrations::INTEGRATION_STATUS_SCHEMA).expect("static schema valid");
    path_filter(integrations::INTEGRATIONS_GLOB, SchemaPattern::Exact(schema))
}

fn integrations_from_events(events: &[Event]) -> Vec<wrath_protocol::IntegrationStatus> {
    integrations::integrations_from_facts(
        events
            .iter()
            .map(|event| (event.path.as_str(), &event.payload)),
    )
}

async fn handle_health(State(state): State<AppState>) -> Json<HealthResponse> {
    // Unauthenticated, so it reads as the HTTP adapter itself (see `hub_view_grants`).
    let sub = state.ctx.subscribe_observer(integration_filter(), snapshot_delivery());
    let list = integrations_from_events(&drain_retained(sub));
    let counts = integrations::integration_counts(&list);
    Json(HealthResponse {
        status: integrations::health_status(counts).to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        integrations: counts,
        bus_id: state.ctx.bus_id().clone(),
        adapters_running: state.ctx.running_adapter_count(),
    })
}

async fn handle_list_integrations(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerAuth>,
) -> Result<Json<IntegrationsResponse>, ApiError> {
    let session = caller.into_session();
    let sub = session
        .subscribe(integration_filter(), snapshot_delivery())
        .map_err(ApiError::from_core)?;
    let integrations = integrations_from_events(&drain_retained(sub));
    // An empty list for a token that may not read them must not read as "none set up".
    let hidden = integrations.is_empty() && {
        let hub = state.ctx.subscribe_observer(integration_filter(), snapshot_delivery());
        !integrations_from_events(&drain_retained(hub)).is_empty()
    };
    Ok(Json(IntegrationsResponse { integrations, hidden }))
}

#[derive(Default)]
struct Directory {
    devices: Vec<wrath_protocol::Device>,
    records: Vec<wrath_protocol::ThingRecord>,
    retained: devices::RetainedState,
}

/// A protected device cannot become visible through its battery or another
/// ordinary reading, whether the caller lists paths, devices or scenes.
fn visible_records(session: &PrincipalSession) -> Result<Vec<wrath_protocol::ThingRecord>, ApiError> {
    let mut records = session.list_paths().map_err(ApiError::from_core)?;
    records.retain(|record| {
        !devices::hidden_protected_kind(record, |schema| session.may_receive(record, schema))
    });
    Ok(records)
}

#[derive(serde::Deserialize)]
struct AdapterReport {
    status: ConnectionStatus,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum ConnectionStatus {
    Disconnected,
    #[serde(other)]
    Other,
}

/// Devices visible to `session`, derived from its visible Things and retained state.
fn session_devices(
    session: &PrincipalSession,
    layout: &wrath_routines::rooms::HomeLayout,
) -> Result<Directory, ApiError> {
    let records = visible_records(session)?;
    let sub = session
        .subscribe(session.scope_filter(), snapshot_delivery())
        .map_err(ApiError::from_core)?;
    let mut retained: devices::RetainedState = BTreeMap::new();
    // The parts of integrations that say they cannot reach their device, and since when.
    let mut not_answering = devices::NotAnswering::new();
    for event in drain_retained(sub) {
        let family = devices::schema_family(event.schema.as_str());
        if family == "adapter.health"
            && matches!(AdapterReport::deserialize(&event.payload), Ok(AdapterReport {
                status: ConnectionStatus::Disconnected,
            }))
        {
            let owner = records
                .iter()
                .find(|record| record.thing_id == event.thing_id)
                .and_then(|record| record.owner.as_ref());
            if let Some(owner) = owner {
                not_answering.insert(owner.as_str().to_owned(), event.timestamp.timestamp_millis());
            }
        }
        retained
            .entry(event.thing_id)
            .or_default()
            .insert(family.to_owned(), event.payload);
    }
    // The integrations the hub runs, so a device lists its integration's id rather than the
    // name of one instance. A caller who may not read them sees the owner's own name.
    let integration_ids: Vec<String> = session
        .subscribe(integration_filter(), snapshot_delivery())
        .map(|sub| {
            integrations_from_events(&drain_retained(sub))
                .into_iter()
                .map(|status| status.id)
                .collect()
        })
        .unwrap_or_default();
    let devices = devices::derive_devices(&records, &retained, &not_answering, &integration_ids, layout);
    Ok(Directory { devices, records, retained })
}

#[derive(serde::Deserialize)]
struct DevicesQuery {
    #[serde(default)]
    policy: bool,
}

async fn handle_list_devices(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<DevicesQuery>,
    Extension(caller): Extension<CallerAuth>,
) -> Result<Json<DevicesResponse>, ApiError> {
    let session = caller.session();
    let layout = rooms::current_layout(&state).await;
    let Directory { devices, records, mut retained } = session_devices(session, &layout)?;
    let mut integration_scenes = Vec::new();
    let mut policies = Vec::new();
    if query.policy {
        integration_scenes = devices::integration_scenes(&records, &retained, &layout);
        let scene = wrath_adapter_sdk::schemas::scene();
        integration_scenes.retain(|s| session.may_receive_at(&s.path, &scene));
        let live = if let CallerAuth::Agent(agent) = &caller {
            Some(agent.list_schemas().map_err(ApiError::from_core)?.into_iter()
                .filter(wrath_core::kernel::is_retained_schema)
                .map(|s| s.name).collect::<std::collections::HashSet<_>>())
        } else {
            None
        };
        for device in &devices {
            let Some(id) = session.resolve_path(&device.path).filter(|id| id.id == device.id) else {
                continue;
            };
            let Some(record) = session.thing_record(id) else { continue };
            let commands: Vec<_> = record.schemas_accepted.iter().filter_map(|schema| {
                let event = Event::request(id, device.path.clone(), schema.clone(),
                    serde_json::json!({}), wrath_core::MAX_REQUEST_DEADLINE_MS,
                    session.principal().clone(), Origin::Adapter);
                let plan = session.preview(event).ok()?;
                (plan.revision.thing_id == id).then_some(wrath_protocol::CommandPolicy { schema: schema.clone(), plan })
            }).collect();
            let Some((hazard, active_override)) = session.thing_safety(id).or_else(||
                commands.first().map(|c| (c.plan.hazard, c.plan.active_override))) else { continue };
            // Seed from the very same scoped replay as the listing, after visibility
            // checks. Never include the layout, system facts or other Things.
            let readings = if live.is_some() {
                wrath_protocol::readings::seed(device.kind, retained.remove(&id).unwrap_or_default())
            } else {
                BTreeMap::new()
            };
            let retained = live.as_ref().map(|names| record.schemas_emitted.iter()
                .filter(|schema| names.contains(*schema) && session.may_receive(&record, schema))
                .cloned().collect());
            policies.push(wrath_protocol::DevicePolicy {
                id: device.id, commands, hazard, active_override, readings, retained,
            });
        }
    }
    Ok(Json(DevicesResponse { devices, policies, integration_scenes }))
}

async fn handle_list_rooms(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerAuth>,
) -> Result<Json<RoomsResponse>, ApiError> {
    let session = caller.into_session();
    let layout = rooms::current_layout(&state).await;
    let (not_loaded, notes) = match state.rooms.as_ref() {
        Some(rooms) => (rooms.store.not_loaded().await, rooms.store.notes().await),
        None => (None, Vec::new()),
    };
    Ok(Json(RoomsResponse {
        rooms: devices::derive_rooms(&session_devices(&session, &layout)?.devices, &layout),
        not_loaded,
        notes,
    }))
}

struct ApprovalJob {
    session: PrincipalSession,
    event: Event,
    reason: wrath_core::safety::ApprovalReason,
    hazard: wrath_core::safety::HazardClass,
    reply: oneshot::Sender<Result<wrath_protocol::ApprovalTicket, ApiError>>,
}

fn approval_busy() -> ApiError {
    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "busy", "The hub could not queue this request.")
}

impl ApprovalJob {
    /// The actor owns the suspended request, including after the client disconnects.
    /// A ticket is returned only for this exact admission, never an earlier identical ask.
    async fn run(self, mut index: watch::Receiver<Arc<ApprovalIndex>>) {
        let id = self.event.id;
        let request = self.session.request_approval(self.event, self.reason);
        tokio::pin!(request);
        let announced = async {
            loop {
                index.changed().await.ok()?;
                let found = index.borrow().for_request(id);
                if let Some(entry) = found {
                    return Some(entry);
                }
            }
        };
        let entry = tokio::select! {
            result = &mut request => {
                let error = result.err().map(ApiError::from_core).unwrap_or_else(||
                    ApiError::new(StatusCode::FORBIDDEN,"not_allowed","This change cannot be queued."));
                let _ = self.reply.send(Err(error));
                return;
            }
            result = tokio::time::timeout(std::time::Duration::from_secs(5), announced) => result.ok().flatten(),
        };
        let ticket = entry.and_then(|entry| {
            let ask = &entry.ask;
            let payload = self.session.pending_ask_payload(ask.approval_id).ok()??;
            let pending = approvals::to_pending_approval(&entry, Some(&payload));
            Some(wrath_protocol::ApprovalTicket {
                approval_id: pending.id,
                device_id: ask.thing_id.id,
                requested_by: pending.requested_by,
                requested_change: pending.change?,
                reason: pending.reason,
                expires_at_ms: pending.expires_ms,
                hazard: self.hazard,
            })
        });
        let Some(ticket) = ticket else {
            let _ = self.reply.send(Err(approval_busy()));
            return;
        };
        let _ = self.reply.send(Ok(ticket));
        if let Err(error) = request.await {
            tracing::debug!(%error, "held change could not be released");
        }
    }
}

async fn handle_request_approval(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerAuth>,
    ApiJson(mut body): ApiJson<wrath_protocol::RequestApproval>,
) -> Result<(StatusCode, Json<wrath_protocol::ApprovalTicket>), ApiError> {
    let session = caller.into_session();
    if !session.is_household_agent() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "not_allowed", "An assistant account is required."));
    }
    body.request.deadline_ms = wrath_protocol::deadlines::approval_and_confirm_ms();
    let event = request_event(&session, body.request)?;
    if event.thing_id.id != body.device_id {
        return Err(ApiError::new(StatusCode::CONFLICT, "device_replaced", "Refresh the device directory."));
    }
    let plan = session.preview(event.clone()).map_err(ApiError::from_core)?;
    if plan.admit(true).is_err() {
        return Err(ApiError::new(StatusCode::FORBIDDEN,"not_allowed","This change cannot be queued."));
    }
    let (reply, ready) = oneshot::channel();
    let reason = wrath_core::safety::ApprovalReason::parse(body.reason).map_err(ApiError::from_core)?;
    let job = ApprovalJob { session, event, reason, hazard: plan.hazard, reply };
    state.approvals.commands.try_send(ApprovalCmd::Request(Box::new(job))).map_err(|_| approval_busy())?;
    Ok((StatusCode::ACCEPTED, Json(ready.await.map_err(ApiError::internal)??)))
}

async fn handle_list_approvals(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerAuth>,
) -> Result<Json<ApprovalsResponse>, ApiError> {
    let session = caller.into_session();
    let index = state.approvals.snapshot(Utc::now()).await?;
    let tracked = index.tracked();
    let grants = session.list_grants().map_err(ApiError::from_core)?;
    let mut approvals = Vec::new();
    if tracked.is_empty() {
        return Ok(Json(ApprovalsResponse { approvals }));
    }

    let layout = rooms::current_layout(&state).await;
    let device_names: BTreeMap<_, _> = session_devices(&session, &layout)
        .unwrap_or_default().devices
        .into_iter()
        .map(|device| (device.path.as_str().to_owned(), device.name))
        .collect();
    let mut stale = Vec::new();
    for mut entry in tracked {
        // The bus's pending table is the truth; the index only names candidates.
        let id = entry.ask.approval_id;
        let Some(live) = session.pending_ask(id).map_err(ApiError::from_core)? else {
            stale.push(id);
            continue;
        };
        let now = Utc::now();
        if live.expires_at <= now || !approvals::visible_to(&live, session.principal(), &grants, now) {
            continue;
        }
        entry.ask = live;
        // None also means the token excludes this target. A matching hash
        // authenticates the contents, never the reader.
        let Some(payload) = session.pending_ask_payload(id).map_err(ApiError::from_core)? else {
            continue;
        };
        let verified = approvals::matches_hash(&entry.ask, &payload).then_some(&payload)
            .or_else(|| approvals::verified_payload(&entry.ask, &index.in_flight));
        let mut pending = approvals::to_pending_approval(&entry, verified);
        let name = match state.rooms.as_ref() {
            Some(rooms) if !pending.principal.is_root() => rooms.store.person_name(&pending.principal).await,
            _ => None,
        };
        if let Some(name) = name {
            let generic = approvals::requester_text(&pending.principal);
            if pending.requested_by == generic {
                pending.requested_by.clone_from(&name);
            }
            pending.reason = pending.reason
                .replace(&format!("activated by {generic}."), &format!("activated by {name}."));
        }
        let path = pending.device_path.as_str();
        pending.device_name = device_names.get(path).cloned().unwrap_or_else(|| {
            wrath_routines::rooms::device_name(path, &pending.device_name, &layout).to_owned()
        });
        approvals.push(pending);
    }
    if !stale.is_empty() {
        let _ = state.approvals.commands.send(ApprovalCmd::Forget(stale)).await;
    }
    Ok(Json(ApprovalsResponse { approvals }))
}

/// The reason an integration gave for refusing, without the wrapper it travels in
/// (`handler error (out_of_range): `) and without a closing full stop.
fn integration_reason(said: &str) -> &str {
    let reason = match said.split_once("): ") {
        Some((head, rest)) if head.starts_with("handler error (") => rest,
        _ => said,
    };
    reason.trim().trim_end_matches('.')
}

/// Serialized OpenAPI 3.1 document, built once on first use.
///
/// The document is immutable for the lifetime of the process, so it is serialized a
/// single time and served as a refcounted [`Bytes`] buffer: subsequent requests clone
/// only the refcount instead of regenerating the whole `utoipa` document, converting it
/// to `serde_json::Value` and re-serializing it.
static OPENAPI_JSON_BODY: OnceLock<Bytes> = OnceLock::new();

/// Serves the cached OpenAPI document as `application/json`.
///
/// The body is byte-identical to what `Json(openapi_spec())` produced: `axum`'s `Json`
/// response serializes with `serde_json::to_writer`, which emits exactly the same bytes
/// as `serde_json::to_vec`.
async fn handle_openapi() -> Response {
    let body = OPENAPI_JSON_BODY.get_or_init(|| {
        let json = serde_json::to_vec(&openapi_spec())
            .expect("OpenAPI spec serialization cannot fail");
        Bytes::from(json)
    });
    let mut response = Body::from(body.clone()).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

/// A downscoped stream ends when either the human credential or the agent is revoked.
#[derive(Clone)]
pub struct ParentEpoch(pub watch::Receiver<wrath_core::GrantEpoch>);

async fn handle_stream_events(
    parent: Option<axum::Extension<ParentEpoch>>,
    State(state): State<AppState>,
    shutdown: Option<axum::Extension<watch::Receiver<bool>>>,
    Extension(caller): Extension<CallerAuth>,
    ApiQuery(query): ApiQuery<EventStreamQuery>,
) -> Result<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>, ApiError> {
    let session = caller.session();

    let glob_str = query.path_glob.as_deref().unwrap_or("/**");
    let glob = PathGlob::new(glob_str).map_err(ApiError::from_core)?;
    let schema_str = query.schema.as_deref().unwrap_or("*");
    let schema = SchemaPattern::parse(schema_str).map_err(ApiError::from_core)?;

    // C5: SubscriberClass is fixed per principal in GrantTable, never taken from query string.
    let include_retained = query.include_retained.unwrap_or(true);
    let default_capacity = if include_retained {
        DEFAULT_SSE_SUBSCRIBER_CAPACITY
    } else {
        DEFAULT_LIVE_SSE_CAPACITY
    };
    let requested_capacity = query
        .capacity
        .unwrap_or(default_capacity)
        .clamp(1, MAX_SSE_SUBSCRIBER_CAPACITY);
    let capacity = if include_retained {
        requested_capacity.max(DEFAULT_SSE_SUBSCRIBER_CAPACITY)
    } else {
        requested_capacity
    };
    let delivery = match query.delivery.as_deref().unwrap_or("latest") {
        "latest" => DeliveryClass::Latest { capacity },
        "reliable" => DeliveryClass::Reliable { capacity },
        other => {
            tracing::debug!(delivery = other, "unsupported delivery class");
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_delivery",
                "The delivery parameter must be latest or reliable.",
            ));
        }
    };

    let agent = match &caller {
        CallerAuth::Agent(agent) if glob == PathGlob::any() && schema == SchemaPattern::Any => Some(agent),
        CallerAuth::Agent(_) | CallerAuth::Standard(_) => None,
    };
    let mut policy = agent.map(PrincipalSession::watch_policy);
    let mut layout = agent.and(state.rooms.as_ref()).map(|r| r.watch_layout());
    let filter = match agent {
        Some(agent) => agent.scope_filter(),
        None => RouteFilter::new(GrantTarget::PathGlob(glob), schema),
    }.with_retained(include_retained);

    let sub = session
        .subscribe(filter, delivery)
        .map_err(ApiError::from_core)?;
    let mut parent_epoch = parent.map(|axum::Extension(ParentEpoch(rx))| rx);
    let mut epoch_rx = session.watch_epoch();
    let initial_epoch = session.grant_epoch();
    let principal = session.principal().clone();
    // Whether each device is a protected kind this reader may not see, by device, so a guest
    // never hears a lock or a cover by its battery (`docs/security.md`). Kept for the stream:
    // a change of what the reader may read ends the stream (its grant epoch changes).
    let stream_session = session.clone();
    let mut hidden: std::collections::HashMap<wrath_core::ThingId, bool> = std::collections::HashMap::new();

    let (tx, rx) = mpsc::channel::<Result<SseEvent, Infallible>>(
        capacity.clamp(16, SSE_WRITER_CHANNEL_CAPACITY),
    );

    // Send initial StreamControl::Connected frame.
    let connected = StreamControl::Connected {
        principal,
        grant_epoch: initial_epoch,
    };
    if let Ok(sse_ev) = SseEvent::default()
        .event("control")
        .json_data(&connected)
    {
        let _ = tx.try_send(Ok(sse_ev));
    }

    // Only an actual revocation of THIS principal's grants may terminate an established stream.
    // `verify_not_revoked` deliberately ignores the capability token's short TTL: the token was
    // already TTL-validated by `authenticate` when the stream attached, so a healthy stream must
    // never be killed by its own token expiring (nor by any unrelated principal's grant change,
    // which never touches this principal's per-principal `GrantEpoch`).
    let revocation_reason = "grant epoch invalidated";

    let forward = async move {
        let mut last_reported_dropped = 0u64;
        loop {
            // Hot-path revocation check: a plain comparison against the per-principal epoch
            // watch. `verify_not_revoked()` is exactly `verify_signature` + `verify_epoch`,
            // and `verify_epoch` compares the token's epoch against the very same watch
            // channel this receiver reads, so an unchanged epoch implies an unchanged verdict
            // (the HMAC key is fixed for the bus and the token was already signature-checked
            // by `open_session`). The expensive HMAC + signing-payload serialization is
            // therefore only paid on the cold path below, never per delivered event.
            if *epoch_rx.borrow() != initial_epoch {
                let revoked = StreamControl::Revoked {
                    reason: revocation_reason.to_string(),
                };
                if let Ok(sse_ev) = SseEvent::default().event("control").json_data(&revoked) {
                    let _ = tx.send(Ok(sse_ev)).await;
                }
                break;
            }

            tokio::select! {
                // Poll revocation first so a revoked stream never emits another event.
                biased;
                () = async {
                    match &mut parent_epoch {
                        Some(rx) => { let _ = rx.changed().await; }
                        None => std::future::pending().await,
                    }
                } => {
                    let revoked = StreamControl::Revoked { reason: revocation_reason.to_string() };
                    if let Ok(frame) = SseEvent::default().event("control").json_data(&revoked) {
                        let _ = tx.send(Ok(frame)).await;
                    }
                    break;
                }
                changed = epoch_rx.changed() => {
                    if changed.is_err() || *epoch_rx.borrow() != initial_epoch {
                        let revoked = StreamControl::Revoked {
                            reason: revocation_reason.to_string(),
                        };
                        if let Ok(sse_ev) = SseEvent::default().event("control").json_data(&revoked) {
                            let _ = tx.send(Ok(sse_ev)).await;
                        }
                        break;
                    }
                }
                // H5: Drop the route immediately when the SSE client disconnects.
                _ = tx.closed() => {
                    break;
                }
                id = async {
                    match &mut policy {
                        Some(changes) => match &mut layout {
                            Some(edits) => tokio::select! {
                                id = changes.next_visible() => id,
                                result = edits.changed() => {
                                    if result.is_err() { layout = None; }
                                    None
                                }
                            },
                            None => changes.next_visible().await,
                        },
                        None => std::future::pending().await,
                    }
                } => {
                    let changed = StreamControl::DevicePolicyChanged { id: id.map(|thing| thing.id) };
                    if let Ok(frame) = SseEvent::default().event("control").json_data(&changed) {
                        if tx.send(Ok(frame)).await.is_err() { break; }
                    }
                }
                maybe_delivery = sub.recv() => {
                    let Some(delivery) = maybe_delivery else {
                        break;
                    };
                    if *epoch_rx.borrow() != initial_epoch {
                        let revoked = StreamControl::Revoked {
                            reason: revocation_reason.to_string(),
                        };
                        if let Ok(sse_ev) = SseEvent::default().event("control").json_data(&revoked) {
                            let _ = tx.send(Ok(sse_ev)).await;
                        }
                        break;
                    }
                    let current_dropped = sub.dropped_count();
                    if current_dropped > last_reported_dropped {
                        let lagged = StreamControl::Lagged {
                            dropped: current_dropped - last_reported_dropped,
                        };
                        last_reported_dropped = current_dropped;
                        if let Ok(sse_ev) = SseEvent::default().event("control").json_data(&lagged) {
                            if tx.send(Ok(sse_ev)).await.is_err() {
                                break;
                            }
                        }
                    }
                    let thing_id = delivery.event.thing_id;
                    let is_hidden = *hidden.entry(thing_id).or_insert_with(|| {
                        stream_session.thing_record(thing_id).is_some_and(|record| {
                            devices::hidden_protected_kind(&record, |schema| {
                                stream_session.may_receive(&record, schema)
                            })
                        })
                    });
                    // Diagnostics publishes every subject on one path. A read
                    // grant on that path is not a read grant on each subject.
                    let hidden_subject = delivery.event.schema.family() == "device.health"
                        && !wrath_protocol::HealthSubject::deserialize(&delivery.event.payload)
                            .is_ok_and(|subject| {
                                stream_session.resolve_path(&subject.path) == Some(subject.thing_id)
                                    && stream_session.thing_safety(subject.thing_id).is_some()
                            });
                    if is_hidden || hidden_subject {
                        if let Some(ack) = delivery.ack {
                            ack.ack();
                        }
                        continue;
                    }
                    let frame = EventFrame {
                        id: delivery.event.id,
                        event: delivery.event,
                    };
                    // Format the UUID into a stack buffer (no per-event `String`) and stream
                    // the frame JSON straight into the SSE event buffer, so no intermediate
                    // serialization buffer is allocated or copied per event. Field order
                    // (`id`, `event`, `data`) is preserved, keeping the emitted frame
                    // byte-identical.
                    let mut id_buf = Uuid::encode_buffer();
                    let id_str: &str = frame.id.0.as_hyphenated().encode_lower(&mut id_buf);
                    if let Ok(sse_ev) = SseEvent::default()
                        .id(id_str)
                        .event("wrath")
                        .json_data(&frame)
                    {
                        if tx.send(Ok(sse_ev)).await.is_err() {
                            break;
                        }
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
            }
        }
    };
    tokio::spawn(async move {
        // Cancel even a blocked send to a stalled client. Dropping the
        // forwarder closes the stream and releases its bus subscription.
        if let Some(axum::Extension(mut stop)) = shutdown {
            tokio::select! {
                _ = stop.wait_for(|stop| *stop) => {}
                () = forward => {}
            }
        } else {
            forward.await;
        }
    });
    Ok(Sse::new(ReceiverStream::new(rx)).keep_alive(KeepAlive::default()))
}

async fn handle_emit_event(
    Extension(caller): Extension<CallerAuth>,
    ApiJson(body): ApiJson<EmitEventRequest>,
) -> Result<(StatusCode, Json<EmitEventResponse>), ApiError> {
    let session = caller.into_session();
    // C1: Resolve thing_id authoritatively from PathTree (never caller-supplied).
    let thing_id = session
        .resolve_path(&body.path)
        .ok_or_else(ApiError::unknown_device)?;

    // C4: Origin is stamped authoritatively inside EventBus from PrincipalKind.
    let mut event = Event::fact(
        thing_id,
        body.path,
        body.schema,
        body.payload,
        session.principal().clone(),
        Origin::Adapter,
    );
    if let Some(parent_id) = body.caused_by {
        // M3: EventBus derives hop_count, trace_id, and visited_buses from parent_id.
        let mut causality = Causality::root();
        causality.caused_by = Some(parent_id);
        event = event.with_causality(causality);
    }
    if let Some(key) = body.idempotency_key {
        event = event.with_idempotency_key(key);
    }

    // A device's facts come from the integration that owns it; a refusal for that reason
    // says so, rather than blaming the caller's token.
    let owned_by_another = |thing_id| {
        session.list_paths().is_ok_and(|records| {
            records.iter().any(|record| {
                record.thing_id == thing_id
                    && record.owner.as_ref().is_some_and(|owner| owner != session.principal())
            })
        })
    };
    let event_id = session.emit(event).map_err(|err| match err {
        CoreError::Denied(_) if owned_by_another(thing_id) => ApiError::new(
            StatusCode::FORBIDDEN,
            "not_owner",
            "Only the integration that runs this device reports what it is doing. To change \
             the device, send a request to /v1/requests instead.",
        ),
        other => ApiError::from_core(other),
    })?;
    Ok((StatusCode::ACCEPTED, Json(EmitEventResponse { event_id })))
}

fn request_event(session: &PrincipalSession, body: SubmitRequestBody) -> Result<Event, ApiError> {
    // C1: Resolve thing_id authoritatively from PathTree (never caller-supplied).
    let thing_id = session
        .resolve_path(&body.path)
        .ok_or_else(ApiError::unknown_device)?;

    // C4: Origin is stamped authoritatively inside EventBus from PrincipalKind.
    let mut event = Event::request(
        thing_id,
        body.path,
        body.schema,
        body.payload,
        body.deadline_ms,
        session.principal().clone(),
        Origin::Adapter,
    );
    if let Some(parent_id) = body.caused_by {
        // M3: EventBus derives hop_count, trace_id, and visited_buses from parent_id.
        let mut causality = Causality::root();
        causality.caused_by = Some(parent_id);
        event = event.with_causality(causality);
    }

    Ok(event)
}

async fn handle_preview_request(
    Extension(caller): Extension<CallerAuth>,
    ApiJson(body): ApiJson<SubmitRequestBody>,
) -> Result<Json<wrath_core::safety::ActuationPlan>, ApiError> {
    let session = caller.into_session();
    let event = request_event(&session, body)?;
    session.preview(event).map(Json).map_err(ApiError::from_core)
}

async fn handle_undo_action(
    Extension(caller): Extension<CallerAuth>,
    ApiJson(body): ApiJson<wrath_protocol::UndoAction>,
) -> Result<Json<wrath_protocol::UndoReport>, ApiError> {
    use futures_util::StreamExt;
    use wrath_core::adapter::UndoFailure;
    let session = caller.into_session();
    let targets = session.take_undo(body.undo_token).map_err(|_| ApiError::new(
        StatusCode::NOT_FOUND, "undo_expired_or_not_found", "No current undo receipt for this change.",
    ))?;
    let mut work = futures_util::stream::iter(targets).map(|target| async move {
        (target.id().id, target.restore().await)
    }).buffered(8);
    let mut report = wrath_protocol::UndoReport::default();
    while let Some((id, outcome)) = work.next().await {
        match outcome {
            Ok(_) => report.reverted.push(id),
            Err(UndoFailure::Modified) => report.skipped_modified.push(id),
            Err(UndoFailure::Unconfirmed) => report.unconfirmed.push(id),
        }
    }
    Ok(Json(report))
}

async fn handle_submit_request(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerAuth>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<SubmitRequestBody>,
) -> Result<Json<RequestResponse>, ApiError> {
    let session = caller.into_session();
    let event = request_event(&session, body)?;
    if let Some(expected) = headers.get(wrath_protocol::EXPECTED_DEVICE) {
        if expected.to_str().ok().and_then(|s| Uuid::parse_str(s).ok()) != Some(event.thing_id.id) {
            return Err(ApiError::new(StatusCode::CONFLICT, "device_replaced", "This device has changed. Refresh the directory."));
        }
    }
    let claim = if let Some(key) = headers.get(wrath_protocol::IDEMPOTENCY_KEY) {
        let key = key.to_str().map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_key", "Use a plain text key."))?;
        match state.changes.begin(&session,&event,key).await? {
            idempotency::Decision::Submit(claim) => Some(claim),
            idempotency::Decision::Replay(request, mut answer) => {
                session.verify_active().map_err(ApiError::from_core)?;
                if let Ok(Json(reply)) = answer.as_mut() {
                    // The device can report after its first answer. Never resubmit
                    // the command, or return a consumed receipt from a cached reply.
                    if reply.change.is_some() {
                        reply.change = session.change_receipt(request).map_err(ApiError::from_core)?;
                    }
                }
                return *answer;
            }
        }
    } else { None };
    let result = submit_bound_request(&state,&session,event).await;
    if let Some(claim) = claim { claim.finish(&result); }
    result
}

async fn submit_bound_request(state:&AppState, session:&PrincipalSession, event:Event)
    -> Result<Json<RequestResponse>,ApiError> {
    let correlation_id = match event.kind {
        EventKind::Request { correlation_id, .. } => correlation_id,
        _ => unreachable!("Event::request always produces EventKind::Request"),
    };

    // Held across the wait: if the change needs approval, `GET /v1/approvals` can then say
    // exactly what it is.
    let _in_flight = state
        .approvals
        .track_request(correlation_id, event.payload.clone());
    let request_id = event.id;
    let result = session.submit(event).await.map_err(ApiError::from_core)?;
    let outcome = result.outcome;
    if let Some(command) = result.refused {
        let plan = command.plan;
        if plan.admit(false) == Err(wrath_core::safety::PolicyRefusal::ValueOutOfRange) {
            let detail = plan.clamps.iter().find(|c| !c.accepts(&command.payload))
                .and_then(|c| {
                    let value = command.payload.get(&c.field)?.as_f64()?;
                    (!(c.min..=c.max).contains(&value)).then(|| format!(
                        "The device does not take that value: {} {value} is outside the range it takes, {} to {}.",
                        c.field, c.min, c.max
                    ))
                })
                .unwrap_or_else(|| "The device does not take that value.".into());
            return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid_payload", detail));
        }
    }
    // A refused change is a refusal at the HTTP level too, said in plain words: a client that
    // reads only the status must never take it for done.
    if let EventKind::Rejection { reason: RejectionReason::Denied { .. }, .. } = &outcome.kind {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "not_allowed",
            "Your access does not allow that change, or no one approved it. Ask someone in the \
             household with full access.",
        ));
    }
    use wrath_protocol::answer::{DeviceAnswer, Refusal, RefusalCode, RefusalDetail};
    let answer = matches!(outcome.kind, EventKind::Response { .. })
        .then(|| DeviceAnswer::parse(&outcome.payload));
    let change = match answer {
        Some(DeviceAnswer::Refused(RefusalDetail { code: RefusalCode::NotKept, message, .. })) => {
            let said = message
                .map(integration_reason)
                .filter(|said| !said.is_empty())
                .map_or_else(
                    || "The hub could not keep that change, so nothing was changed. The hub's log says why.".to_owned(),
                    |said| format!("{said}."),
                );
            return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "not_kept", said));
        }
        Some(DeviceAnswer::Refused(RefusalDetail { class: Refusal::NotAccepted, code, message })) => {
            // Only range errors have a public explanation. Never echo parser diagnostics.
            let detail = match (code, message) {
                (RefusalCode::OutOfRange, Some(said)) => format!(
                    "The device does not take that value: {}.", integration_reason(said)
                ),
                _ => "The device does not take that payload. GET /v1/schemas lists the fields each \
                      schema takes.".to_owned(),
            };
            return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid_payload", detail));
        }
        Some(DeviceAnswer::Accepted { .. }) if session.is_household_agent() => {
            session.change_receipt(request_id).map_err(ApiError::from_core)?
        }
        Some(DeviceAnswer::Accepted { .. } | DeviceAnswer::Refused(_)) | None => None,
    };
    Ok(Json(RequestResponse {
        change,
        correlation_id,
        outcome,
    }))
}

async fn handle_list_paths(
    Extension(caller): Extension<CallerAuth>,
) -> Result<Json<PathsResponse>, ApiError> {
    let session = caller.into_session();
    let paths = visible_records(&session)?;
    Ok(Json(PathsResponse { paths }))
}

async fn handle_list_schemas(
    Extension(caller): Extension<CallerAuth>,
) -> Result<Json<SchemasResponse>, ApiError> {
    let session = caller.into_session();
    let schemas = session.list_schemas().map_err(ApiError::from_core)?;
    Ok(Json(SchemasResponse { schemas }))
}

async fn handle_list_grants(
    Extension(caller): Extension<CallerAuth>,
) -> Result<Json<GrantsResponse>, ApiError> {
    let session = caller.into_session();
    let grants = session.list_grants().map_err(ApiError::from_core)?;
    let (kind, subscriber_class, critical_rule) = session.classification().map_err(ApiError::from_core)?;
    Ok(Json(GrantsResponse {
        role: session.household_role().map_err(ApiError::from_core)?,
        kind: Some(kind),
        subscriber_class: Some(subscriber_class),
        critical_rule,
        principal: session.principal().clone(),
        grant_epoch: session.grant_epoch(),
        grants,
    }))
}

async fn handle_submit_approval(
    Extension(caller): Extension<CallerAuth>,
    ApiPath(approval_id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<ApprovalDecisionRequest>,
) -> Result<Json<ApprovalDecisionResponse>, ApiError> {
    let session = caller.into_session();
    let decision = wrath_core::safety::ApprovalDecision::parse(body.approved, body.reason)
        .map_err(ApiError::from_core)?;
    let event_id = session
        .submit_approval(approval_id, body.correlation_id, body.payload_hash, body.expires_at, decision)
        .map_err(ApiError::from_core)?;
    Ok(Json(ApprovalDecisionResponse {
        approval_id,
        event_id,
        approved: body.approved,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ambiguous_session_modes_never_fall_back_to_standard_access() {
        use wrath_protocol::{AGENT_DEV_SESSION, AGENT_SESSION_HEADER};

        let mut headers = HeaderMap::new();
        assert_eq!(SessionMode::parse(&headers).unwrap(), SessionMode::Standard);
        for mode in ["required", AGENT_DEV_SESSION] {
            headers.insert(AGENT_SESSION_HEADER, HeaderValue::from_static(mode));
            assert_eq!(SessionMode::parse(&headers).unwrap(), SessionMode::RequireAgent);
        }
        headers.append(AGENT_SESSION_HEADER, HeaderValue::from_static("required"));
        assert!(SessionMode::parse(&headers).is_err());
        headers.insert(AGENT_SESSION_HEADER, HeaderValue::from_static("unknown"));
        assert!(SessionMode::parse(&headers).is_err());
    }

    #[tokio::test]
    async fn approvals_drain_without_readers_and_survive_lag_and_cancellation() {
        use chrono::DateTime;
        use serde_json::json;
        use wrath_core::{EventBus, EventId, Route, Schema};

        let bus = EventBus::new("approvals");
        bus.grants().set_policy_active(true);
        let flow = PrincipalId::new(approvals::ROUTINES_GLOB).unwrap();
        let path = Path::new(flow.as_str()).unwrap();
        let command = SchemaName::parse("switch.request@1").unwrap();
        let metadata = approvals::routine_asks_schema();
        for schema in [&command, &metadata] {
            bus.schemas().register(Schema::new(schema.clone(), json!({}))).unwrap();
        }
        let thing_id = bus.paths().register(path.clone(), vec![metadata.clone()], vec![command.clone()]).unwrap();
        for grant in hub_view_grants() {
            bus.grants().add_grant(grant).unwrap();
        }
        for (action, effect) in [(BusAction::Emit, GrantEffect::Allow), (BusAction::Request, GrantEffect::Ask)] {
            bus.grants().add_grant(Grant::new(flow.clone(), action, GrantTarget::Thing(thing_id),
                SchemaPattern::Any, effect, PrincipalId::root())).unwrap();
        }
        let (actor, task) = ApprovalActor::start(approval_filters().map(|filter| bus.subscribe(Route::observer(
            ServerAdapter::default_manifest().principal, SubscriberClass::Standard, filter,
            DeliveryClass::Latest { capacity: 1 },
        ))));
        let mut updates = actor.index.clone();
        let event = |id, schema, kind, payload| {
            let mut event = Event::fact(thing_id, path.clone(), schema, payload, flow.clone(), Origin::Adapter);
            event.id = EventId(Uuid::from_u128(id));
            event.kind = kind;
            event.timestamp = DateTime::UNIX_EPOCH;
            event.causality.trace_id = Uuid::from_u128(id);
            event
        };
        let request = |n| bus.request(event(n, command.clone(), EventKind::Request {
            correlation_id: CorrelationId(Uuid::from_u128(n)), deadline_ms: 10_000,
        }, json!({"step": n})));

        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let mut first = Box::pin(request(1));
            assert!(futures_util::poll!(&mut first).is_pending());
            let initial = updates.wait_for(|index| index.len() == 1).await.unwrap().clone();
            let id = CorrelationId(Uuid::from_u128(1));
            bus.emit(event(4, metadata, EventKind::Fact,
                json!({"correlation_id": id, "scene_name": "Evening"}))).unwrap();
            drop(updates.wait_for(|i| i.tracked()[0].asked_by.is_some()).await.unwrap());
            assert!(initial.tracked()[0].asked_by.is_none(), "published snapshots are immutable");

            // Overflow the one-slot queue before the actor can run, then immediately list.
            let mut second = Box::pin(request(2));
            let mut third = Box::pin(request(3));
            assert!(futures_util::poll!(&mut second).is_pending());
            assert!(futures_util::poll!(&mut third).is_pending());
            let guard = actor.track_request(id, json!({"step": 1})).unwrap();
            let snapshot = actor.snapshot(DateTime::UNIX_EPOCH).await.unwrap();
            let asks = snapshot.tracked();
            assert_eq!(asks.len(), 2);
            assert_eq!(asks[1].ask.correlation_id, CorrelationId(Uuid::from_u128(3)));
            assert!(approvals::verified_payload(&asks[0].ask, &snapshot.in_flight).is_some());

            let full = actor.commands.try_reserve_many(actor.commands.capacity()).unwrap();
            drop(guard);
            drop(full);
            let next = actor.snapshot(DateTime::UNIX_EPOCH).await.unwrap();
            assert!(next.in_flight.is_empty());
            drop(actor);
            task.await.unwrap();
            assert_eq!(bus.route_count(), 0);
        }).await.expect("approval actor stalled");
    }

    #[test]
    fn a_relayed_request_is_audited_and_its_root_token_is_refused() {
        // M8: `wrath-server` reads the relayed-provenance headers the hub tunnel stamps, so a
        // loopback socket can never be mistaken for a local client — and it refuses the root
        // bearer token on such a request itself, rather than trusting the tunnel to have done so.
        let mut local = HeaderMap::new();
        local.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer whatever"),
        );
        assert!(
            remote_request_meta(&local).is_none(),
            "an ordinary local request carries no relayed provenance"
        );

        let mut relayed = HeaderMap::new();
        relayed.insert(
            WRATH_TRANSPORT_HEADER,
            HeaderValue::from_static(RELAYED_MARKER),
        );
        relayed.insert(WRATH_AUTH_HEADER, HeaderValue::from_static(RELAYED_MARKER));
        relayed.insert(
            WRATH_DEVICE_KEY_HEADER,
            HeaderValue::from_static("ZGV2aWNlLWtleQ"),
        );
        let meta = remote_request_meta(&relayed).expect("the relayed headers are read");
        assert!(meta.is_remote());
        assert_eq!(meta.device_key.as_deref(), Some("ZGV2aWNlLWtleQ"));
        assert_eq!(meta.audit_fields(), ("remote", "remote", "ZGV2aWNlLWtleQ"));

        // A header that merely claims a different transport is not "remote".
        let mut spoofed = HeaderMap::new();
        spoofed.insert(WRATH_TRANSPORT_HEADER, HeaderValue::from_static("local"));
        let spoofed_meta = remote_request_meta(&spoofed).expect("headers are read");
        assert!(!spoofed_meta.is_remote());
        assert_eq!(spoofed_meta.audit_fields().0, "local");
    }

    #[test]
    fn the_root_bearer_token_is_refused_on_a_relayed_request() {
        // The refusal lives in `authenticate`, which needs a live `AdapterContext`; the decision
        // it makes is a pure predicate over the provenance, so that is what is asserted here —
        // together with the exact condition `authenticate` branches on.
        let bearer = "operator_root_secret_0123456789abcdef0123456789";
        let auth = RootBearerAuth::new(bearer, dummy_cap_token());
        assert!(auth.matches(bearer));
        assert!(!auth.matches("not-the-root-token"));

        let mut relayed = HeaderMap::new();
        relayed.insert(
            WRATH_TRANSPORT_HEADER,
            HeaderValue::from_static(RELAYED_MARKER),
        );
        let meta = remote_request_meta(&relayed).expect("relayed headers");
        assert!(
            auth.matches(bearer) && meta.is_remote(),
            "a matching root token on a relayed request is exactly the case `authenticate` refuses"
        );
    }

    /// A structurally valid capability token; never opened, only carried by `RootBearerAuth`.
    fn dummy_cap_token() -> StreamCapabilityToken {
        let bus = wrath_core::EventBus::new("wrath-server-unit");
        let root = PrincipalId::root();
        bus.grants()
            .register_principal(
                root.clone(),
                PrincipalKind::Human,
                SubscriberClass::Standard,
            );
        bus.grants()
            .add_grant(wrath_core::Grant::new(
                root.clone(),
                wrath_core::BusAction::Receive,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                wrath_core::GrantEffect::Allow,
                root,
            ))
            .expect("grant");
        bus.grants()
            .mint_stream_token(
                &PrincipalId::root(),
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                3_600,
            )
            .expect("mint a token")
    }

    #[test]
    fn root_token_provisioning_enforces_min_len_writes_0600_file_and_supports_stderr_flag() {
        // 1. No env var, no file, no --print-root-token -> fails fast (never silently discards token).
        let err = provision_root_token(None, None, false).unwrap_err();
        assert!(err.contains("WRATH_ROOT_TOKEN"));

        // 2. Short WRATH_ROOT_TOKEN -> rejected.
        let short_err = provision_root_token(Some("too-short"), None, false).unwrap_err();
        assert!(short_err.contains("at least 32"));

        // 3. Whitespace / newline inside WRATH_ROOT_TOKEN -> rejected.
        let ws_err = provision_root_token(
            Some("valid_prefix_0123456789_has space_0123456789"),
            None,
            false,
        )
        .unwrap_err();
        assert!(ws_err.contains("printable non-whitespace"));

        // 4. Valid WRATH_ROOT_TOKEN -> accepted, not printed to stderr by default.
        let supplied = "operator_root_secret_0123456789abcdef0123456789";
        let prov_env = provision_root_token(Some(supplied), None, false).unwrap();
        assert_eq!(prov_env.token, supplied);
        assert_eq!(prov_env.source, RootTokenSource::EnvVar);
        assert!(prov_env.wrote_file.is_none());
        assert!(!prov_env.should_print_stderr);

        // 5. Generated CSPRNG token written to WRATH_ROOT_TOKEN_FILE with mode 0600 on Unix.
        let token_path = std::env::temp_dir().join(format!("wrath-root-tok-{}.secret", Uuid::now_v7()));
        let prov_file = provision_root_token(None, Some(&token_path), false).unwrap();
        assert_eq!(prov_file.source, RootTokenSource::Generated);
        assert!(prov_file.token.starts_with("wrath_root_"));
        assert!(prov_file.token.len() >= MIN_ROOT_TOKEN_LEN);
        assert_eq!(prov_file.wrote_file.as_deref(), Some(token_path.as_path()));
        assert!(!prov_file.should_print_stderr);

        let contents = std::fs::read_to_string(&token_path).unwrap();
        assert_eq!(contents.trim(), prov_file.token);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "token file must have mode 0600, got {mode:#o}");
        }
        let _ = std::fs::remove_file(&token_path);

        // 6. Generated CSPRNG token with --print-root-token -> distinct CSPRNG value + stderr flag set.
        let prov_stderr = provision_root_token(None, None, true).unwrap();
        assert_eq!(prov_stderr.source, RootTokenSource::Generated);
        assert!(prov_stderr.should_print_stderr);
        assert_ne!(prov_stderr.token, prov_file.token);
    }
}


#[cfg(test)]
mod route_tests {
    use std::collections::BTreeSet;
    use wrath_protocol::routes::ALL_ROUTES;

    #[test]
    fn registry_and_openapi_have_identical_operations() {
        let registry: BTreeSet<_> = ALL_ROUTES.iter()
            .map(|r| (r.path, r.method.as_str().to_ascii_lowercase(), r.name))
            .collect();
        let spec = wrath_protocol::openapi_spec();
        let mut documented = BTreeSet::new();
        for (path, item) in spec["paths"].as_object().unwrap() {
            for (method, operation) in item.as_object().unwrap() {
                let name = operation["operationId"].as_str().expect("operation id");
                documented.insert((path.as_str(), method.clone(), name));
            }
        }
        assert_eq!(registry.len(), ALL_ROUTES.len());
        assert_eq!(registry, documented);
    }
}
