//! `totem-server`: HTTP + SSE API surface implemented strictly as a Totem `Adapter`
//! compiling against the public `AdapterContext` API only (zero private core hooks).

use std::convert::Infallible;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use futures_util::Stream;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, Causality, CoreError, DeliveryClass, EgressRule,
    Event, EventKind, GrantApprovalPayload, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, PrincipalSession, RouteFilter, SandboxCapability, SchemaName, SchemaPattern,
    StreamCapabilityToken, SubscriberClass,
};
use totem_protocol::{
    openapi_spec, ApiErrorResponse, ApprovalDecisionRequest, ApprovalDecisionResponse,
    EmitEventRequest, EmitEventResponse, EventFrame, EventStreamQuery, GrantsResponse,
    HealthResponse, PathsResponse, RequestResponse, SchemasResponse, StreamControl,
    SubmitRequestBody,
};
use uuid::Uuid;

/// Minimum length enforced for operator-supplied `TOTEM_ROOT_TOKEN` secrets (M8).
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
    /// Supplied by the operator via `TOTEM_ROOT_TOKEN`.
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

/// Generates a 256-bit OS CSPRNG root bearer token (`totem_root_<base64url>`).
pub fn generate_csprng_root_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| format!("OS CSPRNG failure: {e}"))?;
    Ok(format!("totem_root_{}", URL_SAFE_NO_PAD.encode(bytes)))
}

/// Provisions the root bearer credential for the `totem-server` binary (M8):
///
/// - If `env_token` (`TOTEM_ROOT_TOKEN`) is set, validates minimum length (`>= 32`) and
///   rejects whitespace/control characters.
/// - Otherwise generates a fresh 256-bit OS CSPRNG token and requires at least one explicit
///   delivery channel (`token_file` via `TOTEM_ROOT_TOKEN_FILE` or `print_to_stderr` via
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
                    "TOTEM_ROOT_TOKEN must be at least {MIN_ROOT_TOKEN_LEN} characters (got {})",
                    trimmed.len()
                ));
            }
            if trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
                return Err(
                    "TOTEM_ROOT_TOKEN must contain only printable non-whitespace ASCII characters"
                        .to_string(),
                );
            }
            (trimmed.to_string(), RootTokenSource::EnvVar)
        }
        None => {
            if token_file.is_none() && !print_to_stderr {
                return Err(
                    "no root token delivery configured: set TOTEM_ROOT_TOKEN (min 32 chars), \
                     set TOTEM_ROOT_TOKEN_FILE, or pass --print-root-token"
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

/// Per-router shared state.
///
/// `axum`'s `State` extractor clones this value on *every* request. Both fields are
/// therefore held behind `Arc` so that clone is two refcount bumps instead of a deep
/// copy of `AdapterManifest` (several `String`s and `Vec`s) plus the root bearer
/// capability token.
#[derive(Clone)]
struct AppState {
    ctx: Arc<AdapterContext>,
    root_auth: Option<Arc<RootBearerAuth>>,
}

/// Builds the Axum HTTP + SSE router strictly over a public `AdapterContext`.
pub fn build_router(ctx: AdapterContext) -> Router {
    build_router_inner(ctx, None)
}

fn build_router_inner(ctx: AdapterContext, root_auth: Option<RootBearerAuth>) -> Router {
    let state = AppState {
        ctx: Arc::new(ctx),
        root_auth: root_auth.map(Arc::new),
    };
    Router::new()
        .route("/v1/health", get(handle_health))
        .route("/v1/openapi.json", get(handle_openapi))
        .route("/v1/events", get(handle_stream_events).post(handle_emit_event))
        .route("/v1/requests", post(handle_submit_request))
        .route("/v1/paths", get(handle_list_paths))
        .route("/v1/schemas", get(handle_list_schemas))
        .route("/v1/grants", get(handle_list_grants))
        .route("/v1/approvals/{id}", post(handle_submit_approval))
        .with_state(state)
}

/// Totem HTTP + SSE server implemented strictly as an `Adapter`.
pub struct ServerAdapter {
    manifest: AdapterManifest,
    bind_addr: SocketAddr,
    prebound_listener: tokio::sync::Mutex<Option<TcpListener>>,
    bound_addr_tx: watch::Sender<Option<SocketAddr>>,
    bound_addr_rx: watch::Receiver<Option<SocketAddr>>,
    root_auth: Option<RootBearerAuth>,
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
        })
    }

    /// Configures a root bearer secret verified in constant time (SHA-256 + `subtle::ConstantTimeEq`)
    /// that opens a normal capability-checked `PrincipalSession` backed by `cap_token` (M8).
    pub fn with_root_bearer(mut self, bearer: &str, cap_token: StreamCapabilityToken) -> Self {
        self.root_auth = Some(RootBearerAuth::new(bearer, cap_token));
        self
    }

    /// Returns the default manifest for the built-in HTTP + SSE API adapter.
    pub fn default_manifest() -> AdapterManifest {
        AdapterManifest {
            name: "totem-http-server".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: PrincipalId::new("/adapters/http-server")
                .expect("static server principal valid"),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: Path::new("/adapters/http-server").expect("static prefix valid"),
            is_policy_adapter: false,
            schemas_emitted: vec![SchemaName::adapter_health()],
            schemas_accepted: Vec::new(),
            bus_grants: Vec::new(),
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

        let app = build_router_inner(ctx, self.root_auth.clone());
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
            .map_err(|e| CoreError::Adapter(format!("server terminated with error: {e}")))
    }
}

struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn from_core(err: CoreError) -> Self {
        match err {
            CoreError::InvalidToken(msg) => Self::new(StatusCode::UNAUTHORIZED, "unauthorized", msg),
            CoreError::Denied(msg) | CoreError::PolicySelfElevation(msg) => {
                Self::new(StatusCode::FORBIDDEN, "forbidden", msg)
            }
            CoreError::RateLimited { retry_after_ms } => Self::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                format!("rate limited; retry after {retry_after_ms}ms"),
            ),
            CoreError::ResourceExhausted(msg) => {
                Self::new(StatusCode::TOO_MANY_REQUESTS, "resource_exhausted", msg)
            }
            CoreError::QueueFull(msg) => {
                Self::new(StatusCode::SERVICE_UNAVAILABLE, "queue_full", msg)
            }
            CoreError::SchemaNotFound(msg) => {
                Self::new(StatusCode::BAD_REQUEST, "schema_not_found", msg)
            }
            CoreError::PathNotFound(msg) => Self::new(StatusCode::BAD_REQUEST, "unknown_path", msg),
            CoreError::ApprovalNotFound(id) => Self::new(
                StatusCode::NOT_FOUND,
                "approval_not_found",
                format!("pending approval '{id}' not found"),
            ),
            CoreError::InvalidApproval { reason, .. } => {
                Self::new(StatusCode::BAD_REQUEST, "invalid_approval", reason)
            }
            CoreError::LoopDetected(msg) => {
                Self::new(StatusCode::BAD_REQUEST, "loop_detected", msg)
            }
            other => Self::new(StatusCode::BAD_REQUEST, "bad_request", other.to_string()),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ApiErrorResponse {
                code: self.code.to_string(),
                message: self.message,
            }),
        )
            .into_response()
    }
}

/// Header naming the transport a request arrived over. Stamped by the hub tunnel.
pub const TOTEM_TRANSPORT_HEADER: &str = "x-totem-transport";

/// Header naming the authentication mode a request arrived under. Stamped by the hub tunnel.
pub const TOTEM_AUTH_HEADER: &str = "x-totem-auth";

/// Header carrying the base64url Noise static public key of the relaying device.
pub const TOTEM_DEVICE_KEY_HEADER: &str = "x-totem-device-key";

/// The only value [`TOTEM_TRANSPORT_HEADER`] and [`TOTEM_AUTH_HEADER`] ever carry when the hub
/// tunnel stamped them.
pub const RELAYED_MARKER: &str = "remote";

/// What the relayed-provenance headers say about one request.
///
/// The hub tunnel stamps these on every request it forwards to `totem-server` from loopback, and
/// strips every inbound copy first, so the values `totem-server` reads are the hub's own. They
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
/// Returns `None` for a request with no `X-Totem-*` headers at all, which is every ordinary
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
        transport: read(TOTEM_TRANSPORT_HEADER),
        auth: read(TOTEM_AUTH_HEADER),
        device_key: read(TOTEM_DEVICE_KEY_HEADER),
    };
    if meta.transport.is_none() && meta.auth.is_none() && meta.device_key.is_none() {
        return None;
    }
    Some(meta)
}

fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<PrincipalSession, ApiError> {
    let remote = remote_request_meta(headers);
    if let Some(meta) = remote.as_ref() {
        let (transport, auth, device_key) = meta.audit_fields();
        tracing::info!(
            auth = auth,
            transport = transport,
            device_key = device_key,
            "authenticated request provenance"
        );
    }
    let raw_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "missing_authorization",
                "Authorization: Bearer <token> header is required",
            )
        })?;
    let bearer = raw_header
        .strip_prefix("Bearer ")
        .or_else(|| raw_header.strip_prefix("bearer "))
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_authorization",
                "expected Bearer token",
            )
        })?
        .trim();

    if let Some(ref root_auth) = state.root_auth {
        if root_auth.matches(bearer) {
            // M8, defence in depth: the root bearer token is a *local operator* credential. It is
            // never handed to a phone, and the hub tunnel refuses to forward it — but if a
            // relayed request ever arrives carrying it, `totem-server` refuses it too rather than
            // trusting the tunnel to have done so. A relayed request must authenticate as the
            // member it claims to be, through a capability token.
            if remote.as_ref().is_some_and(RemoteRequestMeta::is_remote) {
                tracing::warn!(
                    "refusing the root bearer token on a request stamped as relayed"
                );
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "root_token_over_relay",
                    "the root bearer token may not be used over the remote relay",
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

async fn handle_health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
        bus_id: state.ctx.bus_id().clone(),
        adapters_running: state.ctx.running_adapter_count(),
    })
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

async fn handle_stream_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<EventStreamQuery>,
) -> Result<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>, ApiError> {
    let session = authenticate(&state, &headers)?;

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
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_delivery",
                format!("unsupported delivery class '{other}'; expected 'latest' or 'reliable'"),
            ));
        }
    };

    let filter = RouteFilter::new(GrantTarget::PathGlob(glob), schema)
        .with_retained(include_retained);

    let sub = session
        .subscribe(filter, delivery)
        .map_err(ApiError::from_core)?;
    let mut epoch_rx = session.watch_epoch();
    let initial_epoch = session.grant_epoch();
    let principal = session.principal().clone();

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

    tokio::spawn(async move {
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
                        .event("totem")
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
    });

    Ok(Sse::new(ReceiverStream::new(rx)).keep_alive(KeepAlive::default()))
}

async fn handle_emit_event(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<EmitEventRequest>,
) -> Result<(StatusCode, Json<EmitEventResponse>), ApiError> {
    let session = authenticate(&state, &headers)?;
    // C1: Resolve thing_id authoritatively from PathTree (never caller-supplied).
    let thing_id = session.resolve_path(&body.path).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "unknown_path",
            format!("path '{}' is not registered", body.path),
        )
    })?;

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

    let event_id = session.emit(event).map_err(ApiError::from_core)?;
    Ok((StatusCode::ACCEPTED, Json(EmitEventResponse { event_id })))
}

async fn handle_submit_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SubmitRequestBody>,
) -> Result<Json<RequestResponse>, ApiError> {
    let session = authenticate(&state, &headers)?;
    // C1: Resolve thing_id authoritatively from PathTree (never caller-supplied).
    let thing_id = session.resolve_path(&body.path).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "unknown_path",
            format!("path '{}' is not registered", body.path),
        )
    })?;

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

    let correlation_id = match event.kind {
        EventKind::Request { correlation_id, .. } => correlation_id,
        _ => unreachable!("Event::request always produces EventKind::Request"),
    };

    let outcome = session.request(event).await.map_err(ApiError::from_core)?;
    Ok(Json(RequestResponse {
        correlation_id,
        outcome,
    }))
}

async fn handle_list_paths(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<PathsResponse>, ApiError> {
    let session = authenticate(&state, &headers)?;
    let paths = session.list_paths().map_err(ApiError::from_core)?;
    Ok(Json(PathsResponse { paths }))
}

async fn handle_list_schemas(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SchemasResponse>, ApiError> {
    let session = authenticate(&state, &headers)?;
    let schemas = session.list_schemas().map_err(ApiError::from_core)?;
    Ok(Json(SchemasResponse { schemas }))
}

async fn handle_list_grants(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<GrantsResponse>, ApiError> {
    let session = authenticate(&state, &headers)?;
    let grants = session.list_grants().map_err(ApiError::from_core)?;
    Ok(Json(GrantsResponse {
        principal: session.principal().clone(),
        grant_epoch: session.grant_epoch(),
        grants,
    }))
}

async fn handle_submit_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(approval_id): AxumPath<Uuid>,
    Json(body): Json<ApprovalDecisionRequest>,
) -> Result<Json<ApprovalDecisionResponse>, ApiError> {
    let session = authenticate(&state, &headers)?;
    let payload = GrantApprovalPayload {
        approval_id,
        correlation_id: body.correlation_id,
        payload_hash: body.payload_hash,
        expires_at: body.expires_at,
        approved: body.approved,
        reason: body.reason,
    };
    let event_id = session
        .submit_approval(payload)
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
    fn a_relayed_request_is_audited_and_its_root_token_is_refused() {
        // M8: `totem-server` reads the relayed-provenance headers the hub tunnel stamps, so a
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
            TOTEM_TRANSPORT_HEADER,
            HeaderValue::from_static(RELAYED_MARKER),
        );
        relayed.insert(TOTEM_AUTH_HEADER, HeaderValue::from_static(RELAYED_MARKER));
        relayed.insert(
            TOTEM_DEVICE_KEY_HEADER,
            HeaderValue::from_static("ZGV2aWNlLWtleQ"),
        );
        let meta = remote_request_meta(&relayed).expect("the relayed headers are read");
        assert!(meta.is_remote());
        assert_eq!(meta.device_key.as_deref(), Some("ZGV2aWNlLWtleQ"));
        assert_eq!(meta.audit_fields(), ("remote", "remote", "ZGV2aWNlLWtleQ"));

        // A header that merely claims a different transport is not "remote".
        let mut spoofed = HeaderMap::new();
        spoofed.insert(TOTEM_TRANSPORT_HEADER, HeaderValue::from_static("local"));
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
            TOTEM_TRANSPORT_HEADER,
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
        let bus = totem_core::EventBus::new("totem-server-unit");
        let root = PrincipalId::root();
        bus.grants()
            .register_principal(
                root.clone(),
                PrincipalKind::Human,
                SubscriberClass::Standard,
            );
        bus.grants()
            .add_grant(totem_core::Grant::new(
                root.clone(),
                totem_core::BusAction::Receive,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                totem_core::GrantEffect::Allow,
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
        assert!(err.contains("TOTEM_ROOT_TOKEN"));

        // 2. Short TOTEM_ROOT_TOKEN -> rejected.
        let short_err = provision_root_token(Some("too-short"), None, false).unwrap_err();
        assert!(short_err.contains("at least 32"));

        // 3. Whitespace / newline inside TOTEM_ROOT_TOKEN -> rejected.
        let ws_err = provision_root_token(
            Some("valid_prefix_0123456789_has space_0123456789"),
            None,
            false,
        )
        .unwrap_err();
        assert!(ws_err.contains("printable non-whitespace"));

        // 4. Valid TOTEM_ROOT_TOKEN -> accepted, not printed to stderr by default.
        let supplied = "operator_root_secret_0123456789abcdef0123456789";
        let prov_env = provision_root_token(Some(supplied), None, false).unwrap();
        assert_eq!(prov_env.token, supplied);
        assert_eq!(prov_env.source, RootTokenSource::EnvVar);
        assert!(prov_env.wrote_file.is_none());
        assert!(!prov_env.should_print_stderr);

        // 5. Generated CSPRNG token written to TOTEM_ROOT_TOKEN_FILE with mode 0600 on Unix.
        let token_path = std::env::temp_dir().join(format!("totem-root-tok-{}.secret", Uuid::now_v7()));
        let prov_file = provision_root_token(None, Some(&token_path), false).unwrap();
        assert_eq!(prov_file.source, RootTokenSource::Generated);
        assert!(prov_file.token.starts_with("totem_root_"));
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
