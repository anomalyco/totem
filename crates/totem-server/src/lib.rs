//! `totem-server`: HTTP + SSE API surface implemented strictly as a Totem `Adapter`
//! compiling against the public `AdapterContext` API only (zero private core hooks).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::Stream;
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

#[derive(Clone)]
struct AppState {
    ctx: AdapterContext,
}

/// Builds the Axum HTTP + SSE router strictly over a public `AdapterContext`.
pub fn build_router(ctx: AdapterContext) -> Router {
    let state = AppState { ctx };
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
        })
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

        let app = build_router(ctx);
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

fn authenticate(
    ctx: &AdapterContext,
    headers: &HeaderMap,
) -> Result<PrincipalSession, ApiError> {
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
        })?;
    let token = StreamCapabilityToken::decode_bearer(bearer.trim()).map_err(ApiError::from_core)?;
    ctx.open_session(&token).map_err(ApiError::from_core)
}

async fn handle_health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
        bus_id: state.ctx.bus_id().clone(),
        adapters_running: state.ctx.running_adapter_count(),
    })
}

async fn handle_openapi() -> Json<serde_json::Value> {
    Json(openapi_spec())
}

async fn handle_stream_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<EventStreamQuery>,
) -> Result<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>, ApiError> {
    let session = authenticate(&state.ctx, &headers)?;

    let glob_str = query.path_glob.as_deref().unwrap_or("/**");
    let glob = PathGlob::new(glob_str).map_err(ApiError::from_core)?;
    let schema_str = query.schema.as_deref().unwrap_or("*");
    let schema = SchemaPattern::parse(schema_str).map_err(ApiError::from_core)?;

    let capacity = query.capacity.unwrap_or(64).clamp(1, 4096);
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

    // C5: SubscriberClass is fixed per principal in GrantTable, never taken from query string.
    let include_retained = query.include_retained.unwrap_or(true);
    let filter = RouteFilter::new(GrantTarget::PathGlob(glob), schema)
        .with_retained(include_retained);

    let sub = session
        .subscribe(filter, delivery)
        .map_err(ApiError::from_core)?;
    let mut epoch_rx = session.watch_epoch();
    let initial_epoch = session.grant_epoch();
    let principal = session.principal().clone();

    let (tx, rx) = mpsc::channel::<Result<SseEvent, Infallible>>(capacity.max(16));

    // Send initial StreamControl::Connected frame.
    let connected = StreamControl::Connected {
        principal,
        grant_epoch: initial_epoch,
    };
    if let Ok(json) = serde_json::to_string(&connected) {
        let _ = tx.try_send(Ok(SseEvent::default().event("control").data(json)));
    }

    tokio::spawn(async move {
        let sub = Arc::new(sub);
        loop {
            if *epoch_rx.borrow() != initial_epoch || session.verify_active().is_err() {
                let revoked = StreamControl::Revoked {
                    reason: "grant epoch invalidated".to_string(),
                };
                if let Ok(json) = serde_json::to_string(&revoked) {
                    let _ = tx
                        .send(Ok(SseEvent::default().event("control").data(json)))
                        .await;
                }
                break;
            }

            tokio::select! {
                // H5: Drop the route immediately when the SSE client disconnects.
                _ = tx.closed() => {
                    break;
                }
                changed = epoch_rx.changed() => {
                    if changed.is_err() || *epoch_rx.borrow() != initial_epoch {
                        let revoked = StreamControl::Revoked {
                            reason: "grant epoch invalidated".to_string(),
                        };
                        if let Ok(json) = serde_json::to_string(&revoked) {
                            let _ = tx
                                .send(Ok(SseEvent::default().event("control").data(json)))
                                .await;
                        }
                        break;
                    }
                }
                maybe_delivery = sub.recv() => {
                    let Some(delivery) = maybe_delivery else {
                        break;
                    };
                    if *epoch_rx.borrow() != initial_epoch || session.verify_active().is_err() {
                        let revoked = StreamControl::Revoked {
                            reason: "grant epoch invalidated".to_string(),
                        };
                        if let Ok(json) = serde_json::to_string(&revoked) {
                            let _ = tx
                                .send(Ok(SseEvent::default().event("control").data(json)))
                                .await;
                        }
                        break;
                    }
                    let frame = EventFrame {
                        id: delivery.event.id,
                        event: delivery.event,
                    };
                    if let Ok(json) = serde_json::to_string(&frame) {
                        let sse_ev = SseEvent::default()
                            .id(frame.id.to_string())
                            .event("totem")
                            .data(json);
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
    let session = authenticate(&state.ctx, &headers)?;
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
    let session = authenticate(&state.ctx, &headers)?;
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
    let session = authenticate(&state.ctx, &headers)?;
    let paths = session.list_paths().map_err(ApiError::from_core)?;
    Ok(Json(PathsResponse { paths }))
}

async fn handle_list_schemas(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SchemasResponse>, ApiError> {
    let session = authenticate(&state.ctx, &headers)?;
    let schemas = session.list_schemas().map_err(ApiError::from_core)?;
    Ok(Json(SchemasResponse { schemas }))
}

async fn handle_list_grants(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<GrantsResponse>, ApiError> {
    let session = authenticate(&state.ctx, &headers)?;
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
    let session = authenticate(&state.ctx, &headers)?;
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
