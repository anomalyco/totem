//! Inbound HTTP Webhook receiver adapter with constant-time HMAC-SHA256 verification,
//! timestamp replay-window protection, body size caps, and `ExternalUntrusted` provenance.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch, Mutex};
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, EgressRule, Grant, GrantEffect,
    GrantTarget, Path, PathGlob, PrincipalId, PrincipalKind, SandboxCapability, Schema, SchemaName,
    SchemaPattern, SecretMode, SubscriberClass, ThingId,
};

use crate::extract::PayloadMapping;
use crate::hmac_auth::{
    verify_hmac_sha256, verify_hmac_sha256_timestamped, HmacError, ReplayCache,
    DEFAULT_REPLAY_WINDOW_SECS, DEFAULT_SIGNATURE_HEADER, DEFAULT_TIMESTAMP_HEADER,
};
use crate::schemas;

/// Default maximum inbound webhook body size (2 MiB).
pub const DEFAULT_MAX_WEBHOOK_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Configuration for one inbound webhook route mounted at `POST /webhooks/{route_id}`.
#[derive(Debug, Clone)]
pub struct WebhookEndpointConfig {
    pub route_id: String,
    pub thing_path: Path,
    pub hmac_secret: Option<Vec<u8>>,
    /// Manifest secret handle declared when `hmac_secret` is configured (e.g. `secret://webhook/weather`).
    pub secret_handle: Option<String>,
    pub signature_header: String,
    pub timestamp_header: String,
    /// When `Some(secs)` and `hmac_secret` is set, requires a timestamp header within `±secs`
    /// and verifies HMAC over `"{timestamp}.{body}"` with replay deduplication.
    pub replay_window_secs: Option<i64>,
    pub mapping: PayloadMapping,
}

impl WebhookEndpointConfig {
    pub fn new(route_id: impl Into<String>, thing_path: Path, mapping: PayloadMapping) -> Self {
        Self {
            route_id: route_id.into(),
            thing_path,
            hmac_secret: None,
            secret_handle: None,
            signature_header: DEFAULT_SIGNATURE_HEADER.to_string(),
            timestamp_header: DEFAULT_TIMESTAMP_HEADER.to_string(),
            replay_window_secs: None,
            mapping,
        }
    }

    /// Enables HMAC-SHA256 verification and enables the default 5-minute timestamp replay window.
    pub fn with_hmac_secret(mut self, secret: impl Into<Vec<u8>>) -> Self {
        let handle = format!("secret://webhook/{}", self.route_id);
        self.hmac_secret = Some(secret.into());
        if self.secret_handle.is_none() {
            self.secret_handle = Some(handle);
        }
        if self.replay_window_secs.is_none() {
            self.replay_window_secs = Some(DEFAULT_REPLAY_WINDOW_SECS);
        }
        self
    }

    /// Overrides the declared manifest secret handle.
    pub fn with_secret_handle(mut self, handle: impl Into<String>) -> Self {
        self.secret_handle = Some(handle.into());
        self
    }

    /// Sets or disables (`None`) the HMAC timestamp replay window in seconds.
    pub fn with_replay_window_secs(mut self, window_secs: Option<i64>) -> Self {
        self.replay_window_secs = window_secs;
        self
    }

    pub fn with_signature_header(mut self, header: impl Into<String>) -> Self {
        self.signature_header = header.into();
        self
    }

    pub fn with_timestamp_header(mut self, header: impl Into<String>) -> Self {
        self.timestamp_header = header.into();
        self
    }
}

/// Configuration for [`HttpWebhookAdapter`].
#[derive(Debug, Clone)]
pub struct HttpWebhookConfig {
    pub name: String,
    pub principal: PrincipalId,
    pub owned_prefix: Path,
    pub bind_addr: SocketAddr,
    pub endpoints: Vec<WebhookEndpointConfig>,
    pub egress: EgressRule,
    pub max_body_bytes: usize,
}

impl HttpWebhookConfig {
    pub fn new(bind_addr: SocketAddr, endpoints: Vec<WebhookEndpointConfig>) -> Self {
        Self {
            name: "wrath-adapter-http-webhook".to_string(),
            principal: PrincipalId::new("/adapters/http-webhook").expect("static principal valid"),
            owned_prefix: Path::new("/adapters/http-webhook").expect("static prefix valid"),
            bind_addr,
            endpoints,
            egress: EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            },
            max_body_bytes: DEFAULT_MAX_WEBHOOK_BODY_BYTES,
        }
    }
}

#[derive(Clone)]
pub(crate) struct RegisteredWebhookEndpoint {
    pub thing_id: ThingId,
    pub config: WebhookEndpointConfig,
}

#[derive(Clone)]
struct WebhookAppState {
    ctx: AdapterContext,
    endpoints: Arc<HashMap<String, RegisteredWebhookEndpoint>>,
    replay: mpsc::Sender<ReplayCheck>,
}

struct ReplayCheck {
    key: String,
    timestamp: i64,
    window: i64,
    reply: oneshot::Sender<Result<(), HmacError>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct WebhookAcceptedResponse {
    event_id: wrath_adapter_sdk::wrath_core::EventId,
}

#[derive(Debug, Serialize, Deserialize)]
struct WebhookErrorResponse {
    code: String,
    message: String,
}

/// Own the replay cache for exactly the lifetime of the server.
pub(crate) async fn serve_webhooks(
    listener: TcpListener,
    mut shutdown: watch::Receiver<bool>,
    ctx: AdapterContext,
    endpoints: HashMap<String, RegisteredWebhookEndpoint>,
    max_body_bytes: usize,
) -> Result<(), CoreError> {
    let (replay, mut checks) = mpsc::channel(128);
    let state = WebhookAppState {
        ctx,
        endpoints: Arc::new(endpoints),
        replay,
    };
    let app = Router::new()
        .route("/health", get(handle_health))
        .route("/webhooks/{route_id}", post(handle_webhook))
        .layer(DefaultBodyLimit::max(max_body_bytes.max(1024)))
        .with_state(state);
    let server = std::future::IntoFuture::into_future(
        axum::serve(listener, app).with_graceful_shutdown(async move {
            let _ = shutdown.wait_for(|stop| *stop).await;
        }),
    );
    tokio::pin!(server);
    let mut cache = ReplayCache::default();
    loop {
        tokio::select! {
            result = &mut server => return result.map_err(|e|
                CoreError::Adapter(format!("webhook server terminated: {e}"))),
            Some(check) = checks.recv() => {
                let result = cache.check_and_record(
                    check.key, check.timestamp, Utc::now().timestamp(), check.window,
                );
                let _ = check.reply.send(result);
            }
        }
    }
}

async fn handle_health() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

async fn handle_webhook(
    State(state): State<WebhookAppState>,
    AxumPath(route_id): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(endpoint) = state.endpoints.get(&route_id) else {
        return error_response(
            StatusCode::NOT_FOUND,
            "unknown_webhook",
            format!("no webhook endpoint registered for '{route_id}'"),
        );
    };

    if let Some(secret) = &endpoint.config.hmac_secret {
        let Some(sig_header) = headers
            .get(endpoint.config.signature_header.as_str())
            .and_then(|v| v.to_str().ok())
        else {
            return error_response(
                StatusCode::UNAUTHORIZED,
                "missing_signature",
                format!(
                    "missing required HMAC signature header '{}'",
                    endpoint.config.signature_header
                ),
            );
        };

        if let Some(window_secs) = endpoint.config.replay_window_secs {
            let Some(ts_header) = headers
                .get(endpoint.config.timestamp_header.as_str())
                .and_then(|v| v.to_str().ok())
            else {
                return error_response(
                    StatusCode::UNAUTHORIZED,
                    "missing_timestamp",
                    format!(
                        "missing required webhook timestamp header '{}'",
                        endpoint.config.timestamp_header
                    ),
                );
            };
            let now_secs = Utc::now().timestamp();
            let ts = match verify_hmac_sha256_timestamped(
                secret,
                &body,
                ts_header,
                sig_header,
                now_secs,
                window_secs,
            ) {
                Ok(ts) => ts,
                Err(err) => {
                    return error_response(
                        StatusCode::UNAUTHORIZED,
                        "invalid_signature",
                        err.to_string(),
                    );
                }
            };
            // All accepted header spellings of the same tag share a replay key.
            let signature = sig_header
                .trim()
                .rsplit('=')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let (reply, result) = oneshot::channel();
            let check = ReplayCheck {
                key: format!("{route_id}:{ts}:{signature}"),
                timestamp: ts,
                window: window_secs,
                reply,
            };
            let _ = state.replay.send(check).await;
            match result.await {
                Ok(Ok(())) => {}
                Ok(Err(HmacError::CacheFull)) | Err(_) => {
                    return error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "replay_unavailable",
                        "replay protection unavailable".into(),
                    )
                }
                Ok(Err(err)) => {
                    return error_response(
                        StatusCode::UNAUTHORIZED,
                        "replay_detected",
                        err.to_string(),
                    )
                }
            }
        } else if let Err(err) = verify_hmac_sha256(secret, &body, sig_header) {
            return error_response(
                StatusCode::UNAUTHORIZED,
                "invalid_signature",
                err.to_string(),
            );
        }
    }

    let raw_json: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                format!("request body is not valid JSON: {err}"),
            );
        }
    };

    let obs = match endpoint.config.mapping.normalize(&raw_json) {
        Ok(o) => o,
        Err(err) => {
            return error_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                "extraction_failed",
                err.to_string(),
            );
        }
    };

    let event = obs.into_event(
        endpoint.thing_id,
        endpoint.config.thing_path.clone(),
        state.ctx.principal().clone(),
    );

    match state.ctx.emit(event) {
        Ok(event_id) => {
            (StatusCode::ACCEPTED, Json(WebhookAcceptedResponse { event_id })).into_response()
        }
        Err(err) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "emit_failed",
            err.to_string(),
        ),
    }
}

fn error_response(status: StatusCode, code: &str, message: String) -> Response {
    (
        status,
        Json(WebhookErrorResponse {
            code: code.to_string(),
            message,
        }),
    )
        .into_response()
}

/// Inbound HTTP Webhook Receiver Adapter implementing [`wrath_adapter_sdk::wrath_core::Adapter`].
pub struct HttpWebhookAdapter {
    config: HttpWebhookConfig,
    manifest: AdapterManifest,
    prebound_listener: Mutex<Option<TcpListener>>,
    bound_addr_tx: watch::Sender<Option<SocketAddr>>,
    bound_addr_rx: watch::Receiver<Option<SocketAddr>>,
}

impl HttpWebhookAdapter {
    pub fn new(config: HttpWebhookConfig) -> Self {
        let (bound_addr_tx, bound_addr_rx) = watch::channel(None);
        let manifest = build_webhook_manifest(&config);
        Self {
            config,
            manifest,
            prebound_listener: Mutex::new(None),
            bound_addr_tx,
            bound_addr_rx,
        }
    }

    /// Creates an [`HttpWebhookAdapter`] using an already-bound `TcpListener` (ideal for port-0 tests).
    pub fn with_listener(
        mut config: HttpWebhookConfig,
        listener: TcpListener,
    ) -> std::io::Result<Self> {
        let local_addr = listener.local_addr()?;
        config.bind_addr = local_addr;
        let (bound_addr_tx, bound_addr_rx) = watch::channel(Some(local_addr));
        let manifest = build_webhook_manifest(&config);
        Ok(Self {
            config,
            manifest,
            prebound_listener: Mutex::new(Some(listener)),
            bound_addr_tx,
            bound_addr_rx,
        })
    }

    pub fn bound_addr_watcher(&self) -> watch::Receiver<Option<SocketAddr>> {
        self.bound_addr_rx.clone()
    }
}

pub(crate) fn collect_webhook_secret_capabilities(
    endpoints: &[WebhookEndpointConfig],
    egress: &EgressRule,
) -> Vec<SandboxCapability> {
    let mut caps = Vec::new();
    for ep in endpoints {
        let handle = ep.secret_handle.clone().or_else(|| {
            ep.hmac_secret
                .as_ref()
                .map(|_| format!("secret://webhook/{}", ep.route_id))
        });
        if let Some(handle) = handle {
            // Respect the Exfiltration Triangle invariant: DirectLocalOnly when no internet
            // egress is permitted; OpaqueHandle otherwise.
            let mode = if egress.allows_internet() {
                SecretMode::OpaqueHandle { handle }
            } else {
                SecretMode::DirectLocalOnly { handle }
            };
            let cap = SandboxCapability::Secret(mode);
            if !caps.contains(&cap) {
                caps.push(cap);
            }
        }
    }
    caps
}

fn build_webhook_manifest(config: &HttpWebhookConfig) -> AdapterManifest {
    let prefix_glob = PathGlob::new(format!("{}/**", config.owned_prefix.as_str()))
        .expect("valid owned_prefix yields valid glob");

    let mut schemas_emitted: Vec<SchemaName> =
        vec![SchemaName::adapter_health(), schemas::availability()];
    for ep in &config.endpoints {
        if !schemas_emitted.contains(&ep.mapping.schema) {
            schemas_emitted.push(ep.mapping.schema.clone());
        }
    }

    let bus_grants = vec![
        Grant::new(
            config.principal.clone(),
            BusAction::Emit,
            GrantTarget::PathGlob(prefix_glob),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ),
        Grant::new(
            config.principal.clone(),
            BusAction::Emit,
            GrantTarget::ExactPath(config.owned_prefix.clone()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        )
        .with_follow_new(true),
        Grant::new(
            config.principal.clone(),
            BusAction::RegisterSchema,
            GrantTarget::ExactPath(Path::new("/system/bus").expect("static bus path valid")),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ),
    ];

    let mut sandbox = vec![SandboxCapability::Egress(config.egress.clone())];
    sandbox.extend(collect_webhook_secret_capabilities(
        &config.endpoints,
        &config.egress,
    ));

    AdapterManifest {
        name: config.name.clone(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        principal: config.principal.clone(),
        principal_kind: PrincipalKind::ExternalUntrusted,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: config.owned_prefix.clone(),
        is_policy_adapter: false,
        schemas_emitted,
        schemas_accepted: Vec::new(),
        bus_grants,
        sandbox,
    }
}

/// Registers the definition a webhook or poll target maps its readings onto. A mapping may
/// name a definition the hub already has (a `temperature@1` reading, say): its readings then
/// follow that definition, so one already in place under the name is used as it is.
pub(crate) fn register_schema_idempotent(
    ctx: &AdapterContext,
    schema: Schema,
) -> Result<(), CoreError> {
    match ctx.register_schema(schema) {
        Ok(()) | Err(CoreError::SchemaConflict(_)) => Ok(()),
        Err(other) => Err(other),
    }
}

pub(crate) fn register_webhook_endpoints(
    ctx: &AdapterContext,
    endpoints: &[WebhookEndpointConfig],
) -> Result<HashMap<String, RegisteredWebhookEndpoint>, CoreError> {
    let mut map = HashMap::with_capacity(endpoints.len());
    for ep in endpoints {
        register_schema_idempotent(
            ctx,
            Schema::new(ep.mapping.schema.clone(), json!({ "type": "object" })),
        )?;
        let thing_id = ctx.register_thing(
            ep.thing_path.clone(),
            vec![ep.mapping.schema.clone()],
            Vec::new(),
        )?;
        map.insert(
            ep.route_id.clone(),
            RegisteredWebhookEndpoint {
                thing_id,
                config: ep.clone(),
            },
        );
    }
    Ok(map)
}

#[async_trait]
impl Adapter for HttpWebhookAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        // Its own definitions must be the ones in place: one refused or defined differently
        // stops it with a reason naming it.
        wrath_adapter_sdk::register_definitions(&ctx, schemas::builtin_http_schemas())?;

        let registered = register_webhook_endpoints(&ctx, &self.config.endpoints)?;

        let prebound = self.prebound_listener.lock().await.take();
        let listener = match prebound {
            Some(l) => l,
            None => TcpListener::bind(self.config.bind_addr)
                .await
                .map_err(|e| {
                    CoreError::Adapter(format!("failed to bind {}: {e}", self.config.bind_addr))
                })?,
        };
        if let Ok(addr) = listener.local_addr() {
            let _ = self.bound_addr_tx.send(Some(addr));
        }

        serve_webhooks(
            listener,
            shutdown,
            ctx,
            registered,
            self.config.max_body_bytes,
        )
        .await
    }
}
