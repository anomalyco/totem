//! Shared typed HTTP + SSE client for the Wrath public `wrath-protocol` API.
//!
//! One client for every Wrath client surface (CLI, MCP, and other tools), so transport
//! hardening lives in exactly one place:
//!
//! - Redirects are **never** followed (`Policy::none()`), so an HTTP 3xx can never
//!   replay the `Authorization: Bearer …` capability token to another origin.
//! - Ambient proxies are **never** used (`no_proxy()`), so `HTTP_PROXY`/`ALL_PROXY`
//!   cannot observe the capability token on the wire.
//! - Every JSON and error body is read with a bounded byte budget, enforced both from
//!   `Content-Length` and from a streaming byte counter, and API error text is stripped
//!   of control characters and truncated before it can reach a terminal or a model.
//! - SSE frames are parsed from raw bytes with strict line and frame caps.
//! - SSE handshakes are time-bounded and must answer with `text/event-stream`.
//! - The capability token is validated at construction time and always redacted from
//!   `Debug` output.

mod error_logs;
mod integrations_admin;
mod rooms;

pub use integrations_admin::AdminCallError;

use std::collections::VecDeque;
use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::{Stream, StreamExt};
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use reqwest::redirect::Policy;
use reqwest::{Client, Response, StatusCode};
use wrath_protocol::routes::{self, RouteDef};
use wrath_protocol::{
    ApiErrorResponse, ApprovalDecisionRequest, ApprovalDecisionResponse, ApprovalsResponse,
    DevicesResponse, EmitEventRequest, EmitEventResponse, EventFrame, EventStreamQuery,
    GrantsResponse, HealthResponse, HubInfoResponse, IntegrationsResponse, PathsResponse,
    PendingApproval, RequestResponse, RoomsResponse, SchemasResponse, StreamControl,
    SubmitRequestBody,
};
use url::Url;
use uuid::Uuid;

use crate::error::ClientError;
use crate::sse::{SseMessage, SseParser, DEFAULT_MAX_SSE_FRAME_BYTES, DEFAULT_MAX_SSE_LINE_BYTES};

/// Maximum permitted request deadline in milliseconds (10 minutes).
pub const MAX_DEADLINE_MS: u64 = 600_000;
/// Maximum HTTP JSON/error response body size read into memory (16 MiB).
pub const DEFAULT_MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Alias for [`DEFAULT_MAX_HTTP_RESPONSE_BYTES`] (16 MiB).
pub const MAX_HTTP_RESPONSE_BYTES: usize = DEFAULT_MAX_HTTP_RESPONSE_BYTES;
/// Default TCP/TLS connect timeout for HTTP and SSE requests.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default total timeout for standard REST calls.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Extra margin added to `deadline_ms` when awaiting `POST /v1/requests`.
pub const DEFAULT_REQUEST_DEADLINE_GRACE: Duration = Duration::from_secs(15);
/// Minimum accepted value for any configured timeout (1 ms).
pub const MIN_CONFIGURED_TIMEOUT: Duration = Duration::from_millis(1);
/// Minimum accepted value for a configured SSE byte cap (1 KiB).
pub const MIN_CONFIGURED_SSE_BYTES: usize = 1024;

/// Maximum characters retained from an API error envelope's `code` field.
const MAX_API_ERROR_CODE_CHARS: usize = 128;
/// Maximum characters retained from an API error envelope's `message` field.
const MAX_API_ERROR_MESSAGE_CHARS: usize = 4096;

/// Clamps a caller-provided request deadline into `1..=MAX_DEADLINE_MS`.
pub fn clamp_deadline_ms(deadline_ms: u64) -> u64 {
    deadline_ms.clamp(1, MAX_DEADLINE_MS)
}

fn validate_base_url(raw: &str) -> Result<(Url, String), ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ClientError::InvalidBaseUrl("empty base URL".to_string()));
    }
    let url = Url::parse(trimmed).map_err(|err| {
        // Never echo a URL that may embed `user:password@` userinfo: the error reaches
        // CLI stderr and MCP tool results verbatim.
        if trimmed.contains('@') {
            ClientError::InvalidBaseUrl(format!("base URL is not a valid URL: {err}"))
        } else {
            ClientError::InvalidBaseUrl(format!("{trimmed:?} is not a URL: {err}"))
        }
    })?;
    validate_parsed_base_url(&url)?;
    let normalized = normalize_base_url(&url);
    Ok((url, normalized))
}

fn validate_parsed_base_url(url: &Url) -> Result<(), ClientError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ClientError::InvalidBaseUrl(format!(
            "unsupported scheme '{}': only http and https are allowed",
            url.scheme()
        )));
    }
    if url.host_str().map(str::is_empty).unwrap_or(true) {
        return Err(ClientError::InvalidBaseUrl(
            "base URL must include a host".to_string(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ClientError::InvalidBaseUrl(
            "base URL must not embed credentials".to_string(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(ClientError::InvalidBaseUrl(
            "base URL must not contain a query or fragment".to_string(),
        ));
    }
    Ok(())
}

/// Normalizes a validated base URL by removing a trailing slash.
fn normalize_base_url(url: &Url) -> String {
    url.as_str().trim_end_matches('/').to_string()
}

fn normalize_token(token: Option<String>) -> Result<Option<String>, ClientError> {
    let Some(raw) = token else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    // A capability token is a Bearer header value: accept only visible ASCII so CR, LF,
    // NUL, tabs, interior spaces and non-ASCII bytes can never reach the request header
    // (header injection) or a terminal / MCP error message.
    if trimmed.bytes().any(|b| !b.is_ascii_graphic()) {
        return Err(ClientError::InvalidHeader(
            "capability token must contain only visible ASCII characters".to_string(),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

/// Immutable configuration for a [`WrathClient`].
///
/// `Debug` always redacts the capability token.
#[derive(Clone)]
pub struct WrathClientConfig {
    /// Validated server base URL (`http`/`https` only, no embedded credentials).
    pub base_url: Url,
    /// Optional Bearer capability token (already trimmed; empty becomes `None`).
    pub token: Option<String>,
    /// TCP/TLS connect timeout.
    pub connect_timeout: Duration,
    /// Total timeout applied to standard REST calls.
    pub request_timeout: Duration,
    /// Extra margin added to `deadline_ms` for `POST /v1/requests`.
    pub request_deadline_grace: Duration,
    /// Maximum bytes read from any JSON or error response body.
    pub max_response_bytes: usize,
    /// Maximum byte length of a single SSE line.
    pub max_sse_line_bytes: usize,
    /// Maximum cumulative byte length of a single SSE frame's `data` payload.
    pub max_sse_frame_bytes: usize,
}

impl fmt::Debug for WrathClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrathClientConfig")
            .field("base_url", &self.base_url.as_str())
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("request_deadline_grace", &self.request_deadline_grace)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_sse_line_bytes", &self.max_sse_line_bytes)
            .field("max_sse_frame_bytes", &self.max_sse_frame_bytes)
            .finish()
    }
}

impl WrathClientConfig {
    /// Builds a default configuration for `base_url`, rejecting invalid URLs.
    pub fn new(base_url: impl AsRef<str>) -> Result<Self, ClientError> {
        let (url, _) = validate_base_url(base_url.as_ref())?;
        Ok(Self {
            base_url: url,
            token: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            request_deadline_grace: DEFAULT_REQUEST_DEADLINE_GRACE,
            max_response_bytes: DEFAULT_MAX_HTTP_RESPONSE_BYTES,
            max_sse_line_bytes: DEFAULT_MAX_SSE_LINE_BYTES,
            max_sse_frame_bytes: DEFAULT_MAX_SSE_FRAME_BYTES,
        })
    }

    /// Sets and validates the capability token.
    pub fn with_token(mut self, token: impl Into<String>) -> Result<Self, ClientError> {
        self.token = normalize_token(Some(token.into()))?;
        Ok(self)
    }
}

/// Ergonomic builder for [`WrathClient`].
///
/// `Debug` always redacts the capability token, which is set before validation.
#[derive(Clone)]
pub struct WrathClientBuilder {
    base_url: String,
    token: Option<String>,
    connect_timeout: Duration,
    request_timeout: Duration,
    request_deadline_grace: Duration,
    max_response_bytes: usize,
    max_sse_line_bytes: usize,
    max_sse_frame_bytes: usize,
}

impl fmt::Debug for WrathClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrathClientBuilder")
            .field("base_url", &self.base_url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("request_deadline_grace", &self.request_deadline_grace)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_sse_line_bytes", &self.max_sse_line_bytes)
            .field("max_sse_frame_bytes", &self.max_sse_frame_bytes)
            .finish()
    }
}

impl WrathClientBuilder {
    fn new(base_url: impl AsRef<str>) -> Self {
        Self {
            base_url: base_url.as_ref().to_string(),
            token: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            request_deadline_grace: DEFAULT_REQUEST_DEADLINE_GRACE,
            max_response_bytes: DEFAULT_MAX_HTTP_RESPONSE_BYTES,
            max_sse_line_bytes: DEFAULT_MAX_SSE_LINE_BYTES,
            max_sse_frame_bytes: DEFAULT_MAX_SSE_FRAME_BYTES,
        }
    }

    /// Sets the Bearer capability token.
    pub fn token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    /// Sets the TCP/TLS connect timeout.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Sets the total timeout for standard REST calls.
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Sets the extra margin added to `deadline_ms` for `POST /v1/requests`.
    pub fn request_deadline_grace(mut self, grace: Duration) -> Self {
        self.request_deadline_grace = grace;
        self
    }

    /// Sets the maximum JSON/error response body size.
    pub fn max_response_bytes(mut self, max: usize) -> Self {
        self.max_response_bytes = max;
        self
    }

    /// Sets the maximum SSE line length.
    pub fn max_sse_line_bytes(mut self, max: usize) -> Self {
        self.max_sse_line_bytes = max;
        self
    }

    /// Sets the maximum SSE frame payload size.
    pub fn max_sse_frame_bytes(mut self, max: usize) -> Self {
        self.max_sse_frame_bytes = max;
        self
    }

    /// Validates the configuration and constructs the client.
    pub fn build(self) -> Result<WrathClient, ClientError> {
        let mut config = WrathClientConfig::new(self.base_url)?;
        config.token = normalize_token(self.token)?;
        // Clamp zero/degenerate values: a zero timeout or byte cap must never mean
        // "unbounded" (or fail deep inside `reqwest`).
        config.connect_timeout = self.connect_timeout.max(MIN_CONFIGURED_TIMEOUT);
        config.request_timeout = self.request_timeout.max(MIN_CONFIGURED_TIMEOUT);
        config.request_deadline_grace = self.request_deadline_grace.max(MIN_CONFIGURED_TIMEOUT);
        config.max_response_bytes = self.max_response_bytes;
        config.max_sse_line_bytes = self.max_sse_line_bytes.max(MIN_CONFIGURED_SSE_BYTES);
        config.max_sse_frame_bytes = self.max_sse_frame_bytes.max(MIN_CONFIGURED_SSE_BYTES);
        WrathClient::from_config(config)
    }
}

/// Async HTTP + SSE client for `wrath-server`.
///
/// `Debug` always redacts the capability token.
#[derive(Clone)]
pub struct WrathClient {
    #[cfg(feature = "in-process")]
    local: Option<local::Transport>,
    base: Url,
    base_str: String,
    token: Option<String>,
    http: Client,
    request_timeout: Duration,
    request_deadline_grace: Duration,
    max_response_bytes: usize,
    max_sse_line_bytes: usize,
    max_sse_frame_bytes: usize,
}

/// Development-only, request/response transport for isolated kernel tests.
/// No tokens, sockets or fallback to the network.
#[cfg(feature = "in-process")]
pub mod local {
    use super::*;
    use tokio::sync::{mpsc, oneshot};

    pub type Reply<T> = oneshot::Sender<Result<T, ClientError>>;

    pub enum Exchange {
        Directory(Reply<DevicesResponse>),
        Json {
            path: String,
            body: serde_json::Value,
            reply: Reply<serde_json::Value>,
        },
        Request {
            body: SubmitRequestBody,
            expected: Option<Uuid>,
            key: Option<String>,
            reply: Reply<RequestResponse>,
        },
    }

    #[derive(Clone)]
    pub(super) struct Transport(mpsc::Sender<Exchange>);

    impl Transport {
        pub(super) async fn ask<T>(&self, request: impl FnOnce(Reply<T>) -> Exchange)
            -> Result<T, ClientError>
        {
            let (tx, rx) = oneshot::channel();
            self.0.send(request(tx)).await.map_err(|_| ClientError::MissingToken)?;
            rx.await.map_err(|_| ClientError::MissingToken)?
        }

        pub(super) async fn json<T: serde::de::DeserializeOwned>(
            &self, path: &str, body: serde_json::Value,
        ) -> Result<T, ClientError> {
            let value = self.ask(|reply| Exchange::Json { path: path.into(), body, reply }).await?;
            serde_json::from_value(value).map_err(|e| ClientError::Decode(e.to_string()))
        }
    }

    impl WrathClient {
        pub fn isolate(&mut self) -> mpsc::Receiver<Exchange> {
            let (tx, rx) = mpsc::channel(8);
            self.token = None;
            self.local = Some(Transport(tx));
            rx
        }

        pub fn isolated(&self) -> bool {
            self.local.is_some()
        }
    }
}

// The API currently has at most one path parameter. Reject mismatched
// bindings before touching the transport, including the in-process client.
fn route_path(route: RouteDef, id: Option<&str>) -> Result<std::borrow::Cow<'static, str>, ClientError> {
    match (route.path.split_once('{'), id) {
        (None, None) => Ok(route.path.into()),
        (Some((prefix, param)), Some(id)) => {
            let (_, suffix) = param.split_once('}').expect("route parameter");
            let id = integrations_admin::segment(id)?;
            Ok(format!("{prefix}{id}{suffix}").into())
        }
        _ => Err(ClientError::Decode(format!("missing or unexpected id for {}", route.name))),
    }
}

impl fmt::Debug for WrathClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrathClient")
            .field("base_url", &self.base_str)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("request_timeout", &self.request_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_sse_line_bytes", &self.max_sse_line_bytes)
            .field("max_sse_frame_bytes", &self.max_sse_frame_bytes)
            .finish_non_exhaustive()
    }
}

impl WrathClient {
    /// Starts a builder for `base_url`.
    pub fn builder(base_url: impl AsRef<str>) -> WrathClientBuilder {
        WrathClientBuilder::new(base_url)
    }

    /// Creates a client targeting `base_url` with an optional Bearer capability token.
    pub fn new(base_url: impl AsRef<str>, token: Option<String>) -> Result<Self, ClientError> {
        let mut config = WrathClientConfig::new(base_url)?;
        config.token = normalize_token(token)?;
        Self::from_config(config)
    }

    /// Creates a client from a fully specified [`WrathClientConfig`].
    pub fn from_config(config: WrathClientConfig) -> Result<Self, ClientError> {
        Self::build_http(config, None)
    }

    /// Pin all REST and SSE operations to the hub's agent ceiling. A literal
    /// loopback address (never a DNS result) is mandatory for local development.
    pub fn agent_session(base_url: &str, token: String, privileged_dev: bool, raw_bus: bool) -> Result<Self, ClientError> {
        let config = WrathClientConfig::new(base_url)?.with_token(token)?;
        if (privileged_dev || raw_bus) && !config.base_url.host_str()
            .and_then(|host| host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback())
        {
            return Err(ClientError::Decode("Developer options require a literal loopback hub address.".into()));
        }
        Self::build_http(config, Some(if privileged_dev { wrath_protocol::AGENT_DEV_SESSION } else { "required" }))
    }

    fn build_http(config: WrathClientConfig, agent: Option<&'static str>) -> Result<Self, ClientError> {
        // Re-validate: a `WrathClientConfig` can be built field-by-field by callers.
        validate_parsed_base_url(&config.base_url)?;
        let base_str = normalize_base_url(&config.base_url);
        let token = normalize_token(config.token)?;

        if config.max_response_bytes == 0 {
            return Err(ClientError::Decode(
                "max_response_bytes must be greater than zero".to_string(),
            ));
        }

        // Clamp degenerate values so a zero timeout/cap can never mean "unbounded".
        let connect_timeout = config.connect_timeout.max(MIN_CONFIGURED_TIMEOUT);
        let request_timeout = config.request_timeout.max(MIN_CONFIGURED_TIMEOUT);
        let request_deadline_grace = config.request_deadline_grace.max(MIN_CONFIGURED_TIMEOUT);
        let max_sse_line_bytes = config.max_sse_line_bytes.max(MIN_CONFIGURED_SSE_BYTES);
        let max_sse_frame_bytes = config.max_sse_frame_bytes.max(MIN_CONFIGURED_SSE_BYTES);

        let mut headers = reqwest::header::HeaderMap::new();
        if let Some(mode) = agent {
            headers.insert(wrath_protocol::AGENT_SESSION_HEADER, reqwest::header::HeaderValue::from_static(mode));
        }
        let http = Client::builder()
            .default_headers(headers)
            .connect_timeout(connect_timeout)
            // Never follow redirects: an HTTP 3xx from a malicious or compromised
            // endpoint must not replay the Bearer capability token to another origin.
            .redirect(Policy::none())
            // Never route through an ambient proxy: `HTTP_PROXY`/`ALL_PROXY` would
            // observe the plaintext request and its Bearer capability token on the wire.
            .no_proxy()
            .user_agent(concat!("wrath-client/", env!("CARGO_PKG_VERSION")))
            .build()?;

        Ok(Self {
            #[cfg(feature = "in-process")]
            local: None,
            base: config.base_url,
            base_str,
            token,
            http,
            request_timeout,
            request_deadline_grace,
            max_response_bytes: config.max_response_bytes,
            max_sse_line_bytes,
            max_sse_frame_bytes,
        })
    }

    /// Returns the normalized base URL (no trailing slash).
    pub fn base_url(&self) -> &str {
        &self.base_str
    }

    fn endpoint(&self, suffix: &str) -> Url {
        let mut url = self.base.clone();
        let base_path = url.path().trim_end_matches('/').to_string();
        url.set_path(&format!("{base_path}{suffix}"));
        url.set_query(None);
        url.set_fragment(None);
        url
    }

    fn request(&self, route: RouteDef, id: Option<&str>) -> Result<reqwest::RequestBuilder, ClientError> {
        let path = route_path(route, id)?;
        let method = reqwest::Method::from_bytes(route.method.as_str().as_bytes())
            .expect("protocol HTTP method");
        Ok(self.http.request(method, self.endpoint(&path)))
    }

    fn require_token(&self) -> Result<&str, ClientError> {
        self.token.as_deref().ok_or(ClientError::MissingToken)
    }

    async fn read_bounded_bytes(
        &self,
        resp: Response,
    ) -> Result<(StatusCode, Vec<u8>), ClientError> {
        let status = resp.status();
        if let Some(len) = resp.content_length() {
            if len > self.max_response_bytes as u64 {
                return Err(ClientError::Decode(format!(
                    "response body length {len} exceeds maximum allowed {} bytes",
                    self.max_response_bytes
                )));
            }
        }
        let mut stream = resp.bytes_stream();
        let mut buf = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if buf.len().saturating_add(chunk.len()) > self.max_response_bytes {
                return Err(ClientError::Decode(format!(
                    "response body exceeded maximum allowed {} bytes",
                    self.max_response_bytes
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok((status, buf))
    }

    async fn parse_json_response<T: serde::de::DeserializeOwned>(
        &self,
        resp: Response,
    ) -> Result<T, ClientError> {
        let (status, bytes) = self.read_bounded_bytes(resp).await?;
        if !status.is_success() {
            return Err(decode_api_error(status, &bytes));
        }
        serde_json::from_slice(&bytes).map_err(|e| ClientError::Decode(e.to_string()))
    }

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        route: RouteDef,
    ) -> Result<T, ClientError> {
        #[cfg(feature = "in-process")]
        if let Some(transport) = &self.local {
            return transport.json(route.path, serde_json::Value::Null).await;
        }
        let token = self.require_token()?;
        let resp = self.request(route, None)?
            .bearer_auth(token)
            .timeout(self.request_timeout)
            .send()
            .await?;
        self.parse_json_response(resp).await
    }

    async fn post_json<B, T>(&self, route: RouteDef, id: Option<&str>, body: &B) -> Result<T, ClientError>
    where
        B: serde::Serialize + ?Sized,
        T: serde::de::DeserializeOwned,
    {
        #[cfg(feature = "in-process")]
        if let Some(transport) = &self.local {
            return transport.json(&route_path(route, id)?, serde_json::json!(body)).await;
        }
        let token = self.require_token()?;
        let resp = self.request(route, id)?
            .bearer_auth(token)
            .timeout(self.request_timeout)
            .json(body)
            .send()
            .await?;
        self.parse_json_response(resp).await
    }

    async fn get_public_json<T: serde::de::DeserializeOwned>(
        &self,
        route: RouteDef,
    ) -> Result<T, ClientError> {
        #[cfg(feature = "in-process")]
        if let Some(transport) = &self.local {
            return transport.json(route.path, serde_json::Value::Null).await;
        }
        let resp = self.request(route, None)?
            .timeout(self.request_timeout)
            .send()
            .await?;
        self.parse_json_response(resp).await
    }

    /// Calls `GET /v1/hub` (unauthenticated): confirms the address is a Wrath hub.
    pub async fn hub(&self) -> Result<HubInfoResponse, ClientError> {
        self.get_public_json(routes::GET_HUB).await
    }

    /// Calls `GET /v1/health` (unauthenticated).
    pub async fn health(&self) -> Result<HealthResponse, ClientError> {
        self.get_public_json(routes::GET_HEALTH).await
    }

    /// Calls `GET /v1/integrations`.
    pub async fn list_integrations(&self) -> Result<IntegrationsResponse, ClientError> {
        self.get_json(routes::LIST_INTEGRATIONS).await
    }

    /// Reads numeric history for one visible device.
    pub async fn device_statistics(
        &self,
        request: &wrath_protocol::DeviceStatisticsRequest,
    ) -> Result<wrath_protocol::DeviceStatisticsResponse, ClientError> {
        self.post_json(routes::DEVICE_STATISTICS, None, request).await
    }

    /// Calls `GET /v1/devices`.
    pub async fn list_devices(&self) -> Result<DevicesResponse, ClientError> {
        self.get_json(routes::LIST_DEVICES).await
    }

    /// Fetch a camera still within the configured response size limit.
    pub async fn camera_snapshot(&self, device_id: Uuid) -> Result<Vec<u8>, ClientError> {
        let response = self.request(routes::CAMERA_SNAPSHOT, Some(&device_id.to_string()))?
            .bearer_auth(self.require_token()?)
            .timeout(self.request_timeout)
            .send()
            .await?;
        let (status, bytes) = self.read_bounded_bytes(response).await?;
        if !status.is_success() {
            return Err(decode_api_error(status, &bytes));
        }
        Ok(bytes)
    }

    /// Calls `GET /v1/rooms`.
    pub async fn list_rooms(&self) -> Result<RoomsResponse, ClientError> {
        self.get_json(routes::LIST_ROOMS).await
    }

    /// Calls `GET /v1/approvals`: changes still waiting for approval that this token asked
    /// for or may approve. Each entry carries what [`Self::approve`] needs.
    pub async fn list_approvals(&self) -> Result<ApprovalsResponse, ClientError> {
        self.get_json(routes::LIST_APPROVALS).await
    }

    /// Calls `GET /v1/openapi.json` (unauthenticated).
    pub async fn openapi(&self) -> Result<serde_json::Value, ClientError> {
        self.get_public_json(routes::GET_OPENAPI).await
    }

    /// Fetch the visible inventory and the hub's current command gates together.
    pub async fn device_policies(&self) -> Result<DevicesResponse, ClientError> {
        #[cfg(feature = "in-process")]
        if let Some(transport) = &self.local {
            return transport.ask(local::Exchange::Directory).await;
        }
        let resp = self.request(routes::LIST_DEVICES, None)?
            .query(&[("policy", true)]).bearer_auth(self.require_token()?).timeout(self.request_timeout).send().await?;
        self.parse_json_response(resp).await
    }

    pub async fn preview_request(&self, req: &SubmitRequestBody)
        -> Result<wrath_protocol::safety::ActuationPlan, ClientError> {
        self.post_json(routes::PREVIEW_REQUEST, None, req).await
    }

    /// Calls `GET /v1/paths`.
    pub async fn list_paths(&self) -> Result<PathsResponse, ClientError> {
        self.get_json(routes::LIST_PATHS).await
    }

    /// Calls `GET /v1/schemas`.
    pub async fn list_schemas(&self) -> Result<SchemasResponse, ClientError> {
        self.get_json(routes::LIST_SCHEMAS).await
    }

    /// Calls `GET /v1/grants`.
    pub async fn list_grants(&self) -> Result<GrantsResponse, ClientError> {
        self.get_json(routes::LIST_GRANTS).await
    }

    /// Calls `POST /v1/events`.
    pub async fn emit_event(
        &self,
        req: &EmitEventRequest,
    ) -> Result<EmitEventResponse, ClientError> {
        self.post_json(routes::EMIT_EVENT, None, req).await
    }

    /// Calls `POST /v1/requests` with `deadline_ms` clamped to `1..=MAX_DEADLINE_MS`.
    pub async fn send_request(
        &self,
        req: &SubmitRequestBody,
    ) -> Result<RequestResponse, ClientError> {
        self.send_bound_request(req,None,None).await
    }

    /// Bind a change to the inventoried device and optionally coalesce retries.
    pub async fn send_bound_request(&self, req: &SubmitRequestBody, expected: Option<Uuid>, key: Option<&str>)
        -> Result<RequestResponse, ClientError> {
        #[cfg(feature = "in-process")]
        if let Some(transport) = &self.local {
            return transport.ask(|reply| local::Exchange::Request {
                body: req.clone(), expected, key: key.map(str::to_owned), reply,
            }).await;
        }
        let token = self.require_token()?;
        let mut clamped = req.clone();
        clamped.deadline_ms = clamp_deadline_ms(clamped.deadline_ms);
        let http_timeout =
            Duration::from_millis(clamped.deadline_ms).saturating_add(self.request_deadline_grace);
        let mut request = self.request(routes::SUBMIT_REQUEST, None)?
            .bearer_auth(token)
            .timeout(http_timeout)
            .json(&clamped);
        if let Some(id) = expected { request = request.header(wrath_protocol::EXPECTED_DEVICE,id.to_string()); }
        if let Some(key) = key { request = request.header(wrath_protocol::IDEMPOTENCY_KEY,key); }
        let resp = request
            .send()
            .await?;
        self.parse_json_response(resp).await
    }

    /// Consume a recent receipt. Only the hub knows the original settings.
    pub async fn undo_action(&self, body: &wrath_protocol::UndoAction)
        -> Result<wrath_protocol::UndoReport, ClientError> {
        self.post_json(routes::UNDO_ACTION, None, body).await
    }

    /// Leave a change with the hub for an administrator to decide.
    pub async fn request_approval(&self, body: &wrath_protocol::RequestApproval)
        -> Result<wrath_protocol::ApprovalTicket, ClientError> {
        self.post_json(routes::REQUEST_APPROVAL, None, body).await
    }

    /// Calls `POST /v1/approvals/{approval_id}`.
    pub async fn approve(
        &self,
        approval_id: Uuid,
        req: &ApprovalDecisionRequest,
    ) -> Result<ApprovalDecisionResponse, ClientError> {
        self.post_json(routes::SUBMIT_APPROVAL, Some(&approval_id.to_string()), req)
            .await
    }

    /// Answers one entry from [`Self::list_approvals`], binding the decision to exactly the
    /// request that entry describes.
    pub async fn answer_approval(
        &self,
        pending: &PendingApproval,
        approved: bool,
        reason: Option<String>,
    ) -> Result<ApprovalDecisionResponse, ClientError> {
        let req = ApprovalDecisionRequest {
            correlation_id: pending.correlation_id,
            payload_hash: pending.payload_hash.clone(),
            expires_at: pending.expires_at,
            approved,
            reason,
        };
        self.approve(pending.id, &req).await
    }

    /// Opens an authenticated SSE stream against `GET /v1/events`.
    ///
    /// The server enforces the stream's subscriber class and grant scope from the
    /// authenticated principal; query parameters cannot widen them.
    ///
    /// Both the handshake (headers received) and a non-2xx error body read are bounded by
    /// [`WrathClientConfig::request_timeout`], and a 2xx response must actually be an SSE
    /// stream (`text/event-stream`).
    pub async fn watch_events(&self, query: &EventStreamQuery) -> Result<SseStream, ClientError> {
        let token = self.require_token()?;
        let timeout = self.request_timeout;
        let resp = tokio::time::timeout(
            timeout,
            self.request(routes::STREAM_EVENTS, None)?
                .bearer_auth(token)
                .header(ACCEPT, "text/event-stream")
                .query(query)
                .send(),
        )
        .await
        .map_err(|_| ClientError::Timeout("SSE handshake timed out".to_string()))??;

        let status = resp.status();
        if !status.is_success() {
            let (_, bytes) = tokio::time::timeout(timeout, self.read_bounded_bytes(resp))
                .await
                .map_err(|_| {
                    ClientError::Timeout("SSE error response read timed out".to_string())
                })??;
            return Err(decode_api_error(status, &bytes));
        }

        if !is_event_stream_content_type(&resp) {
            // Deliberately does not echo the received header value: it is
            // server-controlled and would end up in CLI stderr / MCP tool results.
            return Err(ClientError::Sse(
                "expected a 'text/event-stream' response from /v1/events".to_string(),
            ));
        }

        Ok(SseStream::new(
            resp.bytes_stream(),
            self.max_sse_line_bytes,
            self.max_sse_frame_bytes,
        ))
    }

    /// Opens an SSE stream that yields only [`EventFrame`]s.
    ///
    /// `Connected`, `Heartbeat` and `Lagged` control frames are skipped. A `Revoked`
    /// control frame yields [`ClientError::StreamRevoked`] and terminates the stream.
    pub async fn subscribe_events(
        &self,
        query: &EventStreamQuery,
    ) -> Result<EventFrameStream, ClientError> {
        Ok(EventFrameStream::new(self.watch_events(query).await?))
    }
}

/// Returns `true` when the response advertises a `text/event-stream` body.
///
/// The media type is compared case-insensitively and parameters are allowed, so both
/// `text/event-stream` and `text/event-stream; charset=utf-8` are accepted.
fn is_event_stream_content_type(resp: &Response) -> bool {
    resp.headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(|media_type| media_type.trim().eq_ignore_ascii_case("text/event-stream"))
        .unwrap_or(false)
}

/// Strips control characters and truncates server-supplied error text to `max_chars`.
///
/// Newlines, carriage returns and tabs collapse to a single space; every other control
/// character (including ANSI escape's `0x1B`, NUL and `0x7F`) is dropped. This keeps
/// multi-megabyte or escape-laden error bodies from reaching CLI stderr or MCP tool
/// results intact.
fn sanitize_api_error_text(input: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_chars));
    let mut written = 0usize;
    for ch in input.chars() {
        if written >= max_chars {
            break;
        }
        let mapped = match ch {
            '\n' | '\r' | '\t' => ' ',
            c if c.is_control() => continue,
            c => c,
        };
        out.push(mapped);
        written += 1;
    }
    out.trim().to_string()
}

fn decode_api_error(status: StatusCode, body: &[u8]) -> ClientError {
    if let Ok(err) = serde_json::from_slice::<ApiErrorResponse>(body) {
        ClientError::Api {
            status: status.as_u16(),
            code: sanitize_api_error_text(&err.code, MAX_API_ERROR_CODE_CHARS),
            message: sanitize_api_error_text(&err.message, MAX_API_ERROR_MESSAGE_CHARS),
        }
    } else {
        let text =
            sanitize_api_error_text(&String::from_utf8_lossy(body), MAX_API_ERROR_MESSAGE_CHARS);
        ClientError::Api {
            status: status.as_u16(),
            code: status
                .canonical_reason()
                .unwrap_or("http_error")
                .to_ascii_lowercase()
                .replace(' ', "_"),
            message: if text.is_empty() {
                status.to_string()
            } else {
                text
            },
        }
    }
}

type RawByteStream = Pin<Box<dyn Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Send>>;

/// Stream of decoded [`SseMessage`] frames from `GET /v1/events`.
pub struct SseStream {
    inner: RawByteStream,
    parser: SseParser,
    pending: VecDeque<Result<SseMessage, ClientError>>,
    finished: bool,
}

impl fmt::Debug for SseStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SseStream")
            .field("pending", &self.pending.len())
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl SseStream {
    fn new<S>(stream: S, max_line_bytes: usize, max_frame_bytes: usize) -> Self
    where
        S: Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Send + 'static,
    {
        Self {
            inner: Box::pin(stream),
            parser: SseParser::with_limits(max_line_bytes, max_frame_bytes),
            pending: VecDeque::new(),
            finished: false,
        }
    }

    /// Awaits the next decoded SSE message, or `None` when the server closes the stream.
    pub async fn next_message(&mut self) -> Option<Result<SseMessage, ClientError>> {
        self.next().await
    }
}

impl Stream for SseStream {
    type Item = Result<SseMessage, ClientError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            if let Some(item) = this.pending.pop_front() {
                return Poll::Ready(Some(item));
            }
            if this.finished {
                return Poll::Ready(None);
            }
            match this.inner.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) => {
                    for parsed in this.parser.push_bytes(&chunk) {
                        this.pending.push_back(parsed.map_err(ClientError::Sse));
                    }
                }
                Poll::Ready(Some(Err(err))) => {
                    this.finished = true;
                    return Poll::Ready(Some(Err(ClientError::Transport(err))));
                }
                Poll::Ready(None) => {
                    this.finished = true;
                    for parsed in this.parser.finish() {
                        this.pending.push_back(parsed.map_err(ClientError::Sse));
                    }
                }
            }
        }
    }
}

/// Stream of [`EventFrame`]s from `GET /v1/events`.
///
/// Control frames are filtered out except for `Revoked`, which surfaces as
/// [`ClientError::StreamRevoked`] and terminates the stream.
pub struct EventFrameStream {
    inner: SseStream,
    done: bool,
}

impl fmt::Debug for EventFrameStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventFrameStream")
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl EventFrameStream {
    fn new(inner: SseStream) -> Self {
        Self { inner, done: false }
    }

    /// Awaits the next delivered event frame, or `None` once the stream ends.
    pub async fn next_frame(&mut self) -> Option<Result<EventFrame, ClientError>> {
        self.next().await
    }
}

impl Stream for EventFrameStream {
    type Item = Result<EventFrame, ClientError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            if this.done {
                return Poll::Ready(None);
            }
            match Pin::new(&mut this.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.done = true;
                    return Poll::Ready(None);
                }
                Poll::Ready(Some(Err(err))) => {
                    this.done = true;
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(Some(Ok(SseMessage::Event(frame)))) => {
                    return Poll::Ready(Some(Ok(*frame)));
                }
                Poll::Ready(Some(Ok(SseMessage::Control(StreamControl::Revoked { reason })))) => {
                    this.done = true;
                    return Poll::Ready(Some(Err(ClientError::StreamRevoked { reason })));
                }
                // Connected / Heartbeat / Lagged carry no event payload.
                Poll::Ready(Some(Ok(SseMessage::Control(_)))) => continue,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use axum::body::Body;
    use axum::http::{header, HeaderMap, StatusCode as HttpStatus};
    use axum::response::{IntoResponse, Response};
    use axum::routing::get;
    use axum::{Json, Router};
    use serde_json::json;
    use wrath_protocol::{
        BusId, CorrelationId, Event, EventId, EventKind, GrantEpoch, Origin, Path, PrincipalId,
        SchemaName, ThingId,
    };

    const SECRET_TOKEN: &str = "wrath_cap_super_secret_value";

    async fn spawn(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    fn json_response<T: serde::Serialize>(value: &T) -> Response {
        (
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::to_vec(value).unwrap(),
        )
            .into_response()
    }

    #[derive(Clone, Default)]
    struct Recorder {
        auth_headers: Arc<Mutex<Vec<String>>>,
        bodies: Arc<Mutex<Vec<serde_json::Value>>>,
    }

    #[test]
    fn debug_always_redacts_token() {
        let client =
            WrathClient::new("http://127.0.0.1:8080", Some(SECRET_TOKEN.to_string())).unwrap();
        let rendered = format!("{client:?}");
        assert!(!rendered.contains(SECRET_TOKEN), "token leaked: {rendered}");
        assert!(rendered.contains("[REDACTED]"));

        let config = WrathClientConfig::new("http://127.0.0.1:8080")
            .unwrap()
            .with_token(SECRET_TOKEN)
            .unwrap();
        let rendered = format!("{config:?}");
        assert!(!rendered.contains(SECRET_TOKEN), "token leaked: {rendered}");
        assert!(rendered.contains("[REDACTED]"));

        // The builder holds the not-yet-validated token, so it must redact too.
        let builder = WrathClient::builder("http://127.0.0.1:8080").token(SECRET_TOKEN);
        let rendered = format!("{builder:?}");
        assert!(
            !rendered.contains(SECRET_TOKEN),
            "builder token leaked: {rendered}"
        );
        assert!(rendered.contains("[REDACTED]"));

        let anonymous = WrathClient::new("http://127.0.0.1:8080", None).unwrap();
        let rendered = format!("{anonymous:?}");
        assert!(!rendered.contains("[REDACTED]"), "{rendered}");
    }

    #[test]
    fn invalid_base_url_never_echoes_embedded_credentials() {
        // Relative URL (parse error "relative URL without a base") that still contains
        // userinfo-looking text, which must not be echoed back.
        let err = WrathClient::new("/admin:hunter2@example.com", None).unwrap_err();
        let rendered = err.to_string();
        assert!(
            !rendered.contains("hunter2"),
            "credentials leaked into error: {rendered}"
        );
        assert!(
            !rendered.contains("admin:hunter2@"),
            "credentials leaked into error: {rendered}"
        );
    }

    #[test]
    fn rejects_invalid_base_urls_and_normalizes_trailing_slash() {
        assert!(matches!(
            WrathClient::new("ftp://example.com", None),
            Err(ClientError::InvalidBaseUrl(_))
        ));
        assert!(matches!(
            WrathClient::new("http://user:pass@example.com", None),
            Err(ClientError::InvalidBaseUrl(_))
        ));
        assert!(matches!(
            WrathClient::new("http://user@example.com", None),
            Err(ClientError::InvalidBaseUrl(_))
        ));
        assert!(matches!(
            WrathClient::new("http://", None),
            Err(ClientError::InvalidBaseUrl(_))
        ));
        assert!(matches!(
            WrathClient::new("not a url", None),
            Err(ClientError::InvalidBaseUrl(_))
        ));
        assert!(matches!(
            WrathClient::new("http://example.com/?a=1", None),
            Err(ClientError::InvalidBaseUrl(_))
        ));

        let client = WrathClient::new("  http://127.0.0.1:8080/  ", None).unwrap();
        assert_eq!(client.base_url(), "http://127.0.0.1:8080");

        let prefixed = WrathClient::new("http://127.0.0.1:8080/api/", None).unwrap();
        assert_eq!(prefixed.base_url(), "http://127.0.0.1:8080/api");
        assert_eq!(
            prefixed.endpoint("/v1/health").as_str(),
            "http://127.0.0.1:8080/api/v1/health"
        );
    }

    #[test]
    fn rejects_tokens_with_control_characters() {
        assert!(matches!(
            WrathClient::new("http://127.0.0.1:8080", Some("a\nb".to_string())),
            Err(ClientError::InvalidHeader(_))
        ));
        assert!(matches!(
            WrathClient::new("http://127.0.0.1:8080", Some("a\rb".to_string())),
            Err(ClientError::InvalidHeader(_))
        ));
        assert!(matches!(
            WrathClient::new("http://127.0.0.1:8080", Some("a\0b".to_string())),
            Err(ClientError::InvalidHeader(_))
        ));
        assert!(matches!(
            WrathClient::new("http://127.0.0.1:8080", Some("a\tb".to_string())),
            Err(ClientError::InvalidHeader(_))
        ));
        // Interior spaces and non-ASCII bytes are not valid Bearer header values either.
        assert!(matches!(
            WrathClient::new("http://127.0.0.1:8080", Some("a b".to_string())),
            Err(ClientError::InvalidHeader(_))
        ));
        assert!(matches!(
            WrathClient::new("http://127.0.0.1:8080", Some("aé".to_string())),
            Err(ClientError::InvalidHeader(_))
        ));
        // Empty / whitespace-only tokens are dropped rather than rejected.
        let client = WrathClient::new("http://127.0.0.1:8080", Some("   ".to_string())).unwrap();
        assert!(client.token.is_none());
        // Visible ASCII (including punctuation) is accepted after trimming.
        let client =
            WrathClient::new("http://127.0.0.1:8080", Some("  a.b~c-_z9  ".to_string())).unwrap();
        assert_eq!(client.token.as_deref(), Some("a.b~c-_z9"));
    }

    #[test]
    fn builder_clamps_degenerate_timeouts_and_caps() {
        let client = WrathClient::builder("http://127.0.0.1:8080")
            .connect_timeout(Duration::ZERO)
            .request_timeout(Duration::ZERO)
            .request_deadline_grace(Duration::ZERO)
            .max_sse_line_bytes(0)
            .max_sse_frame_bytes(0)
            .build()
            .unwrap();
        assert_eq!(client.request_timeout, MIN_CONFIGURED_TIMEOUT);
        assert_eq!(client.request_deadline_grace, MIN_CONFIGURED_TIMEOUT);
        assert_eq!(client.max_sse_line_bytes, MIN_CONFIGURED_SSE_BYTES);
        assert_eq!(client.max_sse_frame_bytes, MIN_CONFIGURED_SSE_BYTES);
    }

    #[cfg(feature = "in-process")]
    #[tokio::test]
    async fn isolated_public_reads_use_only_the_local_exchange() {
        let mut client = WrathClient::new("http://simulation.invalid", None).unwrap();
        let mut requests = client.isolate();
        let serve = async {
            for (expected, response) in [
                ("/v1/hub", json!({"name":"Wrath","version":"1","hub_id":"sim","api":"v1"})),
                ("/v1/health", json!({"status":"ok","bus_id":"sim","adapters_running":0})),
                ("/v1/openapi.json", json!({"openapi":"3.1.0"})),
            ] {
                let Some(local::Exchange::Json { path, body, reply }) = requests.recv().await else {
                    panic!("expected a local read of {expected}");
                };
                assert_eq!(path, expected);
                assert!(body.is_null());
                reply.send(Ok(response)).unwrap();
            }
            drop(requests);
        };
        let read = async {
            assert_eq!(client.hub().await.unwrap().hub_id, "sim");
            assert_eq!(client.health().await.unwrap().bus_id.as_str(), "sim");
            assert_eq!(client.openapi().await.unwrap()["openapi"], "3.1.0");
            assert!(matches!(client.hub().await, Err(ClientError::MissingToken)));
        };
        tokio::join!(serve, read);
    }

    #[tokio::test]
    async fn missing_token_is_reported_before_any_request() {
        let client = WrathClient::new("http://127.0.0.1:8080", None).unwrap();
        assert!(matches!(
            client.list_paths().await,
            Err(ClientError::MissingToken)
        ));
        assert!(matches!(
            client
                .watch_events(&EventStreamQuery::default())
                .await
                .map(|_| ()),
            Err(ClientError::MissingToken)
        ));
    }

    #[tokio::test]
    async fn redirects_are_never_followed() {
        let followed = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&followed);

        let app = Router::new()
            .route(
                "/v1/health",
                get(|| async {
                    Response::builder()
                        .status(HttpStatus::FOUND)
                        .header(header::LOCATION, "/elsewhere")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/elsewhere",
                get(move || {
                    let counter = Arc::clone(&counter);
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        Json(json!({"status": "ok"}))
                    }
                }),
            );

        let base = spawn(app).await;
        let client = WrathClient::new(&base, None).unwrap();
        let err = client.health().await.unwrap_err();
        assert!(
            matches!(err, ClientError::Api { status: 302, .. }),
            "unexpected error: {err:?}"
        );
        assert_eq!(followed.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn rejects_body_exceeding_cap_from_content_length() {
        let app = Router::new().route(
            "/v1/openapi.json",
            get(|| async {
                let body = format!("\"{}\"", "a".repeat(512));
                ([(header::CONTENT_TYPE, "application/json")], body).into_response()
            }),
        );

        let base = spawn(app).await;
        let client = WrathClient::builder(&base)
            .max_response_bytes(64)
            .build()
            .unwrap();

        match client.openapi().await {
            Err(ClientError::Decode(msg)) => {
                assert!(msg.contains("maximum allowed"), "unexpected message: {msg}");
            }
            other => panic!("expected a bounded-body error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn rejects_streamed_body_exceeding_cap_without_content_length() {
        let app = Router::new().route(
            "/v1/health",
            get(|| async {
                let chunks = futures_util::stream::iter(vec![
                    Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"aaaaaaaaaaaaaaaa")),
                    Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"bbbbbbbbbbbbbbbb")),
                    Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"cccccccccccccccc")),
                ]);
                Response::builder()
                    .status(HttpStatus::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from_stream(chunks))
                    .unwrap()
            }),
        );

        let base = spawn(app).await;
        let client = WrathClient::builder(&base)
            .max_response_bytes(32)
            .build()
            .unwrap();

        match client.health().await {
            Err(ClientError::Decode(msg)) => {
                assert!(msg.contains("exceeded maximum allowed"), "message: {msg}");
            }
            other => panic!("expected a bounded-body error, got {other:?}"),
        }
    }

    // Exercise the public client methods over HTTP, including dynamic segments
    // and the SSE handshake. Only the request matters, so the mock returns 204.
    #[tokio::test]
    async fn client_operations_cover_the_registry() {
        use std::collections::BTreeSet;
        use wrath_protocol::{DeviceStatisticsRequest, RequestApproval, UndoAction};

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let app = Router::new().fallback(
            move |method: axum::http::Method, uri: axum::http::Uri, body: String| async move {
                tx.send((method, uri, body)).unwrap();
                HttpStatus::NO_CONTENT
            },
        );
        let client = WrathClient::new(spawn(app).await, Some(SECRET_TOKEN.into())).unwrap();
        let uuid = Uuid::now_v7();
        let id = &uuid.to_string();
        let request: SubmitRequestBody = serde_json::from_value(json!({
            "path": "/devices/test", "schema": "switch@1", "payload": {"on": true}
        })).unwrap();
        let approval = RequestApproval {
            request: request.clone(), device_id: uuid, reason: "test".into(),
        };
        let decision: ApprovalDecisionRequest = serde_json::from_value(json!({
            "correlation_id": uuid, "payload_hash": "test", "approved": true,
            "expires_at": "2026-01-01T00:00:00Z"
        })).unwrap();
        let undo: UndoAction = serde_json::from_value(json!({"undo_token": uuid})).unwrap();
        let stats: DeviceStatisticsRequest = serde_json::from_value(json!({
            "device_id": uuid, "bucket": "1h"
        })).unwrap();
        let event = EmitEventRequest {
            path: request.path.clone(), schema: request.schema.clone(),
            payload: request.payload.clone(), caused_by: None, idempotency_key: None,
        };
        let mut called = BTreeSet::new();
        macro_rules! check {
            ($key:ident, $call:expr) => {{
                let route = routes::$key;
                let _ = $call.await;
                let (method, uri, body) = rx.try_recv().expect(route.name);
                assert_eq!(method.as_str(), route.method.as_str(), "{}", route.name);
                let path = route.path.replace("{id}", id).replace("{pairing_id}", id);
                assert_eq!(uri.path(), path, "{}", route.name);
                assert!(called.insert(route.name));
                body
            }};
        }

        check!(GET_HUB, client.hub());
        check!(GET_HEALTH, client.health());
        check!(GET_OPENAPI, client.openapi());
        check!(LIST_INTEGRATIONS, client.list_integrations());
        check!(LIST_DEVICES, client.list_devices());
        check!(CAMERA_SNAPSHOT, client.camera_snapshot(uuid));
        check!(DEVICE_STATISTICS, client.device_statistics(&stats));
        check!(LIST_ROOMS, client.list_rooms());
        check!(LIST_APPROVALS, client.list_approvals());
        check!(STREAM_EVENTS, client.watch_events(&Default::default()));
        check!(EMIT_EVENT, client.emit_event(&event));
        check!(SUBMIT_REQUEST, client.send_request(&request));
        check!(PREVIEW_REQUEST, client.preview_request(&request));
        check!(REQUEST_APPROVAL, client.request_approval(&approval));
        check!(UNDO_ACTION, client.undo_action(&undo));
        check!(LIST_PATHS, client.list_paths());
        check!(LIST_SCHEMAS, client.list_schemas());
        check!(LIST_GRANTS, client.list_grants());
        check!(SUBMIT_APPROVAL, client.approve(uuid, &decision));
        check!(CREATE_ROOM, client.create_room("Study"));
        check!(RENAME_ROOM, client.rename_room(id, "Study"));
        check!(DELETE_ROOM, client.delete_room(id));
        check!(SET_DEVICE_ROOM, client.set_device_room(id, None));
        check!(RENAME_DEVICE, client.rename_device(id, None));
        let body = check!(SET_PROTECTED_LOAD, client.set_protected_load(id, true));
        assert_eq!(body, r#"{"protected":true}"#);
        check!(CATALOG, client.integration_catalog());
        check!(FOUND, client.found_integrations());
        check!(SETTINGS, client.integration_settings(id));
        check!(ADD, client.add_integration(id, &Default::default()));
        check!(CHANGE, client.change_integration(id, &Default::default()));
        check!(REMOVE, client.remove_integration(id));
        check!(START_PAIRING, client.start_pairing(id, &Default::default()));
        check!(GET_PAIRING, client.pairing(id));
        check!(CONTINUE_PAIRING, client.continue_pairing(id, &Default::default()));
        check!(CANCEL_PAIRING, client.cancel_pairing(id));
        check!(HOMEKIT_PAIRING, client.homekit_pairing());
        check!(START_HOMEKIT_PAIRING, client.start_homekit_pairing(&Default::default()));
        check!(GET_ERROR_LOGS, client.error_logs(None));
        check!(CLEAR_ERROR_LOGS, client.clear_error_logs());
        check!(PUT_ERROR_LOG_SETTINGS, client.set_error_logs_enabled(true));

        let expected = routes::ALL_ROUTES.iter().filter(|r| r.client_exposed).map(|r| r.name).collect();
        assert_eq!(called, expected);
        client.set_protected_load(id, false).await.unwrap();
        assert_eq!(rx.try_recv().unwrap().2, r#"{"protected":false}"#);
        assert!(client.set_protected_load("../devices", true).await.is_err());
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn all_rest_methods_round_trip_against_a_mock_server() {
        let recorder = Recorder::default();

        let health = HealthResponse {
            status: "ok".to_string(),
            version: "0.1.0".to_string(),
            integrations: wrath_protocol::IntegrationCounts::default(),
            bus_id: BusId::new("bus-test"),
            adapters_running: 2,
        };
        let paths = PathsResponse { paths: Vec::new() };
        let schemas = SchemasResponse {
            schemas: Vec::new(),
        };
        let grants = GrantsResponse {
            role: None,
            kind: None,
            subscriber_class: None,
            critical_rule: None,
            principal: PrincipalId::new("/agents/test").unwrap(),
            grant_epoch: GrantEpoch(7),
            grants: Vec::new(),
        };
        let emitted_id = EventId::mint();

        struct Stateful {
            recorder: Recorder,
            health: HealthResponse,
            paths: PathsResponse,
            schemas: SchemasResponse,
            grants: GrantsResponse,
            emitted_id: EventId,
        }

        let state = Arc::new(Stateful {
            recorder: recorder.clone(),
            health,
            paths,
            schemas,
            grants,
            emitted_id,
        });

        fn record(state: &Stateful, headers: &HeaderMap, body: Option<serde_json::Value>) {
            let auth = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            state.recorder.auth_headers.lock().unwrap().push(auth);
            if let Some(body) = body {
                state.recorder.bodies.lock().unwrap().push(body);
            }
        }

        let app = Router::new()
            .route(
                "/v1/health",
                get({
                    let state = Arc::clone(&state);
                    move |headers: HeaderMap| {
                        let state = Arc::clone(&state);
                        async move {
                            record(&state, &headers, None);
                            json_response(&state.health)
                        }
                    }
                }),
            )
            .route(
                "/v1/openapi.json",
                get(|| async { Json(json!({"openapi": "3.1.0"})) }),
            )
            .route(
                "/v1/paths",
                get({
                    let state = Arc::clone(&state);
                    move |headers: HeaderMap| {
                        let state = Arc::clone(&state);
                        async move {
                            record(&state, &headers, None);
                            json_response(&state.paths)
                        }
                    }
                }),
            )
            .route(
                "/v1/schemas",
                get({
                    let state = Arc::clone(&state);
                    move |headers: HeaderMap| {
                        let state = Arc::clone(&state);
                        async move {
                            record(&state, &headers, None);
                            json_response(&state.schemas)
                        }
                    }
                }),
            )
            .route(
                "/v1/grants",
                get({
                    let state = Arc::clone(&state);
                    move |headers: HeaderMap| {
                        let state = Arc::clone(&state);
                        async move {
                            record(&state, &headers, None);
                            json_response(&state.grants)
                        }
                    }
                }),
            )
            .route(
                "/v1/events",
                axum::routing::post({
                    let state = Arc::clone(&state);
                    move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                        let state = Arc::clone(&state);
                        async move {
                            record(&state, &headers, Some(body));
                            json_response(&EmitEventResponse {
                                event_id: state.emitted_id,
                            })
                        }
                    }
                }),
            )
            .route(
                "/v1/requests",
                axum::routing::post({
                    let state = Arc::clone(&state);
                    move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                        let state = Arc::clone(&state);
                        async move {
                            record(&state, &headers, Some(body));
                            let path = Path::new("/things/unit").unwrap();
                            let schema = SchemaName::parse("unit.cmd@1").unwrap();
                            let outcome = Event::fact(
                                ThingId::mint(),
                                path,
                                schema,
                                json!({"ok": true}),
                                PrincipalId::new("/agents/test").unwrap(),
                                Origin::Adapter,
                            );
                            json_response(&RequestResponse {
                                change: None,
                                correlation_id: CorrelationId::mint(),
                                outcome,
                            })
                        }
                    }
                }),
            )
            .route(
                "/v1/approvals/{id}",
                axum::routing::post({
                    let state = Arc::clone(&state);
                    move |axum::extract::Path(id): axum::extract::Path<Uuid>,
                          headers: HeaderMap,
                          Json(body): Json<serde_json::Value>| {
                        let state = Arc::clone(&state);
                        async move {
                            record(&state, &headers, Some(body));
                            json_response(&ApprovalDecisionResponse {
                                approval_id: id,
                                event_id: EventId::mint(),
                                approved: true,
                            })
                        }
                    }
                }),
            )
            .with_state(());

        let base = spawn(app).await;
        let client = WrathClient::new(&base, Some(SECRET_TOKEN.to_string())).unwrap();

        assert_eq!(client.health().await.unwrap().bus_id.as_str(), "bus-test");
        assert_eq!(client.openapi().await.unwrap()["openapi"], json!("3.1.0"));
        assert!(client.list_paths().await.unwrap().paths.is_empty());
        assert!(client.list_schemas().await.unwrap().schemas.is_empty());
        assert_eq!(client.list_grants().await.unwrap().grant_epoch.0, 7);

        let emit = EmitEventRequest {
            path: Path::new("/things/unit").unwrap(),
            schema: SchemaName::parse("unit.cmd@1").unwrap(),
            payload: json!({"value": 1}),
            caused_by: None,
            idempotency_key: None,
        };
        assert_eq!(client.emit_event(&emit).await.unwrap().event_id, emitted_id);

        let request = SubmitRequestBody {
            path: Path::new("/things/unit").unwrap(),
            schema: SchemaName::parse("unit.cmd@1").unwrap(),
            payload: json!({"value": 2}),
            deadline_ms: 10_000_000,
            caused_by: None,
        };
        let reply = client.send_request(&request).await.unwrap();
        assert!(matches!(reply.outcome.kind, EventKind::Fact));

        let approval_id = Uuid::now_v7();
        let decision_request: ApprovalDecisionRequest = serde_json::from_value(json!({
            "correlation_id": CorrelationId::mint(),
            "payload_hash": "abc123",
            "expires_at": "2026-01-01T00:05:00Z",
            "approved": true,
        }))
        .unwrap();
        let decision = client
            .approve(approval_id, &decision_request)
            .await
            .unwrap();
        assert_eq!(decision.approval_id, approval_id);
        assert!(decision.approved);

        // `/v1/health` is unauthenticated; every authenticated call carried the bearer token.
        let auths = recorder.auth_headers.lock().unwrap().clone();
        assert_eq!(auths.len(), 7, "unexpected auth headers: {auths:?}");
        assert!(auths[0].is_empty(), "health endpoint must not send auth header");
        assert!(auths[1..]
            .iter()
            .all(|h| h == &format!("Bearer {SECRET_TOKEN}")));

        // deadline_ms was clamped before being sent.
        let bodies = recorder.bodies.lock().unwrap().clone();
        let sent_request = bodies
            .iter()
            .find(|b| b.get("deadline_ms").is_some())
            .expect("request body recorded");
        assert_eq!(sent_request["deadline_ms"], json!(MAX_DEADLINE_MS));
    }

    #[tokio::test]
    async fn product_routes_round_trip_against_a_mock_server() {
        let approval: PendingApproval = serde_json::from_value(json!({
            "id": Uuid::now_v7(),
            "device_path": "/home/hall/front-door",
            "device_name": "Front Door",
            "action": "Change lock",
            "requested_by": "Kitchen Agent",
            "reason": "Your access rules ask for approval before this change.",
            "created_ms": 1_796_300_000_000_i64,
            "expires_ms": 1_796_300_005_000_i64,
            "schema": "lock.request@1",
            "principal": "/principals/kitchen-agent",
            "correlation_id": CorrelationId::mint(),
            "payload_hash": "ab".repeat(32),
            "expires_at": "2026-12-03T00:00:05Z",
        }))
        .unwrap();
        let auths = Arc::new(Mutex::new(Vec::<String>::new()));
        let decisions = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));

        fn authed(
            auths: &Arc<Mutex<Vec<String>>>,
            headers: &HeaderMap,
            body: serde_json::Value,
        ) -> Response {
            let auth = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            auths.lock().unwrap().push(auth);
            json_response(&body)
        }

        let route = |body: serde_json::Value| {
            let auths = Arc::clone(&auths);
            get(move |headers: HeaderMap| {
                let auths = Arc::clone(&auths);
                let body = body.clone();
                async move { authed(&auths, &headers, body) }
            })
        };
        let app = Router::new()
            .route(
                "/v1/hub",
                route(json!({"name": "Wrath", "version": "0.1.0", "hub_id": "home", "api": "v1"})),
            )
            .route(
                "/v1/integrations",
                route(json!({"integrations": [{"id": "hue", "name": "Philips Hue",
                    "state": "running", "since_ms": 1}]})),
            )
            .route(
                "/v1/devices",
                route(json!({"devices": [{"id": Uuid::now_v7(), "path": "/home/kitchen/pendants",
                    "name": "Pendants", "room": "Kitchen", "integration": "hue", "kind": "light",
                    "available": true, "summary": "On, 55%",
                    "state": {"on": true, "brightness": 0.55},
                    "capabilities": ["brightness@1", "switch@1"]}]})),
            )
            .route(
                "/v1/rooms",
                route(json!({"rooms": [{"id": "kitchen", "name": "Kitchen", "device_count": 1}]})),
            )
            .route(
                "/v1/approvals",
                route(json!({"approvals": [serde_json::to_value(&approval).unwrap()]})),
            )
            .route(
                "/v1/approvals/{id}",
                axum::routing::post({
                    let decisions = Arc::clone(&decisions);
                    move |axum::extract::Path(id): axum::extract::Path<Uuid>,
                          Json(body): Json<serde_json::Value>| {
                        let decisions = Arc::clone(&decisions);
                        async move {
                            decisions.lock().unwrap().push(body);
                            json_response(&ApprovalDecisionResponse {
                                approval_id: id,
                                event_id: EventId::mint(),
                                approved: false,
                            })
                        }
                    }
                }),
            );

        let base = spawn(app).await;
        let client = WrathClient::new(&base, Some(SECRET_TOKEN.to_string())).unwrap();
        assert_eq!(client.hub().await.unwrap().hub_id, "home");
        assert_eq!(
            client.list_integrations().await.unwrap().integrations[0].name,
            "Philips Hue"
        );
        let devices = client.list_devices().await.unwrap().devices;
        assert_eq!(devices[0].summary, "On, 55%");
        assert_eq!(
            devices[0].kind,
            wrath_protocol::DeviceKind::Light
        );
        assert_eq!(client.list_rooms().await.unwrap().rooms[0].device_count, 1);
        let listed = client.list_approvals().await.unwrap().approvals;
        assert_eq!(listed, vec![approval.clone()]);

        let answer = client
            .answer_approval(&listed[0], false, Some("not now".to_string()))
            .await
            .unwrap();
        assert_eq!(answer.approval_id, approval.id);
        let sent = decisions.lock().unwrap()[0].clone();
        assert_eq!(sent["payload_hash"], json!(approval.payload_hash));
        assert_eq!(sent["correlation_id"], json!(approval.correlation_id));
        assert_eq!(sent["approved"], json!(false));

        // `/v1/hub` needs no token; the listings all carried it.
        let auths = auths.lock().unwrap().clone();
        assert_eq!(auths.len(), 5, "{auths:?}");
        assert!(auths[0].is_empty());
        assert!(auths[1..].iter().all(|h| h == &format!("Bearer {SECRET_TOKEN}")));
    }

    #[tokio::test]
    async fn room_calls_send_the_right_method_path_and_body() {
        type Seen = Arc<Mutex<Vec<(String, String, serde_json::Value)>>>;
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let device = json!({"device": {"id": Uuid::now_v7(), "path": "/helpers/guest-mode",
            "name": "Visitors", "own_name": "Guest Mode", "room": "Study", "room_id": "office",
            "room_source": "assigned", "integration": "helpers", "kind": "switch",
            "available": true, "summary": "Off", "state": {}, "capabilities": ["switch@1"]}});
        let record = |answer: serde_json::Value| {
            let seen = Arc::clone(&seen);
            move |method: axum::http::Method, uri: axum::http::Uri, body: String| {
                let seen = Arc::clone(&seen);
                let answer = answer.clone();
                async move {
                    let body = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
                    seen.lock().unwrap().push((method.to_string(), uri.path().to_owned(), body));
                    json_response(&answer)
                }
            }
        };
        let room = json!({"room": {"id": "office", "name": "Study", "device_count": 1}});
        let app = Router::new()
            .route("/v1/rooms", axum::routing::post(record(room.clone())))
            .route(
                "/v1/rooms/{id}",
                axum::routing::patch(record(room)).delete(record(
                    json!({"id": "office", "removed": true, "devices_unassigned": 1}),
                )),
            )
            .route("/v1/devices/{id}/room", axum::routing::put(record(device.clone())))
            .route("/v1/devices/{id}", axum::routing::patch(record(device)));
        let base = spawn(app).await;
        let client = WrathClient::new(&base, Some(SECRET_TOKEN.to_string())).unwrap();
        let id = "0190a5c4-7d1e-7b3a-9f00-2c5e8d1a4b6f";

        assert_eq!(client.create_room("Office").await.unwrap().room.id, "office");
        assert_eq!(client.rename_room("office", "Study").await.unwrap().room.name, "Study");
        assert_eq!(client.delete_room("office").await.unwrap().devices_unassigned, 1);
        let moved = client.set_device_room(id, Some("office")).await.unwrap().device;
        assert_eq!(moved.room_source, Some(wrath_protocol::RoomSource::Assigned));
        client.set_device_room(id, None).await.unwrap();
        client.rename_device(id, Some("Visitors")).await.unwrap();
        client.rename_device(id, None).await.unwrap();
        assert!(client.delete_room("../v1/hub").await.is_err());

        let seen = seen.lock().unwrap().clone();
        let expected = [
            ("POST", "/v1/rooms".to_owned(), json!({"name": "Office"})),
            ("PATCH", "/v1/rooms/office".to_owned(), json!({"name": "Study"})),
            ("DELETE", "/v1/rooms/office".to_owned(), serde_json::Value::Null),
            ("PUT", format!("/v1/devices/{id}/room"), json!({"room": "office"})),
            ("PUT", format!("/v1/devices/{id}/room"), json!({"room": null})),
            ("PATCH", format!("/v1/devices/{id}"), json!({"name": "Visitors"})),
            ("PATCH", format!("/v1/devices/{id}"), json!({"name": null})),
        ];
        assert_eq!(seen.len(), expected.len(), "{seen:?}");
        for ((method, path, body), (want_method, want_path, want_body)) in seen.iter().zip(expected) {
            assert_eq!((method.as_str(), path, body), (want_method, &want_path, &want_body));
        }
    }

    #[tokio::test]
    async fn surfaces_api_error_envelope() {
        let app = Router::new().route(
            "/v1/paths",
            get(|| async {
                (
                    HttpStatus::FORBIDDEN,
                    [(header::CONTENT_TYPE, "application/json")],
                    serde_json::to_string(&ApiErrorResponse {
                        code: "forbidden".to_string(),
                        message: "capability token scope exceeded".to_string(),
                    })
                    .unwrap(),
                )
                    .into_response()
            }),
        );

        let base = spawn(app).await;
        let client = WrathClient::new(&base, Some("tok".to_string())).unwrap();
        match client.list_paths().await {
            Err(ClientError::Api {
                status,
                code,
                message,
            }) => {
                assert_eq!(status, 403);
                assert_eq!(code, "forbidden");
                assert_eq!(message, "capability token scope exceeded");
            }
            other => panic!("expected an Api error, got {other:?}"),
        }
    }

    fn sse_body() -> (String, EventFrame) {
        let frame = EventFrame {
            id: EventId::mint(),
            event: Event::fact(
                ThingId::mint(),
                Path::new("/things/unit").unwrap(),
                SchemaName::parse("unit.state@1").unwrap(),
                json!({"value": 42}),
                PrincipalId::new("/agents/test").unwrap(),
                Origin::Adapter,
            ),
        };
        let body = format!(
            "event: control\ndata: {}\n\n\
             event: control\ndata: {}\n\n\
             event: control\ndata: {}\n\n\
             event: wrath\ndata: {}\n\n\
             event: control\ndata: {}\n\n",
            json!({"type": "connected", "principal": "/agents/test", "grant_epoch": 1}),
            json!({"type": "heartbeat", "timestamp": "2026-01-01T00:00:00Z"}),
            json!({"type": "lagged", "dropped": 3}),
            serde_json::to_string(&frame).unwrap(),
            json!({"type": "revoked", "reason": "grant epoch bumped"}),
        );
        (body, frame)
    }

    #[tokio::test]
    async fn subscribe_events_yields_events_and_surfaces_revocation() {
        let (body, expected) = sse_body();
        let app = Router::new().route(
            "/v1/events",
            get(move || {
                let body = body.clone();
                async move { ([(header::CONTENT_TYPE, "text/event-stream")], body).into_response() }
            }),
        );

        let base = spawn(app).await;
        let client = WrathClient::new(&base, Some(SECRET_TOKEN.to_string())).unwrap();

        let query = EventStreamQuery {
            path_glob: Some("/**".to_string()),
            schema: Some("*".to_string()),
            delivery: Some("latest".to_string()),
            capacity: Some(8),
            include_retained: Some(false),
        };

        let mut stream = client.subscribe_events(&query).await.unwrap();

        let first = stream.next().await.expect("one event").unwrap();
        assert_eq!(first.id, expected.id);
        assert_eq!(first.event, expected.event);

        match stream.next().await.expect("revocation") {
            Err(ClientError::StreamRevoked { reason }) => {
                assert_eq!(reason, "grant epoch bumped");
            }
            other => panic!("expected StreamRevoked, got {other:?}"),
        }

        assert!(stream.next().await.is_none(), "stream must terminate");
    }

    #[tokio::test]
    async fn watch_events_exposes_control_frames() {
        let (body, expected) = sse_body();
        let app = Router::new().route(
            "/v1/events",
            get(move || {
                let body = body.clone();
                async move { ([(header::CONTENT_TYPE, "text/event-stream")], body).into_response() }
            }),
        );

        let base = spawn(app).await;
        let client = WrathClient::new(&base, Some(SECRET_TOKEN.to_string())).unwrap();
        let mut stream = client
            .watch_events(&EventStreamQuery::default())
            .await
            .unwrap();

        let mut controls = 0usize;
        let mut events = 0usize;
        while let Some(item) = stream.next_message().await {
            match item.unwrap() {
                SseMessage::Control(_) => controls += 1,
                SseMessage::Event(frame) => {
                    events += 1;
                    assert_eq!(frame.id, expected.id);
                }
            }
        }
        assert_eq!(controls, 4);
        assert_eq!(events, 1);
    }

    #[tokio::test]
    async fn sse_errors_surface_as_api_errors() {
        let app = Router::new().route(
            "/v1/events",
            get(|| async {
                (
                    HttpStatus::UNAUTHORIZED,
                    [(header::CONTENT_TYPE, "application/json")],
                    serde_json::to_string(&ApiErrorResponse {
                        code: "unauthorized".to_string(),
                        message: "revoked capability token".to_string(),
                    })
                    .unwrap(),
                )
                    .into_response()
            }),
        );

        let base = spawn(app).await;
        let client = WrathClient::new(&base, Some("tok".to_string())).unwrap();
        match client
            .watch_events(&EventStreamQuery::default())
            .await
            .map(|_| ())
        {
            Err(ClientError::Api { status, .. }) => assert_eq!(status, 401),
            other => panic!("expected an Api error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn watch_events_rejects_non_sse_content_type() {
        let app = Router::new().route(
            "/v1/events",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "application/json")],
                    "{\"events\": []}",
                )
                    .into_response()
            }),
        );

        let base = spawn(app).await;
        let client = WrathClient::new(&base, Some(SECRET_TOKEN.to_string())).unwrap();

        match client
            .watch_events(&EventStreamQuery::default())
            .await
            .map(|_| ())
        {
            Err(ClientError::Sse(msg)) => {
                assert!(msg.contains("text/event-stream"), "unexpected msg: {msg}");
            }
            other => panic!("expected an SSE content-type error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn watch_events_accepts_sse_content_type_with_charset_parameter() {
        let (body, expected) = sse_body();
        let app = Router::new().route(
            "/v1/events",
            get(move || {
                let body = body.clone();
                async move {
                    (
                        [
                            (header::CONTENT_TYPE, "Text/Event-Stream; charset=utf-8"),
                            (header::CACHE_CONTROL, "no-cache"),
                        ],
                        body,
                    )
                        .into_response()
                }
            }),
        );

        let base = spawn(app).await;
        let client = WrathClient::new(&base, Some(SECRET_TOKEN.to_string())).unwrap();
        let mut stream = client
            .watch_events(&EventStreamQuery::default())
            .await
            .unwrap();

        let mut frames = 0usize;
        while let Some(item) = stream.next_message().await {
            let item = item.unwrap();
            if let SseMessage::Event(frame) = item {
                frames += 1;
                assert_eq!(frame.id, expected.id);
            }
        }
        assert_eq!(frames, 1);
    }

    #[tokio::test]
    async fn watch_events_handshake_timeout_is_reported() {
        let app = Router::new().route(
            "/v1/events",
            get(|| async {
                // Never answers within the client's handshake timeout.
                tokio::time::sleep(Duration::from_secs(5)).await;
                ([(header::CONTENT_TYPE, "text/event-stream")], "").into_response()
            }),
        );

        let base = spawn(app).await;
        let client = WrathClient::builder(&base)
            .token(SECRET_TOKEN)
            .request_timeout(Duration::from_millis(50))
            .build()
            .unwrap();

        match client
            .watch_events(&EventStreamQuery::default())
            .await
            .map(|_| ())
        {
            Err(ClientError::Timeout(msg)) => assert!(
                msg.to_ascii_lowercase().contains("timed out"),
                "unexpected message: {msg}"
            ),
            other => panic!("expected a Timeout error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn api_error_envelope_is_sanitized_and_truncated() {
        let long_code = format!("{}\u{1b}[31m{}", "c".repeat(200), "d".repeat(200));
        let long_message = format!("\u{1b}]0;pwned\u{07}{}", "m\n".repeat(10_000));
        let body = serde_json::to_string(&serde_json::json!({
            "code": long_code,
            "message": long_message,
        }))
        .unwrap();

        let app = Router::new().route(
            "/v1/paths",
            get(move || {
                let body = body.clone();
                async move {
                    (
                        HttpStatus::BAD_GATEWAY,
                        [(header::CONTENT_TYPE, "application/json")],
                        body,
                    )
                        .into_response()
                }
            }),
        );

        let base = spawn(app).await;
        let client = WrathClient::new(&base, Some("tok".to_string())).unwrap();

        match client.list_paths().await {
            Err(ClientError::Api {
                status,
                code,
                message,
            }) => {
                assert_eq!(status, 502);
                assert!(
                    code.chars().count() <= 128,
                    "code not truncated: {} chars",
                    code.chars().count()
                );
                assert!(
                    message.chars().count() <= 4096,
                    "message not truncated: {} chars",
                    message.chars().count()
                );
                assert!(
                    !code.chars().any(char::is_control),
                    "control chars survived in code: {code:?}"
                );
                assert!(
                    !message.chars().any(char::is_control),
                    "control chars survived in message: {message:?}"
                );
            }
            other => panic!("expected an Api error, got {other:?}"),
        }
    }
}
