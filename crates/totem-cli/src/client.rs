//! Typed HTTP + SSE client talking strictly to `totem-server` via `totem-protocol`.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::{Stream, StreamExt};
use reqwest::header::{ACCEPT, AUTHORIZATION};
use reqwest::{Client, Response, StatusCode};
use thiserror::Error;
use totem_protocol::{
    ApiErrorResponse, ApprovalDecisionRequest, ApprovalDecisionResponse, EmitEventRequest,
    EmitEventResponse, EventStreamQuery, GrantsResponse, HealthResponse, PathsResponse,
    RequestResponse, SchemasResponse, SubmitRequestBody,
};
use uuid::Uuid;

use crate::sse::{SseMessage, SseParser};

/// Maximum permitted request deadline in milliseconds (10 minutes).
pub const MAX_DEADLINE_MS: u64 = 600_000;
/// Maximum HTTP JSON response body size read into memory (16 MiB).
pub const MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Default connect timeout for HTTP and SSE requests.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default total timeout for standard REST calls.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Extra margin added to `deadline_ms` when awaiting `POST /v1/requests`.
const REQUEST_DEADLINE_GRACE_MS: u64 = 15_000;

/// Errors produced by [`TotemClient`].
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("missing capability token: pass --token or set TOTEM_TOKEN")]
    MissingToken,

    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),

    #[error("server returned HTTP {status} ({code}): {message}")]
    Api {
        status: u16,
        code: String,
        message: String,
    },

    #[error("failed to decode server response: {0}")]
    Decode(String),

    #[error("SSE stream parse error: {0}")]
    Sse(String),
}

/// Clamps a caller-provided request deadline into `1..=MAX_DEADLINE_MS`.
pub fn clamp_deadline_ms(deadline_ms: u64) -> u64 {
    deadline_ms.clamp(1, MAX_DEADLINE_MS)
}

/// Async HTTP + SSE client for `totem-server`.
#[derive(Debug, Clone)]
pub struct TotemClient {
    base_url: String,
    token: Option<String>,
    http: Client,
}

impl TotemClient {
    /// Creates a new client targeting `base_url` with an optional Bearer capability token.
    pub fn new(base_url: impl Into<String>, token: Option<String>) -> Self {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        let token = token.filter(|t| !t.trim().is_empty());
        let http = Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            base_url,
            token,
            http,
        }
    }

    /// Returns the normalized base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn endpoint(&self, suffix: &str) -> String {
        format!("{}{suffix}", self.base_url)
    }

    fn require_token(&self) -> Result<&str, ClientError> {
        self.token.as_deref().ok_or(ClientError::MissingToken)
    }

    async fn read_bounded_bytes(resp: Response) -> Result<(StatusCode, Vec<u8>), ClientError> {
        let status = resp.status();
        if let Some(len) = resp.content_length() {
            if len > MAX_HTTP_RESPONSE_BYTES as u64 {
                return Err(ClientError::Decode(format!(
                    "response body length {len} exceeds maximum allowed {MAX_HTTP_RESPONSE_BYTES} bytes"
                )));
            }
        }
        let mut stream = resp.bytes_stream();
        let mut buf = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if buf.len().saturating_add(chunk.len()) > MAX_HTTP_RESPONSE_BYTES {
                return Err(ClientError::Decode(format!(
                    "response body exceeded maximum allowed {MAX_HTTP_RESPONSE_BYTES} bytes"
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok((status, buf))
    }

    async fn parse_json_response<T: serde::de::DeserializeOwned>(
        resp: Response,
    ) -> Result<T, ClientError> {
        let (status, bytes) = Self::read_bounded_bytes(resp).await?;
        if !status.is_success() {
            return Err(decode_api_error(status, &bytes));
        }
        serde_json::from_slice(&bytes).map_err(|e| ClientError::Decode(e.to_string()))
    }

    /// Calls `GET /v1/health`.
    pub async fn health(&self) -> Result<HealthResponse, ClientError> {
        let resp = self
            .http
            .get(self.endpoint("/v1/health"))
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    /// Calls `GET /v1/openapi.json`.
    pub async fn openapi(&self) -> Result<serde_json::Value, ClientError> {
        let resp = self
            .http
            .get(self.endpoint("/v1/openapi.json"))
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    /// Calls `GET /v1/paths`.
    pub async fn paths(&self) -> Result<PathsResponse, ClientError> {
        let tok = self.require_token()?;
        let resp = self
            .http
            .get(self.endpoint("/v1/paths"))
            .header(AUTHORIZATION, format!("Bearer {tok}"))
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    /// Calls `GET /v1/schemas`.
    pub async fn schemas(&self) -> Result<SchemasResponse, ClientError> {
        let tok = self.require_token()?;
        let resp = self
            .http
            .get(self.endpoint("/v1/schemas"))
            .header(AUTHORIZATION, format!("Bearer {tok}"))
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    /// Calls `GET /v1/grants`.
    pub async fn grants(&self) -> Result<GrantsResponse, ClientError> {
        let tok = self.require_token()?;
        let resp = self
            .http
            .get(self.endpoint("/v1/grants"))
            .header(AUTHORIZATION, format!("Bearer {tok}"))
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    /// Calls `POST /v1/events`.
    pub async fn emit_event(
        &self,
        body: &EmitEventRequest,
    ) -> Result<EmitEventResponse, ClientError> {
        let tok = self.require_token()?;
        let resp = self
            .http
            .post(self.endpoint("/v1/events"))
            .header(AUTHORIZATION, format!("Bearer {tok}"))
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .json(body)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    /// Calls `POST /v1/requests` with `deadline_ms` clamped to `1..=MAX_DEADLINE_MS`.
    pub async fn send_request(
        &self,
        body: &SubmitRequestBody,
    ) -> Result<RequestResponse, ClientError> {
        let tok = self.require_token()?;
        let mut clamped = body.clone();
        clamped.deadline_ms = clamp_deadline_ms(clamped.deadline_ms);
        let http_timeout =
            Duration::from_millis(clamped.deadline_ms.saturating_add(REQUEST_DEADLINE_GRACE_MS));
        let resp = self
            .http
            .post(self.endpoint("/v1/requests"))
            .header(AUTHORIZATION, format!("Bearer {tok}"))
            .timeout(http_timeout)
            .json(&clamped)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    /// Calls `POST /v1/approvals/{approval_id}`.
    pub async fn submit_approval(
        &self,
        approval_id: Uuid,
        body: &ApprovalDecisionRequest,
    ) -> Result<ApprovalDecisionResponse, ClientError> {
        let tok = self.require_token()?;
        let resp = self
            .http
            .post(self.endpoint(&format!("/v1/approvals/{approval_id}")))
            .header(AUTHORIZATION, format!("Bearer {tok}"))
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .json(body)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    /// Opens an authenticated SSE stream against `GET /v1/events`.
    pub async fn watch_events(&self, query: &EventStreamQuery) -> Result<EventStream, ClientError> {
        let tok = self.require_token()?;
        let resp = self
            .http
            .get(self.endpoint("/v1/events"))
            .header(AUTHORIZATION, format!("Bearer {tok}"))
            .header(ACCEPT, "text/event-stream")
            .query(query)
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let (_, bytes) = Self::read_bounded_bytes(resp).await?;
            return Err(decode_api_error(status, &bytes));
        }

        Ok(EventStream::new(resp.bytes_stream()))
    }
}

fn decode_api_error(status: StatusCode, body: &[u8]) -> ClientError {
    if let Ok(err) = serde_json::from_slice::<ApiErrorResponse>(body) {
        ClientError::Api {
            status: status.as_u16(),
            code: err.code,
            message: err.message,
        }
    } else {
        let text = String::from_utf8_lossy(body).trim().to_string();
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
pub struct EventStream {
    inner: RawByteStream,
    parser: SseParser,
    pending: std::collections::VecDeque<Result<SseMessage, ClientError>>,
    finished: bool,
}

impl EventStream {
    fn new<S>(stream: S) -> Self
    where
        S: Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Send + 'static,
    {
        Self {
            inner: Box::pin(stream),
            parser: SseParser::new(),
            pending: std::collections::VecDeque::new(),
            finished: false,
        }
    }

    /// Awaits the next decoded SSE message, or `None` when the server closes the stream.
    pub async fn next_message(&mut self) -> Option<Result<SseMessage, ClientError>> {
        self.next().await
    }
}

impl Stream for EventStream {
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
