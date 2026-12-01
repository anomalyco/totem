//! Authenticated Agent HTTP + SSE client for `totem-server` via `totem-protocol`.
//!
//! Enforces connect/request timeouts, bounded HTTP JSON bodies, and byte-buffered
//! UTF-8 SSE decoding with strict line and frame caps.

use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::{Stream, StreamExt};
use reqwest::header::{ACCEPT, AUTHORIZATION};
use reqwest::{Client, Response, StatusCode};
use thiserror::Error;
use totem_protocol::{
    ApiErrorResponse, EmitEventRequest, EmitEventResponse, EventFrame, EventStreamQuery,
    GrantsResponse, HealthResponse, PathsResponse, RequestResponse, SchemasResponse, StreamControl,
    SubmitRequestBody,
};

/// Maximum permitted request deadline in milliseconds (10 minutes).
pub const MAX_DEADLINE_MS: u64 = 600_000;
/// Maximum HTTP JSON response body size read into memory (16 MiB).
pub const MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum permitted byte length of a single SSE line (1 MiB).
pub const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;
/// Maximum permitted cumulative byte length of a single SSE frame's data payload (4 MiB).
pub const MAX_SSE_FRAME_BYTES: usize = 4 * 1024 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const REQUEST_DEADLINE_GRACE_MS: u64 = 15_000;

/// Clamps a request deadline into `1..=MAX_DEADLINE_MS`.
pub fn clamp_deadline_ms(deadline_ms: u64) -> u64 {
    deadline_ms.clamp(1, MAX_DEADLINE_MS)
}

/// Errors returned when communicating with `totem-server`.
#[derive(Debug, Error)]
pub enum McpClientError {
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

/// Decoded SSE frame from `totem-server`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseMessage {
    Control(StreamControl),
    Event(Box<EventFrame>),
}

/// Incremental byte-buffered SSE parser for Agent event subscriptions.
#[derive(Debug, Default)]
struct SseParser {
    buffer: Vec<u8>,
    event_type: Option<String>,
    data_lines: Vec<String>,
    frame_bytes: usize,
}

impl SseParser {
    fn push_bytes(&mut self, chunk: &[u8]) -> Vec<Result<SseMessage, String>> {
        let mut out = Vec::new();
        let mut remaining = chunk;

        while !remaining.is_empty() {
            if let Some(nl_pos) = remaining.iter().position(|&b| b == b'\n') {
                let segment = &remaining[..nl_pos];
                remaining = &remaining[nl_pos + 1..];

                if self.buffer.len().saturating_add(segment.len()) > MAX_SSE_LINE_BYTES {
                    self.buffer.clear();
                    self.reset_frame();
                    out.push(Err(format!(
                        "SSE line exceeded maximum size of {MAX_SSE_LINE_BYTES} bytes"
                    )));
                    continue;
                }

                self.buffer.extend_from_slice(segment);
                if self.buffer.last() == Some(&b'\r') {
                    self.buffer.pop();
                }
                let raw_line = std::mem::take(&mut self.buffer);
                if let Some(msg) = self.process_raw_line(&raw_line) {
                    out.push(msg);
                }
            } else {
                if self.buffer.len().saturating_add(remaining.len()) > MAX_SSE_LINE_BYTES {
                    self.buffer.clear();
                    self.reset_frame();
                    out.push(Err(format!(
                        "SSE line exceeded maximum size of {MAX_SSE_LINE_BYTES} bytes"
                    )));
                    break;
                }
                self.buffer.extend_from_slice(remaining);
                break;
            }
        }
        out
    }

    fn finish(&mut self) -> Vec<Result<SseMessage, String>> {
        let mut out = Vec::new();
        if !self.buffer.is_empty() {
            if self.buffer.last() == Some(&b'\r') {
                self.buffer.pop();
            }
            let raw_line = std::mem::take(&mut self.buffer);
            if let Some(msg) = self.process_raw_line(&raw_line) {
                out.push(msg);
            }
        }
        if let Some(msg) = self.dispatch_frame() {
            out.push(msg);
        }
        out
    }

    fn reset_frame(&mut self) {
        self.event_type = None;
        self.data_lines.clear();
        self.frame_bytes = 0;
    }

    fn process_raw_line(&mut self, raw_line: &[u8]) -> Option<Result<SseMessage, String>> {
        let line = match std::str::from_utf8(raw_line) {
            Ok(s) => s,
            Err(err) => {
                self.reset_frame();
                return Some(Err(format!("invalid UTF-8 in SSE line: {err}")));
            }
        };
        self.process_line(line)
    }

    fn process_line(&mut self, line: &str) -> Option<Result<SseMessage, String>> {
        if line.is_empty() {
            return self.dispatch_frame();
        }
        if line.starts_with(':') {
            return None;
        }
        let (field, raw_value) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => self.event_type = Some(raw_value.to_string()),
            "data" => {
                let next_bytes = self.frame_bytes.saturating_add(raw_value.len() + 1);
                if next_bytes > MAX_SSE_FRAME_BYTES {
                    self.reset_frame();
                    return Some(Err(format!(
                        "SSE frame exceeded maximum size of {MAX_SSE_FRAME_BYTES} bytes"
                    )));
                }
                self.frame_bytes = next_bytes;
                self.data_lines.push(raw_value.to_string());
            }
            _ => {}
        }
        None
    }

    fn dispatch_frame(&mut self) -> Option<Result<SseMessage, String>> {
        let event_type = self.event_type.take();
        self.frame_bytes = 0;
        if self.data_lines.is_empty() {
            return None;
        }
        let data = self.data_lines.join("\n");
        self.data_lines.clear();

        match event_type.as_deref() {
            Some("control") => Some(
                serde_json::from_str::<StreamControl>(&data)
                    .map(SseMessage::Control)
                    .map_err(|e| format!("failed to parse StreamControl: {e}")),
            ),
            Some("totem") => Some(
                serde_json::from_str::<EventFrame>(&data)
                    .map(|f| SseMessage::Event(Box::new(f)))
                    .map_err(|e| format!("failed to parse EventFrame: {e}")),
            ),
            _ => {
                if let Ok(frame) = serde_json::from_str::<EventFrame>(&data) {
                    Some(Ok(SseMessage::Event(Box::new(frame))))
                } else if let Ok(ctrl) = serde_json::from_str::<StreamControl>(&data) {
                    Some(Ok(SseMessage::Control(ctrl)))
                } else {
                    Some(Err(format!("unrecognized SSE frame: {data}")))
                }
            }
        }
    }
}

type RawByteStream = Pin<Box<dyn Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Send>>;

/// Decoded SSE stream from `GET /v1/events`.
pub struct AgentEventStream {
    inner: RawByteStream,
    parser: SseParser,
    pending: VecDeque<Result<SseMessage, McpClientError>>,
    finished: bool,
}

impl AgentEventStream {
    fn new<S>(stream: S) -> Self
    where
        S: Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Send + 'static,
    {
        Self {
            inner: Box::pin(stream),
            parser: SseParser::default(),
            pending: VecDeque::new(),
            finished: false,
        }
    }

    pub async fn next_message(&mut self) -> Option<Result<SseMessage, McpClientError>> {
        self.next().await
    }
}

impl Stream for AgentEventStream {
    type Item = Result<SseMessage, McpClientError>;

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
                        this.pending.push_back(parsed.map_err(McpClientError::Sse));
                    }
                }
                Poll::Ready(Some(Err(err))) => {
                    this.finished = true;
                    return Poll::Ready(Some(Err(McpClientError::Transport(err))));
                }
                Poll::Ready(None) => {
                    this.finished = true;
                    for parsed in this.parser.finish() {
                        this.pending.push_back(parsed.map_err(McpClientError::Sse));
                    }
                }
            }
        }
    }
}

/// Authenticated HTTP + SSE client bound to an `Agent` capability token.
#[derive(Debug, Clone)]
pub struct AgentClient {
    base_url: String,
    token: String,
    http: Client,
}

impl AgentClient {
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Self {
        let http = Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token: token.into(),
            http,
        }
    }

    fn endpoint(&self, suffix: &str) -> String {
        format!("{}{suffix}", self.base_url)
    }

    fn auth_header(&self) -> String {
        format!("Bearer {}", self.token)
    }

    async fn read_bounded_bytes(resp: Response) -> Result<(StatusCode, Vec<u8>), McpClientError> {
        let status = resp.status();
        if let Some(len) = resp.content_length() {
            if len > MAX_HTTP_RESPONSE_BYTES as u64 {
                return Err(McpClientError::Decode(format!(
                    "response body length {len} exceeds maximum allowed {MAX_HTTP_RESPONSE_BYTES} bytes"
                )));
            }
        }
        let mut stream = resp.bytes_stream();
        let mut buf = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if buf.len().saturating_add(chunk.len()) > MAX_HTTP_RESPONSE_BYTES {
                return Err(McpClientError::Decode(format!(
                    "response body exceeded maximum allowed {MAX_HTTP_RESPONSE_BYTES} bytes"
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok((status, buf))
    }

    async fn parse_json<T: serde::de::DeserializeOwned>(
        resp: Response,
    ) -> Result<T, McpClientError> {
        let (status, bytes) = Self::read_bounded_bytes(resp).await?;
        if !status.is_success() {
            return Err(decode_api_error(status, &bytes));
        }
        serde_json::from_slice(&bytes).map_err(|e| McpClientError::Decode(e.to_string()))
    }

    pub async fn health(&self) -> Result<HealthResponse, McpClientError> {
        let resp = self
            .http
            .get(self.endpoint("/v1/health"))
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn list_paths(&self) -> Result<PathsResponse, McpClientError> {
        let resp = self
            .http
            .get(self.endpoint("/v1/paths"))
            .header(AUTHORIZATION, self.auth_header())
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn list_schemas(&self) -> Result<SchemasResponse, McpClientError> {
        let resp = self
            .http
            .get(self.endpoint("/v1/schemas"))
            .header(AUTHORIZATION, self.auth_header())
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn get_grants(&self) -> Result<GrantsResponse, McpClientError> {
        let resp = self
            .http
            .get(self.endpoint("/v1/grants"))
            .header(AUTHORIZATION, self.auth_header())
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn emit_event(
        &self,
        body: &EmitEventRequest,
    ) -> Result<EmitEventResponse, McpClientError> {
        let resp = self
            .http
            .post(self.endpoint("/v1/events"))
            .header(AUTHORIZATION, self.auth_header())
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .json(body)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn send_request(
        &self,
        body: &SubmitRequestBody,
    ) -> Result<RequestResponse, McpClientError> {
        let mut clamped = body.clone();
        clamped.deadline_ms = clamp_deadline_ms(clamped.deadline_ms);
        let http_timeout =
            Duration::from_millis(clamped.deadline_ms.saturating_add(REQUEST_DEADLINE_GRACE_MS));
        let resp = self
            .http
            .post(self.endpoint("/v1/requests"))
            .header(AUTHORIZATION, self.auth_header())
            .timeout(http_timeout)
            .json(&clamped)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    /// Opens an authenticated SSE stream (the server enforces `SubscriberClass::Agent`
    /// authoritatively from the principal's registration).
    pub async fn watch_agent_events(
        &self,
        path_glob: &str,
        schema: &str,
        include_retained: bool,
    ) -> Result<AgentEventStream, McpClientError> {
        let query = EventStreamQuery {
            path_glob: Some(path_glob.to_string()),
            schema: Some(schema.to_string()),
            delivery: Some("latest".to_string()),
            capacity: Some(64),
            include_retained: Some(include_retained),
        };
        let resp = self
            .http
            .get(self.endpoint("/v1/events"))
            .header(AUTHORIZATION, self.auth_header())
            .header(ACCEPT, "text/event-stream")
            .query(&query)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let (_, bytes) = Self::read_bounded_bytes(resp).await?;
            return Err(decode_api_error(status, &bytes));
        }
        Ok(AgentEventStream::new(resp.bytes_stream()))
    }
}

fn decode_api_error(status: StatusCode, body: &[u8]) -> McpClientError {
    if let Ok(err) = serde_json::from_slice::<ApiErrorResponse>(body) {
        McpClientError::Api {
            status: status.as_u16(),
            code: err.code,
            message: err.message,
        }
    } else {
        let text = String::from_utf8_lossy(body).trim().to_string();
        McpClientError::Api {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_parser_decodes_split_multibyte_utf8_cleanly() {
        let ctrl = StreamControl::Revoked {
            reason: "revoked € 日本語 🚀".to_string(),
        };
        let payload = serde_json::to_string(&ctrl).unwrap();
        let full = format!("event: control\ndata: {payload}\n\n");
        let raw = full.as_bytes();
        let split_at = full.find('🚀').unwrap() + 1;

        let mut parser = SseParser::default();
        let mut out = parser.push_bytes(&raw[..split_at]);
        out.extend(parser.push_bytes(&raw[split_at..]));
        out.extend(parser.finish());

        assert_eq!(out.len(), 1);
        assert_eq!(out[0].as_ref().unwrap(), &SseMessage::Control(ctrl));
    }

    #[test]
    fn sse_parser_rejects_oversized_line() {
        let mut parser = SseParser::default();
        let oversized = vec![b'x'; MAX_SSE_LINE_BYTES + 8];
        let out = parser.push_bytes(&oversized);
        assert_eq!(out.len(), 1);
        assert!(out[0].is_err());
    }
}
