//! Host-owned push streams (Server-Sent Events and WebSocket) for `[http] stream` plugins.
//!
//! A plugin codec never opens sockets and never sees secrets. The host owns the long-lived
//! connection, resolves `secret://` headers, query pairs and auth from the vault, enforces the
//! manifest's capability rules and DNS-pinned SSRF checks, caps every frame at 64 KiB, and
//! reconnects with exponential backoff when a connection drops.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use wrath_adapter_vault::egress::{EgressOptions, HttpAuth, UnsetSecret};
use wrath_adapter_vault::{
    find_secret_placeholders, manifest_allows_host, normalize_secret_name, redact_str,
    validate_resolved_ip, SecretKind, VaultStore,
};
use wrath_core::{AdapterManifest, SandboxCapability, SecretMode};
use url::Url;

use crate::manifest::StreamKind;
use crate::tcp::ReconnectBackoff;

/// The largest pushed event or WebSocket message accepted by the host (64 KiB).
pub const MAX_PUSH_FRAME_BYTES: usize = 64 * 1024;
/// RFC 6455 §5.5 maximum payload size for WebSocket control frames (Close, Ping, Pong).
pub const MAX_WS_CONTROL_PAYLOAD_BYTES: usize = 125;
/// The largest HTTP response header block accepted on handshake (16 KiB).
pub const MAX_PUSH_HEADER_BYTES: usize = 16 * 1024;
/// The first reconnect delay after a dropped or failed push stream.
pub const INITIAL_PUSH_BACKOFF: Duration = Duration::from_millis(200);
/// The longest reconnect delay after repeated failures.
pub const MAX_PUSH_BACKOFF: Duration = Duration::from_secs(30);
/// How long connecting and completing the stream handshake may take.
pub const PUSH_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum time allowed for writing a WebSocket control frame (Pong or Close).
pub const PUSH_CONTROL_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// One pushed frame delivered by a host-owned SSE or WebSocket stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushFrame {
    /// Device IPv4 address for LAN plugins, or `None` for cloud plugins.
    pub host: Option<String>,
    /// Optional SSE `event:` name, if the server sent one.
    pub event: Option<String>,
    /// Raw frame bytes (SSE `data:` payload or WebSocket message), capped at 64 KiB.
    pub data: Vec<u8>,
}

/// Why a push stream could not connect or read a frame.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PushError {
    #[error("the plugin may not open this stream: {0}")]
    Denied(String),
    #[error("the pushed event exceeded {MAX_PUSH_FRAME_BYTES} bytes")]
    FrameTooLarge,
    #[error("the stream sent an unexpected response: {0}")]
    Protocol(String),
    #[error("the stream connection timed out")]
    Timeout,
    #[error("the stream connection failed: {0}")]
    Io(String),
    #[error("{0}")]
    Unsupported(String),
}

/// One parsed Server-Sent Event dispatched on a blank line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: Vec<u8>,
}

/// Pure, bounded WHATWG Server-Sent Events parser.
#[derive(Debug, Clone)]
pub struct SseParser {
    event: Option<String>,
    data: Vec<u8>,
    has_data: bool,
    max_bytes: usize,
}

impl SseParser {
    /// Creates a parser enforcing `max_bytes` (capped at [`MAX_PUSH_FRAME_BYTES`]).
    pub fn new(max_bytes: usize) -> Self {
        Self {
            event: None,
            data: Vec::new(),
            has_data: false,
            max_bytes: max_bytes.min(MAX_PUSH_FRAME_BYTES),
        }
    }

    /// Feeds one line (without trailing `\r` or `\n`). Returns `Ok(Some(event))`
    /// when a blank line dispatches an event.
    pub fn feed_line(&mut self, line: &str) -> Result<Option<SseEvent>, PushError> {
        if line.is_empty() {
            let event = self.event.take();
            if self.has_data {
                self.has_data = false;
                let data = std::mem::take(&mut self.data);
                return Ok(Some(SseEvent { event, data }));
            }
            return Ok(None);
        }
        if line.starts_with(':') {
            return Ok(None);
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "data" => {
                let extra = usize::from(self.has_data) + value.len();
                if self.data.len().saturating_add(extra) > self.max_bytes {
                    self.event = None;
                    self.data.clear();
                    self.has_data = false;
                    return Err(PushError::FrameTooLarge);
                }
                if self.has_data {
                    self.data.push(b'\n');
                }
                self.data.extend_from_slice(value.as_bytes());
                self.has_data = true;
            }
            "event" => {
                let capped: String = value.chars().take(256).collect();
                self.event = Some(capped);
            }
            _ => {}
        }
        Ok(None)
    }
}

/// Everything needed to open one host-owned push stream.
#[derive(Clone)]
pub struct PushStreamSpec {
    pub kind: StreamKind,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub host: Option<String>,
    pub manifest: AdapterManifest,
    pub options: EgressOptions,
    pub vault: Arc<VaultStore>,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl PushStreamSpec {
    /// Creates a spec with default reconnect backoff bounds.
    pub fn new(
        kind: StreamKind,
        url: String,
        headers: Vec<(String, String)>,
        host: Option<String>,
        manifest: AdapterManifest,
        options: EgressOptions,
        vault: Arc<VaultStore>,
    ) -> Self {
        Self {
            kind,
            url,
            headers,
            host,
            manifest,
            options,
            vault,
            initial_backoff: INITIAL_PUSH_BACKOFF,
            max_backoff: MAX_PUSH_BACKOFF,
        }
    }
}

/// A validated, DNS-pinned, secret-resolved push stream request ready to dial.
#[derive(Debug, Clone)]
pub struct ResolvedPushTarget {
    pub addr: SocketAddr,
    pub host_header: String,
    pub path_and_query: String,
    pub headers: Vec<(String, String)>,
    pub is_tls: bool,
    secrets_for_redaction: Vec<String>,
}

impl ResolvedPushTarget {
    fn redact(&self, text: &str) -> String {
        let slices: Vec<&[u8]> = self
            .secrets_for_redaction
            .iter()
            .map(String::as_bytes)
            .collect();
        redact_str(text, &slices)
    }
}

fn manifest_allows_secret(manifest: &AdapterManifest, secret_name: &str) -> bool {
    let want = format!("secret://{secret_name}");
    manifest.sandbox.iter().any(|cap| match cap {
        SandboxCapability::Secret(SecretMode::OpaqueHandle { handle })
        | SandboxCapability::Secret(SecretMode::DirectLocalOnly { handle }) => {
            handle == &want || handle == secret_name
        }
        _ => false,
    })
}

fn resolve_secret_value(
    manifest: &AdapterManifest,
    vault: &VaultStore,
    options: &EgressOptions,
    secret_name: &str,
    dest_host: &str,
    is_tls: bool,
) -> Result<Option<String>, PushError> {
    if !is_tls && !options.allow_cleartext_secrets {
        return Err(PushError::Denied(
            "secrets cannot be sent over an unencrypted connection without cleartext permission"
                .to_string(),
        ));
    }
    let normalized =
        normalize_secret_name(secret_name).map_err(|e| PushError::Denied(e.to_string()))?;
    if !manifest_allows_secret(manifest, normalized) {
        return Err(PushError::Denied(format!(
            "secret '{normalized}' was not declared by this plugin"
        )));
    }
    let entry = vault
        .get(&manifest.principal, normalized)
        .map_err(|e| PushError::Denied(e.to_string()))?;
    let Some(entry) = entry else {
        return match options.unset_secret {
            UnsetSecret::Omit => Ok(None),
            UnsetSecret::Refuse => Err(PushError::Denied(format!(
                "secret '{normalized}' is not set"
            ))),
        };
    };
    if matches!(entry.metadata.kind, SecretKind::HmacSigningKey) {
        return Err(PushError::Denied(format!(
            "secret '{normalized}' is a signing key and cannot be sent in headers"
        )));
    }
    if !entry.metadata.allows_host(dest_host) {
        return Err(PushError::Denied(format!(
            "secret '{normalized}' is not allowed for host '{dest_host}'"
        )));
    }
    if let Some(expires_at) = entry.metadata.expires_at {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        if expires_at.timestamp() <= now_secs {
            return Err(PushError::Denied(format!(
                "secret '{normalized}' has expired"
            )));
        }
    }
    let text = entry
        .value
        .as_str()
        .map_err(|e| PushError::Denied(e.to_string()))?
        .to_string();
    if text.contains(['\r', '\n']) {
        return Err(PushError::Denied(
            "secret value contains invalid line breaks".to_string(),
        ));
    }
    Ok(Some(text))
}

/// Validates capabilities, resolves `secret://` placeholders via the vault, and DNS-pins the
/// destination address before opening any socket.
pub async fn resolve_push_target(spec: &PushStreamSpec) -> Result<ResolvedPushTarget, PushError> {
    spec.manifest
        .validate()
        .map_err(|e| PushError::Denied(e.to_string()))?;

    let mut parsed =
        Url::parse(&spec.url).map_err(|e| PushError::Denied(format!("invalid stream URL: {e}")))?;
    let is_tls = match (spec.kind, parsed.scheme()) {
        (StreamKind::Sse, "http") => false,
        (StreamKind::Sse, "https") => true,
        (StreamKind::Ws, "ws" | "http") => false,
        (StreamKind::Ws, "wss" | "https") => true,
        (_, other) => {
            return Err(PushError::Denied(format!(
                "unsupported stream scheme '{other}'"
            )));
        }
    };
    let host_str = parsed
        .host_str()
        .ok_or_else(|| PushError::Denied("stream URL has no host".to_string()))?
        .to_string();
    if !manifest_allows_host(&spec.manifest.sandbox, &host_str) {
        return Err(PushError::Denied(format!(
            "host '{host_str}' is outside the ranges this plugin may reach"
        )));
    }
    let default_port = if is_tls { 443 } else { 80 };
    let port = parsed.port().unwrap_or(default_port);

    let mut secrets_for_redaction = Vec::new();

    // Resolve `secret://` placeholders in query pairs (whole-value form, matching EgressBroker).
    if parsed.query().is_some() {
        let existing: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let mut resolved_query = Vec::with_capacity(existing.len());
        for (k, v) in existing {
            if let Some(secret_name) = v.strip_prefix("secret://") {
                if let Some(val) = resolve_secret_value(
                    &spec.manifest,
                    &spec.vault,
                    &spec.options,
                    secret_name,
                    &host_str,
                    is_tls,
                )? {
                    secrets_for_redaction.push(val.clone());
                    resolved_query.push((k, val));
                }
            } else {
                resolved_query.push((k, v));
            }
        }
        parsed.set_query(None);
        if !resolved_query.is_empty() {
            parsed.query_pairs_mut().extend_pairs(resolved_query);
        }
    }

    // Resolve `secret://` placeholders in headers.
    let mut resolved_headers = Vec::with_capacity(spec.headers.len() + 1);
    for (name, value) in &spec.headers {
        if name.contains(['\r', '\n']) || value.contains(['\r', '\n']) {
            return Err(PushError::Denied(
                "header contains invalid line breaks".to_string(),
            ));
        }
        let placeholders =
            find_secret_placeholders(value).map_err(|e| PushError::Denied(e.to_string()))?;
        if placeholders.is_empty() {
            resolved_headers.push((name.clone(), value.clone()));
            continue;
        }
        let mut out = String::with_capacity(value.len());
        let mut cursor = 0usize;
        let mut omitted = false;
        for (start, end, secret_name) in placeholders {
            out.push_str(&value[cursor..start]);
            match resolve_secret_value(
                &spec.manifest,
                &spec.vault,
                &spec.options,
                &secret_name,
                &host_str,
                is_tls,
            )? {
                Some(secret_val) => {
                    secrets_for_redaction.push(secret_val.clone());
                    out.push_str(&secret_val);
                }
                None => {
                    omitted = true;
                    break;
                }
            }
            cursor = end;
        }
        if !omitted {
            out.push_str(&value[cursor..]);
            resolved_headers.push((name.clone(), out));
        }
    }

    // Resolve host-owned Basic / Bearer auth if configured.
    if let Some(auth) = &spec.options.auth {
        match auth {
            HttpAuth::Raw { secret } => {
                if let Some(val) = resolve_secret_value(
                    &spec.manifest,
                    &spec.vault,
                    &spec.options,
                    secret,
                    &host_str,
                    is_tls,
                )? {
                    secrets_for_redaction.push(val.clone());
                    resolved_headers.push(("Authorization".to_string(), val));
                }
            }
            HttpAuth::Bearer { secret } => {
                if let Some(val) = resolve_secret_value(
                    &spec.manifest,
                    &spec.vault,
                    &spec.options,
                    secret,
                    &host_str,
                    is_tls,
                )? {
                    secrets_for_redaction.push(val.clone());
                    resolved_headers.push(("Authorization".to_string(), format!("Bearer {val}")));
                }
            }
            HttpAuth::Basic { user, secret } => {
                if let Some(val) = resolve_secret_value(
                    &spec.manifest,
                    &spec.vault,
                    &spec.options,
                    secret,
                    &host_str,
                    is_tls,
                )? {
                    secrets_for_redaction.push(val.clone());
                    let encoded = base64_encode(format!("{user}:{val}").as_bytes());
                    resolved_headers
                        .push(("Authorization".to_string(), format!("Basic {encoded}")));
                }
            }
            HttpAuth::Digest { .. } => {
                return Err(PushError::Unsupported(
                    "HTTP digest auth is not supported for push streams".to_string(),
                ));
            }
        }
    }

    // DNS-pinned SSRF check: validate every resolved IP against the sandbox before connecting.
    let pinned_ip: IpAddr = if let Ok(ip) = host_str.parse::<IpAddr>() {
        validate_resolved_ip(&spec.manifest.sandbox, &host_str, ip)
            .map_err(|e| PushError::Denied(e.to_string()))?;
        ip
    } else {
        let resolved = tokio::net::lookup_host((host_str.as_str(), port))
            .await
            .map_err(|e| PushError::Io(format!("could not resolve {host_str}: {e}")))?;
        let mut chosen = None;
        for addr in resolved {
            validate_resolved_ip(&spec.manifest.sandbox, &host_str, addr.ip())
                .map_err(|e| PushError::Denied(e.to_string()))?;
            if chosen.is_none() {
                chosen = Some(addr.ip());
            }
        }
        chosen.ok_or_else(|| PushError::Io(format!("no addresses found for {host_str}")))?
    };

    let host_header = if port == default_port {
        host_str
    } else {
        format!("{host_str}:{port}")
    };
    let path_and_query = match parsed.query() {
        Some(q) if !q.is_empty() => format!("{}?{q}", parsed.path()),
        _ => parsed.path().to_string(),
    };

    Ok(ResolvedPushTarget {
        addr: SocketAddr::new(pinned_ip, port),
        host_header,
        path_and_query,
        headers: resolved_headers,
        is_tls,
        secrets_for_redaction,
    })
}

async fn read_http_headers<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<(u16, Vec<(String, String)>), PushError> {
    let mut total = 0usize;
    let status_line = read_bounded_line(reader, MAX_PUSH_HEADER_BYTES, &mut total).await?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| PushError::Protocol("missing HTTP status code".to_string()))?;

    let mut headers = Vec::new();
    loop {
        let line = read_bounded_line(reader, MAX_PUSH_HEADER_BYTES, &mut total).await?;
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), val.trim().to_string()));
        }
    }
    Ok((status, headers))
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_total: usize,
    total: &mut usize,
) -> Result<String, PushError> {
    let mut line = Vec::new();
    loop {
        let buf = reader
            .fill_buf()
            .await
            .map_err(|e| PushError::Io(e.to_string()))?;
        if buf.is_empty() {
            return Err(PushError::Io(
                "connection closed while reading headers".to_string(),
            ));
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            *total = total.saturating_add(pos + 1);
            if *total > max_total {
                return Err(PushError::Protocol(
                    "HTTP response headers exceeded 16 KiB".to_string(),
                ));
            }
            line.extend_from_slice(&buf[..pos]);
            reader.consume(pos + 1);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return String::from_utf8(line)
                .map_err(|_| PushError::Protocol("HTTP header is not UTF-8".to_string()));
        }
        let n = buf.len();
        *total = total.saturating_add(n);
        if *total > max_total {
            reader.consume(n);
            return Err(PushError::Protocol(
                "HTTP response headers exceeded 16 KiB".to_string(),
            ));
        }
        line.extend_from_slice(buf);
        reader.consume(n);
    }
}

/// Reads an HTTP body stream (either chunked or identity) and yields decoded lines to `SseParser`.
async fn pump_sse_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    chunked: bool,
    host: Option<String>,
    tx: &mpsc::Sender<PushFrame>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<usize, PushError> {
    let mut parser = SseParser::new(MAX_PUSH_FRAME_BYTES);
    let mut delivered = 0usize;
    let mut line_buf: Vec<u8> = Vec::new();
    let max_line = MAX_PUSH_FRAME_BYTES + 64;

    let push_chunk = |bytes: &[u8],
                      parser: &mut SseParser,
                      line_buf: &mut Vec<u8>,
                      out: &mut Vec<PushFrame>|
     -> Result<(), PushError> {
        for &b in bytes {
            if b == b'\n' {
                if line_buf.last() == Some(&b'\r') {
                    line_buf.pop();
                }
                let text = std::str::from_utf8(line_buf)
                    .map_err(|_| PushError::Protocol("SSE line is not valid UTF-8".to_string()))?;
                if let Some(ev) = parser.feed_line(text)? {
                    out.push(PushFrame {
                        host: host.clone(),
                        event: ev.event,
                        data: ev.data,
                    });
                }
                line_buf.clear();
            } else {
                if line_buf.len() >= max_line {
                    return Err(PushError::FrameTooLarge);
                }
                line_buf.push(b);
            }
        }
        Ok(())
    };

    if chunked {
        loop {
            let mut size_total = 0usize;
            let size_line = tokio::select! {
                biased;
                _ = shutdown.changed() => return Ok(delivered),
                res = read_bounded_line(reader, 1024, &mut size_total) => res?,
            };
            let hex = size_line.split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(hex, 16)
                .map_err(|_| PushError::Protocol("invalid chunk size".to_string()))?;
            if chunk_len == 0 {
                return Ok(delivered);
            }
            let mut remaining = chunk_len;
            let mut scratch = [0u8; 4096];
            while remaining > 0 {
                let want = remaining.min(scratch.len());
                let n = tokio::select! {
                    biased;
                    _ = shutdown.changed() => return Ok(delivered),
                    res = reader.read(&mut scratch[..want]) => {
                        res.map_err(|e| PushError::Io(e.to_string()))?
                    }
                };
                if n == 0 {
                    return Err(PushError::Io("connection closed mid-chunk".to_string()));
                }
                remaining -= n;
                let mut frames = Vec::new();
                push_chunk(&scratch[..n], &mut parser, &mut line_buf, &mut frames)?;
                for frame in frames {
                    if tx.send(frame).await.is_err() {
                        return Ok(delivered);
                    }
                    delivered += 1;
                }
            }
            // Consume trailing `\r\n` after chunk data.
            let mut crlf_total = 0usize;
            let _ = tokio::select! {
                biased;
                _ = shutdown.changed() => return Ok(delivered),
                res = read_bounded_line(reader, 64, &mut crlf_total) => res?,
            };
        }
    } else {
        let mut scratch = [0u8; 4096];
        loop {
            let n = tokio::select! {
                biased;
                _ = shutdown.changed() => return Ok(delivered),
                res = reader.read(&mut scratch) => {
                    res.map_err(|e| PushError::Io(e.to_string()))?
                }
            };
            if n == 0 {
                return Ok(delivered);
            }
            let mut frames = Vec::new();
            push_chunk(&scratch[..n], &mut parser, &mut line_buf, &mut frames)?;
            for frame in frames {
                if tx.send(frame).await.is_err() {
                    return Ok(delivered);
                }
                delivered += 1;
            }
        }
    }
}

async fn connect_and_stream_sse(
    resolved: &ResolvedPushTarget,
    host: Option<String>,
    tx: &mpsc::Sender<PushFrame>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<usize, PushError> {
    if resolved.is_tls {
        return Err(PushError::Unsupported(
            "TLS push streams are not enabled in this build".to_string(),
        ));
    }
    let stream = tokio::time::timeout(PUSH_CONNECT_TIMEOUT, TcpStream::connect(resolved.addr))
        .await
        .map_err(|_| PushError::Timeout)?
        .map_err(|e| PushError::Io(resolved.redact(&e.to_string())))?;
    let _ = stream.set_nodelay(true);
    let mut reader = BufReader::new(stream);

    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n",
        resolved.path_and_query, resolved.host_header
    );
    for (k, v) in &resolved.headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    tokio::time::timeout(PUSH_CONNECT_TIMEOUT, async {
        reader
            .get_mut()
            .write_all(req.as_bytes())
            .await
            .map_err(|e| PushError::Io(resolved.redact(&e.to_string())))?;
        reader
            .get_mut()
            .flush()
            .await
            .map_err(|e| PushError::Io(resolved.redact(&e.to_string())))?;
        Ok::<(), PushError>(())
    })
    .await
    .map_err(|_| PushError::Timeout)??;

    let (status, headers) =
        tokio::time::timeout(PUSH_CONNECT_TIMEOUT, read_http_headers(&mut reader))
            .await
            .map_err(|_| PushError::Timeout)??;
    if !(200..300).contains(&status) {
        return Err(PushError::Protocol(format!("HTTP {status}")));
    }
    let chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    pump_sse_body(&mut reader, chunked, host, tx, shutdown).await
}

async fn write_ws_masked_frame<W: AsyncWrite + Unpin>(
    stream: &mut W,
    opcode: u8,
    payload: &[u8],
) -> Result<(), PushError> {
    write_ws_masked_frame_with_timeout(stream, opcode, payload, PUSH_CONTROL_WRITE_TIMEOUT).await
}

async fn write_ws_masked_frame_with_timeout<W: AsyncWrite + Unpin>(
    stream: &mut W,
    opcode: u8,
    payload: &[u8],
    timeout: Duration,
) -> Result<(), PushError> {
    let opcode = opcode & 0x0F;
    if opcode >= 0x8 && payload.len() > MAX_WS_CONTROL_PAYLOAD_BYTES {
        return Err(PushError::Protocol(format!(
            "WebSocket control frame exceeds {MAX_WS_CONTROL_PAYLOAD_BYTES} bytes"
        )));
    }
    if payload.len() > MAX_PUSH_FRAME_BYTES {
        return Err(PushError::FrameTooLarge);
    }
    let mask = random_mask_key();
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | opcode);
    if payload.len() < 126 {
        frame.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= usize::from(u16::MAX) {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    tokio::time::timeout(timeout, async {
        stream
            .write_all(&frame)
            .await
            .map_err(|e| PushError::Io(e.to_string()))?;
        stream
            .flush()
            .await
            .map_err(|e| PushError::Io(e.to_string()))?;
        Ok::<(), PushError>(())
    })
    .await
    .map_err(|_| PushError::Timeout)??;
    Ok(())
}

async fn read_ws_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<(bool, u8, Vec<u8>)>, PushError> {
    let mut hdr = [0u8; 2];
    let mut got = 0usize;
    while got < 2 {
        let n = reader
            .read(&mut hdr[got..])
            .await
            .map_err(|e| PushError::Io(e.to_string()))?;
        if n == 0 {
            if got == 0 {
                return Ok(None);
            }
            return Err(PushError::Io("connection closed mid-frame".to_string()));
        }
        got += n;
    }
    let fin = (hdr[0] & 0x80) != 0;
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let len_code = hdr[1] & 0x7F;
    if opcode >= 0x8 {
        if !fin {
            return Err(PushError::Protocol(
                "fragmented WebSocket control frame".to_string(),
            ));
        }
        if usize::from(len_code) > MAX_WS_CONTROL_PAYLOAD_BYTES {
            return Err(PushError::Protocol(format!(
                "WebSocket control frame exceeds {MAX_WS_CONTROL_PAYLOAD_BYTES} bytes"
            )));
        }
    }
    let payload_len: usize = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0u8; 2];
            reader
                .read_exact(&mut ext)
                .await
                .map_err(|e| PushError::Io(e.to_string()))?;
            usize::from(u16::from_be_bytes(ext))
        }
        _ => {
            let mut ext = [0u8; 8];
            reader
                .read_exact(&mut ext)
                .await
                .map_err(|e| PushError::Io(e.to_string()))?;
            let raw = u64::from_be_bytes(ext);
            if raw > max_bytes as u64 {
                return Err(PushError::FrameTooLarge);
            }
            raw as usize
        }
    };
    if payload_len > max_bytes {
        return Err(PushError::FrameTooLarge);
    }
    let mask = if masked {
        let mut key = [0u8; 4];
        reader
            .read_exact(&mut key)
            .await
            .map_err(|e| PushError::Io(e.to_string()))?;
        Some(key)
    } else {
        None
    };
    let mut data = vec![0u8; payload_len];
    reader
        .read_exact(&mut data)
        .await
        .map_err(|e| PushError::Io(e.to_string()))?;
    if let Some(key) = mask {
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= key[i % 4];
        }
    }
    Ok(Some((fin, opcode, data)))
}

#[derive(Debug, Default)]
struct WsFragmentAssembler {
    in_fragment: bool,
    pending: Vec<u8>,
}

impl WsFragmentAssembler {
    fn push(
        &mut self,
        fin: bool,
        opcode: u8,
        data: Vec<u8>,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, PushError> {
        match opcode {
            // Text or Binary start frame
            0x1 | 0x2 => {
                if self.in_fragment {
                    return Err(PushError::Protocol(
                        "unexpected WebSocket data frame while a fragmented message is in progress"
                            .to_string(),
                    ));
                }
                if data.len() > max_bytes {
                    return Err(PushError::FrameTooLarge);
                }
                if fin {
                    Ok(Some(data))
                } else {
                    self.in_fragment = true;
                    self.pending = data;
                    Ok(None)
                }
            }
            // Continuation frame
            0x0 => {
                if !self.in_fragment {
                    return Err(PushError::Protocol(
                        "unexpected WebSocket continuation frame without a starting frame"
                            .to_string(),
                    ));
                }
                if self.pending.len().saturating_add(data.len()) > max_bytes {
                    return Err(PushError::FrameTooLarge);
                }
                self.pending.extend_from_slice(&data);
                if fin {
                    self.in_fragment = false;
                    Ok(Some(std::mem::take(&mut self.pending)))
                } else {
                    Ok(None)
                }
            }
            _ => Ok(None),
        }
    }
}

async fn connect_and_stream_ws(
    resolved: &ResolvedPushTarget,
    host: Option<String>,
    tx: &mpsc::Sender<PushFrame>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<usize, PushError> {
    if resolved.is_tls {
        return Err(PushError::Unsupported(
            "TLS push streams are not enabled in this build".to_string(),
        ));
    }
    let stream = tokio::time::timeout(PUSH_CONNECT_TIMEOUT, TcpStream::connect(resolved.addr))
        .await
        .map_err(|_| PushError::Timeout)?
        .map_err(|e| PushError::Io(resolved.redact(&e.to_string())))?;
    let _ = stream.set_nodelay(true);
    let mut reader = BufReader::new(stream);

    let key_bytes = random_nonce_16();
    let ws_key = base64_encode(&key_bytes);
    let expected_accept = ws_accept_key(&ws_key);

    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n",
        resolved.path_and_query, resolved.host_header, ws_key
    );
    for (k, v) in &resolved.headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    tokio::time::timeout(PUSH_CONNECT_TIMEOUT, async {
        reader
            .get_mut()
            .write_all(req.as_bytes())
            .await
            .map_err(|e| PushError::Io(resolved.redact(&e.to_string())))?;
        reader
            .get_mut()
            .flush()
            .await
            .map_err(|e| PushError::Io(resolved.redact(&e.to_string())))?;
        Ok::<(), PushError>(())
    })
    .await
    .map_err(|_| PushError::Timeout)??;

    let (status, headers) =
        tokio::time::timeout(PUSH_CONNECT_TIMEOUT, read_http_headers(&mut reader))
            .await
            .map_err(|_| PushError::Timeout)??;
    if status != 101 {
        return Err(PushError::Protocol(format!(
            "expected HTTP 101 Switching Protocols, got HTTP {status}"
        )));
    }
    let accept_ok = headers
        .iter()
        .find(|(k, _)| k == "sec-websocket-accept")
        .is_some_and(|(_, v)| v.trim() == expected_accept);
    if !accept_ok {
        return Err(PushError::Protocol(
            "invalid Sec-WebSocket-Accept header".to_string(),
        ));
    }

    let mut delivered = 0usize;
    let mut fragments = WsFragmentAssembler::default();
    loop {
        let next = tokio::select! {
            biased;
            _ = shutdown.changed() => {
                let _ = write_ws_masked_frame(reader.get_mut(), 0x8, &[]).await;
                return Ok(delivered);
            }
            res = read_ws_frame(&mut reader, MAX_PUSH_FRAME_BYTES) => res?,
        };
        let Some((fin, opcode, data)) = next else {
            return Ok(delivered);
        };
        match opcode {
            // Text, Binary, or Continuation frame
            0x0..=0x2 => {
                if let Some(message) = fragments.push(fin, opcode, data, MAX_PUSH_FRAME_BYTES)? {
                    if tx
                        .send(PushFrame {
                            host: host.clone(),
                            event: None,
                            data: message,
                        })
                        .await
                        .is_err()
                    {
                        return Ok(delivered);
                    }
                    delivered += 1;
                }
            }
            // Ping -> reply with Pong
            0x9 => {
                write_ws_masked_frame(reader.get_mut(), 0xA, &data).await?;
            }
            // Pong
            0xA => {}
            // Close
            0x8 => {
                let _ = write_ws_masked_frame(reader.get_mut(), 0x8, &[]).await;
                return Ok(delivered);
            }
            _ => {}
        }
    }
}

/// Spawns a host-owned push stream task that reconnects with exponential backoff until
/// `shutdown` fires or the receiver is dropped.
pub fn spawn_push_stream(
    spec: PushStreamSpec,
    tx: mpsc::Sender<PushFrame>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut backoff = ReconnectBackoff::new(spec.initial_backoff, spec.max_backoff);
        loop {
            if *shutdown.borrow() || tx.is_closed() {
                break;
            }
            let resolved = match resolve_push_target(&spec).await {
                Ok(target) => target,
                Err(PushError::Denied(reason)) => {
                    tracing::warn!(reason = %reason, "a push stream was not allowed to connect");
                    break;
                }
                Err(PushError::Unsupported(reason)) => {
                    tracing::warn!(reason = %reason, "push stream could not start");
                    break;
                }
                Err(err) => {
                    tracing::debug!(error = %err, "could not prepare a push stream connection");
                    let delay = backoff.next_delay();
                    tokio::select! {
                        biased;
                        _ = shutdown.changed() => break,
                        _ = tokio::time::sleep(delay) => continue,
                    }
                }
            };

            let outcome = match spec.kind {
                StreamKind::Sse => {
                    connect_and_stream_sse(&resolved, spec.host.clone(), &tx, &mut shutdown).await
                }
                StreamKind::Ws => {
                    connect_and_stream_ws(&resolved, spec.host.clone(), &tx, &mut shutdown).await
                }
            };
            if *shutdown.borrow() || tx.is_closed() {
                break;
            }
            match outcome {
                Ok(delivered) if delivered > 0 => {
                    backoff.reset();
                }
                Ok(_) => {}
                Err(PushError::Unsupported(reason)) => {
                    tracing::warn!(reason = %reason, "push stream could not start");
                    break;
                }
                Err(err) => {
                    tracing::debug!(error = %err, "a push stream disconnected; will reconnect");
                }
            }
            let delay = backoff.next_delay();
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                _ = tokio::time::sleep(delay) => {}
            }
        }
    })
}

fn random_nonce_16() -> [u8; 16] {
    use std::hash::{BuildHasher, Hasher};
    let mut out = [0u8; 16];
    let state = std::collections::hash_map::RandomState::new();
    let mut h1 = state.build_hasher();
    h1.write_u64(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64,
    );
    let a = h1.finish().to_le_bytes();
    let mut h2 = std::collections::hash_map::RandomState::new().build_hasher();
    h2.write(&a);
    let b = h2.finish().to_le_bytes();
    out[..8].copy_from_slice(&a);
    out[8..].copy_from_slice(&b);
    out
}

fn random_mask_key() -> [u8; 4] {
    let nonce = random_nonce_16();
    [nonce[0], nonce[1], nonce[2], nonce[3]]
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Computes the RFC 6455 `Sec-WebSocket-Accept` value from `Sec-WebSocket-Key`.
pub fn ws_accept_key(sec_websocket_key: &str) -> String {
    let mut input = Vec::with_capacity(sec_websocket_key.len() + WS_GUID.len());
    input.extend_from_slice(sec_websocket_key.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1(&input);
    base64_encode(&digest)
}

/// RFC 3174 SHA-1 used exclusively for RFC 6455 WebSocket handshake accept verification.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_accept_key_matches_rfc_6455_example() {
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn sse_parser_parses_events_multiline_data_and_enforces_cap() {
        let mut p = SseParser::new(32);
        assert_eq!(p.feed_line(": keepalive").unwrap(), None);
        assert_eq!(p.feed_line("event: press").unwrap(), None);
        assert_eq!(p.feed_line("data: {\"a\":1}").unwrap(), None);
        assert_eq!(
            p.feed_line("").unwrap(),
            Some(SseEvent {
                event: Some("press".to_string()),
                data: br#"{"a":1}"#.to_vec(),
            })
        );

        // Multi-line data joined with `\n`
        assert_eq!(p.feed_line("data: line1").unwrap(), None);
        assert_eq!(p.feed_line("data: line2").unwrap(), None);
        assert_eq!(
            p.feed_line("").unwrap(),
            Some(SseEvent {
                event: None,
                data: b"line1\nline2".to_vec(),
            })
        );

        // Oversize data rejected cleanly
        let big = format!("data: {}", "x".repeat(40));
        assert_eq!(p.feed_line(&big), Err(PushError::FrameTooLarge));
    }

    #[tokio::test]
    async fn ws_server_frame_roundtrip_and_oversize_cap() {
        use std::io::Cursor;
        // Unmasked FIN Text frame with payload "hi"
        let frame = vec![0x81, 0x02, b'h', b'i'];
        let mut reader = BufReader::new(Cursor::new(frame));
        assert_eq!(
            read_ws_frame(&mut reader, MAX_PUSH_FRAME_BYTES)
                .await
                .unwrap(),
            Some((true, 0x1, b"hi".to_vec()))
        );

        // 64-bit length frame exceeding cap is rejected before allocating
        let mut bad = vec![0x82, 127];
        bad.extend_from_slice(&((MAX_PUSH_FRAME_BYTES as u64) + 1).to_be_bytes());
        let mut bad_reader = BufReader::new(Cursor::new(bad));
        assert_eq!(
            read_ws_frame(&mut bad_reader, MAX_PUSH_FRAME_BYTES).await,
            Err(PushError::FrameTooLarge)
        );
    }

    #[tokio::test]
    async fn ws_control_frames_enforce_rfc6455_fin_and_125_byte_cap() {
        use std::io::Cursor;

        // Fragmented Ping (FIN = 0, opcode = 0x9) must be rejected.
        let mut frag_ping = BufReader::new(Cursor::new(vec![0x09, 0x02, b'o', b'k']));
        assert!(matches!(
            read_ws_frame(&mut frag_ping, MAX_PUSH_FRAME_BYTES).await,
            Err(PushError::Protocol(_))
        ));

        // Oversize Ping (len_code = 126, 126 bytes) must be rejected before reading extended length.
        let mut big_ping = vec![0x89, 126, 0x00, 126];
        big_ping.resize(4 + 126, b'a');
        let mut big_ping_reader = BufReader::new(Cursor::new(big_ping));
        assert!(matches!(
            read_ws_frame(&mut big_ping_reader, MAX_PUSH_FRAME_BYTES).await,
            Err(PushError::Protocol(_))
        ));

        // 65536-byte Ping (len_code = 127) must be rejected as a protocol error.
        let mut huge_ping = vec![0x89, 127];
        huge_ping.extend_from_slice(&(MAX_PUSH_FRAME_BYTES as u64).to_be_bytes());
        let mut huge_ping_reader = BufReader::new(Cursor::new(huge_ping));
        assert!(matches!(
            read_ws_frame(&mut huge_ping_reader, MAX_PUSH_FRAME_BYTES).await,
            Err(PushError::Protocol(_))
        ));

        // Valid 125-byte Ping is accepted.
        let mut ok_ping = vec![0x89, 125];
        ok_ping.extend_from_slice(&[b'p'; 125]);
        let mut ok_ping_reader = BufReader::new(Cursor::new(ok_ping));
        assert_eq!(
            read_ws_frame(&mut ok_ping_reader, MAX_PUSH_FRAME_BYTES)
                .await
                .unwrap(),
            Some((true, 0x9, vec![b'p'; 125]))
        );
    }

    #[tokio::test]
    async fn ws_write_masked_frame_handles_65536_bytes_enforces_control_cap_and_times_out() {
        use std::io::Cursor;

        // Control frame > 125 bytes is rejected.
        let mut sink = Vec::new();
        assert!(matches!(
            write_ws_masked_frame(&mut sink, 0xA, &[0u8; 126]).await,
            Err(PushError::Protocol(_))
        ));

        // Data frame of exactly MAX_PUSH_FRAME_BYTES (65536) uses 64-bit length (127), no u16 truncation.
        let payload = vec![0xAB; MAX_PUSH_FRAME_BYTES];
        let mut wire = Vec::new();
        write_ws_masked_frame(&mut wire, 0x2, &payload)
            .await
            .unwrap();
        assert_eq!(wire[1] & 0x7F, 127);
        let mut reader = BufReader::new(Cursor::new(wire));
        assert_eq!(
            read_ws_frame(&mut reader, MAX_PUSH_FRAME_BYTES)
                .await
                .unwrap(),
            Some((true, 0x2, payload))
        );

        // Stalled peer triggers bounded timeout instead of hanging indefinitely.
        let (mut writer, _stalled_reader) = tokio::io::duplex(4);
        let err = write_ws_masked_frame_with_timeout(
            &mut writer,
            0xA,
            &[b'z'; 64],
            Duration::from_millis(50),
        )
        .await;
        assert_eq!(err, Err(PushError::Timeout));
    }

    #[test]
    fn ws_fragment_assembler_handles_fragments_and_rejects_protocol_violations() {
        let mut asm = WsFragmentAssembler::default();

        // Single-frame message delivers immediately.
        assert_eq!(
            asm.push(true, 0x1, b"hello".to_vec(), 64).unwrap(),
            Some(b"hello".to_vec())
        );

        // Multi-frame fragmented message reassembles and resets cleanly.
        assert_eq!(asm.push(false, 0x1, b"pa".to_vec(), 64).unwrap(), None);
        assert_eq!(asm.push(false, 0x0, b"rt".to_vec(), 64).unwrap(), None);
        assert_eq!(
            asm.push(true, 0x0, b"ed".to_vec(), 64).unwrap(),
            Some(b"parted".to_vec())
        );
        // Subsequent single-frame message still delivers cleanly.
        assert_eq!(
            asm.push(true, 0x1, b"after".to_vec(), 64).unwrap(),
            Some(b"after".to_vec())
        );

        // Empty initial fragment followed by continuation delivers cleanly.
        assert_eq!(asm.push(false, 0x2, Vec::new(), 64).unwrap(), None);
        assert_eq!(
            asm.push(true, 0x0, b"bin".to_vec(), 64).unwrap(),
            Some(b"bin".to_vec())
        );

        // Unsolicited continuation when no fragment is active is a protocol error.
        assert!(matches!(
            asm.push(true, 0x0, b"oops".to_vec(), 64),
            Err(PushError::Protocol(_))
        ));

        // Interleaved data frame while fragmented message is in progress is a protocol error.
        assert_eq!(asm.push(false, 0x1, b"start".to_vec(), 64).unwrap(), None);
        assert!(matches!(
            asm.push(true, 0x1, b"interleaved".to_vec(), 64),
            Err(PushError::Protocol(_))
        ));
    }
}
