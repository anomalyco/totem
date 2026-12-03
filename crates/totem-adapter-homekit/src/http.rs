//! Clean-room HAP HTTP/1.1 and `EVENT/1.0` wire message parser and serializer.
//!
//! Operates cleanly over an incremental byte buffer so both plaintext HTTP/1.1
//! (`/pair-setup`, `/pair-verify`, unpaired `/identify`) and multi-frame encrypted
//! ChaCha20-Poly1305 HAP sessions (`HTTP/1.1` + server-pushed `EVENT/1.0`) share
//! identical, bounded message framing.

use std::collections::HashMap;

use serde_json::Value;
use thiserror::Error;

/// Maximum allowed HTTP header block size (16 KiB).
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Maximum allowed HTTP body size (256 KiB).
///
/// # Relationship to the per-session plaintext budget
///
/// This is a **parser-level, transport-wide** bound: it applies to any single HTTP message
/// body parsed by [`try_parse_request`] *or* [`try_parse_client_message`], on either side of a
/// HAP connection. It is deliberately **not** the accessory-side request budget, and it is not
/// lowered to the session budget, for two reasons:
///
/// 1. On the accessory side it is unreachable beyond `session.rs`'s
///    [`crate::session::MAX_SESSION_PLAINTEXT_BYTES`] (64 KiB), which caps how much plaintext
///    may accumulate before one request is complete — both in the plaintext handshake phase and
///    in an encrypted session. Every HAP request endpoint is additionally bounded by its own
///    smaller cap in `server.rs` (for example
///    [`crate::server::MAX_CHARACTERISTICS_BODY_BYTES`], 32 KiB), which `server.rs` asserts at
///    compile time fits inside the session budget together with [`MAX_HEADER_BYTES`].
/// 2. The *controller* side derives its response-reassembly cap from this constant
///    (`MAX_READ_BUF_BYTES` in `totem-adapter-homekit-controller`), and a full 149-accessory
///    `GET /accessories` response is far larger than any request the bridge accepts. Lowering
///    this to the accessory request budget would silently truncate legitimate responses.
///
/// The session budget itself is a deliberate DoS bound and is never raised to meet this one.
pub const MAX_BODY_BYTES: usize = 256 * 1024;

// Compile-time relationship between this module's parser bounds and the accessory-side
// budgets: a full header block must always fit inside one session's plaintext budget, and the
// accessory-side per-endpoint caps must sit strictly inside this transport-wide body bound.
const _: () = assert!(MAX_HEADER_BYTES <= crate::session::MAX_SESSION_PLAINTEXT_BYTES);
const _: () = assert!(crate::server::MAX_CHARACTERISTICS_BODY_BYTES <= MAX_BODY_BYTES);

/// HAP MIME type for pairing TLV8 payloads.
pub const CONTENT_TYPE_TLV8: &str = "application/pairing+tlv8";

/// HAP MIME type for accessory/characteristic JSON payloads.
pub const CONTENT_TYPE_HAP_JSON: &str = "application/hap+json";

/// MIME type of a HAP camera snapshot (`POST /resource`).
pub const CONTENT_TYPE_JPEG: &str = "image/jpeg";

/// Errors returned while parsing HTTP/1.1 or `EVENT/1.0` messages.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HttpError {
    #[error("HTTP headers exceed maximum allowed size ({MAX_HEADER_BYTES} bytes)")]
    HeadersTooLarge,

    #[error("HTTP body exceeds maximum allowed size ({MAX_BODY_BYTES} bytes)")]
    BodyTooLarge,

    #[error("malformed HTTP start line: {0}")]
    MalformedStartLine(String),

    #[error("malformed HTTP header line: {0}")]
    MalformedHeader(String),

    #[error("invalid Content-Length header: {0}")]
    InvalidContentLength(String),

    #[error("non-UTF-8 HTTP header block")]
    InvalidUtf8,
}

/// Parsed inbound HAP HTTP/1.1 request.
#[derive(Debug, Clone)]
pub struct HapHttpRequest {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

/// Outbound HAP HTTP/1.1 response.
#[derive(Debug, Clone)]
pub struct HapHttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: Option<&'static str>,
    pub body: Vec<u8>,
}

impl HapHttpResponse {
    pub fn ok_tlv8(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type: Some(CONTENT_TYPE_TLV8),
            body,
        }
    }

    pub fn ok_json(value: &Value) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type: Some(CONTENT_TYPE_HAP_JSON),
            body: serde_json::to_vec(value).unwrap_or_default(),
        }
    }

    /// `200 OK` carrying an opaque binary body, for example a camera snapshot.
    pub fn ok_bytes(content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type: Some(content_type),
            body,
        }
    }

    /// `200 OK` carrying a JPEG snapshot (`POST /resource`, HAP R2 Section 6.7).
    pub fn ok_jpeg(body: Vec<u8>) -> Self {
        Self::ok_bytes(CONTENT_TYPE_JPEG, body)
    }

    pub fn multi_status_json(value: &Value) -> Self {
        Self {
            status: 207,
            reason: "Multi-Status",
            content_type: Some(CONTENT_TYPE_HAP_JSON),
            body: serde_json::to_vec(value).unwrap_or_default(),
        }
    }

    pub fn no_content() -> Self {
        Self {
            status: 204,
            reason: "No Content",
            content_type: None,
            body: Vec::new(),
        }
    }

    pub fn bad_request_json(value: &Value) -> Self {
        Self {
            status: 400,
            reason: "Bad Request",
            content_type: Some(CONTENT_TYPE_HAP_JSON),
            body: serde_json::to_vec(value).unwrap_or_default(),
        }
    }

    pub fn not_found() -> Self {
        Self {
            status: 404,
            reason: "Not Found",
            content_type: Some(CONTENT_TYPE_HAP_JSON),
            body: br#"{"status":-70409}"#.to_vec(),
        }
    }

    /// HAP R2 Table 6-14: `470 Connection Authorization Required` when an unverified
    /// connection requests an encrypted-only endpoint.
    pub fn connection_auth_required() -> Self {
        Self {
            status: 470,
            reason: "Connection Authorization Required",
            content_type: Some(CONTENT_TYPE_HAP_JSON),
            body: br#"{"status":-70401}"#.to_vec(),
        }
    }

    /// HTTP `429 Too Many Requests` with HAP `ResourceBusy` (`-70403`) status for rate-limited
    /// endpoints such as unauthenticated `/identify`.
    pub fn too_many_requests() -> Self {
        Self {
            status: 429,
            reason: "Too Many Requests",
            content_type: Some(CONTENT_TYPE_HAP_JSON),
            body: br#"{"status":-70403}"#.to_vec(),
        }
    }

    /// Serializes the response to HTTP/1.1 wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut head = format!("HTTP/1.1 {} {}\r\n", self.status, self.reason);
        if let Some(ct) = self.content_type {
            head.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        if !self.body.is_empty() || self.status != 204 {
            head.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        head.push_str("\r\n");

        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

/// Serializes an unsolicited HAP `EVENT/1.0 200 OK` push notification frame (HAP R2 Section 6.8).
pub fn encode_hap_event(characteristics: &Value) -> Vec<u8> {
    let body = serde_json::to_vec(characteristics).unwrap_or_default();
    let head = format!(
        "EVENT/1.0 200 OK\r\nContent-Type: {CONTENT_TYPE_HAP_JSON}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(&body);
    out
}

/// Serializes an outbound HAP HTTP/1.1 request (used by the simulated Apple Home controller client).
pub fn encode_hap_request(
    method: &str,
    target: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> Vec<u8> {
    let mut head = format!("{method} {target} HTTP/1.1\r\nHost: totem-bridge.local\r\n");
    if let Some(ct) = content_type {
        head.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if !body.is_empty() {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

/// Parsed response OR unsolicited `EVENT/1.0` frame received by a HAP controller client.
#[derive(Debug, Clone)]
pub struct HapClientMessage {
    /// Protocol token: `"HTTP/1.1"` or `"EVENT/1.0"`.
    pub protocol: String,
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl HapClientMessage {
    pub fn is_event(&self) -> bool {
        self.protocol == "EVENT/1.0"
    }
}

/// Attempts to parse one complete `HapHttpRequest` from the front of `buf`.
///
/// Returns `Ok(None)` when more bytes are needed; consumes the parsed message bytes on `Ok(Some(_))`.
pub fn try_parse_request(buf: &mut Vec<u8>) -> Result<Option<HapHttpRequest>, HttpError> {
    let Some(header_end) = find_header_end(buf) else {
        if buf.len() > MAX_HEADER_BYTES {
            return Err(HttpError::HeadersTooLarge);
        }
        return Ok(None);
    };

    if header_end > MAX_HEADER_BYTES {
        return Err(HttpError::HeadersTooLarge);
    }

    let head_str = std::str::from_utf8(&buf[..header_end]).map_err(|_| HttpError::InvalidUtf8)?;
    let mut lines = head_str.split("\r\n");
    let start_line = lines
        .next()
        .ok_or_else(|| HttpError::MalformedStartLine("empty request".to_string()))?;

    let mut parts = start_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| HttpError::MalformedStartLine(start_line.to_string()))?
        .to_string();
    let raw_target = parts
        .next()
        .ok_or_else(|| HttpError::MalformedStartLine(start_line.to_string()))?;
    let _version = parts
        .next()
        .ok_or_else(|| HttpError::MalformedStartLine(start_line.to_string()))?;

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(HttpError::MalformedHeader(line.to_string()));
        };
        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
    }

    let content_len = parse_content_length(&headers)?;
    let total_len = header_end + 4 + content_len;
    if buf.len() < total_len {
        return Ok(None);
    }

    let (path, query) = split_target(raw_target);
    let body = buf[header_end + 4..total_len].to_vec();
    buf.drain(..total_len);

    Ok(Some(HapHttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

/// Attempts to parse one complete HTTP/1.1 response or `EVENT/1.0` frame from the front of `buf`.
pub fn try_parse_client_message(buf: &mut Vec<u8>) -> Result<Option<HapClientMessage>, HttpError> {
    let Some(header_end) = find_header_end(buf) else {
        if buf.len() > MAX_HEADER_BYTES {
            return Err(HttpError::HeadersTooLarge);
        }
        return Ok(None);
    };

    if header_end > MAX_HEADER_BYTES {
        return Err(HttpError::HeadersTooLarge);
    }

    let head_str = std::str::from_utf8(&buf[..header_end]).map_err(|_| HttpError::InvalidUtf8)?;
    let mut lines = head_str.split("\r\n");
    let start_line = lines
        .next()
        .ok_or_else(|| HttpError::MalformedStartLine("empty response".to_string()))?;

    let mut parts = start_line.split_whitespace();
    let protocol = parts
        .next()
        .ok_or_else(|| HttpError::MalformedStartLine(start_line.to_string()))?
        .to_string();
    let status_str = parts
        .next()
        .ok_or_else(|| HttpError::MalformedStartLine(start_line.to_string()))?;
    let status: u16 = status_str
        .parse()
        .map_err(|_| HttpError::MalformedStartLine(start_line.to_string()))?;

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(HttpError::MalformedHeader(line.to_string()));
        };
        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
    }

    let content_len = parse_content_length(&headers)?;
    let total_len = header_end + 4 + content_len;
    if buf.len() < total_len {
        return Ok(None);
    }

    let body = buf[header_end + 4..total_len].to_vec();
    buf.drain(..total_len);

    Ok(Some(HapClientMessage {
        protocol,
        status,
        headers,
        body,
    }))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_content_length(headers: &HashMap<String, String>) -> Result<usize, HttpError> {
    let Some(raw) = headers.get("content-length") else {
        return Ok(0);
    };
    let len: usize = raw
        .parse()
        .map_err(|_| HttpError::InvalidContentLength(raw.clone()))?;
    if len > MAX_BODY_BYTES {
        return Err(HttpError::BodyTooLarge);
    }
    Ok(len)
}

fn split_target(raw: &str) -> (String, HashMap<String, String>) {
    let Some((path, qs)) = raw.split_once('?') else {
        return (raw.to_string(), HashMap::new());
    };
    let mut query = HashMap::new();
    for pair in qs.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            query.insert(k.to_string(), v.to_string());
        } else {
            query.insert(pair.to_string(), String::new());
        }
    }
    (path.to_string(), query)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_request_with_query_and_body() {
        let mut buf = encode_hap_request(
            "PUT",
            "/characteristics?meta=1&perms=1",
            Some(CONTENT_TYPE_HAP_JSON),
            br#"{"characteristics":[{"aid":2,"iid":10,"value":true}]}"#,
        );
        let req = try_parse_request(&mut buf).unwrap().unwrap();
        assert_eq!(req.method, "PUT");
        assert_eq!(req.path, "/characteristics");
        assert_eq!(req.query.get("meta").map(String::as_str), Some("1"));
        assert!(buf.is_empty());
    }

    #[test]
    fn encodes_and_parses_event_1_0_frame() {
        let mut wire = encode_hap_event(&json!({
            "characteristics": [{ "aid": 2, "iid": 9, "value": 23.5 }]
        }));
        let msg = try_parse_client_message(&mut wire).unwrap().unwrap();
        assert!(msg.is_event());
        assert_eq!(msg.status, 200);
        let parsed: Value = serde_json::from_slice(&msg.body).unwrap();
        assert_eq!(parsed["characteristics"][0]["value"], json!(23.5));
    }
}
