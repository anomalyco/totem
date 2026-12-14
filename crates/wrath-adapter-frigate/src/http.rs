//! Pure HTTP/1.1 request encoding and response parsing.
//!
//! This module is bytes in, bytes out: it turns a [`WireRequest`](crate::wire::WireRequest) plus
//! a host into a request message, and a received buffer into an [`HttpResponse`]. It opens no
//! socket, reads no clock and holds no credential.
//!
//! # Why a hand-written framing layer
//!
//! The adapter adds no HTTP client dependency. Everything it needs is a request line, a handful
//! of headers and a bounded body, and owning the framing means every bound is explicit:
//!
//! - the header block is capped at [`MAX_HEADER_BYTES`] and the body at [`MAX_BODY_BYTES`], so
//!   a device cannot make the adapter allocate without limit;
//! - `Transfer-Encoding: chunked` is decoded rather than refused, because a Python ASGI server
//!   may choose it for a large JSON document;
//! - a truncated message is reported as [`HttpError::Incomplete`] rather than parsed as a short
//!   body, so the shell can keep reading instead of accepting half a document.
//!
//! # Cleartext only
//!
//! This framing speaks `http` only. A deployment that terminates TLS in front of Frigate or a
//! Reolink camera must expose a local cleartext listener for this adapter; see the crate
//! documentation for the trade-off and the reason it is not silently attempted.
//!
//! # Credential headers
//!
//! [`encode_request`] refuses framing and routing headers (`Host`, `Content-Length`,
//! `Connection`, `Transfer-Encoding`, `Upgrade`) because the encoder owns them. It permits
//! `Authorization` and `Cookie`, because the shell is the only caller that can add one and the
//! pure reducer never names a credential header at all — a rule `tests/boundary_rules.rs`
//! enforces textually.

use crate::wire::{WireError, WireRequest};

/// Largest header block accepted, in bytes.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Largest response body accepted, in bytes.
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Largest number of response headers accepted.
pub const MAX_RESPONSE_HEADERS: usize = 64;

/// Longest host string an encoded `Host` header may carry, in bytes.
pub const MAX_HOST_HEADER_BYTES: usize = 253;

/// Headers the encoder owns and therefore refuses to be given.
pub const FORBIDDEN_REQUEST_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
    "expect",
];

/// Everything that can go wrong encoding a request or parsing a response.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HttpError {
    /// The request description itself was unusable.
    #[error("request description is invalid: {0}")]
    InvalidRequest(#[from] WireError),
    /// The host string could not be written as a `Host` header.
    #[error("host must be 1 to {MAX_HOST_HEADER_BYTES} bytes of [A-Za-z0-9.:_-]")]
    InvalidHost,
    /// The request declared a header the encoder owns.
    #[error("request must not set the framing header {0}")]
    ForbiddenHeader(String),
    /// The message is not complete yet; the caller should read more.
    #[error("http message is incomplete")]
    Incomplete,
    /// The status line was not `HTTP/1.x <status> ...`.
    #[error("http status line is malformed")]
    MalformedStatusLine,
    /// A header line was not `name: value`.
    #[error("http header line is malformed")]
    MalformedHeader,
    /// Too many response headers arrived.
    #[error("http response carried more than {MAX_RESPONSE_HEADERS} headers")]
    TooManyHeaders,
    /// The header block exceeded [`MAX_HEADER_BYTES`].
    #[error("http header block exceeds {MAX_HEADER_BYTES} bytes")]
    HeaderTooLarge,
    /// The body exceeded [`MAX_BODY_BYTES`].
    #[error("http body exceeds {MAX_BODY_BYTES} bytes")]
    BodyTooLarge,
    /// A `Transfer-Encoding` this framing does not implement was requested.
    #[error("http transfer encoding {0} is not supported")]
    UnsupportedTransferEncoding(String),
    /// A chunk header or terminator was malformed.
    #[error("http chunked body is malformed")]
    MalformedChunk,
}

/// One parsed HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// The status code.
    pub status: u16,
    /// Response headers, in the order they arrived.
    pub headers: Vec<(String, String)>,
    /// The decoded body.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Returns `true` for a 2xx status.
    #[must_use]
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Returns `true` for a status that means the credential was refused.
    #[must_use]
    pub fn is_unauthorized(&self) -> bool {
        self.status == 401 || self.status == 403
    }
}

/// Returns the first value of `name`, compared case-insensitively.
#[must_use]
pub fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(header, _)| header.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// Returns `true` for a host string that can be written as a `Host` header.
#[must_use]
pub fn is_valid_host_header(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= MAX_HOST_HEADER_BYTES
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':'))
}

/// Encodes one request message.
///
/// # Errors
///
/// [`HttpError::InvalidRequest`] when the description fails
/// [`WireRequest::validate`](crate::wire::WireRequest::validate),
/// [`HttpError::InvalidHost`] for an unusable host, and
/// [`HttpError::ForbiddenHeader`] when the request declares a header the encoder owns.
pub fn encode_request(host: &str, request: &WireRequest) -> Result<Vec<u8>, HttpError> {
    request.validate()?;
    if !is_valid_host_header(host) {
        return Err(HttpError::InvalidHost);
    }
    for (name, _) in &request.headers {
        if FORBIDDEN_REQUEST_HEADERS
            .iter()
            .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
        {
            return Err(HttpError::ForbiddenHeader(name.clone()));
        }
    }

    let target = request.target();
    let mut out: Vec<u8> = Vec::with_capacity(target.len().saturating_add(256));
    out.extend_from_slice(request.method.as_str().as_bytes());
    out.push(b' ');
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in &request.headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if let Some(body) = &request.body {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    if let Some(body) = &request.body {
        out.extend_from_slice(body.as_bytes());
    }
    Ok(out)
}

/// Returns the offset of the first occurrence of `needle` in `haystack`.
fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Parses one response message.
///
/// A message whose body has not fully arrived is reported as [`HttpError::Incomplete`], so the
/// caller can read more rather than accept a truncated document. A response with neither
/// `Content-Length` nor `Transfer-Encoding` is treated as body-terminated by end of stream,
/// which is what `Connection: close` means.
///
/// # Errors
///
/// Any [`HttpError`] other than [`HttpError::Incomplete`] means the message is unusable and
/// must not be retried as if it were a shorter document.
pub fn parse_response(bytes: &[u8]) -> Result<HttpResponse, HttpError> {
    let Some(head_end) = find_subsequence(bytes, b"\r\n\r\n") else {
        if bytes.len() > MAX_HEADER_BYTES {
            return Err(HttpError::HeaderTooLarge);
        }
        return Err(HttpError::Incomplete);
    };
    if head_end > MAX_HEADER_BYTES {
        return Err(HttpError::HeaderTooLarge);
    }
    let head_bytes = bytes.get(..head_end).ok_or(HttpError::Incomplete)?;
    let rest = bytes
        .get(head_end.saturating_add(4)..)
        .ok_or(HttpError::Incomplete)?;
    let head = std::str::from_utf8(head_bytes).map_err(|_| HttpError::MalformedStatusLine)?;

    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(HttpError::MalformedStatusLine)?;
    let parts: Vec<&str> = status_line.split_whitespace().collect();
    let version = parts.first().copied().ok_or(HttpError::MalformedStatusLine)?;
    if !version.starts_with("HTTP/1.") {
        return Err(HttpError::MalformedStatusLine);
    }
    let status = parts
        .get(1)
        .and_then(|raw| raw.parse::<u16>().ok())
        .ok_or(HttpError::MalformedStatusLine)?;

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(HttpError::MalformedHeader);
        };
        if name.is_empty() || name.bytes().any(|byte| byte.is_ascii_control() || byte == b' ') {
            return Err(HttpError::MalformedHeader);
        }
        if headers.len() >= MAX_RESPONSE_HEADERS {
            return Err(HttpError::TooManyHeaders);
        }
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }

    let chunked = header_value(&headers, "transfer-encoding")
        .map(|value| value.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let body = if chunked {
        decode_chunked(rest)?
    } else if let Some(raw_length) = header_value(&headers, "content-length") {
        let length: usize = raw_length
            .trim()
            .parse()
            .map_err(|_| HttpError::MalformedHeader)?;
        if length > MAX_BODY_BYTES {
            return Err(HttpError::BodyTooLarge);
        }
        if rest.len() < length {
            return Err(HttpError::Incomplete);
        }
        rest.get(..length).ok_or(HttpError::Incomplete)?.to_vec()
    } else {
        if rest.len() > MAX_BODY_BYTES {
            return Err(HttpError::BodyTooLarge);
        }
        rest.to_vec()
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

/// Decodes a `chunked` body, refusing anything over [`MAX_BODY_BYTES`].
fn decode_chunked(bytes: &[u8]) -> Result<Vec<u8>, HttpError> {
    let mut out: Vec<u8> = Vec::new();
    let mut cursor = 0usize;
    loop {
        let Some(tail) = bytes.get(cursor..) else {
            return Err(HttpError::Incomplete);
        };
        let Some(line_end) = find_subsequence(tail, b"\r\n") else {
            return Err(HttpError::Incomplete);
        };
        let size_line = tail.get(..line_end).ok_or(HttpError::Incomplete)?;
        let size_text =
            std::str::from_utf8(size_line).map_err(|_| HttpError::MalformedChunk)?;
        let size_token = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_token, 16).map_err(|_| HttpError::MalformedChunk)?;
        if size > MAX_BODY_BYTES || out.len().saturating_add(size) > MAX_BODY_BYTES {
            return Err(HttpError::BodyTooLarge);
        }
        cursor = cursor.saturating_add(line_end).saturating_add(2);
        if size == 0 {
            return Ok(out);
        }
        let Some(chunk) = bytes.get(cursor..cursor.saturating_add(size)) else {
            return Err(HttpError::Incomplete);
        };
        out.extend_from_slice(chunk);
        cursor = cursor.saturating_add(size);
        match bytes.get(cursor..cursor.saturating_add(2)) {
            Some(terminator) if terminator == b"\r\n" => {
                cursor = cursor.saturating_add(2);
            }
            Some(_) => return Err(HttpError::MalformedChunk),
            None => return Err(HttpError::Incomplete),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::RequestPurpose;

    fn request() -> WireRequest {
        WireRequest::get(RequestPurpose::FrigateConfig, "/api/config")
    }

    #[test]
    fn encodes_a_request_line_with_host_and_close() {
        let bytes = encode_request("192.168.0.20", &request()).expect("encodes");
        let text = String::from_utf8(bytes).expect("utf-8");
        assert!(text.starts_with("GET /api/config HTTP/1.1\r\n"));
        assert!(text.contains("Host: 192.168.0.20\r\n"));
        assert!(text.contains("Connection: close\r\n"));
        assert!(text.ends_with("\r\n\r\n"));
    }

    #[test]
    fn encodes_a_body_with_a_content_length() {
        let post = WireRequest::post(
            RequestPurpose::ReolinkPoll,
            "/cgi-bin/api.cgi",
            r#"[{"cmd":"GetMdState"}]"#,
        );
        let bytes = encode_request("192.168.0.21", &post).expect("encodes");
        let text = String::from_utf8(bytes).expect("utf-8");
        assert!(text.contains("Content-Type: application/json\r\n"));
        assert!(text.contains("Content-Length: 22\r\n"));
        assert!(text.ends_with(r#"[{"cmd":"GetMdState"}]"#));
    }

    #[test]
    fn refuses_a_host_that_could_split_a_header() {
        assert_eq!(
            encode_request("192.168.0.20\r\nX: 1", &request()),
            Err(HttpError::InvalidHost)
        );
        assert_eq!(encode_request("", &request()), Err(HttpError::InvalidHost));
    }

    #[test]
    fn refuses_framing_headers_and_keeps_credential_headers() {
        for forbidden in ["Host", "content-length", "Connection", "Transfer-Encoding"] {
            let attempt = request().with_header(forbidden, "x");
            assert!(
                matches!(
                    encode_request("192.168.0.20", &attempt),
                    Err(HttpError::ForbiddenHeader(_))
                ),
                "{forbidden} must be refused"
            );
        }
        let authorized = request().with_header("Authorization", "Bearer t");
        assert!(encode_request("192.168.0.20", &authorized).is_ok());
    }

    #[test]
    fn parses_a_content_length_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        let response = parse_response(raw).expect("parses");
        assert_eq!(response.status, 200);
        assert!(response.is_success());
        assert_eq!(response.body, b"{}");
        assert_eq!(
            header_value(&response.headers, "content-type"),
            Some("application/json")
        );
    }

    #[test]
    fn an_incomplete_message_is_reported_as_incomplete() {
        assert_eq!(parse_response(b"HTTP/1.1 200 OK"), Err(HttpError::Incomplete));
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n{}"),
            Err(HttpError::Incomplete)
        );
    }

    #[test]
    fn parses_a_chunked_response() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let response = parse_response(raw).expect("parses");
        assert_eq!(response.body, b"hello world");
    }

    #[test]
    fn an_incomplete_chunked_response_is_incomplete() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel";
        assert_eq!(parse_response(raw), Err(HttpError::Incomplete));
    }

    #[test]
    fn a_malformed_status_line_or_header_is_refused() {
        assert_eq!(
            parse_response(b"NOTHTTP\r\n\r\n"),
            Err(HttpError::MalformedStatusLine)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nbroken header\r\n\r\n"),
            Err(HttpError::MalformedHeader)
        );
    }

    #[test]
    fn an_oversized_body_or_header_block_is_refused() {
        let huge = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        assert_eq!(
            parse_response(huge.as_bytes()),
            Err(HttpError::BodyTooLarge)
        );
        let header = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEADER_BYTES));
        assert_eq!(
            parse_response(header.as_bytes()),
            Err(HttpError::HeaderTooLarge)
        );
    }

    #[test]
    fn unauthorized_statuses_are_recognised() {
        let raw = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
        let response = parse_response(raw).expect("parses");
        assert!(response.is_unauthorized());
        assert!(!response.is_success());
    }

    #[test]
    fn a_body_terminated_by_end_of_stream_is_accepted() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":1}";
        let response = parse_response(raw).expect("parses");
        assert_eq!(response.body, b"{\"a\":1}");
    }
}
