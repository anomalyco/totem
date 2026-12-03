//! Pure HTTP/1.1 request and response codec for the Venstar local API.
//!
//! The Venstar ColorTouch and Explorer controllers expose a small JSON API over plain HTTP on
//! the local network. This module builds the exact request text and parses the response without
//! an HTTP client, so the transport shell owns the socket while every byte of the request and
//! every parsed header is a pure function.
//!
//! The parser accepts a status line, CRLF-delimited headers and a body framed by
//! `Content-Length`; a `Transfer-Encoding: chunked` response is refused rather than guessed at,
//! because the Venstar API does not use it and silently mis-framing a body is worse than a
//! diagnostic. Header and body sizes are capped so a hostile device cannot exhaust memory.
//!
//! Sources:
//!
//! - RFC 9112, *HTTP/1.1 message syntax*: <https://www.rfc-editor.org/rfc/rfc9112>
//! - Venstar local API reference: <https://github.com/venstar/local-api>

use std::fmt;

/// Largest header block this codec accepts, in bytes.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Largest body this codec accepts, in bytes.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Which HTTP method a request uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVerb {
    /// Read a document.
    Get,
    /// Change state.
    Post,
}

impl HttpVerb {
    /// The method token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// A parsed HTTP request, as a simulated or real local device sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Method token exactly as received.
    pub method: String,
    /// Request target, for example `/query/info`.
    pub target: String,
    /// Header pairs with the original casing.
    pub headers: Vec<(String, String)>,
    /// Request body.
    pub body: Vec<u8>,
}

/// A parsed HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Numeric status code.
    pub status: u16,
    /// Header pairs with lowercased names.
    pub headers: Vec<(String, String)>,
    /// Response body.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Returns the first value of a header, case-insensitively.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// Everything that can go wrong encoding or parsing an HTTP message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpError {
    /// A header or request line was empty or malformed.
    Malformed,
    /// The message exceeded a size cap.
    TooLarge,
    /// The status line or request line was not valid UTF-8.
    NotUtf8,
    /// A header block had no terminator.
    Incomplete,
    /// The response used a transfer encoding this codec does not implement.
    UnsupportedEncoding,
    /// A body was shorter than its declared length.
    ShortBody,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("HTTP message is malformed"),
            Self::TooLarge => f.write_str("HTTP message exceeds the configured size cap"),
            Self::NotUtf8 => f.write_str("HTTP message is not valid UTF-8"),
            Self::Incomplete => f.write_str("HTTP header block is incomplete"),
            Self::UnsupportedEncoding => f.write_str("HTTP transfer encoding is not supported"),
            Self::ShortBody => f.write_str("HTTP body is shorter than Content-Length"),
        }
    }
}

impl std::error::Error for HttpError {}

fn valid_token(value: &str, allow_slash: bool) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_graphic()
                && byte != b' '
                && (allow_slash || byte != b'/')
                && byte != b'\r'
                && byte != b'\n'
        })
}

/// Encodes a request with a minimal, deterministic header set.
///
/// # Errors
///
/// [`HttpError::Malformed`] for an empty or hostile host or target.
pub fn encode_request(
    host: &str,
    method: HttpVerb,
    target: &str,
    body: Option<&[u8]>,
) -> Result<Vec<u8>, HttpError> {
    if !valid_token(host, false) || host.contains(':') {
        return Err(HttpError::Malformed);
    }
    if !target.starts_with('/') || !valid_token(target, true) {
        return Err(HttpError::Malformed);
    }
    if body.is_some_and(|bytes| bytes.len() > MAX_BODY_BYTES) {
        return Err(HttpError::TooLarge);
    }

    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n",
        method.as_str(),
        target,
        host
    );
    if let Some(body) = body {
        head.push_str("Content-Type: application/json\r\n");
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");

    let mut out = head.into_bytes();
    if let Some(body) = body {
        out.extend_from_slice(body);
    }
    Ok(out)
}

/// Encodes a minimal response. Used by the simulated controller and by tests.
#[must_use]
pub fn encode_response(status: u16, content_type: &str, body: &[u8]) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Response",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_headers(block: &str) -> Result<Vec<(String, String)>, HttpError> {
    let mut headers = Vec::new();
    for line in block.split("\r\n").skip(1) {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(HttpError::Malformed)?;
        let name = name.trim();
        if name.is_empty() || name.bytes().any(|byte| byte.is_ascii_whitespace()) {
            return Err(HttpError::Malformed);
        }
        headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
    }
    Ok(headers)
}

fn content_length(headers: &[(String, String)]) -> Result<Option<usize>, HttpError> {
    let Some((_, value)) = headers.iter().find(|(name, _)| name == "content-length") else {
        return Ok(None);
    };
    let length: usize = value.parse().map_err(|_| HttpError::Malformed)?;
    if length > MAX_BODY_BYTES {
        return Err(HttpError::TooLarge);
    }
    Ok(Some(length))
}

fn body_of(headers: &[(String, String)], remainder: &[u8]) -> Result<Vec<u8>, HttpError> {
    if headers
        .iter()
        .any(|(name, value)| name == "transfer-encoding" && value.eq_ignore_ascii_case("chunked"))
    {
        return Err(HttpError::UnsupportedEncoding);
    }
    match content_length(headers)? {
        Some(length) if remainder.len() < length => Err(HttpError::ShortBody),
        Some(length) => Ok(remainder[..length].to_vec()),
        None => Ok(remainder.to_vec()),
    }
}

/// Parses one complete response.
///
/// # Errors
///
/// [`HttpError`] for an incomplete, oversized, malformed or unsupported message.
pub fn parse_response(bytes: &[u8]) -> Result<HttpResponse, HttpError> {
    if bytes.len() > MAX_HEADER_BYTES + MAX_BODY_BYTES {
        return Err(HttpError::TooLarge);
    }
    let end = find_header_end(bytes).ok_or(HttpError::Incomplete)?;
    if end > MAX_HEADER_BYTES {
        return Err(HttpError::TooLarge);
    }
    let head = std::str::from_utf8(&bytes[..end]).map_err(|_| HttpError::NotUtf8)?;
    let status_line = head.lines().next().ok_or(HttpError::Malformed)?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or(HttpError::Malformed)?;
    if !version.starts_with("HTTP/") {
        return Err(HttpError::Malformed);
    }
    let status: u16 = parts
        .next()
        .ok_or(HttpError::Malformed)?
        .parse()
        .map_err(|_| HttpError::Malformed)?;
    let headers = parse_headers(head)?;
    let body = body_of(&headers, &bytes[end + 4..])?;
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

/// Parses one complete request, as a local device receives it.
///
/// # Errors
///
/// [`HttpError`] for an incomplete, oversized or malformed message.
pub fn parse_request(bytes: &[u8]) -> Result<HttpRequest, HttpError> {
    if bytes.len() > MAX_HEADER_BYTES + MAX_BODY_BYTES {
        return Err(HttpError::TooLarge);
    }
    let end = find_header_end(bytes).ok_or(HttpError::Incomplete)?;
    if end > MAX_HEADER_BYTES {
        return Err(HttpError::TooLarge);
    }
    let head = std::str::from_utf8(&bytes[..end]).map_err(|_| HttpError::NotUtf8)?;
    let request_line = head.lines().next().ok_or(HttpError::Malformed)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(HttpError::Malformed)?.to_string();
    let target = parts.next().ok_or(HttpError::Malformed)?.to_string();
    if !target.starts_with('/') {
        return Err(HttpError::Malformed);
    }
    let headers = parse_headers(head)?;
    let body = body_of(&headers, &bytes[end + 4..])?;
    Ok(HttpRequest {
        method,
        target,
        headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_requests_carry_no_body_headers() {
        let request = encode_request("192.168.0.40", HttpVerb::Get, "/query/info", None).unwrap();
        let text = std::str::from_utf8(&request).unwrap();
        assert!(text.starts_with("GET /query/info HTTP/1.1\r\n"));
        assert!(text.contains("Host: 192.168.0.40\r\n"));
        assert!(!text.contains("Content-Length"));
        assert!(text.ends_with("\r\n\r\n"));
    }

    #[test]
    fn post_requests_declare_the_body() {
        let body = br#"{"mode":1}"#;
        let request =
            encode_request("controller.local", HttpVerb::Post, "/control", Some(body)).unwrap();
        let text = std::str::from_utf8(&request).unwrap();
        assert!(text.contains("Content-Length: 10\r\n"));
        assert!(text.ends_with(r#"{"mode":1}"#));
    }

    #[test]
    fn hostile_hosts_and_targets_are_refused() {
        assert_eq!(
            encode_request("host\r\nX: y", HttpVerb::Get, "/query/info", None),
            Err(HttpError::Malformed)
        );
        assert_eq!(
            encode_request("192.168.0.40", HttpVerb::Get, "query/info", None),
            Err(HttpError::Malformed)
        );
        assert_eq!(
            encode_request("192.168.0.40:80", HttpVerb::Get, "/query/info", None),
            Err(HttpError::Malformed)
        );
    }

    #[test]
    fn responses_parse_with_length_and_headers() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
        let response = parse_response(raw).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.header("content-type"), Some("application/json"));
        assert_eq!(response.body, br#"{"a":1}"#);
    }

    #[test]
    fn a_short_body_is_refused() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort";
        assert_eq!(parse_response(raw), Err(HttpError::ShortBody));
    }

    #[test]
    fn chunked_responses_are_refused() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert_eq!(parse_response(raw), Err(HttpError::UnsupportedEncoding));
    }

    #[test]
    fn requests_parse_for_a_simulated_device() {
        let raw = encode_request(
            "192.168.0.40",
            HttpVerb::Post,
            "/control",
            Some(br#"{"fan":1}"#),
        )
        .unwrap();
        let request = parse_request(&raw).unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.target, "/control");
        assert_eq!(request.body, br#"{"fan":1}"#);
        assert_eq!(request.headers[0].0, "host");
    }
}
