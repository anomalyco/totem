//! Pure, bounded HTTP/1.1: the four halves this adapter needs, as functions of values.
//!
//! The OpenEVSE transport is an HTTP client and the OCPP transport is an HTTP *server* (the
//! WebSocket opening handshake is an HTTP/1.1 upgrade). Rather than pull an HTTP client and a
//! server framework into a crate whose core must stay a function of values, the shell speaks the
//! small subset it needs over a raw TCP socket, and both directions of that subset live here:
//!
//! - [`encode_request`] builds the exact bytes to write to a device and refuses any target or
//!   header that could smuggle a second request;
//! - [`parse_response`] turns the bytes read so far into a status, headers and body, reporting an
//!   incomplete body as a value so the shell can keep reading instead of guessing;
//! - [`parse_request`] reads the request line and headers of an inbound upgrade request;
//! - [`encode_response`] writes a short server response (a `101` switch, or an error).
//!
//! Every size is bounded: a peer cannot make this module allocate an unbounded header block or
//! body, and a missing `Content-Length` on a response is an error rather than a licence to read
//! until EOF.
//!
//! # Sources
//!
//! - RFC 9112, *HTTP/1.1*: <https://www.rfc-editor.org/rfc/rfc9112>
//! - RFC 7617 (HTTP Basic authentication): <https://www.rfc-editor.org/rfc/rfc7617>
//! - RFC 6455 §4.2 (the upgrade request/response):
//!   <https://www.rfc-editor.org/rfc/rfc6455#section-4.2>

use std::fmt;

use crate::base64;

/// Largest header block (start line plus headers) accepted, in bytes.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Largest response body accepted, in bytes.
pub const MAX_BODY_BYTES: usize = 256 * 1024;

/// Largest number of header lines accepted.
pub const MAX_HEADERS: usize = 64;

/// Largest request target accepted, in bytes.
pub const MAX_TARGET_BYTES: usize = 96;

/// Largest header name accepted, in bytes.
pub const MAX_HEADER_NAME_BYTES: usize = 64;

/// Largest header value accepted, in bytes.
pub const MAX_HEADER_VALUE_BYTES: usize = 1024;

/// One outbound HTTP request, described as a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Method literal. Only fixed literals are ever used.
    pub method: &'static str,
    /// Request target, always beginning with `/`.
    pub target: String,
    /// Extra headers, in the order they are written.
    pub headers: Vec<(String, String)>,
    /// Request body.
    pub body: Vec<u8>,
}

/// One parsed HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Status code.
    pub status: u16,
    /// Header name/value pairs, in wire order.
    pub headers: Vec<(String, String)>,
    /// Body, exactly `Content-Length` bytes.
    pub body: Vec<u8>,
}

/// One parsed inbound HTTP request (an opening handshake, in practice).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundRequest {
    /// Method literal as received.
    pub method: String,
    /// Request target as received.
    pub target: String,
    /// Header name/value pairs, in wire order.
    pub headers: Vec<(String, String)>,
}

/// Everything that can go wrong encoding or parsing this HTTP subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    /// The request target was empty, too long, or carried bytes outside the safe alphabet.
    UnsafeTarget,
    /// A header name or value carried CR, LF, a NUL or a colon in the name.
    UnsafeHeader,
    /// The request body exceeded [`MAX_BODY_BYTES`].
    BodyTooLarge {
        /// The rejected body length in bytes.
        len: usize,
    },
    /// More than [`MAX_HEADER_BYTES`] arrived before the header terminator.
    HeadersTooLarge,
    /// The header terminator has not arrived yet.
    IncompleteHeaders,
    /// The start line was not a well-formed request or status line.
    MalformedStartLine,
    /// A header line was not `name: value`.
    MalformedHeader,
    /// More than [`MAX_HEADERS`] header lines arrived.
    TooManyHeaders,
    /// The response carried no usable `Content-Length`.
    MissingContentLength,
    /// `Content-Length` was not a decimal number within [`MAX_BODY_BYTES`].
    InvalidContentLength,
    /// Fewer body bytes have arrived than `Content-Length` promised.
    IncompleteBody {
        /// The declared body length in bytes.
        expected: usize,
        /// The body bytes available so far.
        actual: usize,
    },
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsafeTarget => f.write_str("request target is not a safe path"),
            Self::UnsafeHeader => f.write_str("header name or value contains a forbidden byte"),
            Self::BodyTooLarge { len } => {
                write!(f, "request body of {len} bytes exceeds {MAX_BODY_BYTES}")
            }
            Self::HeadersTooLarge => write!(f, "header block exceeds {MAX_HEADER_BYTES} bytes"),
            Self::IncompleteHeaders => f.write_str("header terminator has not arrived"),
            Self::MalformedStartLine => f.write_str("malformed HTTP start line"),
            Self::MalformedHeader => f.write_str("malformed HTTP header line"),
            Self::TooManyHeaders => write!(f, "more than {MAX_HEADERS} header lines"),
            Self::MissingContentLength => f.write_str("response carries no Content-Length"),
            Self::InvalidContentLength => f.write_str("response Content-Length is not usable"),
            Self::IncompleteBody { expected, actual } => {
                write!(f, "body has {actual} of {expected} bytes")
            }
        }
    }
}

impl std::error::Error for HttpError {}

/// Returns `true` for a target built only from fixed literals, digits and percent-escapes.
///
/// The safe alphabet is deliberately narrow: no fragment, no userinfo, no CR/LF, no raw space.
/// Nothing a device or a charge point supplies ever reaches a target this module encodes.
#[must_use]
pub fn is_safe_target(target: &str) -> bool {
    if target.is_empty() || target.len() > MAX_TARGET_BYTES || !target.starts_with('/') {
        return false;
    }
    target.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'/' | b'.' | b'?' | b'=' | b'&' | b'-' | b'_' | b'%' | b'+'
            )
    })
}

fn is_safe_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_HEADER_NAME_BYTES
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn is_safe_header_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_HEADER_VALUE_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
}

/// Encodes one client request, including the terminating blank line.
///
/// `host` is written verbatim into the `Host` header and must already be a validated host (see
/// [`crate::net_policy`]); it is still checked for header-injection bytes here.
///
/// # Errors
///
/// [`HttpError::UnsafeTarget`], [`HttpError::UnsafeHeader`] or [`HttpError::BodyTooLarge`].
pub fn encode_request(host: &str, request: &HttpRequest) -> Result<Vec<u8>, HttpError> {
    if !is_safe_target(&request.target) {
        return Err(HttpError::UnsafeTarget);
    }
    if !is_safe_header_value(host) || host.contains(' ') {
        return Err(HttpError::UnsafeHeader);
    }
    if request.body.len() > MAX_BODY_BYTES {
        return Err(HttpError::BodyTooLarge {
            len: request.body.len(),
        });
    }
    for (name, value) in &request.headers {
        if !is_safe_header_name(name) || !is_safe_header_value(value) {
            return Err(HttpError::UnsafeHeader);
        }
    }

    let mut out = Vec::with_capacity(256 + request.body.len());
    out.extend_from_slice(request.method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(request.target.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");
    out.extend_from_slice(b"Host: ");
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(b"\r\n");
    if !request.body.is_empty() {
        out.extend_from_slice(b"Content-Type: application/json\r\n");
    }
    out.extend_from_slice(b"Content-Length: ");
    out.extend_from_slice(request.body.len().to_string().as_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(b"Connection: close\r\n");
    for (name, value) in &request.headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&request.body);
    Ok(out)
}

/// Encodes one server response with a fixed reason phrase and no body.
///
/// # Errors
///
/// [`HttpError::UnsafeHeader`] when a header name or value could inject a line break.
pub fn encode_response(
    status: u16,
    reason: &str,
    headers: &[(String, String)],
) -> Result<Vec<u8>, HttpError> {
    if !is_safe_header_value(reason) {
        return Err(HttpError::UnsafeHeader);
    }
    for (name, value) in headers {
        if !is_safe_header_name(name) || !is_safe_header_value(value) {
            return Err(HttpError::UnsafeHeader);
        }
    }
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"HTTP/1.1 ");
    out.extend_from_slice(status.to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(reason.as_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(b"Content-Length: 0\r\n");
    for (name, value) in headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Case-insensitive header lookup.
#[must_use]
pub fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn parse_header_lines(head: &str) -> Result<Vec<(String, String)>, HttpError> {
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in head.split("\r\n").skip(1) {
        if line.is_empty() {
            continue;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(HttpError::TooManyHeaders);
        }
        let (name, value) = line.split_once(':').ok_or(HttpError::MalformedHeader)?;
        if !is_safe_header_name(name.trim()) {
            return Err(HttpError::MalformedHeader);
        }
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    Ok(headers)
}

fn split_head(raw: &[u8]) -> Result<(&str, usize), HttpError> {
    let Some(header_end) = find_header_end(raw) else {
        if raw.len() > MAX_HEADER_BYTES {
            return Err(HttpError::HeadersTooLarge);
        }
        return Err(HttpError::IncompleteHeaders);
    };
    if header_end > MAX_HEADER_BYTES {
        return Err(HttpError::HeadersTooLarge);
    }
    let head = std::str::from_utf8(&raw[..header_end]).map_err(|_| HttpError::MalformedHeader)?;
    Ok((head, header_end))
}

/// Parses a complete client response.
///
/// The caller keeps reading until this returns `Ok` or the byte caps are hit; an incomplete
/// header block or body is reported as a value rather than guessed at.
///
/// # Errors
///
/// Any [`HttpError`] variant; see each variant for the condition it reports.
pub fn parse_response(raw: &[u8]) -> Result<HttpResponse, HttpError> {
    let (head, header_end) = split_head(raw)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(HttpError::MalformedStartLine)?;
    let status = parse_status_line(status_line)?;
    let headers = parse_header_lines(head)?;

    let expected = match header_value(&headers, "content-length") {
        Some(raw_length) => raw_length
            .parse::<usize>()
            .ok()
            .filter(|length| *length <= MAX_BODY_BYTES)
            .ok_or(HttpError::InvalidContentLength)?,
        None => return Err(HttpError::MissingContentLength),
    };

    let body_start = header_end + 4;
    let available = raw.len().saturating_sub(body_start);
    if available < expected {
        return Err(HttpError::IncompleteBody {
            expected,
            actual: available,
        });
    }

    Ok(HttpResponse {
        status,
        headers,
        body: raw[body_start..body_start + expected].to_vec(),
    })
}

fn parse_status_line(line: &str) -> Result<u16, HttpError> {
    let mut parts = line.split_whitespace();
    let version = parts.next().ok_or(HttpError::MalformedStartLine)?;
    if !version.starts_with("HTTP/1.") {
        return Err(HttpError::MalformedStartLine);
    }
    let code = parts.next().ok_or(HttpError::MalformedStartLine)?;
    code.parse::<u16>()
        .map_err(|_| HttpError::MalformedStartLine)
}

/// Parses the head of an inbound request, up to and including the header terminator.
///
/// # Errors
///
/// Any [`HttpError`] variant that applies to a request head.
pub fn parse_request(raw: &[u8]) -> Result<InboundRequest, HttpError> {
    let (head, _) = split_head(raw)?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or(HttpError::MalformedStartLine)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(HttpError::MalformedStartLine)?;
    let target = parts.next().ok_or(HttpError::MalformedStartLine)?;
    let version = parts.next().ok_or(HttpError::MalformedStartLine)?;
    if !version.starts_with("HTTP/1.") || parts.next().is_some() {
        return Err(HttpError::MalformedStartLine);
    }
    if method.len() > 16 || target.len() > MAX_TARGET_BYTES {
        return Err(HttpError::MalformedStartLine);
    }
    let headers = parse_header_lines(head)?;
    Ok(InboundRequest {
        method: method.to_string(),
        target: target.to_string(),
        headers,
    })
}

/// Builds an HTTP Basic `Authorization` header value from a username and password.
///
/// The credential is base64 of `username:password`, which is *not* encryption: RFC 7617 says so
/// plainly, and this adapter only ever sends it to a device on the operator's own network.
///
/// # Errors
///
/// [`HttpError::UnsafeHeader`] when either half carries a byte that cannot appear in a header
/// value (a colon in the username would change the meaning of the credential).
pub fn basic_auth_value(username: &str, password: &str) -> Result<String, HttpError> {
    if username.contains(':') || username.is_empty() || password.is_empty() {
        return Err(HttpError::UnsafeHeader);
    }
    let mut raw = Vec::with_capacity(username.len() + 1 + password.len());
    raw.extend_from_slice(username.as_bytes());
    raw.push(b':');
    raw.extend_from_slice(password.as_bytes());
    let value = format!("Basic {}", base64::encode(&raw));
    if !is_safe_header_value(&value) {
        return Err(HttpError::UnsafeHeader);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(target: &str, body: &[u8]) -> HttpRequest {
        HttpRequest {
            method: "POST",
            target: target.to_string(),
            headers: vec![("X-Requested-With".to_string(), "OpenEVSE".to_string())],
            body: body.to_vec(),
        }
    }

    #[test]
    fn encodes_a_post_with_content_length_and_extra_headers() {
        let bytes = encode_request("192.168.0.20", &request("/override", b"{}")).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("POST /override HTTP/1.1\r\n"));
        assert!(text.contains("Host: 192.168.0.20\r\n"));
        assert!(text.contains("Content-Type: application/json\r\n"));
        assert!(text.contains("Content-Length: 2\r\n"));
        assert!(text.contains("X-Requested-With: OpenEVSE\r\n"));
        assert!(text.ends_with("\r\n\r\n{}"));
    }

    #[test]
    fn a_get_carries_no_content_type() {
        let get = HttpRequest {
            method: "GET",
            target: "/status".to_string(),
            headers: vec![("Accept".to_string(), "application/json".to_string())],
            body: Vec::new(),
        };
        let text = String::from_utf8(encode_request("openevse.local", &get).unwrap()).unwrap();
        assert!(!text.contains("Content-Type"));
        assert!(text.contains("Content-Length: 0\r\n"));
        assert!(text.contains("Accept: application/json\r\n"));
    }

    #[test]
    fn refuses_injected_targets_and_headers() {
        assert_eq!(
            encode_request("192.168.0.20", &request("/status\r\nX: y", b"")),
            Err(HttpError::UnsafeTarget)
        );
        assert_eq!(
            encode_request("192.168.0.20", &request("http://example.test/status", b"")),
            Err(HttpError::UnsafeTarget)
        );
        let mut smuggled = request("/override", b"");
        smuggled.headers[0].1 = "OpenEVSE\r\nX-Evil: 1".to_string();
        assert_eq!(
            encode_request("192.168.0.20", &smuggled),
            Err(HttpError::UnsafeHeader)
        );
        assert_eq!(
            encode_request("bad host\r\nX: 1", &request("/override", b"")),
            Err(HttpError::UnsafeHeader)
        );
        let oversized = HttpRequest {
            method: "POST",
            target: "/override".to_string(),
            headers: Vec::new(),
            body: vec![0u8; MAX_BODY_BYTES + 1],
        };
        assert_eq!(
            encode_request("192.168.0.20", &oversized),
            Err(HttpError::BodyTooLarge {
                len: MAX_BODY_BYTES + 1
            })
        );
    }

    #[test]
    fn parses_a_complete_response() {
        let raw =
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: application/json\r\n\r\nhello";
        let response = parse_response(raw).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"hello");
        assert_eq!(
            header_value(&response.headers, "content-type"),
            Some("application/json")
        );
    }

    #[test]
    fn reports_incomplete_input_as_a_value() {
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Len"),
            Err(HttpError::IncompleteHeaders)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel"),
            Err(HttpError::IncompleteBody {
                expected: 5,
                actual: 3
            })
        );
    }

    #[test]
    fn rejects_malformed_and_unbounded_responses() {
        assert_eq!(
            parse_response(b"NOTHTTP 200 OK\r\nContent-Length: 0\r\n\r\n"),
            Err(HttpError::MalformedStartLine)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nbroken\r\n\r\n"),
            Err(HttpError::MalformedHeader)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\n\r\n"),
            Err(HttpError::MissingContentLength)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n"),
            Err(HttpError::InvalidContentLength)
        );
        let huge = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        assert_eq!(
            parse_response(huge.as_bytes()),
            Err(HttpError::InvalidContentLength)
        );
    }

    #[test]
    fn parses_an_inbound_upgrade_request() {
        let raw = b"GET /CP-001 HTTP/1.1\r\nHost: 192.168.1.10:8000\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        let request = parse_request(raw).unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.target, "/CP-001");
        assert_eq!(header_value(&request.headers, "upgrade"), Some("websocket"));
        assert_eq!(
            header_value(&request.headers, "sec-websocket-version"),
            Some("13")
        );
    }

    #[test]
    fn rejects_a_malformed_inbound_request() {
        assert_eq!(
            parse_request(b"GET /CP-001\r\n\r\n"),
            Err(HttpError::MalformedStartLine)
        );
        assert_eq!(
            parse_request(b"GET /CP-001 HTTP/1.1 extra\r\n\r\n"),
            Err(HttpError::MalformedStartLine)
        );
        assert_eq!(
            parse_request(b"GET /CP-001 HTTP/1.1\r\nbroken\r\n\r\n"),
            Err(HttpError::MalformedHeader)
        );
        assert_eq!(
            parse_request(b"GET /CP-001 HTTP/1.1\r\n"),
            Err(HttpError::IncompleteHeaders)
        );
    }

    #[test]
    fn encodes_a_server_response() {
        let bytes = encode_response(
            101,
            "Switching Protocols",
            &[("Upgrade".to_string(), "websocket".to_string())],
        )
        .unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(text.contains("Upgrade: websocket\r\n"));
        assert!(text.ends_with("\r\n\r\n"));
        assert_eq!(
            encode_response(400, "Bad\r\nX: 1", &[]),
            Err(HttpError::UnsafeHeader)
        );
    }

    #[test]
    fn basic_auth_matches_the_rfc_7617_example() {
        assert_eq!(
            basic_auth_value("Aladdin", "open sesame").unwrap(),
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
        assert_eq!(basic_auth_value("a:b", "pw"), Err(HttpError::UnsafeHeader));
        assert_eq!(basic_auth_value("", "pw"), Err(HttpError::UnsafeHeader));
        assert_eq!(basic_auth_value("user", ""), Err(HttpError::UnsafeHeader));
    }

    #[test]
    fn safe_target_alphabet_is_narrow_but_takes_escapes() {
        assert!(is_safe_target("/status"));
        assert!(is_safe_target("/rapi?rapi=%24SC+16&json=1"));
        assert!(!is_safe_target(""));
        assert!(!is_safe_target("status"));
        assert!(!is_safe_target("/status#frag"));
        assert!(!is_safe_target("/status HTTP/1.1"));
    }
}
