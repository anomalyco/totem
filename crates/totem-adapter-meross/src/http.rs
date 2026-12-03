//! Pure, bounded HTTP/1.1 framing for the Meross local `/config` endpoint.
//!
//! Meross devices answer a plain HTTP `POST /config` with a JSON body. Rather than give a pure
//! codec an HTTP client, the shell speaks the small subset it needs over a raw TCP socket and
//! both halves of that subset live here as functions:
//!
//! - [`encode_json_post`] builds the exact request bytes and refuses a host, target or body
//!   that could smuggle a second request, a header injection or an unbounded allocation;
//! - [`parse_response`] turns the bytes read so far into a status, headers and body, reporting
//!   an incomplete body as a value so the shell can keep reading instead of guessing.
//!
//! The parse is deliberately strict: `Content-Length` is required, responses without it are a
//! framing error rather than a licence to read until EOF, and both the header block and the body
//! have hard caps. A Meross device is an untrusted peer on the LAN.
//!
//! # Sources
//!
//! - RFC 9112, *HTTP/1.1*: <https://www.rfc-editor.org/rfc/rfc9112>
//! - The Meross local endpoint is `POST http://<device>/config`, as documented by independent
//!   protocol notes: <https://github.com/arandall/meross/blob/main/doc/protocol.md>

use std::fmt;

/// Largest header block (status line plus headers) accepted, in bytes.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Largest response or request body accepted, in bytes.
pub const MAX_BODY_BYTES: usize = 256 * 1024;

/// Largest number of header lines accepted.
pub const MAX_HEADERS: usize = 64;

/// Largest request target accepted, in bytes.
pub const MAX_TARGET_BYTES: usize = 96;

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

/// Everything that can go wrong encoding or parsing this HTTP subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    /// The request target was empty, too long or carried bytes outside the safe alphabet.
    UnsafeTarget,
    /// The `Host` value was empty or carried a forbidden byte.
    UnsafeHost,
    /// A header value carried a control byte.
    UnsafeHeader,
    /// The body exceeded [`MAX_BODY_BYTES`].
    BodyTooLarge {
        /// The rejected body length in bytes.
        len: usize,
    },
    /// More than [`MAX_HEADER_BYTES`] arrived before the header terminator.
    HeadersTooLarge,
    /// The header terminator has not arrived yet.
    IncompleteHeaders,
    /// The status line was not `HTTP/1.x <code> ...`.
    MalformedStatusLine,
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
            Self::UnsafeHost => f.write_str("Host value is not a safe host"),
            Self::UnsafeHeader => f.write_str("header value contains a forbidden byte"),
            Self::BodyTooLarge { len } => {
                write!(f, "request body of {len} bytes exceeds {MAX_BODY_BYTES}")
            }
            Self::HeadersTooLarge => write!(f, "header block exceeds {MAX_HEADER_BYTES} bytes"),
            Self::IncompleteHeaders => f.write_str("header terminator has not arrived"),
            Self::MalformedStatusLine => f.write_str("malformed HTTP status line"),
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

/// Returns `true` for a target built only from a fixed literal plus digits.
///
/// Meross needs exactly one target, `/config`, so the browser-style alphabet is deliberately
/// narrow: no percent-encoding, fragments, userinfo or CR/LF.
#[must_use]
pub fn is_safe_target(target: &str) -> bool {
    if target.is_empty() || target.len() > MAX_TARGET_BYTES || !target.starts_with('/') {
        return false;
    }
    target.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'?' | b'=' | b'-' | b'_')
    })
}

fn is_safe_header_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
}

fn is_safe_host(host: &str) -> bool {
    if !is_safe_header_value(host) || host.contains(' ') {
        return false;
    }
    match host.rsplit_once(':') {
        // A bare hostname or IPv4 literal.
        None => true,
        // `host:port` is a valid authority only when the port is decimal and bounded.
        Some((name, port)) => {
            !name.is_empty()
                && !name.contains(':')
                && !port.is_empty()
                && port.len() <= 5
                && port.bytes().all(|byte| byte.is_ascii_digit())
        }
    }
}

/// Encodes one JSON `POST` request, including the terminating blank line.
///
/// `host` is written verbatim into the `Host` header and must already be a validated host
/// literal or `host:port` authority (see [`crate::net_policy`]); it is still checked for
/// header-injection bytes here.
///
/// # Errors
///
/// [`HttpError::UnsafeTarget`], [`HttpError::UnsafeHost`], [`HttpError::UnsafeHeader`] or
/// [`HttpError::BodyTooLarge`].
pub fn encode_json_post(host: &str, target: &str, body: &[u8]) -> Result<Vec<u8>, HttpError> {
    if !is_safe_target(target) {
        return Err(HttpError::UnsafeTarget);
    }
    if !is_safe_host(host) {
        return Err(HttpError::UnsafeHost);
    }
    if body.len() > MAX_BODY_BYTES {
        return Err(HttpError::BodyTooLarge { len: body.len() });
    }

    let mut out = Vec::with_capacity(192 + body.len());
    out.extend_from_slice(b"POST ");
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(b"\r\nContent-Type: application/json\r\nContent-Length: ");
    out.extend_from_slice(body.len().to_string().as_bytes());
    out.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    out.extend_from_slice(body);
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

fn parse_status_line(line: &str) -> Result<u16, HttpError> {
    let mut parts = line.split(' ');
    let version = parts.next().ok_or(HttpError::MalformedStatusLine)?;
    let status = parts.next().ok_or(HttpError::MalformedStatusLine)?;
    if !version.starts_with("HTTP/1.") || status.len() != 3 {
        return Err(HttpError::MalformedStatusLine);
    }
    status
        .parse::<u16>()
        .ok()
        .filter(|code| (100..=599).contains(code))
        .ok_or(HttpError::MalformedStatusLine)
}

fn parse_content_length(headers: &[(String, String)]) -> Result<usize, HttpError> {
    let raw = header_value(headers, "content-length").ok_or(HttpError::MissingContentLength)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(HttpError::InvalidContentLength);
    }
    trimmed
        .parse::<usize>()
        .ok()
        .filter(|length| *length <= MAX_BODY_BYTES)
        .ok_or(HttpError::InvalidContentLength)
}

/// Parses a complete response.
///
/// The caller keeps reading until this returns `Ok` or a cap is hit; an incomplete header block
/// or body is reported as a value rather than guessed at.
///
/// # Errors
///
/// Any [`HttpError`] variant; see each variant for the condition it reports.
pub fn parse_response(raw: &[u8]) -> Result<HttpResponse, HttpError> {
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
    let mut lines = head.split("\r\n");
    let status = parse_status_line(lines.next().ok_or(HttpError::MalformedStatusLine)?)?;

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(HttpError::TooManyHeaders);
        }
        let (name, value) = line.split_once(':').ok_or(HttpError::MalformedHeader)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(HttpError::MalformedHeader);
        }
        headers.push((name.to_string(), value.trim().to_string()));
    }

    let expected = parse_content_length(&headers)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_json_post_is_bounded_and_well_formed() {
        let bytes = encode_json_post("192.168.0.30", "/config", br#"{"a":1}"#).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.starts_with("POST /config HTTP/1.1\r\n"));
        assert!(text.contains("Host: 192.168.0.30\r\n"));
        assert!(text.contains("Content-Type: application/json\r\n"));
        assert!(text.contains("Content-Length: 7\r\n"));
        assert!(text.ends_with("\r\n\r\n{\"a\":1}"));
    }

    #[test]
    fn accepts_a_host_with_a_decimal_port() {
        assert!(encode_json_post("127.0.0.1:8080", "/config", b"{}").is_ok());
        assert!(encode_json_post("127.0.0.1:abc", "/config", b"{}").is_err());
        assert!(encode_json_post("127.0.0.1:123456", "/config", b"{}").is_err());
    }

    #[test]
    fn rejects_hostile_targets_hosts_and_oversized_bodies() {
        assert_eq!(
            encode_json_post("192.168.0.30", "/config\r\nX: 1", b"{}"),
            Err(HttpError::UnsafeTarget)
        );
        assert_eq!(
            encode_json_post("192.168.0.30\r\nX: 1", "/config", b"{}"),
            Err(HttpError::UnsafeHost)
        );
        assert!(matches!(
            encode_json_post("192.168.0.30", "/config", &vec![b'x'; MAX_BODY_BYTES + 1]),
            Err(HttpError::BodyTooLarge { .. })
        ));
    }

    #[test]
    fn parses_a_complete_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        let response = parse_response(raw).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, br#"{"ok":true}"#);
        assert_eq!(
            header_value(&response.headers, "content-type"),
            Some("application/json")
        );
    }

    #[test]
    fn reports_incomplete_frames_as_values() {
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{}"),
            Err(HttpError::IncompleteBody {
                expected: 5,
                actual: 2
            })
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\n"),
            Err(HttpError::IncompleteHeaders)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nX: y\r\n\r\n{}"),
            Err(HttpError::MissingContentLength)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n"),
            Err(HttpError::InvalidContentLength)
        );
    }

    #[test]
    fn rejects_malformed_status_and_headers() {
        assert_eq!(
            parse_response(b"NOT HTTP\r\n\r\n"),
            Err(HttpError::MalformedStatusLine)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nBad Header\r\n\r\n"),
            Err(HttpError::MalformedHeader)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\n: value\r\n\r\n"),
            Err(HttpError::MalformedHeader)
        );
    }

    #[test]
    fn a_body_longer_than_content_length_is_truncated_to_the_declaration() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{} trailing";
        let response = parse_response(raw).unwrap();
        assert_eq!(response.body, b"{}");
    }
}
