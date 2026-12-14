//! Pure, bounded HTTP/1.1 request encoding and response parsing for the KLAP transport.
//!
//! Tapo devices answer KLAP on plain HTTP port 80 with binary bodies, a `TP_SESSIONID` cookie and
//! no TLS. Rather than pull an HTTP client into a crate whose pure core must stay a function of
//! values, the shell speaks the tiny subset it needs over a raw TCP socket, and both halves of
//! that subset live here as pure functions:
//!
//! - [`encode_request`] builds the exact bytes to write, and refuses any request target or header
//!   that could smuggle a second request or a header injection;
//! - [`parse_response`] turns the bytes read so far into a status, headers and body, and reports
//!   an incomplete body as a value so the shell can keep reading instead of guessing.
//!
//! Every size is bounded. A device cannot make this module allocate an unbounded header block or
//! body, and a missing `Content-Length` is an error rather than a licence to read until EOF.
//!
//! # Sources
//!
//! - RFC 9112, *HTTP/1.1*: <https://www.rfc-editor.org/rfc/rfc9112>
//! - KLAP over plain HTTP on port 80, with binary handshake bodies and a session cookie, as
//!   documented by independent implementations:
//!   <https://docs.rs/denki/latest/src/denki/klap.rs.html>

use std::fmt;

/// Largest header block (status line plus headers) accepted, in bytes.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Largest response body accepted, in bytes.
pub const MAX_BODY_BYTES: usize = 256 * 1024;

/// Largest number of header lines accepted.
pub const MAX_HEADERS: usize = 64;

/// Largest request target accepted, in bytes.
pub const MAX_TARGET_BYTES: usize = 96;

/// One outbound HTTP request, described as a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Method literal; only `POST` is used by KLAP.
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
            Self::UnsafeHeader => f.write_str("header name or value contains a forbidden byte"),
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

/// Returns `true` for a target built only from fixed literals plus digits.
///
/// KLAP needs exactly three targets (`/app/handshake1`, `/app/handshake2`, `/app/request?seq=N`),
/// so the safe alphabet is deliberately narrow: no percent-encoding, no fragments, no userinfo,
/// no CR/LF. Anything a device could influence never reaches a target.
#[must_use]
pub fn is_safe_target(target: &str) -> bool {
    if target.is_empty() || target.len() > MAX_TARGET_BYTES || !target.starts_with('/') {
        return false;
    }
    target.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'?' | b'=' | b'-' | b'_')
    })
}

fn is_safe_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn is_safe_header_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
}

/// Encodes one request, including the terminating blank line.
///
/// `host` is written verbatim into the `Host` header and must already be a validated host
/// literal (see [`crate::net_policy`]); it is still checked for header-injection bytes here.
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
    out.extend_from_slice(b"Content-Type: application/octet-stream\r\n");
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

/// Extracts one `name=value` pair from a `Set-Cookie` header.
///
/// Only the pair before the first `;` is returned, and only when its name matches exactly, so a
/// device cannot make the shell send an unrelated cookie back on the next request.
#[must_use]
pub fn set_cookie_pair(headers: &[(String, String)], name: &str) -> Option<String> {
    let raw = header_value(headers, "set-cookie")?;
    let pair = raw.split(';').next()?.trim();
    let (cookie_name, cookie_value) = pair.split_once('=')?;
    if cookie_name.trim() != name {
        return None;
    }
    let value = cookie_value.trim();
    if value.is_empty()
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'%'))
    {
        return None;
    }
    Some(format!("{name}={value}"))
}

/// Parses a complete response.
///
/// The caller keeps reading until this returns `Ok` or the byte caps are hit; an incomplete
/// header block or body is reported as a value rather than guessed at.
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
    let status_line = lines.next().ok_or(HttpError::MalformedStatusLine)?;
    let status = parse_status_line(status_line)?;

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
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
    let version = parts.next().ok_or(HttpError::MalformedStatusLine)?;
    if !version.starts_with("HTTP/1.") {
        return Err(HttpError::MalformedStatusLine);
    }
    let code = parts.next().ok_or(HttpError::MalformedStatusLine)?;
    code.parse::<u16>()
        .map_err(|_| HttpError::MalformedStatusLine)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(target: &str, body: &[u8]) -> HttpRequest {
        HttpRequest {
            method: "POST",
            target: target.to_string(),
            headers: vec![("Cookie".to_string(), "TP_SESSIONID=abc123".to_string())],
            body: body.to_vec(),
        }
    }

    #[test]
    fn encodes_a_post_with_content_length_and_cookie() {
        let bytes =
            encode_request("192.168.0.20", &request("/app/handshake1", &[1, 2, 3])).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("POST /app/handshake1 HTTP/1.1\r\n"));
        assert!(text.contains("Host: 192.168.0.20\r\n"));
        assert!(text.contains("Content-Length: 3\r\n"));
        assert!(text.contains("Cookie: TP_SESSIONID=abc123\r\n"));
        assert!(text.ends_with("\r\n\r\n\u{1}\u{2}\u{3}"));
    }

    #[test]
    fn refuses_injected_targets_and_headers() {
        assert_eq!(
            encode_request("192.168.0.20", &request("/app/request?seq=1\r\nX: y", b"")),
            Err(HttpError::UnsafeTarget)
        );
        assert_eq!(
            encode_request("192.168.0.20", &request("http://example.test/app", b"")),
            Err(HttpError::UnsafeTarget)
        );
        let mut smuggled = request("/app/handshake1", b"");
        smuggled.headers[0].1 = "abc\r\nX-Evil: 1".to_string();
        assert_eq!(
            encode_request("192.168.0.20", &smuggled),
            Err(HttpError::UnsafeHeader)
        );
        assert_eq!(
            encode_request("bad host\r\nX: 1", &request("/app/handshake1", b"")),
            Err(HttpError::UnsafeHeader)
        );
    }

    #[test]
    fn parses_a_complete_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nSet-Cookie: TP_SESSIONID=abc; Path=/\r\n\r\nhello";
        let response = parse_response(raw).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"hello");
        assert_eq!(
            set_cookie_pair(&response.headers, "TP_SESSIONID"),
            Some("TP_SESSIONID=abc".to_string())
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
            Err(HttpError::MalformedStatusLine)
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
    fn cookie_extraction_is_exact() {
        let headers = vec![(
            "Set-Cookie".to_string(),
            "OTHER=1; Path=/, TP_SESSIONID=zz".to_string(),
        )];
        assert_eq!(set_cookie_pair(&headers, "TP_SESSIONID"), None);

        let headers = vec![("set-cookie".to_string(), "TP_SESSIONID=a b".to_string())];
        assert_eq!(set_cookie_pair(&headers, "TP_SESSIONID"), None);
    }

    #[test]
    fn safe_target_alphabet_is_narrow() {
        assert!(is_safe_target("/app/handshake1"));
        assert!(is_safe_target("/app/request?seq=-12"));
        assert!(!is_safe_target(""));
        assert!(!is_safe_target("app/handshake1"));
        assert!(!is_safe_target("/app/handshake1#frag"));
        assert!(!is_safe_target("/app/%2e%2e/etc"));
    }
}
