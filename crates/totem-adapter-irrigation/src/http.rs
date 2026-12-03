//! Pure, bounded HTTP/1.1 request encoding and response parsing for the OpenSprinkler API.
//!
//! An OpenSprinkler controller answers its JSON API on plain HTTP with no TLS and no session. The
//! adapter needs exactly one request shape — a `GET` with a query string and no body — so rather
//! than pull an HTTP client into a crate whose pure core must stay a function of values, the shell
//! speaks that tiny subset over a raw TCP socket and both halves of the subset live here as pure
//! functions:
//!
//! - [`encode_request`] builds the exact bytes to write, and refuses any request target or header
//!   that could smuggle a second request or a header injection;
//! - [`parse_response`] turns the bytes read so far into a status, headers and body, and reports
//!   an incomplete header block or body as a value so the shell can keep reading instead of
//!   guessing.
//!
//! Every size is bounded: a controller cannot make this module allocate an unbounded header block
//! or body. A response without `Content-Length` is only accepted once the peer has closed the
//! connection (`at_eof`), because this module always asks for `Connection: close`, and a chunked
//! body is refused outright rather than half-decoded.
//!
//! # Sources
//!
//! - RFC 9112, *HTTP/1.1*: <https://www.rfc-editor.org/rfc/rfc9112>
//! - OpenSprinkler firmware 2.2.1(4) API reference (the endpoints and their JSON replies):
//!   <https://opensprinkler.github.io/OpenSprinkler-Firmware/2.2.1/221_4_api/>

use std::fmt;

/// Largest header block (status line plus headers) accepted, in bytes.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Largest response body accepted, in bytes.
///
/// The largest documented reply is `/jp` (program data) or `/ja` (everything at once); 128 KiB is
/// far above any of them and still a hard bound.
pub const MAX_BODY_BYTES: usize = 128 * 1024;

/// Largest number of header lines accepted.
pub const MAX_HEADERS: usize = 64;

/// Largest request target accepted, in bytes.
pub const MAX_TARGET_BYTES: usize = 256;

/// One outbound HTTP request, described as a value.
///
/// The OpenSprinkler API is `GET`-only with no request body, so there is no body field: adding one
/// would be a second way to build a request this adapter never sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Method literal; only `GET` is used by the OpenSprinkler API.
    pub method: &'static str,
    /// Request target, always beginning with `/`.
    pub target: String,
    /// Extra headers, in the order they are written.
    pub headers: Vec<(String, String)>,
}

/// One parsed HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Status code.
    pub status: u16,
    /// Header name/value pairs, in wire order.
    pub headers: Vec<(String, String)>,
    /// Body bytes.
    pub body: Vec<u8>,
}

/// Everything that can go wrong encoding or parsing this HTTP subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    /// The request target was empty, too long, or carried bytes outside the safe alphabet.
    UnsafeTarget,
    /// A header name or value carried CR, LF, a NUL or a colon in the name.
    UnsafeHeader,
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
    /// `Content-Length` was not a decimal number within [`MAX_BODY_BYTES`].
    InvalidContentLength,
    /// Fewer body bytes have arrived than `Content-Length` promised.
    IncompleteBody {
        /// The declared body length in bytes.
        expected: usize,
        /// The body bytes available so far.
        actual: usize,
    },
    /// No `Content-Length` arrived and the peer has not closed the connection yet.
    UnknownBodyLength,
    /// The body exceeded [`MAX_BODY_BYTES`].
    BodyTooLarge {
        /// The rejected body length in bytes.
        len: usize,
    },
    /// The response used a transfer coding this module deliberately does not decode.
    UnsupportedTransferEncoding,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsafeTarget => f.write_str("request target is not a safe path"),
            Self::UnsafeHeader => f.write_str("header name or value contains a forbidden byte"),
            Self::HeadersTooLarge => {
                write!(f, "header block exceeds {MAX_HEADER_BYTES} bytes")
            }
            Self::IncompleteHeaders => f.write_str("header terminator has not arrived"),
            Self::MalformedStatusLine => f.write_str("malformed HTTP status line"),
            Self::MalformedHeader => f.write_str("malformed HTTP header line"),
            Self::TooManyHeaders => f.write_str("more than {MAX_HEADERS} header lines"),
            Self::InvalidContentLength => f.write_str("response Content-Length is not usable"),
            Self::IncompleteBody { expected, actual } => {
                write!(f, "body has {actual} of {expected} bytes")
            }
            Self::UnknownBodyLength => {
                f.write_str("response declares no Content-Length and the peer is still open")
            }
            Self::BodyTooLarge { len } => {
                write!(f, "response body of {len} bytes exceeds {MAX_BODY_BYTES}")
            }
            Self::UnsupportedTransferEncoding => {
                f.write_str("response uses a transfer coding this adapter does not decode")
            }
        }
    }
}

impl std::error::Error for HttpError {}

/// Returns `true` for a target built only from fixed literals, digits and query separators.
///
/// The adapter needs a handful of two-letter endpoints plus numeric parameters, so the safe
/// alphabet is deliberately narrow: no percent-encoding, no fragments, no userinfo, no CR/LF.
/// Nothing a device supplies ever reaches a target.
#[must_use]
pub fn is_safe_target(target: &str) -> bool {
    if target.is_empty() || target.len() > MAX_TARGET_BYTES || !target.starts_with('/') {
        return false;
    }
    target.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b'/' | b'.' | b'?' | b'=' | b'&' | b'-' | b'_')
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
/// `host` is written verbatim into the `Host` header and must already be a validated host literal
/// (see [`crate::net_policy`]); it is still checked for header-injection bytes here.
///
/// # Errors
///
/// [`HttpError::UnsafeTarget`] or [`HttpError::UnsafeHeader`].
pub fn encode_request(host: &str, request: &HttpRequest) -> Result<Vec<u8>, HttpError> {
    if !is_safe_target(&request.target) {
        return Err(HttpError::UnsafeTarget);
    }
    if !is_safe_header_value(host) || host.contains(' ') {
        return Err(HttpError::UnsafeHeader);
    }
    for (name, value) in &request.headers {
        if !is_safe_header_name(name) || !is_safe_header_value(value) {
            return Err(HttpError::UnsafeHeader);
        }
    }

    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(request.method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(request.target.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");
    out.extend_from_slice(b"Host: ");
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(b"\r\nAccept: application/json\r\n");
    out.extend_from_slice(b"Connection: close\r\n");
    for (name, value) in &request.headers {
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

/// Parses a response from the bytes read so far.
///
/// `at_eof` says the peer has closed the connection. The caller keeps reading until this returns
/// `Ok` or a terminal error; an incomplete header block or body is reported as a value rather
/// than guessed at.
///
/// # Errors
///
/// Any [`HttpError`] variant; see each variant for the condition it reports.
pub fn parse_response(raw: &[u8], at_eof: bool) -> Result<HttpResponse, HttpError> {
    let Some(header_end) = find_header_end(raw) else {
        if raw.len() > MAX_HEADER_BYTES {
            return Err(HttpError::HeadersTooLarge);
        }
        return if at_eof {
            Err(HttpError::MalformedStatusLine)
        } else {
            Err(HttpError::IncompleteHeaders)
        };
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

    if let Some(coding) = header_value(&headers, "transfer-encoding") {
        if !coding.eq_ignore_ascii_case("identity") {
            return Err(HttpError::UnsupportedTransferEncoding);
        }
    }

    let body_start = header_end + 4;
    let available = raw.len().saturating_sub(body_start);

    let body = match header_value(&headers, "content-length") {
        Some(raw_length) => {
            let expected = raw_length
                .parse::<usize>()
                .ok()
                .filter(|length| *length <= MAX_BODY_BYTES)
                .ok_or(HttpError::InvalidContentLength)?;
            if available < expected {
                return Err(HttpError::IncompleteBody {
                    expected,
                    actual: available,
                });
            }
            raw[body_start..body_start + expected].to_vec()
        }
        None => {
            if !at_eof {
                return Err(HttpError::UnknownBodyLength);
            }
            if available > MAX_BODY_BYTES {
                return Err(HttpError::BodyTooLarge { len: available });
            }
            raw[body_start..].to_vec()
        }
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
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

    fn request(target: &str) -> HttpRequest {
        HttpRequest {
            method: "GET",
            target: target.to_string(),
            headers: Vec::new(),
        }
    }

    #[test]
    fn encodes_a_get_with_no_body() {
        let bytes = encode_request("192.168.0.20", &request("/jc?pw=abc")).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("GET /jc?pw=abc HTTP/1.1\r\n"));
        assert!(text.contains("Host: 192.168.0.20\r\n"));
        assert!(text.contains("Accept: application/json\r\n"));
        assert!(text.contains("Connection: close\r\n"));
        assert!(text.ends_with("\r\n\r\n"));
        assert!(!text.contains("Content-Length"));
    }

    #[test]
    fn refuses_injected_targets_and_headers() {
        assert_eq!(
            encode_request("192.168.0.20", &request("/jc?pw=abc\r\nX: y")),
            Err(HttpError::UnsafeTarget)
        );
        assert_eq!(
            encode_request("192.168.0.20", &request("http://example.test/jc")),
            Err(HttpError::UnsafeTarget)
        );
        let mut smuggled = request("/jc");
        smuggled
            .headers
            .push(("X-Test".to_string(), "abc\r\nX-Evil: 1".to_string()));
        assert_eq!(
            encode_request("192.168.0.20", &smuggled),
            Err(HttpError::UnsafeHeader)
        );
        assert_eq!(
            encode_request("bad host\r\nX: 1", &request("/jc")),
            Err(HttpError::UnsafeHeader)
        );
    }

    #[test]
    fn parses_a_complete_response() {
        let body = r#"{"sn":[1,0],"n":1}"#;
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n{body}",
            body.len()
        );
        let response = parse_response(raw.as_bytes(), false).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, body.as_bytes());
        assert_eq!(
            header_value(&response.headers, "content-type"),
            Some("application/json")
        );
    }

    #[test]
    fn reports_incomplete_input_as_a_value() {
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Len", false),
            Err(HttpError::IncompleteHeaders)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel", false),
            Err(HttpError::IncompleteBody {
                expected: 5,
                actual: 3
            })
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel", true),
            Err(HttpError::IncompleteBody {
                expected: 5,
                actual: 3
            })
        );
    }

    #[test]
    fn accepts_a_body_without_content_length_only_at_eof() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"result\":1}";
        assert_eq!(
            parse_response(raw, false),
            Err(HttpError::UnknownBodyLength)
        );
        let response = parse_response(raw, true).unwrap();
        assert_eq!(response.body, b"{\"result\":1}");
    }

    #[test]
    fn rejects_malformed_and_unbounded_responses() {
        assert_eq!(
            parse_response(b"NOTHTTP 200 OK\r\nContent-Length: 0\r\n\r\n", true),
            Err(HttpError::MalformedStatusLine)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nbroken\r\n\r\n", true),
            Err(HttpError::MalformedHeader)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n", true),
            Err(HttpError::InvalidContentLength)
        );
        let huge = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        assert_eq!(
            parse_response(huge.as_bytes(), true),
            Err(HttpError::InvalidContentLength)
        );
        assert_eq!(
            parse_response(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                true
            ),
            Err(HttpError::UnsupportedTransferEncoding)
        );
        assert_eq!(
            parse_response(b"", true),
            Err(HttpError::MalformedStatusLine)
        );
    }

    #[test]
    fn a_truncated_header_block_at_eof_is_an_error_not_a_body() {
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK", true),
            Err(HttpError::MalformedStatusLine)
        );
    }

    #[test]
    fn safe_target_alphabet_is_narrow_but_allows_query_separators() {
        assert!(is_safe_target("/jc"));
        assert!(is_safe_target("/cm?pw=abc&sid=3&en=1&t=600"));
        assert!(is_safe_target("/cv?pw=abc&rsn=1"));
        assert!(!is_safe_target(""));
        assert!(!is_safe_target("jc"));
        assert!(!is_safe_target("/jc#frag"));
        assert!(!is_safe_target("/%2e%2e/etc"));
        assert!(!is_safe_target("/jc?pw=abc sid=1"));
        assert!(!is_safe_target(&format!(
            "/{}",
            "a".repeat(MAX_TARGET_BYTES)
        )));
    }
}
