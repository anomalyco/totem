//! Pure HTTP/1.1 framing for the eWeLink LAN endpoint.
//!
//! eWeLink DIY devices expose a tiny HTTP/1.1 service on port 8081 whose every method is a
//! `POST` to a fixed `/zeroconf/...` path with a JSON body. There is no cookie, no redirect, no
//! chunked transfer encoding and no TLS. This module builds the request bytes and parses the
//! response bytes as pure functions; the shell in `crate::adapter` owns the socket.
//!
//! Keeping framing separate matters for the security claim: the request target is a literal
//! chosen by [`crate::codec`], never a device-supplied string, and the parser refuses a response
//! that is not a bounded, well-formed HTTP/1.x message before any JSON sees it.
//!
//! # Sources
//!
//! - RFC 9112, *HTTP/1.1*: <https://www.rfc-editor.org/rfc/rfc9112>
//! - eWeLink DIY mode local endpoints (`/zeroconf/info`, `/zeroconf/switch`, …):
//!   <https://developer.sonoff.com/#/developer-doc/diy-mode>

use std::fmt;

/// Largest accepted response header block, in bytes.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Largest accepted response body, in bytes.
pub const MAX_BODY_BYTES: usize = 256 * 1024;

/// Everything that can go wrong framing an HTTP message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpError {
    /// More bytes are needed before the message is complete.
    Incomplete,
    /// The header block exceeded [`MAX_HEADER_BYTES`].
    HeaderTooLarge,
    /// The body exceeded [`MAX_BODY_BYTES`].
    BodyTooLarge,
    /// The start line was not a well-formed HTTP request or response line.
    MalformedStartLine,
    /// A header line had no colon or a forbidden control byte.
    MalformedHeader,
    /// `Content-Length` was not a canonical decimal number.
    InvalidContentLength,
    /// A transfer coding other than identity was advertised.
    UnsupportedTransferEncoding,
    /// The response status code was outside `100..=599`.
    InvalidStatus,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete => f.write_str("HTTP message is incomplete"),
            Self::HeaderTooLarge => write!(f, "HTTP header exceeds {MAX_HEADER_BYTES} bytes"),
            Self::BodyTooLarge => write!(f, "HTTP body exceeds {MAX_BODY_BYTES} bytes"),
            Self::MalformedStartLine => f.write_str("malformed HTTP start line"),
            Self::MalformedHeader => f.write_str("malformed HTTP header"),
            Self::InvalidContentLength => f.write_str("invalid Content-Length"),
            Self::UnsupportedTransferEncoding => f.write_str("unsupported HTTP transfer encoding"),
            Self::InvalidStatus => f.write_str("invalid HTTP status code"),
        }
    }
}

impl std::error::Error for HttpError {}

/// A parsed HTTP request, used by the simulated device in the end-to-end tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRequest {
    /// The method token (`POST`).
    pub method: String,
    /// The request target (`/zeroconf/info`).
    pub target: String,
    /// Header name/value pairs, lower-cased names.
    pub headers: Vec<(String, String)>,
    /// The request body.
    pub body: Vec<u8>,
}

/// A parsed HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedResponse {
    /// The status code.
    pub status: u16,
    /// Header name/value pairs, lower-cased names.
    pub headers: Vec<(String, String)>,
    /// The response body.
    pub body: Vec<u8>,
}

/// Builds the bytes of one `POST` request.
///
/// `target` must be one of the literal `/zeroconf/...` paths, and `host` must already have passed
/// [`crate::net_policy::validate_host`], so no user-controlled byte can inject a header.
#[must_use]
pub fn post_request(host: &str, port: u16, target: &str, body: &[u8]) -> Vec<u8> {
    let head = format!(
        "POST {target} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut out = Vec::with_capacity(head.len() + body.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body);
    out
}

fn header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_headers(block: &str) -> Result<Vec<(String, String)>, HttpError> {
    let mut headers = Vec::new();
    for line in block.split("\r\n").skip(1) {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(HttpError::MalformedHeader)?;
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty()
            || name
                .bytes()
                .any(|byte| !(byte.is_ascii_alphanumeric() || byte == b'-'))
        {
            return Err(HttpError::MalformedHeader);
        }
        let value = value.trim();
        if value
            .bytes()
            .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
        {
            return Err(HttpError::MalformedHeader);
        }
        headers.push((name, value.to_string()));
    }
    Ok(headers)
}

fn content_length(headers: &[(String, String)]) -> Result<Option<usize>, HttpError> {
    if headers
        .iter()
        .any(|(name, value)| name == "transfer-encoding" && !value.eq_ignore_ascii_case("identity"))
    {
        return Err(HttpError::UnsupportedTransferEncoding);
    }
    let mut found = None;
    for (name, value) in headers {
        if name != "content-length" {
            continue;
        }
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(HttpError::InvalidContentLength);
        }
        let parsed = value
            .parse::<usize>()
            .map_err(|_| HttpError::InvalidContentLength)?;
        if parsed > MAX_BODY_BYTES {
            return Err(HttpError::BodyTooLarge);
        }
        match found {
            Some(previous) if previous != parsed => return Err(HttpError::InvalidContentLength),
            _ => found = Some(parsed),
        }
    }
    Ok(found)
}

/// The start line, headers and body of one HTTP message.
type MessageParts<'a> = (&'a str, Vec<(String, String)>, &'a [u8]);

fn split_message(bytes: &[u8]) -> Result<MessageParts<'_>, HttpError> {
    let end = header_end(bytes).ok_or(if bytes.len() > MAX_HEADER_BYTES {
        HttpError::HeaderTooLarge
    } else {
        HttpError::Incomplete
    })?;
    if end > MAX_HEADER_BYTES {
        return Err(HttpError::HeaderTooLarge);
    }
    let block = std::str::from_utf8(&bytes[..end]).map_err(|_| HttpError::MalformedStartLine)?;
    let headers = parse_headers(block)?;
    let start = block
        .split("\r\n")
        .next()
        .ok_or(HttpError::MalformedStartLine)?;
    let body = &bytes[end + 4..];
    Ok((start, headers, body))
}

/// Parses one complete HTTP response.
///
/// # Errors
///
/// [`HttpError::Incomplete`] when more bytes are needed; the other variants when the message is
/// too large or not well-formed HTTP/1.1.
pub fn parse_response(bytes: &[u8]) -> Result<ParsedResponse, HttpError> {
    let (start, headers, body) = split_message(bytes)?;
    let mut parts = start.split_whitespace();
    let version = parts.next().ok_or(HttpError::MalformedStartLine)?;
    let status = parts.next().ok_or(HttpError::MalformedStartLine)?;
    if !version.starts_with("HTTP/1.") || status.len() != 3 {
        return Err(HttpError::MalformedStartLine);
    }
    let status = status
        .parse::<u16>()
        .map_err(|_| HttpError::MalformedStartLine)?;
    if !(100..=599).contains(&status) {
        return Err(HttpError::InvalidStatus);
    }

    let expected = content_length(&headers)?;
    let body = match expected {
        Some(length) if body.len() < length => return Err(HttpError::Incomplete),
        Some(length) => body[..length].to_vec(),
        None => body.to_vec(),
    };
    Ok(ParsedResponse {
        status,
        headers,
        body,
    })
}

/// Parses one complete HTTP request, for the simulated device.
///
/// # Errors
///
/// The same conditions as [`parse_response`]; the start line must be `METHOD TARGET HTTP/1.x`.
pub fn parse_request(bytes: &[u8]) -> Result<ParsedRequest, HttpError> {
    let (start, headers, body) = split_message(bytes)?;
    let mut parts = start.split_whitespace();
    let method = parts.next().ok_or(HttpError::MalformedStartLine)?;
    let target = parts.next().ok_or(HttpError::MalformedStartLine)?;
    let version = parts.next().ok_or(HttpError::MalformedStartLine)?;
    if !version.starts_with("HTTP/1.") {
        return Err(HttpError::MalformedStartLine);
    }

    let expected = content_length(&headers)?;
    let body = match expected {
        Some(length) if body.len() < length => return Err(HttpError::Incomplete),
        Some(length) => body[..length].to_vec(),
        None => body.to_vec(),
    };
    Ok(ParsedRequest {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_a_bounded_post() {
        let request = post_request("192.168.0.20", 8081, "/zeroconf/info", b"{\"data\":{}}");
        let parsed = parse_request(&request).unwrap();
        assert_eq!(parsed.method, "POST");
        assert_eq!(parsed.target, "/zeroconf/info");
        assert_eq!(parsed.body, b"{\"data\":{}}");
        assert!(parsed
            .headers
            .iter()
            .any(|(name, value)| name == "host" && value == "192.168.0.20:8081"));
    }

    #[test]
    fn parses_a_content_length_response() {
        let raw =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        let parsed = parse_response(raw).unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body, b"{}");
    }

    #[test]
    fn waits_for_a_short_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n{}";
        assert_eq!(parse_response(raw), Err(HttpError::Incomplete));
        assert_eq!(
            parse_request(b"POST /x HTTP/1.1\r\n"),
            Err(HttpError::Incomplete)
        );
    }

    #[test]
    fn rejects_malformed_messages() {
        assert_eq!(
            parse_response(b"NOT HTTP\r\n\r\n"),
            Err(HttpError::MalformedStartLine)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 999 Nope\r\n\r\n"),
            Err(HttpError::InvalidStatus)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nBroken\r\n\r\n"),
            Err(HttpError::MalformedHeader)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 01x\r\n\r\n"),
            Err(HttpError::InvalidContentLength)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
            Err(HttpError::UnsupportedTransferEncoding)
        );
    }

    #[test]
    fn caps_the_header_block() {
        let mut raw = b"HTTP/1.1 200 OK\r\nX-Fill: ".to_vec();
        raw.extend(std::iter::repeat_n(b'a', MAX_HEADER_BYTES));
        assert_eq!(parse_response(&raw), Err(HttpError::HeaderTooLarge));
    }
}
