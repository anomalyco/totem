//! Minimal, strictly bounded HTTP/1.1 primitives used by the two tunnel endpoints.
//!
//! Two roles, one file:
//!
//! * the **home hub** needs a tiny HTTP/1.1 *client* to reach the local `totem-server`,
//!   including streaming SSE responses that arrive chunked ([`write_request`],
//!   [`ResponseReader`]);
//! * the **client-side local proxy** needs a tiny HTTP/1.1 *server* parser to accept one
//!   request from a local app and write a streamed response back ([`read_request`],
//!   [`write_response_head`], [`write_response_chunk`], [`write_response_end`],
//!   [`write_error_response`]).
//!
//! There is deliberately no HTTP framework here. Every function in this module is total:
//! it bounds-checks before it slices, never panics on hostile input, never allocates an
//! attacker-chosen amount up front, and fails closed with a [`RelayError`]. The security
//! arguments that matter:
//!
//! * **No request smuggling.** The request path accepts exactly one body framing
//!   (`Content-Length`) and rejects `Transfer-Encoding` outright; the response path refuses
//!   a head that declares both framings. Two framings on one path is the classic
//!   request/response smuggling surface, and the tunnel only ever carries small JSON
//!   bodies.
//! * **No silent truncation.** A streamed response written towards the local app is always
//!   framed `Transfer-Encoding: chunked` and terminated by [`write_response_end`]. A
//!   close-delimited body cannot express "the tunnel cut this short": the local client would
//!   see a clean EOF and a plausible but truncated response. With chunked framing the local
//!   client sees a complete body *only* if the terminating chunk was written, so a hostile
//!   relay that deletes a body frame produces a detectable truncation instead of a silent
//!   one. [`write_error_response`] is written in one shot, so it stays self-delimiting with
//!   a `Content-Length` and a plain body.
//! * **No open proxy / SSRF pivot.** Only origin-form request targets (`/...`) are
//!   accepted, so the tunnel can never be used to make the home hub dial an arbitrary host.
//! * **No header injection.** Every method, target, header name and header value is
//!   validated on the way in *and* on the way out, so a hostile tunneled peer cannot push a
//!   CR or LF into the bytes written towards the local server.
//! * **No secret in an error.** Error messages carry header *names* and counts only. A
//!   header value can be a bearer token, so it never reaches an error string, a `tracing`
//!   field or a `Debug` impl.
//!
//! # No deadlines here
//!
//! Nothing in this module imposes a timeout. A peer that stops sending mid-head or
//! mid-body will leave a read pending, so every caller must wrap these futures in a
//! deadline of its own. That keeps the policy (how long a home hub waits for the local
//! server, how long a proxy waits for a local app) in the endpoint that owns it.
//!
//! Message syntax follows RFC 9110 §5 (request line, header fields) and RFC 9112 §7
//! (chunked transfer coding): <https://www.rfc-editor.org/rfc/rfc9110.html> and
//! <https://www.rfc-editor.org/rfc/rfc9112.html>.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::crypto::DevicePublicKey;
use crate::error::RelayError;
use crate::wire::{
    redact_query, HttpRequestHead, HttpResponseHead, MAX_BODY_CHUNK_BYTES, MAX_HEADER_COUNT,
    MAX_HEAD_BYTES,
};

/// Alias for the tunneled request type [`HttpRequestHead`].
///
/// The relay only ever carries a head plus a base64url body in one sealed frame, so "the
/// request" and "the request head" are the same struct here. The alias exists so Stage 3 glue
/// can name it either way.
pub type HttpRequest = HttpRequestHead;

// ---------------------------------------------------------------------------------------
// Bounds
// ---------------------------------------------------------------------------------------

/// Size of the fixed scratch array every socket read fills.
///
/// Reads are capped at this, so a hostile peer can never make a single `read` pull an
/// attacker-chosen amount into memory.
const READ_SCRATCH_LEN: usize = 4096;

/// Longest accepted HTTP method token.
const MAX_METHOD_LEN: usize = 16;

/// Longest accepted request target.
///
/// Bounds the work done validating and forwarding a target that arrived over a socket.
const MAX_TARGET_LEN: usize = 2048;

/// Longest accepted `Host` header value written towards the local server.
const MAX_HOST_LEN: usize = 255;

/// Longest accepted chunk-size line, excluding its terminating CRLF.
///
/// Bounds the `NeedSize` state: without it a peer that never sends a CRLF would grow the
/// response buffer without limit.
const MAX_CHUNK_SIZE_LINE_LEN: usize = 64;

/// Longest accepted chunked trailer section.
const MAX_TRAILER_BYTES: usize = 8 * 1024;

/// Largest single chunked chunk this reader will accept.
///
/// A sanity bound, not a protocol limit: a chunk larger than this is refused rather than
/// buffered, so a hostile or broken origin cannot make the hub hold a huge chunk in memory.
const MAX_CHUNK_SIZE_BYTES: usize = MAX_BODY_CHUNK_BYTES * 1024;

/// Smallest response read buffer the reader will use, whatever `max_chunk` says.
const MIN_READ_BUFFER: usize = 8 * 1024;

/// Slack above `max(max_chunk, MIN_READ_BUFFER)` the response buffer may hold.
///
/// The reader needs a few bytes beyond the chunk it returns in order to see the framing
/// that follows (a chunk-size line, a chunk terminator, a trailer section).
const READ_BUFFER_SLACK: usize = 4 * 1024;

/// Longest error message body [`write_error_response`] will emit.
const MAX_ERROR_MESSAGE_BYTES: usize = 1024;

/// Largest number of `1xx` interim responses [`ResponseReader::read_head`] will skip.
///
/// A local server may answer `100 Continue` (or `102`/`103`) before the real response, so
/// the reader has to skip them. The count is bounded so a peer that streams interim
/// responses forever cannot keep the hub reading heads indefinitely: past this many the
/// reader fails closed.
const MAX_INTERIM_RESPONSES: usize = 4;

/// Headers that describe a single hop and must never be forwarded.
///
/// `host` and `content-length` are in the list because both endpoints generate them
/// themselves: forwarding a caller-supplied copy is how a second, disagreeing framing
/// reaches the peer.
///
/// `expect` is in the list for a different reason. [`write_request`] sends the whole body
/// itself, so it never needs a `100 Continue` interim response, and forwarding `Expect`
/// would make a local server emit one that [`ResponseReader::read_head`] would have to
/// skip: the interim response would otherwise be taken as the final response and the real
/// response would never be read. Stripping it keeps the response reader and the request
/// writer in agreement about how many responses to expect.
const HOP_BY_HOP_HEADERS: [&str; 11] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
    "expect",
];

// ---------------------------------------------------------------------------------------
// Provenance: what a relayed request may never claim, and what it must always say
// ---------------------------------------------------------------------------------------

/// Headers a remote peer must never be able to set on a request the hub makes to the local
/// `totem-server`.
///
/// The hub dials `totem-server` from loopback, so without this a relayed request is
/// indistinguishable from a local one — and every one of these headers is a claim about where
/// a request came from. A client that could set `X-Forwarded-For: 127.0.0.1` or
/// `X-Totem-Transport: local` would be asserting a provenance the hub has no way to check.
///
/// The `x-totem-*` names are in the list for the same reason as the forwarding headers: they
/// are the markers this module *injects*, so a client-supplied copy is a forgery by
/// definition. Matching is case-insensitive.
pub const SPOOFABLE_HEADERS: [&str; 12] = [
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-real-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "x-totem-transport",
    "x-totem-auth",
    "x-totem-remote-auth",
    "x-totem-device-key",
];

/// Header naming the transport a request arrived over.
pub const TOTEM_TRANSPORT_HEADER: &str = "X-Totem-Transport";

/// Header naming the authentication mode a request arrived under.
pub const TOTEM_AUTH_HEADER: &str = "X-Totem-Auth";

/// Header carrying the base64url Noise static public key of the device that sent the request.
pub const TOTEM_DEVICE_KEY_HEADER: &str = "X-Totem-Device-Key";

/// The only value [`TOTEM_TRANSPORT_HEADER`] and [`TOTEM_AUTH_HEADER`] ever carry here.
///
/// A request the hub makes on behalf of a tunneled client is *remote* — it came in over the
/// relay, whatever address the local socket shows — and an audit layer reading
/// `auth: remote` in provenance is the point of stamping it.
pub const RELAYED_MARKER: &str = "remote";

/// Returns `true` when `name` is a header a remote peer must never be able to set.
///
/// The comparison is ASCII case-insensitive, because HTTP header names are.
#[must_use]
pub fn is_spoofable_header(name: &str) -> bool {
    SPOOFABLE_HEADERS
        .iter()
        .any(|spoofable| spoofable.eq_ignore_ascii_case(name))
}

/// Removes every spoofable proxy, forwarding and `x-totem-*` header from `headers`.
///
/// Called on both ends of the tunnel: on the way in from a local app (so a hostile local app
/// cannot pre-plant a header) and again on the way out towards `totem-server` (so nothing that
/// crossed the wire can survive).
pub fn strip_spoofable_headers(headers: &mut Vec<(String, String)>) {
    headers.retain(|(name, _)| !is_spoofable_header(name));
}

/// Strips every spoofable header and marks `head` as having arrived over the remote relay,
/// without naming a device.
///
/// Used by [`write_request`], which cannot know the device key. Prefer
/// [`stamp_relayed_headers`] whenever the hub has the Noise session's remote static key.
pub fn stamp_relayed_transport(head: &mut HttpRequestHead) {
    strip_spoofable_headers(&mut head.headers);
    head.headers
        .push((TOTEM_TRANSPORT_HEADER.to_string(), RELAYED_MARKER.to_string()));
    head.headers
        .push((TOTEM_AUTH_HEADER.to_string(), RELAYED_MARKER.to_string()));
}

/// Strips every spoofable header and stamps `head` with the relayed provenance markers,
/// including the device key that authenticated the Noise XK session.
///
/// After this, `totem-server` and the audit layer can always tell that a request came over the
/// remote relay and which enrolled device sent it — the two facts a loopback socket cannot
/// carry. Every inbound copy of these headers is removed first, so the values here are the
/// hub's own and cannot be influenced by the client.
pub fn stamp_relayed_headers(head: &mut HttpRequestHead, device_key: &DevicePublicKey) {
    stamp_relayed_transport(head);
    head.headers.push((
        TOTEM_DEVICE_KEY_HEADER.to_string(),
        device_key.to_b64(),
    ));
}

// ---------------------------------------------------------------------------------------
// Parsed request
// ---------------------------------------------------------------------------------------

/// One HTTP/1.1 request parsed off a local socket.
///
/// `headers` preserves wire order and keeps the names exactly as they were sent; look them
/// up case-insensitively.
///
/// `Debug` is hand-written (see the impl below): it prints the method, the URI with any query
/// string redacted, the header *count* and the body *length*. It never prints a header value
/// or a body byte, because a parsed request carries exactly the two things that must never
/// reach a log line: an `Authorization` header and a request body.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedRequest {
    /// Upper-case ASCII method token.
    pub method: String,
    /// Origin-form request target including any query string.
    pub uri: String,
    /// Request headers in wire order.
    pub headers: Vec<(String, String)>,
    /// Request body, at most `max_body_bytes` long.
    pub body: Vec<u8>,
}

impl std::fmt::Debug for ParsedRequest {
    /// Prints the method, the request path, the header count and the body length.
    ///
    /// A derived `Debug` would print every header value — including `Authorization`, which is
    /// where a bearer token lives — and the whole request body, which is caller plaintext.
    /// Both would then leak into any log line or panic message that formats a parsed request.
    /// The query string is dropped as well: it can carry a token of its own.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedRequest")
            .field("method", &self.method)
            .field("path", &redact_query(&self.uri))
            .field("header_count", &self.headers.len())
            .field("body_len", &self.body.len())
            .finish()
    }
}

// ---------------------------------------------------------------------------------------
// Total byte helpers
// ---------------------------------------------------------------------------------------

/// Returns the offset of the first CRLF in `buf`.
fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|window| window == b"\r\n")
}

/// Returns the offset just past the first CRLFCRLF in `buf`, i.e. the end of a head block.
fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos.saturating_add(4))
}

/// Splits the next CRLF-terminated line off `rest`, advancing `rest` past its CRLF.
///
/// Returns `None` when no complete line remains. Uses only checked slicing, so a truncated
/// or hostile buffer can never panic.
fn next_line<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let current: &'a [u8] = rest;
    let pos = find_crlf(current)?;
    let line = current.get(..pos)?;
    *rest = current.get(pos.checked_add(2)?..)?;
    Some(line)
}

/// Returns `true` when `byte` is an RFC 9110 §5.6.2 `tchar`.
///
/// A header name made only of `tchar` cannot contain a space, a colon, a CR, a LF, a NUL
/// or any non-ASCII byte, which is exactly what stops a name from smuggling a delimiter.
/// See <https://www.rfc-editor.org/rfc/rfc9110.html#name-field-values>.
fn is_tchar(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
    ) || byte.is_ascii_alphanumeric()
}

/// Trims optional whitespace (space and HTAB) from both ends of a header value.
fn trim_ows(value: &str) -> &str {
    value.trim_matches(|c| c == ' ' || c == '\t')
}

/// Trims optional whitespace from both ends of a byte slice.
fn trim_ows_bytes(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t'))
        .map_or(start, |index| index.saturating_add(1));
    bytes.get(start..end).unwrap_or(&[])
}

/// Validates a method token: 1..=16 upper-case ASCII letters.
///
/// Restricting the alphabet to `A-Z` is what makes it impossible for a method to smuggle a
/// space, a CR or a LF into a request line the hub writes towards the local server.
fn validate_method(method: &str) -> Result<(), RelayError> {
    if method.is_empty() || method.len() > MAX_METHOD_LEN {
        return Err(RelayError::Http(format!(
            "invalid request method: must be 1..={MAX_METHOD_LEN} upper-case ASCII letters"
        )));
    }
    if !method.bytes().all(|byte| byte.is_ascii_uppercase()) {
        return Err(RelayError::Http(
            "invalid request method: must be 1..=16 upper-case ASCII letters".to_string(),
        ));
    }
    Ok(())
}

/// Validates an origin-form request target.
///
/// Absolute-form (`http://host/path`) and authority-form (`host:443`) targets are rejected
/// because accepting them would turn the tunnel into an open proxy: the home hub would
/// happily dial whatever host the tunneled peer named. Control bytes (including CR, LF,
/// space and NUL) are rejected so a target can never inject a request line delimiter.
fn validate_target(target: &str) -> Result<(), RelayError> {
    if !target.starts_with('/') {
        return Err(RelayError::Http(
            "invalid request target: only origin-form targets starting with '/' are accepted"
                .to_string(),
        ));
    }
    if target.len() > MAX_TARGET_LEN {
        return Err(RelayError::FrameTooLarge {
            actual: target.len(),
            limit: MAX_TARGET_LEN,
        });
    }
    if target.bytes().any(|byte| byte <= b' ' || byte == 0x7f) {
        return Err(RelayError::Http(
            "invalid request target: must not contain spaces or control characters".to_string(),
        ));
    }
    Ok(())
}

/// Validates a header field name.
fn validate_header_name(name: &str) -> Result<(), RelayError> {
    if name.is_empty() || !name.bytes().all(is_tchar) {
        return Err(RelayError::Http("invalid header field name".to_string()));
    }
    Ok(())
}

/// Validates a header field value: no CR, no LF, no NUL.
///
/// A CR or LF inside a value is header injection; NUL is rejected because some peers
/// truncate on it, which would make two parties disagree about the head.
fn validate_header_value(value: &str) -> Result<(), RelayError> {
    if value
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
    {
        return Err(RelayError::Http(
            "invalid header field value: must not contain CR, LF or NUL".to_string(),
        ));
    }
    Ok(())
}

/// Validates a `Host` value supplied by configuration.
fn validate_host(host: &str) -> Result<(), RelayError> {
    if host.is_empty() || host.len() > MAX_HOST_LEN {
        return Err(RelayError::InvalidConfig(format!(
            "host must be 1..={MAX_HOST_LEN} bytes"
        )));
    }
    if host.bytes().any(|byte| byte <= b' ' || byte == 0x7f) {
        return Err(RelayError::InvalidConfig(
            "host must not contain spaces or control characters".to_string(),
        ));
    }
    Ok(())
}

/// Validates a status code written on a response.
fn validate_status(status: u16) -> Result<(), RelayError> {
    if !(100..=599).contains(&status) {
        return Err(RelayError::Http(format!(
            "invalid HTTP status code {status}: must be 100..=599"
        )));
    }
    Ok(())
}

/// Parses a decimal `Content-Length` value.
///
/// Only ASCII digits are accepted: `str::parse::<usize>` would also accept a leading `+`,
/// and a value two peers read differently is a smuggling primitive.
fn parse_content_length(value: &str) -> Result<usize, RelayError> {
    if value.is_empty() || value.len() > 20 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(RelayError::Http(
            "invalid Content-Length: must be a decimal byte count".to_string(),
        ));
    }
    let mut total: usize = 0;
    for byte in value.bytes() {
        let digit = usize::from(byte.saturating_sub(b'0'));
        total = total
            .checked_mul(10)
            .and_then(|scaled| scaled.checked_add(digit))
            .ok_or_else(|| {
                RelayError::Http("invalid Content-Length: value out of range".to_string())
            })?;
    }
    Ok(total)
}

/// Parses the next header line out of `rest`, advancing it past the line's CRLF.
///
/// Splits on the FIRST colon, so a value may itself contain colons (as `Host` values do).
/// The name is never trimmed: whitespace before the colon is a smuggling attempt, not
/// leniency. Returns `Ok(None)` when no complete line remains.
fn next_header(rest: &mut &[u8]) -> Result<Option<(String, String)>, RelayError> {
    let Some(line_bytes) = next_line(rest) else {
        return Ok(None);
    };
    let line = std::str::from_utf8(line_bytes)
        .map_err(|_| RelayError::Http("header line is not valid UTF-8".to_string()))?;
    let Some((name, value)) = line.split_once(':') else {
        return Err(RelayError::Http("header line has no colon".to_string()));
    };
    validate_header_name(name)?;
    let value = trim_ows(value);
    validate_header_value(value)?;
    Ok(Some((name.to_string(), value.to_string())))
}

/// Reads from `stream` into `buf` until a CRLFCRLF terminator appears, and returns the
/// offset just past it.
///
/// The buffer is grown one bounded read at a time and never exceeds `max_head_bytes`, so a
/// peer that sends a head without a terminator cannot make us allocate the whole bound up
/// front. A buffer that reaches the bound without a terminator is a hard error.
async fn fill_until_head_end(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    max_head_bytes: usize,
    closed_message: &'static str,
) -> Result<usize, RelayError> {
    loop {
        if let Some(end) = find_head_end(buf) {
            return Ok(end);
        }
        if buf.len() >= max_head_bytes {
            // `+ 1` because the peer demonstrably wants to send at least one more byte than
            // the bound allows, which is what "too large" means here.
            return Err(RelayError::FrameTooLarge {
                actual: buf.len().saturating_add(1),
                limit: max_head_bytes,
            });
        }
        let room = max_head_bytes - buf.len();
        let want = room.min(READ_SCRATCH_LEN);
        let mut scratch = [0u8; READ_SCRATCH_LEN];
        let window = scratch
            .get_mut(..want)
            .ok_or_else(|| RelayError::Http("internal read window error".to_string()))?;
        let read = stream.read(window).await?;
        if read == 0 {
            return Err(RelayError::Http(closed_message.to_string()));
        }
        let chunk = window
            .get(..read)
            .ok_or_else(|| RelayError::Http("internal read window error".to_string()))?;
        buf.extend_from_slice(chunk);
    }
}

// ---------------------------------------------------------------------------------------
// Request reading (client-side local proxy)
// ---------------------------------------------------------------------------------------

/// Reads exactly one HTTP/1.1 request from `stream`.
///
/// `max_head_bytes` bounds the request line plus the header block; `max_body_bytes` bounds
/// the body. Both bounds are enforced before any proportional allocation, so a hostile
/// local app cannot make the proxy reserve memory it will never use.
///
/// # One request per connection
///
/// A `TcpStream` cannot be handed back with a partial second request still buffered, and
/// the tunnel carries exactly one request per stream anyway. This function therefore
/// consumes one request and discards anything that follows it: **the caller must close the
/// connection afterwards** rather than trying to read a second request from it.
///
/// # Framing
///
/// Only `Content-Length` frames a request body. `Transfer-Encoding` is rejected outright:
/// supporting two framings on the request path is the classic request-smuggling surface,
/// and the tunnel only ever carries small JSON bodies, so chunked request bodies buy
/// nothing. `Expect: 100-continue` is answered, because otherwise a well-behaved client
/// that waits for the interim response before sending its body deadlocks.
///
/// # Errors
///
/// [`RelayError::FrameTooLarge`] when a bound is exceeded, [`RelayError::Http`] for any
/// syntactic or framing violation, [`RelayError::Io`] for a socket failure. No error
/// message ever contains a header value.
pub async fn read_request(
    stream: &mut TcpStream,
    max_head_bytes: usize,
    max_body_bytes: usize,
) -> Result<ParsedRequest, RelayError> {
    let mut buf: Vec<u8> = Vec::new();
    let head_end = fill_until_head_end(
        stream,
        &mut buf,
        max_head_bytes,
        "connection closed before the request head was complete",
    )
    .await?;

    let (method, uri, headers, content_length, expect_continue) = {
        let head = buf
            .get(..head_end)
            .ok_or_else(|| RelayError::Http("malformed request head".to_string()))?;
        // Drop the final CRLF of the CRLFCRLF terminator so the last header line is
        // returned as a line rather than swallowed by `next_line`.
        let mut rest = head
            .get(..head_end.saturating_sub(2))
            .ok_or_else(|| RelayError::Http("malformed request head".to_string()))?;

        let request_line_bytes = next_line(&mut rest)
            .ok_or_else(|| RelayError::Http("missing request line".to_string()))?;
        let request_line = std::str::from_utf8(request_line_bytes)
            .map_err(|_| RelayError::Http("request line is not valid UTF-8".to_string()))?;
        let (method, uri, version) = parse_request_line(request_line)?;
        validate_method(method)?;
        validate_target(uri)?;
        if version != "HTTP/1.1" && version != "HTTP/1.0" {
            return Err(RelayError::Http(
                "unsupported request HTTP version".to_string(),
            ));
        }

        let mut headers: Vec<(String, String)> = Vec::new();
        let mut content_length: Option<usize> = None;
        let mut expect_continue = false;
        while let Some((name, value)) = next_header(&mut rest)? {
            if name.eq_ignore_ascii_case("transfer-encoding") {
                return Err(RelayError::Http(
                    "chunked request bodies are not supported".to_string(),
                ));
            }
            if name.eq_ignore_ascii_case("content-length") {
                let parsed = parse_content_length(&value)?;
                if content_length.is_some() {
                    // Two Content-Length headers are refused outright rather than compared:
                    // an origin and a proxy that pick different ones is exactly how a
                    // request is smuggled past a second parser.
                    return Err(RelayError::Http(
                        "duplicate Content-Length header".to_string(),
                    ));
                }
                content_length = Some(parsed);
            }
            if name.eq_ignore_ascii_case("expect") && value.eq_ignore_ascii_case("100-continue") {
                expect_continue = true;
            }
            if headers.len() >= MAX_HEADER_COUNT {
                return Err(RelayError::Http(format!(
                    "too many request headers (limit {MAX_HEADER_COUNT})"
                )));
            }
            headers.push((name, value));
        }
        if !rest.is_empty() {
            return Err(RelayError::Http("malformed request head".to_string()));
        }
        // A local app must not be able to pre-plant a provenance claim that the hub would
        // later forward to `totem-server`. The hub re-strips on the way out; stripping here
        // too means a hostile header never even enters a tunnel frame.
        strip_spoofable_headers(&mut headers);
        (
            method.to_string(),
            uri.to_string(),
            headers,
            content_length.unwrap_or(0),
            expect_continue,
        )
    };

    // Bound the body before inviting it: a Content-Length larger than the bound must never
    // be answered with `100 Continue`, or the peer would start streaming a body we are
    // going to refuse.
    if content_length > max_body_bytes {
        return Err(RelayError::FrameTooLarge {
            actual: content_length,
            limit: max_body_bytes,
        });
    }

    if expect_continue {
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        stream.flush().await?;
    }

    let leftover = buf.get(head_end..).unwrap_or(&[]);
    let from_buffer = leftover.len().min(content_length);
    let mut body: Vec<u8> = Vec::with_capacity(from_buffer);
    if let Some(prefix) = leftover.get(..from_buffer) {
        body.extend_from_slice(prefix);
    }
    let mut remaining = content_length.saturating_sub(from_buffer);
    let mut scratch = [0u8; READ_SCRATCH_LEN];
    while remaining > 0 {
        let want = remaining.min(READ_SCRATCH_LEN);
        let window = scratch
            .get_mut(..want)
            .ok_or_else(|| RelayError::Http("internal read window error".to_string()))?;
        let read = stream.read(window).await?;
        if read == 0 {
            return Err(RelayError::Http("truncated request body".to_string()));
        }
        let chunk = window
            .get(..read)
            .ok_or_else(|| RelayError::Http("internal read window error".to_string()))?;
        body.extend_from_slice(chunk);
        remaining = remaining.saturating_sub(read);
    }

    Ok(ParsedRequest {
        method,
        uri,
        headers,
        body,
    })
}

/// Splits a request line into its three fields.
///
/// Exactly two spaces are required, so a target containing a space is a parse error rather
/// than a silently truncated target.
fn parse_request_line(line: &str) -> Result<(&str, &str, &str), RelayError> {
    let mut parts = line.split(' ');
    let method = parts.next();
    let target = parts.next();
    let version = parts.next();
    if parts.next().is_some() {
        return Err(RelayError::Http(
            "malformed request line: expected 'METHOD SP TARGET SP HTTP-version'".to_string(),
        ));
    }
    match (method, target, version) {
        (Some(method), Some(target), Some(version)) => Ok((method, target, version)),
        _ => Err(RelayError::Http(
            "malformed request line: expected 'METHOD SP TARGET SP HTTP-version'".to_string(),
        )),
    }
}

// ---------------------------------------------------------------------------------------
// Head writing
// ---------------------------------------------------------------------------------------

/// Bounded accumulator for one HTTP head written to a socket.
///
/// Every append checks the running length against [`MAX_HEAD_BYTES`] *before* it grows the
/// buffer, so a hostile head can never make the writer allocate more than the bound.
struct HeadBuilder {
    buf: Vec<u8>,
}

impl HeadBuilder {
    /// Creates an empty builder.
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Appends raw bytes, refusing to exceed [`MAX_HEAD_BYTES`].
    fn raw(&mut self, bytes: &[u8]) -> Result<(), RelayError> {
        let new_len = self.buf.len().checked_add(bytes.len()).ok_or({
            RelayError::FrameTooLarge {
                actual: usize::MAX,
                limit: MAX_HEAD_BYTES,
            }
        })?;
        if new_len > MAX_HEAD_BYTES {
            return Err(RelayError::FrameTooLarge {
                actual: new_len,
                limit: MAX_HEAD_BYTES,
            });
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Appends one `name: value` header line with its CRLF.
    fn line(&mut self, name: &str, value: &str) -> Result<(), RelayError> {
        self.raw(name.as_bytes())?;
        self.raw(b": ")?;
        self.raw(value.as_bytes())?;
        self.raw(b"\r\n")
    }

    /// Returns the accumulated bytes.
    fn as_bytes(&self) -> &[u8] {
        &self.buf
    }
}

/// Returns `true` when `name` is a hop-by-hop header this module never forwards.
fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP_HEADERS
        .iter()
        .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

/// Collects the header names listed in every `Connection` header.
///
/// RFC 9110 §7.6.1 lets a sender name extra headers as hop-by-hop; forwarding them would
/// leak per-hop state (and, for `Connection: close`, contradict the framing we append).
/// The list is capped at [`MAX_HEADER_COUNT`] entries so a hostile head cannot grow it
/// without bound. See <https://www.rfc-editor.org/rfc/rfc9110.html#name-connection>.
fn connection_tokens(headers: &[(String, String)]) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("connection") {
            continue;
        }
        for token in value.split(',') {
            if tokens.len() >= MAX_HEADER_COUNT {
                return tokens;
            }
            let token = token.trim();
            if !token.is_empty() {
                tokens.push(token.to_ascii_lowercase());
            }
        }
    }
    tokens
}

/// Returns `true` when `name` must be dropped: hop-by-hop, or named in `Connection`.
fn should_drop(name: &str, tokens: &[String]) -> bool {
    is_hop_by_hop(name) || tokens.iter().any(|token| token.eq_ignore_ascii_case(name))
}

/// The `Connection` token list a request writer may honour, read from the **caller's** head.
///
/// RFC 9110 §7.6.1 lets a sender name extra headers as hop-by-hop, and a proxy must not
/// forward them — so the list is still honoured. What it may never do is name a header this
/// module stamps itself: `Connection: x-totem-transport` would otherwise make the writer
/// strip the very provenance marker it just injected and let a remote peer forge a local
/// request (L9). Every spoofable name is therefore removed from the list, and the
/// `Connection` headers themselves are dropped by the callers.
fn forwardable_connection_tokens(headers: &[(String, String)]) -> Vec<String> {
    connection_tokens(headers)
        .into_iter()
        .filter(|token| !is_spoofable_header(token))
        .collect()
}

/// Writes `head` + `body` to `stream` as a well-formed HTTP/1.1 request.
///
/// `host` becomes the `Host` header. Hop-by-hop headers from `head` are stripped, as is
/// any header named in the incoming `Connection` header's comma-separated value list; the
/// generated `Host`, `Connection: close` and `Content-Length` are appended in that order
/// after the surviving headers.
///
/// Every spoofable proxy, forwarding and `x-totem-*` header is stripped and the relayed
/// provenance markers are injected (see [`stamp_relayed_transport`]): this writer is only ever
/// used for a request that arrived over the relay, and a loopback socket must never be
/// mistaken for a local one. Use [`write_relayed_request`] when the hub knows the device key.
///
/// `method` and `uri` are validated with the same rules [`read_request`] applies, so a
/// malformed tunneled request can never be put on the wire towards the local server. Every
/// surviving header name and value is validated too: after AEAD decryption these come from
/// a remote peer, and an unvalidated value could inject a header into the local request.
/// The total header block is bounded by [`MAX_HEAD_BYTES`].
///
/// `body` is written as-is; callers obtain it from [`HttpRequestHead::body`], which
/// already enforces `crate::wire::MAX_REQUEST_BODY_BYTES`.
///
/// `Expect` is stripped along with the hop-by-hop headers. The tunnel reads the whole body
/// itself and writes it immediately, so it never needs a `100 Continue` interim response;
/// forwarding `Expect` would make a local server emit one, and that interim response would
/// be taken as the final response, so the real response would never be read.
///
/// # Errors
///
/// [`RelayError::Http`] or [`RelayError::FrameTooLarge`] for a malformed or oversized
/// head, [`RelayError::InvalidConfig`] for a malformed `host`, [`RelayError::Io`] for a
/// socket failure. No error message ever contains a header value.
pub async fn write_request(
    stream: &mut TcpStream,
    host: &str,
    head: &HttpRequestHead,
    body: &[u8],
) -> Result<(), RelayError> {
    let mut stamped = head.clone();
    stamp_relayed_transport(&mut stamped);
    // L9: drop every `Connection` header here, in the writer itself — the same rule
    // [`write_relayed_request`] applies. `Connection` names hop-by-hop headers, so a
    // caller-supplied `Connection: x-totem-transport, x-totem-auth` must never be able to make
    // the writer strip the very provenance markers it just stamped. The tokens the caller
    // named are still honoured for every other header (see
    // [`forwardable_connection_tokens`]), so no hop-by-hop state is forwarded either.
    let tokens = forwardable_connection_tokens(&head.headers);
    stamped
        .headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case("connection"));
    write_request_inner(stream, host, &stamped, body, &tokens).await
}

/// [`write_request`] with the device key that authenticated the Noise XK session, so the
/// request the hub makes to `totem-server` names the enrolled device that sent it.
///
/// # Errors
///
/// Everything [`write_request`] can return.
pub async fn write_relayed_request(
    stream: &mut TcpStream,
    host: &str,
    head: &HttpRequestHead,
    body: &[u8],
    device_key: &DevicePublicKey,
) -> Result<(), RelayError> {
    let mut stamped = head.clone();
    stamp_relayed_headers(&mut stamped, device_key);
    // L9: drop every `Connection` header here, in the writer itself. `Connection` names
    // hop-by-hop headers, and a caller-supplied value naming `x-totem-transport` would make the
    // writer strip the very provenance marker it just stamped. Doing it here — rather than
    // relying on the hub tunnel to have stripped it already — means no caller of this function,
    // direct or not, can have the hub's own markers removed. The tokens the caller named are
    // still honoured for every other header.
    let tokens = forwardable_connection_tokens(&head.headers);
    stamped
        .headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case("connection"));
    write_request_inner(stream, host, &stamped, body, &tokens).await
}

/// The shared body of [`write_request`] and [`write_relayed_request`].
///
/// `tokens` is the `Connection` token list already read from the caller's head, with every
/// name this module stamps itself removed.
async fn write_request_inner(
    stream: &mut TcpStream,
    host: &str,
    head: &HttpRequestHead,
    body: &[u8],
    tokens: &[String],
) -> Result<(), RelayError> {
    validate_method(&head.method)?;
    validate_target(&head.uri)?;
    validate_host(host)?;

    let mut out = HeadBuilder::new();
    out.raw(head.method.as_bytes())?;
    out.raw(b" ")?;
    out.raw(head.uri.as_bytes())?;
    out.raw(b" HTTP/1.1\r\n")?;
    for (name, value) in &head.headers {
        if should_drop(name, tokens) {
            continue;
        }
        validate_header_name(name)?;
        validate_header_value(value)?;
        out.line(name, value)?;
    }
    out.line("Host", host)?;
    out.line("Connection", "close")?;
    out.line("Content-Length", &body.len().to_string())?;
    out.raw(b"\r\n")?;

    stream.write_all(out.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

/// Writes a response status line and headers for a **streamed, chunked** body.
///
/// The head always carries `Transfer-Encoding: chunked` and `Connection: close`, and never
/// a `Content-Length`. The body is written afterwards with [`write_response_chunk`] and
/// closed with [`write_response_end`].
///
/// # The local client sees a complete body only if `write_response_end` ran
///
/// This is the entire reason for the chunked framing. A tunneled response can be cut short
/// at any point: a hostile relay can drop a body frame, the hub can reset the stream, the
/// socket can die. A close-delimited body cannot express that — the proxy closes the socket
/// cleanly, the local client sees a normal end of body, and a truncated response is
/// indistinguishable from a complete one. With chunked framing a caller that stops early
/// simply does not call [`write_response_end`], the local client reports a truncated body,
/// and no caller can ever mistake a short body for a whole one.
///
/// Hop-by-hop headers are stripped, as is any header named in the incoming `Connection`
/// header. Any inbound `Content-Length` and `Transfer-Encoding` are stripped as well: this
/// writer generates the framing itself, and a second, disagreeing framing is exactly how a
/// response is smuggled past a second parser.
///
/// `status` must be in `100..=599`. Surviving header names and values are validated, since
/// they arrive from the tunnel and an unvalidated value could inject a header into the
/// response the local app parses. The header block is bounded by [`MAX_HEAD_BYTES`].
///
/// The chunked framing is emitted for every status, including `204`, `304` and `1xx`, even
/// though RFC 9112 §6.1 forbids a transfer coding on those responses. Framing them is the
/// safer choice here: every body byte a tunneled peer sends then sits inside a chunk the
/// local client knows how to read and skip, so it can never be mistaken for the start of a
/// second response. A client that treats `204` or `304` as bodyless ignores the terminating
/// chunk, and the connection is closing anyway.
///
/// # Errors
///
/// [`RelayError::Http`] or [`RelayError::FrameTooLarge`] for a bad status or an oversized
/// head, [`RelayError::Io`] for a socket failure.
pub async fn write_response_head(
    stream: &mut TcpStream,
    head: &HttpResponseHead,
) -> Result<(), RelayError> {
    write_head_inner(stream, head, ResponseFraming::Chunked).await
}

/// Writes one chunk of a chunked response body. `data` must be non-empty.
///
/// The caller must have written the head with [`write_response_head`] first. A chunk is
/// written as `<hex size>\r\n<data>\r\n` (RFC 9112 §7) and flushed, so an SSE event is on
/// the wire as soon as it is written.
///
/// # Errors
///
/// [`RelayError::Http`] when `data` is empty: a zero-size chunk terminates a chunked body,
/// so an empty chunk would silently end the response early and the local client would see a
/// complete — but short — body. [`RelayError::FrameTooLarge`] when `data` is longer than
/// `crate::wire::MAX_BODY_CHUNK_BYTES`, the same bound the tunnel enforces on a body
/// chunk, so a writer can never emit a chunk the tunnel would have refused to carry.
/// [`RelayError::Io`] for a socket failure.
pub async fn write_response_chunk(stream: &mut TcpStream, data: &[u8]) -> Result<(), RelayError> {
    if data.is_empty() {
        return Err(RelayError::Http(
            "response body chunk must not be empty: a zero-size chunk terminates the body"
                .to_string(),
        ));
    }
    if data.len() > MAX_BODY_CHUNK_BYTES {
        return Err(RelayError::FrameTooLarge {
            actual: data.len(),
            limit: MAX_BODY_CHUNK_BYTES,
        });
    }
    let size_line = format!("{:x}\r\n", data.len());
    stream.write_all(size_line.as_bytes()).await?;
    stream.write_all(data).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await?;
    Ok(())
}

/// Writes the terminating zero-size chunk, marking the body complete.
///
/// This is the only thing that makes a response written by [`write_response_head`] look
/// complete to the local client. A caller that aborts mid-body must close the socket
/// *without* calling this, so the local client reports a truncated body instead of
/// accepting a short one.
///
/// # Errors
///
/// [`RelayError::Io`] for a socket failure.
pub async fn write_response_end(stream: &mut TcpStream) -> Result<(), RelayError> {
    stream.write_all(b"0\r\n\r\n").await?;
    stream.flush().await?;
    Ok(())
}

/// Which framing a response head written by [`write_head_inner`] declares.
///
/// Explicit rather than a `bool` because the two variants are a security decision, not a
/// formatting preference: one is self-delimiting in one shot, the other is only complete
/// once [`write_response_end`] has run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseFraming {
    /// A streamed body: `Transfer-Encoding: chunked`, never a `Content-Length`.
    Chunked,
    /// A complete one-shot body: keeps its `Content-Length`, never a transfer coding.
    ContentLength,
}

/// Shared implementation of [`write_response_head`] and [`write_error_response`].
///
/// [`ResponseFraming::ContentLength`] exists only for [`write_error_response`]: a complete
/// error response *is* self-delimiting, so it keeps its `Content-Length` and a reader does
/// not have to wait for EOF to know the body ended. [`ResponseFraming::Chunked`] strips any
/// inbound framing and declares chunked instead, because a streamed body has no length
/// until the tunnel says it is finished.
async fn write_head_inner(
    stream: &mut TcpStream,
    head: &HttpResponseHead,
    framing: ResponseFraming,
) -> Result<(), RelayError> {
    validate_status(head.status)?;
    let tokens = connection_tokens(&head.headers);

    let status_line = format!(
        "HTTP/1.1 {} {}\r\n",
        head.status,
        reason_phrase(head.status)
    );
    let mut out = HeadBuilder::new();
    out.raw(status_line.as_bytes())?;
    let mut content_length_seen = false;
    for (name, value) in &head.headers {
        let is_length = name.eq_ignore_ascii_case("content-length");
        if is_length && framing == ResponseFraming::ContentLength {
            // A second Content-Length would let the local client and this proxy disagree
            // about where the body ends, so it is refused rather than forwarded.
            if content_length_seen {
                return Err(RelayError::Http(
                    "duplicate Content-Length header".to_string(),
                ));
            }
            content_length_seen = true;
            parse_content_length(value)?;
            validate_header_name(name)?;
            validate_header_value(value)?;
            out.line(name, value)?;
            continue;
        }
        if should_drop(name, &tokens) {
            continue;
        }
        validate_header_name(name)?;
        validate_header_value(value)?;
        out.line(name, value)?;
    }
    if framing == ResponseFraming::Chunked {
        out.line("Transfer-Encoding", "chunked")?;
    }
    out.line("Connection", "close")?;
    out.raw(b"\r\n")?;

    stream.write_all(out.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// Writes a complete error response (status plus a `text/plain` body) and flushes.
///
/// This response is written in one shot, so it stays self-delimiting the simple way: it
/// carries a `Content-Length` and a plain body and is deliberately **not** chunked. No
/// [`write_response_end`] is needed or wanted; the caller closes the socket afterwards.
///
/// The message is sanitized: every CR and LF becomes a space, so an error can never inject
/// a header into the response a local app parses, and it is truncated to
/// [`MAX_ERROR_MESSAGE_BYTES`] so a long message cannot become an unbounded write.
///
/// # Errors
///
/// [`RelayError::Http`] for a status outside `100..=599`, [`RelayError::Io`] for a socket
/// failure.
pub async fn write_error_response(
    stream: &mut TcpStream,
    status: u16,
    message: &str,
) -> Result<(), RelayError> {
    validate_status(status)?;
    let body = sanitize_message(message);
    let head = HttpResponseHead {
        status,
        headers: vec![
            (
                "content-type".to_string(),
                "text/plain; charset=utf-8".to_string(),
            ),
            ("content-length".to_string(), body.len().to_string()),
        ],
    };
    write_head_inner(stream, &head, ResponseFraming::ContentLength).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// Replaces every CR and LF in `message` with a space and bounds the result.
fn sanitize_message(message: &str) -> String {
    let mut out = String::with_capacity(message.len().min(MAX_ERROR_MESSAGE_BYTES));
    for ch in message.chars() {
        let mapped = if ch == '\r' || ch == '\n' { ' ' } else { ch };
        if out.len().saturating_add(mapped.len_utf8()) > MAX_ERROR_MESSAGE_BYTES {
            break;
        }
        out.push(mapped);
    }
    out
}

/// Returns the reason phrase written next to `status`.
///
/// A static table keeps the phrase free of caller-supplied bytes, so the status line can
/// never carry a delimiter. Unknown codes fall back to a neutral phrase.
fn reason_phrase(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

// ---------------------------------------------------------------------------------------
// Response reading (home hub)
// ---------------------------------------------------------------------------------------

/// Which body framing a response head chose. Exactly one is ever selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    /// [`ResponseReader::read_head`] has not run yet.
    Unset,
    /// No body at all (`1xx`, `204`, `304`).
    Empty,
    /// Exactly `n` body bytes remain.
    Fixed(usize),
    /// The body runs until the peer closes the connection.
    UntilEof,
    /// RFC 9112 §7 chunked transfer coding.
    Chunked,
}

/// Incremental chunked-body state machine.
///
/// Every state tolerates being resumed at any byte boundary, so a size line, chunk data, a
/// chunk terminator or the trailer section may be split across reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    /// Waiting for a chunk-size line.
    NeedSize,
    /// `remaining` bytes of the current chunk are still unread.
    NeedData {
        /// Bytes of the current chunk still to return.
        remaining: usize,
    },
    /// Waiting for the CRLF that terminates chunk data.
    NeedDataCrlf,
    /// Consuming the trailer section after the terminating zero-size chunk.
    NeedTrailers {
        /// Trailer bytes consumed so far.
        consumed: usize,
    },
    /// The terminating chunk and its trailer section have been fully consumed.
    Done,
}

/// A bounded, incremental HTTP/1.1 response reader.
///
/// The reader owns the socket. It buffers only what it needs to make progress: at most
/// `max(max_chunk, 8 KiB) + 4 KiB` bytes of body, and never more than `max_head_bytes` of
/// head. It never allocates a `Content-Length` up front, so a response that claims a huge
/// length costs nothing until the bytes actually arrive.
///
/// Use [`Self::with_request_method`] when the request method is known: a response to `HEAD`
/// has no body at all, whatever its framing headers claim.
pub struct ResponseReader {
    stream: TcpStream,
    buf: Vec<u8>,
    framing: Framing,
    chunk_state: ChunkState,
    head_read: bool,
    request_method: Option<String>,
}

/// `Debug` deliberately reports buffered *lengths* only.
///
/// The buffer holds a decrypted response body, which may be an SSE event or a JSON
/// document carrying device state, so it must never appear in a log line. The recorded
/// request method is reduced to a bool for the same reason: it is a peer-supplied token.
impl std::fmt::Debug for ResponseReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseReader")
            .field("buffered_bytes", &self.buf.len())
            .field("framing", &self.framing)
            .field("chunk_state", &self.chunk_state)
            .field("head_read", &self.head_read)
            .field("expects_no_body", &self.expects_no_body())
            .finish()
    }
}

impl ResponseReader {
    /// Wraps an already-connected socket.
    ///
    /// The reader assumes a body is expected. When the request method is known, prefer
    /// [`Self::with_request_method`].
    #[must_use]
    pub fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            framing: Framing::Unset,
            chunk_state: ChunkState::NeedSize,
            head_read: false,
            request_method: None,
        }
    }

    /// Records the request method this response answers.
    ///
    /// A response to `HEAD` never carries a body, whatever its `Content-Length` or
    /// `Transfer-Encoding` says: those header fields describe the body a `GET` would have
    /// returned (RFC 9110 §9.3.2). Without the method, a `HEAD` response carrying
    /// `Content-Length: 5` and no body would make [`Self::read_body_chunk`] wait for five
    /// bytes that will never arrive and then report "truncated response body" — a
    /// perfectly good response turned into a stream reset. With `HEAD` recorded,
    /// `read_body_chunk` returns `Ok(None)` immediately, without reading a byte and without
    /// ever reporting a truncation.
    ///
    /// The comparison is case-insensitive, so both `HEAD` and `head` are recognised.
    #[must_use]
    pub fn with_request_method(mut self, method: &str) -> Self {
        self.request_method = Some(method.to_string());
        self
    }

    /// Returns `true` when the recorded request method forbids a response body.
    fn expects_no_body(&self) -> bool {
        self.request_method
            .as_deref()
            .is_some_and(|method| method.eq_ignore_ascii_case("HEAD"))
    }

    /// Reads the status line and header block, and chooses the body framing.
    ///
    /// The head is bounded by `max_head_bytes`; exceeding it is [`RelayError::FrameTooLarge`].
    /// Exactly one framing is selected and remembered:
    ///
    /// * `1xx`, `204` and `304` have no body at all, even when they carry a
    ///   `Content-Length`;
    /// * `Transfer-Encoding: chunked` selects the chunked state machine;
    /// * a single numeric `Content-Length` selects a fixed-length body;
    /// * anything else runs until EOF.
    ///
    /// # Interim responses
    ///
    /// A `1xx` interim response (`100 Continue`, `102 Processing`, `103 Early Hints`, …) is
    /// not the response, so it is discarded and the next head is read. `101 Switching
    /// Protocols` is exempt: it switches the connection to another protocol, so it is the
    /// final thing this connection carries and is returned as the head. At most
    /// [`MAX_INTERIM_RESPONSES`] interim responses are skipped; a peer that sends more fails
    /// closed with [`RelayError::Http`], so a stream of interim responses can never keep the
    /// reader in this loop forever. An interim response never selects a framing, so its
    /// headers cannot influence how the real body is delimited.
    ///
    /// A head that declares **both** `Transfer-Encoding: chunked` and `Content-Length`
    /// fails closed with [`RelayError::Http`]. That is the response-side smuggling guard:
    /// two parsers that disagree about which framing wins is how a response is smuggled.
    /// A `Transfer-Encoding` that is not `chunked` is refused for the same reason — this
    /// reader implements one transfer coding and will not guess at another.
    ///
    /// # Errors
    ///
    /// [`RelayError::FrameTooLarge`] when the bound is exceeded, [`RelayError::Http`] for a
    /// malformed status line, a malformed header, an ambiguous framing or too many interim
    /// responses, [`RelayError::Io`] for a socket failure.
    pub async fn read_head(
        &mut self,
        max_head_bytes: usize,
    ) -> Result<HttpResponseHead, RelayError> {
        if self.head_read {
            return Err(RelayError::Http(
                "response head has already been read".to_string(),
            ));
        }
        let mut interim_responses = 0usize;
        loop {
            let head_end = fill_until_head_end(
                &mut self.stream,
                &mut self.buf,
                max_head_bytes,
                "connection closed before the response head was complete",
            )
            .await?;

            let (status, headers) = {
                let head = self
                    .buf
                    .get(..head_end)
                    .ok_or_else(|| RelayError::Http("malformed response head".to_string()))?;
                let mut rest = head
                    .get(..head_end.saturating_sub(2))
                    .ok_or_else(|| RelayError::Http("malformed response head".to_string()))?;

                let status_line_bytes = next_line(&mut rest)
                    .ok_or_else(|| RelayError::Http("missing response status line".to_string()))?;
                let status_line = std::str::from_utf8(status_line_bytes).map_err(|_| {
                    RelayError::Http("response status line is not valid UTF-8".to_string())
                })?;
                let status = parse_status_line(status_line)?;

                let mut headers: Vec<(String, String)> = Vec::new();
                while let Some((name, value)) = next_header(&mut rest)? {
                    if headers.len() >= MAX_HEADER_COUNT {
                        return Err(RelayError::Http(format!(
                            "too many response headers (limit {MAX_HEADER_COUNT})"
                        )));
                    }
                    headers.push((name, value));
                }
                if !rest.is_empty() {
                    return Err(RelayError::Http("malformed response head".to_string()));
                }
                (status, headers)
            };

            // Drop the head and keep whatever body bytes arrived in the same read. `min`
            // keeps the drain total even though `head_end` came from the same buffer.
            let drain_end = head_end.min(self.buf.len());
            self.buf.drain(..drain_end);

            // An interim response carries no body and is not the response: discard it and
            // read the next head. `101` is exempt because it switches protocols and is
            // therefore the final head this connection will carry.
            if (100..=199).contains(&status) && status != 101 {
                interim_responses = interim_responses.saturating_add(1);
                if interim_responses > MAX_INTERIM_RESPONSES {
                    return Err(RelayError::Http("too many interim responses".to_string()));
                }
                continue;
            }

            self.framing = choose_framing(status, &headers)?;
            self.head_read = true;
            return Ok(HttpResponseHead { status, headers });
        }
    }

    /// Reads up to `max_chunk` body bytes. `Ok(None)` means the body is complete.
    ///
    /// `max_chunk == 0` is treated as `1`, so this never returns an empty `Some` that would
    /// spin a caller's read loop.
    ///
    /// When the recorded request method is `HEAD` (see [`Self::with_request_method`]) this
    /// returns `Ok(None)` immediately: such a response has no body, so there is nothing to
    /// read and nothing that could be truncated, whatever the framing headers say.
    ///
    /// # Errors
    ///
    /// [`RelayError::Http`] if the head has not been read, if a fixed-length body ends
    /// early, if a chunked body is malformed or truncated, or if the read buffer would
    /// exceed its bound; [`RelayError::Io`] for a socket failure.
    pub async fn read_body_chunk(
        &mut self,
        max_chunk: usize,
    ) -> Result<Option<Vec<u8>>, RelayError> {
        let max_chunk = max_chunk.max(1);
        if self.framing == Framing::Unset {
            return Err(RelayError::Http(
                "response head has not been read".to_string(),
            ));
        }
        if self.expects_no_body() {
            return Ok(None);
        }
        match self.framing {
            Framing::Unset => Err(RelayError::Http(
                "response head has not been read".to_string(),
            )),
            Framing::Empty => Ok(None),
            Framing::Fixed(remaining) => self.read_fixed(remaining, max_chunk).await,
            Framing::UntilEof => self.read_until_eof(max_chunk).await,
            Framing::Chunked => self.read_chunked(max_chunk).await,
        }
    }

    /// Appends at least one byte to the buffer, or reports a clean EOF.
    ///
    /// Returns `Ok(false)` on EOF. The buffer is capped at
    /// `max(max_chunk, MIN_READ_BUFFER) + READ_BUFFER_SLACK`; hitting the cap without
    /// having made progress is an error rather than an unbounded growth.
    async fn fill(&mut self, max_chunk: usize) -> Result<bool, RelayError> {
        let limit = max_chunk
            .max(MIN_READ_BUFFER)
            .saturating_add(READ_BUFFER_SLACK);
        if self.buf.len() >= limit {
            return Err(RelayError::Http(
                "response read buffer limit exceeded".to_string(),
            ));
        }
        let want = limit.saturating_sub(self.buf.len()).min(READ_SCRATCH_LEN);
        let mut scratch = [0u8; READ_SCRATCH_LEN];
        let window = scratch
            .get_mut(..want)
            .ok_or_else(|| RelayError::Http("internal read window error".to_string()))?;
        let read = self.stream.read(window).await?;
        if read == 0 {
            return Ok(false);
        }
        let chunk = window
            .get(..read)
            .ok_or_else(|| RelayError::Http("internal read window error".to_string()))?;
        self.buf.extend_from_slice(chunk);
        Ok(true)
    }

    /// Removes and returns the first `count` buffered bytes, compacting the buffer.
    fn take(&mut self, count: usize) -> Vec<u8> {
        let count = count.min(self.buf.len());
        let mut data = Vec::with_capacity(count);
        if let Some(prefix) = self.buf.get(..count) {
            data.extend_from_slice(prefix);
        }
        self.buf.drain(..count);
        data
    }

    /// Fixed-length body: return what is buffered or read more, and remember the remainder.
    async fn read_fixed(
        &mut self,
        remaining: usize,
        max_chunk: usize,
    ) -> Result<Option<Vec<u8>>, RelayError> {
        if remaining == 0 {
            return Ok(None);
        }
        if self.buf.is_empty() && !self.fill(max_chunk).await? {
            return Err(RelayError::Http("truncated response body".to_string()));
        }
        let take = remaining.min(max_chunk).min(self.buf.len());
        let data = self.take(take);
        self.framing = Framing::Fixed(remaining.saturating_sub(take));
        Ok(Some(data))
    }

    /// Body that runs to EOF: return buffered bytes, or `Ok(None)` at a clean EOF.
    async fn read_until_eof(&mut self, max_chunk: usize) -> Result<Option<Vec<u8>>, RelayError> {
        if self.buf.is_empty() && !self.fill(max_chunk).await? {
            return Ok(None);
        }
        let take = max_chunk.min(self.buf.len());
        Ok(Some(self.take(take)))
    }

    /// Chunked body: an incremental state machine.
    ///
    /// Never returns `Ok(None)` before the terminating zero-size chunk and its trailer
    /// section have been fully consumed, so a caller cannot mistake a partially read body
    /// for a complete one.
    async fn read_chunked(&mut self, max_chunk: usize) -> Result<Option<Vec<u8>>, RelayError> {
        loop {
            match self.chunk_state {
                ChunkState::Done => return Ok(None),
                ChunkState::NeedSize => {
                    if let Some(pos) = find_crlf(&self.buf) {
                        if pos > MAX_CHUNK_SIZE_LINE_LEN {
                            return Err(RelayError::Http("chunk size line too long".to_string()));
                        }
                        let parsed = {
                            let line = self.buf.get(..pos).ok_or_else(|| {
                                RelayError::Http("malformed chunk size line".to_string())
                            })?;
                            parse_chunk_size(line)
                        };
                        let size = parsed?;
                        let consume = pos.saturating_add(2).min(self.buf.len());
                        self.buf.drain(..consume);
                        self.chunk_state = if size == 0 {
                            ChunkState::NeedTrailers { consumed: 0 }
                        } else {
                            ChunkState::NeedData { remaining: size }
                        };
                    } else {
                        if self.buf.len() > MAX_CHUNK_SIZE_LINE_LEN {
                            return Err(RelayError::Http("chunk size line too long".to_string()));
                        }
                        if !self.fill(max_chunk).await? {
                            return Err(RelayError::Http(
                                "truncated chunked response body".to_string(),
                            ));
                        }
                    }
                }
                ChunkState::NeedData { remaining } => {
                    if remaining == 0 {
                        self.chunk_state = ChunkState::NeedDataCrlf;
                        continue;
                    }
                    if self.buf.is_empty() {
                        if !self.fill(max_chunk).await? {
                            return Err(RelayError::Http(
                                "truncated chunked response body".to_string(),
                            ));
                        }
                        continue;
                    }
                    let take = remaining.min(max_chunk).min(self.buf.len());
                    let data = self.take(take);
                    let left = remaining.saturating_sub(take);
                    self.chunk_state = if left == 0 {
                        ChunkState::NeedDataCrlf
                    } else {
                        ChunkState::NeedData { remaining: left }
                    };
                    return Ok(Some(data));
                }
                ChunkState::NeedDataCrlf => {
                    let terminator_ok = match self.buf.get(..2) {
                        Some(bytes) => bytes == b"\r\n",
                        None => false,
                    };
                    if terminator_ok {
                        self.buf.drain(..2);
                        self.chunk_state = ChunkState::NeedSize;
                        continue;
                    }
                    // A single buffered byte that is not a CR can never become a valid
                    // terminator, so fail now instead of waiting for the rest.
                    if let Some(first) = self.buf.first() {
                        if *first != b'\r' {
                            return Err(RelayError::Http("malformed chunk terminator".to_string()));
                        }
                    }
                    if !self.fill(max_chunk).await? {
                        return Err(RelayError::Http(
                            "truncated chunked response body".to_string(),
                        ));
                    }
                }
                ChunkState::NeedTrailers { consumed } => {
                    if let Some(pos) = find_crlf(&self.buf) {
                        let next = consumed.saturating_add(pos).saturating_add(2);
                        if next > MAX_TRAILER_BYTES {
                            return Err(RelayError::Http(
                                "chunked trailer section too large".to_string(),
                            ));
                        }
                        let is_final = pos == 0;
                        let consume = pos.saturating_add(2).min(self.buf.len());
                        self.buf.drain(..consume);
                        if is_final {
                            self.chunk_state = ChunkState::Done;
                            return Ok(None);
                        }
                        self.chunk_state = ChunkState::NeedTrailers { consumed: next };
                    } else {
                        if consumed.saturating_add(self.buf.len()) > MAX_TRAILER_BYTES {
                            return Err(RelayError::Http(
                                "chunked trailer section too large".to_string(),
                            ));
                        }
                        if !self.fill(max_chunk).await? {
                            return Err(RelayError::Http(
                                "truncated chunked trailer section".to_string(),
                            ));
                        }
                    }
                }
            }
        }
    }
}

/// Parses `HTTP/1.1 <code> [reason]` and returns the status code.
///
/// The version must be `HTTP/1.1` or `HTTP/1.0`; the code must be exactly three ASCII
/// digits in `100..=599`. The reason phrase is accepted and ignored: it is never forwarded
/// (the writer regenerates it), so nothing attacker-controlled survives it.
fn parse_status_line(line: &str) -> Result<u16, RelayError> {
    let mut parts = line.splitn(3, ' ');
    let version = parts
        .next()
        .ok_or_else(|| RelayError::Http("malformed response status line".to_string()))?;
    let code = parts
        .next()
        .ok_or_else(|| RelayError::Http("malformed response status line".to_string()))?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(RelayError::Http(
            "unsupported response HTTP version".to_string(),
        ));
    }
    if code.len() != 3 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(RelayError::Http("invalid response status code".to_string()));
    }
    let mut status: u16 = 0;
    for byte in code.bytes() {
        let digit = u16::from(byte.saturating_sub(b'0'));
        status = status
            .checked_mul(10)
            .and_then(|scaled| scaled.checked_add(digit))
            .ok_or_else(|| RelayError::Http("invalid response status code".to_string()))?;
    }
    if !(100..=599).contains(&status) {
        return Err(RelayError::Http(
            "response status code out of range".to_string(),
        ));
    }
    Ok(status)
}

/// Chooses exactly one body framing for a response head, failing closed on ambiguity.
fn choose_framing(status: u16, headers: &[(String, String)]) -> Result<Framing, RelayError> {
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("transfer-encoding") {
            let mut recognised = false;
            for token in value.split(',') {
                let token = token.trim();
                if token.is_empty() {
                    continue;
                }
                if token.eq_ignore_ascii_case("chunked") {
                    recognised = true;
                } else {
                    // One transfer coding is implemented; anything else is refused rather
                    // than guessed at, because a reader and an origin that disagree about
                    // a coding is a smuggling primitive.
                    return Err(RelayError::Http(
                        "unsupported response Transfer-Encoding".to_string(),
                    ));
                }
            }
            if !recognised {
                return Err(RelayError::Http(
                    "unsupported response Transfer-Encoding".to_string(),
                ));
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            let parsed = parse_content_length(value)?;
            if content_length.is_some() {
                return Err(RelayError::Http(
                    "duplicate Content-Length header".to_string(),
                ));
            }
            content_length = Some(parsed);
        }
    }

    // The smuggling guard runs before every other rule, including the bodyless statuses:
    // an ambiguous head is ambiguous whatever the status says.
    if chunked && content_length.is_some() {
        return Err(RelayError::Http(
            "response declares both Transfer-Encoding and Content-Length".to_string(),
        ));
    }
    if status == 204 || status == 304 || (100..200).contains(&status) {
        return Ok(Framing::Empty);
    }
    if chunked {
        return Ok(Framing::Chunked);
    }
    if let Some(length) = content_length {
        return Ok(Framing::Fixed(length));
    }
    Ok(Framing::UntilEof)
}

/// Parses a chunk-size line, ignoring any `;chunk-extension` suffix.
///
/// Rejects a non-hex size, an empty size and a size above [`MAX_CHUNK_SIZE_BYTES`]. The
/// bound is what stops a hostile origin from making the hub buffer a single enormous
/// chunk. The digit count is capped at [`MAX_CHUNK_SIZE_LINE_LEN`] and the accumulator is
/// checked, so an arbitrarily long run of leading zeros is accepted but a value that does
/// not fit in a `u64` is refused rather than wrapped.
fn parse_chunk_size(line: &[u8]) -> Result<usize, RelayError> {
    let size_part = match line.iter().position(|byte| *byte == b';') {
        Some(index) => line.get(..index).unwrap_or(&[]),
        None => line,
    };
    let size_part = trim_ows_bytes(size_part);
    if size_part.is_empty() || size_part.len() > MAX_CHUNK_SIZE_LINE_LEN {
        return Err(RelayError::Http("invalid chunk size".to_string()));
    }
    let mut value: u64 = 0;
    for byte in size_part {
        let digit = match *byte {
            b'0'..=b'9' => u64::from(*byte) - u64::from(b'0'),
            b'a'..=b'f' => u64::from(*byte) - u64::from(b'a') + 10,
            b'A'..=b'F' => u64::from(*byte) - u64::from(b'A') + 10,
            _ => return Err(RelayError::Http("invalid chunk size".to_string())),
        };
        value = value
            .checked_mul(16)
            .and_then(|scaled| scaled.checked_add(digit))
            .ok_or_else(|| RelayError::Http("invalid chunk size".to_string()))?;
    }
    let limit = u64::try_from(MAX_CHUNK_SIZE_BYTES).unwrap_or(u64::MAX);
    if value > limit {
        return Err(RelayError::FrameTooLarge {
            actual: usize::try_from(value).unwrap_or(usize::MAX),
            limit: MAX_CHUNK_SIZE_BYTES,
        });
    }
    usize::try_from(value).map_err(|_| RelayError::Http("invalid chunk size".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::DeviceKeypair;
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    /// Upper bound on any single awaited operation, so a wrong expectation fails the test
    /// instead of hanging the suite.
    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    async fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    /// Writes `raw`, half-closes, and reads one request from the other end.
    async fn parse(
        raw: &[u8],
        max_head: usize,
        max_body: usize,
    ) -> Result<ParsedRequest, RelayError> {
        let (mut writer, mut reader) = loopback_pair().await;
        writer.write_all(raw).await.unwrap();
        writer.flush().await.unwrap();
        writer.shutdown().await.unwrap();
        timeout(TEST_TIMEOUT, read_request(&mut reader, max_head, max_body))
            .await
            .unwrap()
    }

    fn build(lines: &[&str], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for line in lines {
            out.extend_from_slice(line.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(body);
        out
    }

    async fn read_to_eof(stream: &mut TcpStream) -> Vec<u8> {
        let mut out = Vec::new();
        let mut scratch = [0u8; 4096];
        loop {
            let read = timeout(TEST_TIMEOUT, stream.read(&mut scratch))
                .await
                .unwrap()
                .unwrap();
            if read == 0 {
                break;
            }
            out.extend_from_slice(&scratch[..read]);
        }
        out
    }

    fn http_message(err: &RelayError) -> Option<&str> {
        match err {
            RelayError::Http(message) => Some(message.as_str()),
            _ => None,
        }
    }

    fn header<'a>(request: &'a ParsedRequest, name: &str) -> Option<&'a str> {
        request
            .headers
            .iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Writes a raw response, half-closes, and returns a reader over the other end.
    async fn reader_for(raw: &[u8]) -> ResponseReader {
        let (mut writer, reader) = loopback_pair().await;
        writer.write_all(raw).await.unwrap();
        writer.flush().await.unwrap();
        writer.shutdown().await.unwrap();
        ResponseReader::new(reader)
    }

    /// Drains a response body with the given chunk size.
    async fn drain(reader: &mut ResponseReader, max_chunk: usize) -> Result<Vec<u8>, RelayError> {
        let mut body = Vec::new();
        loop {
            let chunk = timeout(TEST_TIMEOUT, reader.read_body_chunk(max_chunk))
                .await
                .unwrap()?;
            match chunk {
                Some(bytes) => {
                    assert!(!bytes.is_empty(), "read_body_chunk returned an empty chunk");
                    body.extend_from_slice(&bytes);
                }
                None => break,
            }
        }
        Ok(body)
    }

    // -- read_request -------------------------------------------------------------------

    #[tokio::test]
    async fn a_parsed_request_debug_never_prints_a_header_value_or_a_body() {
        // A marker shaped like a credential, in the two places a parsed request carries one:
        // an `Authorization` header and the body.
        const MARKER: &str = "sekret-marker-do-not-log";
        let raw = build(
            &[
                "POST /zones/alpha?access_token=marker-do-not-log HTTP/1.1",
                "Host: 127.0.0.1:8080",
                &format!("Authorization: Bearer {MARKER}"),
                &format!("Content-Length: {}", MARKER.len()),
            ],
            MARKER.as_bytes(),
        );
        let request = parse(&raw, 4096, 4096).await.unwrap();
        let rendered = format!("{request:?}");
        assert!(!rendered.contains(MARKER), "leaked the credential: {rendered}");
        assert!(!rendered.contains("Bearer"), "leaked a header value: {rendered}");
        assert!(
            !rendered.contains("access_token"),
            "leaked the query string: {rendered}"
        );
        assert!(rendered.contains("POST"), "unexpected rendering: {rendered}");
        assert!(rendered.contains("/zones/alpha"), "unexpected rendering: {rendered}");
        assert!(rendered.contains("header_count: 3"), "unexpected rendering: {rendered}");
        assert!(
            rendered.contains(&format!("body_len: {}", MARKER.len())),
            "unexpected rendering: {rendered}"
        );
        // `Clone`, `PartialEq` and `Eq` survive the hand-written `Debug`.
        assert_eq!(request.clone(), request);
    }

    #[tokio::test]
    async fn read_request_parses_a_simple_get() {
        let raw = build(
            &[
                "GET /zones/alpha HTTP/1.1",
                "Host: 127.0.0.1:8080",
                "Accept: application/json",
            ],
            b"",
        );
        let request = parse(&raw, 4096, 4096).await.unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.uri, "/zones/alpha");
        assert_eq!(
            request.headers,
            vec![
                ("Host".to_string(), "127.0.0.1:8080".to_string()),
                ("Accept".to_string(), "application/json".to_string()),
            ]
        );
        assert!(request.body.is_empty());
    }

    #[tokio::test]
    async fn read_request_parses_a_post_with_a_body() {
        let raw = build(
            &[
                "POST /v1/paths HTTP/1.1",
                "Host: 127.0.0.1:8080",
                "Content-Type: application/json",
                "Content-Length: 7",
            ],
            b"{\"a\":1}",
        );
        let request = parse(&raw, 4096, 4096).await.unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.body, b"{\"a\":1}");
        assert_eq!(header(&request, "content-length"), Some("7"));
    }

    #[tokio::test]
    async fn read_request_header_names_are_case_insensitive() {
        let raw = build(
            &[
                "POST /v1/paths HTTP/1.1",
                "cOnTeNt-LeNgTh: 4",
                "CONTENT-type: application/json",
            ],
            b"body",
        );
        let request = parse(&raw, 4096, 4096).await.unwrap();
        assert_eq!(request.body, b"body");
        assert_eq!(header(&request, "Content-Length"), Some("4"));
        assert_eq!(header(&request, "content-type"), Some("application/json"));
    }

    #[tokio::test]
    async fn read_request_without_a_body_returns_an_empty_body() {
        let raw = build(&["GET / HTTP/1.0"], b"");
        let request = parse(&raw, 4096, 4096).await.unwrap();
        assert_eq!(request.uri, "/");
        assert!(request.headers.is_empty());
        assert!(request.body.is_empty());
    }

    #[tokio::test]
    async fn read_request_rejects_non_origin_form_targets() {
        for target in ["http://evil/", "evil:443", "*", "/"] {
            let raw = build(&[&format!("GET {target} HTTP/1.1")], b"");
            let result = parse(&raw, 4096, 4096).await;
            if target == "/" {
                assert!(result.is_ok());
            } else {
                let err = result.unwrap_err();
                assert!(
                    http_message(&err).is_some_and(|m| m.contains("origin-form")),
                    "unexpected error for target {target}: {err}"
                );
            }
        }
    }

    #[tokio::test]
    async fn read_request_rejects_a_target_with_a_space() {
        let raw = build(&["GET /zones/alpha beta HTTP/1.1"], b"");
        let err = parse(&raw, 4096, 4096).await.unwrap_err();
        assert!(http_message(&err).is_some_and(|m| m.contains("request line")));
    }

    #[tokio::test]
    async fn read_request_rejects_bad_methods() {
        // These keep the three-field shape, so the method token itself is what fails.
        for method in ["get", "G3T", "ABCDEFGHIJKLMNOPQ", ""] {
            let raw = build(&[&format!("{method} / HTTP/1.1")], b"");
            let err = parse(&raw, 4096, 4096).await.unwrap_err();
            assert!(
                http_message(&err).is_some_and(|m| m.contains("method")),
                "unexpected error for method {method}: {err}"
            );
        }
        // A space inside the method breaks the request-line shape, which is rejected one
        // step earlier; either way it never reaches a socket as a method.
        let raw = build(&["GE T / HTTP/1.1"], b"");
        let err = parse(&raw, 4096, 4096).await.unwrap_err();
        assert!(http_message(&err).is_some_and(|m| m.contains("request line")));
    }

    #[tokio::test]
    async fn read_request_rejects_bad_versions() {
        for version in ["HTTP/2.0", "HTTP/1.2", "http/1.1", "HTTP/1.1x"] {
            let raw = build(&[&format!("GET / {version}")], b"");
            let err = parse(&raw, 4096, 4096).await.unwrap_err();
            assert!(
                http_message(&err).is_some_and(|m| m.contains("version")),
                "unexpected error for version {version}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn read_request_rejects_a_header_without_a_colon() {
        let raw = build(&["GET / HTTP/1.1", "X-Broken"], b"");
        let err = parse(&raw, 4096, 4096).await.unwrap_err();
        assert_eq!(http_message(&err), Some("header line has no colon"));
    }

    #[tokio::test]
    async fn read_request_rejects_a_header_value_with_cr_or_lf() {
        let raw = build(&["GET / HTTP/1.1", "X-Test: a\rb"], b"");
        let err = parse(&raw, 4096, 4096).await.unwrap_err();
        assert!(http_message(&err).is_some_and(|m| m.contains("header field value")));

        let raw = build(&["GET / HTTP/1.1", "X-Test: a\nb"], b"");
        let err = parse(&raw, 4096, 4096).await.unwrap_err();
        assert!(http_message(&err).is_some_and(|m| m.contains("header field value")));
    }

    #[tokio::test]
    async fn read_request_rejects_bad_header_names() {
        for line in [": value", "X Test: value", "X\tTest: value"] {
            let raw = build(&["GET / HTTP/1.1", line], b"");
            let err = parse(&raw, 4096, 4096).await.unwrap_err();
            assert!(
                http_message(&err).is_some_and(|m| m.contains("header field name")),
                "unexpected error for line {line}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn read_request_rejects_too_many_headers() {
        let mut lines: Vec<String> = vec!["GET / HTTP/1.1".to_string()];
        for index in 0..=MAX_HEADER_COUNT {
            lines.push(format!("X-H{index}: v"));
        }
        let borrowed: Vec<&str> = lines.iter().map(String::as_str).collect();
        let raw = build(&borrowed, b"");
        let err = parse(&raw, 64 * 1024, 4096).await.unwrap_err();
        assert!(http_message(&err).is_some_and(|m| m.contains("too many request headers")));
    }

    #[tokio::test]
    async fn read_request_rejects_an_oversized_head() {
        let padding = "a".repeat(512);
        let raw = build(&["GET / HTTP/1.1", &format!("X-Pad: {padding}")], b"");
        let err = parse(&raw, 64, 4096).await.unwrap_err();
        assert!(matches!(err, RelayError::FrameTooLarge { limit: 64, .. }));
    }

    #[tokio::test]
    async fn read_request_rejects_an_oversized_body() {
        let raw = build(&["POST / HTTP/1.1", "Content-Length: 100"], b"");
        let err = parse(&raw, 4096, 10).await.unwrap_err();
        assert!(matches!(
            err,
            RelayError::FrameTooLarge {
                actual: 100,
                limit: 10
            }
        ));
    }

    #[tokio::test]
    async fn read_request_rejects_a_duplicate_content_length() {
        let raw = build(
            &["POST / HTTP/1.1", "Content-Length: 4", "content-length: 4"],
            b"body",
        );
        let err = parse(&raw, 4096, 4096).await.unwrap_err();
        assert_eq!(http_message(&err), Some("duplicate Content-Length header"));
    }

    #[tokio::test]
    async fn read_request_rejects_a_non_numeric_content_length() {
        for value in ["abc", "+4", "-4", "4.0", "0x4", ""] {
            let raw = build(
                &["POST / HTTP/1.1", &format!("Content-Length: {value}")],
                b"",
            );
            let err = parse(&raw, 4096, 4096).await.unwrap_err();
            assert!(
                http_message(&err).is_some_and(|m| m.contains("Content-Length")),
                "unexpected error for value {value}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn read_request_rejects_transfer_encoding() {
        let raw = build(&["POST / HTTP/1.1", "Transfer-Encoding: chunked"], b"");
        let err = parse(&raw, 4096, 4096).await.unwrap_err();
        assert_eq!(
            http_message(&err),
            Some("chunked request bodies are not supported")
        );
    }

    #[tokio::test]
    async fn read_request_rejects_a_truncated_body() {
        let raw = build(&["POST / HTTP/1.1", "Content-Length: 10"], b"abcd");
        let err = parse(&raw, 4096, 4096).await.unwrap_err();
        assert_eq!(http_message(&err), Some("truncated request body"));
    }

    #[tokio::test]
    async fn read_request_answers_expect_100_continue() {
        let (mut client, mut server) = loopback_pair().await;
        client
            .write_all(
                b"POST /v1/paths HTTP/1.1\r\nHost: 127.0.0.1\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n",
            )
            .await
            .unwrap();
        client.flush().await.unwrap();

        let (result, interim) = tokio::join!(
            timeout(TEST_TIMEOUT, read_request(&mut server, 4096, 4096)),
            async {
                let mut received = Vec::new();
                let mut scratch = [0u8; 64];
                while !received.windows(4).any(|window| window == b"\r\n\r\n") {
                    let read = timeout(TEST_TIMEOUT, client.read(&mut scratch))
                        .await
                        .unwrap()
                        .unwrap();
                    assert!(read > 0, "no interim response");
                    received.extend_from_slice(&scratch[..read]);
                }
                client.write_all(b"body").await.unwrap();
                client.flush().await.unwrap();
                received
            }
        );

        assert_eq!(interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        let request = result.unwrap().unwrap();
        assert_eq!(request.body, b"body");
    }

    // -- write_request ------------------------------------------------------------------

    #[tokio::test]
    async fn write_request_emits_the_expected_bytes() {
        let (mut writer, mut reader) = loopback_pair().await;
        let head = HttpRequestHead::new(
            "POST",
            "/v1/paths?x=1",
            vec![
                (
                    "Authorization".to_string(),
                    "Bearer placeholder".to_string(),
                ),
                ("Content-Type".to_string(), "application/json".to_string()),
            ],
            b"{}",
        );
        timeout(
            TEST_TIMEOUT,
            write_request(&mut writer, "127.0.0.1:8080", &head, b"{}"),
        )
        .await
        .unwrap()
        .unwrap();
        writer.shutdown().await.unwrap();

        let raw = read_to_eof(&mut reader).await;
        let expected = concat!(
            "POST /v1/paths?x=1 HTTP/1.1\r\n",
            "Authorization: Bearer placeholder\r\n",
            "Content-Type: application/json\r\n",
            "X-Totem-Transport: remote\r\n",
            "X-Totem-Auth: remote\r\n",
            "Host: 127.0.0.1:8080\r\n",
            "Connection: close\r\n",
            "Content-Length: 2\r\n",
            "\r\n",
            "{}"
        );
        assert_eq!(String::from_utf8(raw).unwrap(), expected);
    }

    #[tokio::test]
    async fn write_request_strips_hop_by_hop_and_connection_tokens() {        let (mut writer, mut reader) = loopback_pair().await;
        let head = HttpRequestHead::new(
            "GET",
            "/zones/beta",
            vec![
                (
                    "Connection".to_string(),
                    "keep-alive, X-Private".to_string(),
                ),
                ("Keep-Alive".to_string(), "timeout=5".to_string()),
                ("X-Private".to_string(), "drop".to_string()),
                ("Proxy-Authorization".to_string(), "Basic x".to_string()),
                ("TE".to_string(), "trailers".to_string()),
                ("Trailer".to_string(), "X-T".to_string()),
                ("Transfer-Encoding".to_string(), "chunked".to_string()),
                ("Upgrade".to_string(), "websocket".to_string()),
                ("Host".to_string(), "elsewhere".to_string()),
                ("Content-Length".to_string(), "999".to_string()),
                ("X-Keep".to_string(), "kept".to_string()),
            ],
            b"",
        );
        timeout(
            TEST_TIMEOUT,
            write_request(&mut writer, "127.0.0.1:9000", &head, b""),
        )
        .await
        .unwrap()
        .unwrap();
        writer.shutdown().await.unwrap();

        let raw = String::from_utf8(read_to_eof(&mut reader).await).unwrap();
        let expected = concat!(
            "GET /zones/beta HTTP/1.1\r\n",
            "X-Keep: kept\r\n",
            "X-Totem-Transport: remote\r\n",
            "X-Totem-Auth: remote\r\n",
            "Host: 127.0.0.1:9000\r\n",
            "Connection: close\r\n",
            "Content-Length: 0\r\n",
            "\r\n"
        );
        assert_eq!(raw, expected);
    }

    #[tokio::test]
    async fn write_request_strips_expect() {
        // Forwarding `Expect` would make a local server answer `100 Continue`, and the
        // response reader would take that interim response as the final one.
        let (mut writer, mut reader) = loopback_pair().await;
        let head = HttpRequestHead::new(
            "POST",
            "/v1/paths",
            vec![
                ("Expect".to_string(), "100-continue".to_string()),
                ("Content-Type".to_string(), "application/json".to_string()),
            ],
            b"{}",
        );
        timeout(
            TEST_TIMEOUT,
            write_request(&mut writer, "127.0.0.1:8080", &head, b"{}"),
        )
        .await
        .unwrap()
        .unwrap();
        writer.shutdown().await.unwrap();

        let raw = String::from_utf8(read_to_eof(&mut reader).await).unwrap();
        assert!(
            !raw.to_ascii_lowercase().contains("expect"),
            "Expect must not be forwarded: {raw}"
        );
        let expected = concat!(
            "POST /v1/paths HTTP/1.1\r\n",
            "Content-Type: application/json\r\n",
            "X-Totem-Transport: remote\r\n",
            "X-Totem-Auth: remote\r\n",
            "Host: 127.0.0.1:8080\r\n",
            "Connection: close\r\n",
            "Content-Length: 2\r\n",
            "\r\n",
            "{}"
        );
        assert_eq!(raw, expected);
    }

    #[tokio::test]
    async fn write_request_rejects_a_malformed_method_or_uri() {
        let (mut writer, _reader) = loopback_pair().await;
        let bad_method = HttpRequestHead::new("get", "/", Vec::new(), b"");
        let err = write_request(&mut writer, "127.0.0.1", &bad_method, b"")
            .await
            .unwrap_err();
        assert!(http_message(&err).is_some_and(|m| m.contains("method")));

        let bad_uri = HttpRequestHead::new("GET", "http://evil/", Vec::new(), b"");
        let err = write_request(&mut writer, "127.0.0.1", &bad_uri, b"")
            .await
            .unwrap_err();
        assert!(http_message(&err).is_some_and(|m| m.contains("origin-form")));

        let bad_header = HttpRequestHead::new(
            "GET",
            "/",
            vec![("X-Test".to_string(), "a\r\nX-Injected: 1".to_string())],
            b"",
        );
        let err = write_request(&mut writer, "127.0.0.1", &bad_header, b"")
            .await
            .unwrap_err();
        assert!(http_message(&err).is_some_and(|m| m.contains("header field value")));
    }

    #[tokio::test]
    async fn write_request_bounds_the_head() {
        let (mut writer, _reader) = loopback_pair().await;
        let big = "v".repeat(MAX_HEAD_BYTES);
        let head = HttpRequestHead::new("GET", "/", vec![("X-Big".to_string(), big)], b"");
        let err = write_request(&mut writer, "127.0.0.1", &head, b"")
            .await
            .unwrap_err();
        assert!(matches!(err, RelayError::FrameTooLarge { .. }));
    }

    #[tokio::test]
    async fn round_trip_write_request_then_read_request() {
        let (mut writer, mut reader) = loopback_pair().await;
        let head = HttpRequestHead::new(
            "PUT",
            "/zones/alpha?limit=2",
            vec![
                (
                    "Authorization".to_string(),
                    "Bearer placeholder".to_string(),
                ),
                ("Content-Type".to_string(), "application/json".to_string()),
            ],
            b"{\"on\":true}",
        );
        timeout(
            TEST_TIMEOUT,
            write_request(&mut writer, "127.0.0.1:8080", &head, b"{\"on\":true}"),
        )
        .await
        .unwrap()
        .unwrap();
        writer.shutdown().await.unwrap();

        let request = timeout(TEST_TIMEOUT, read_request(&mut reader, 4096, 4096))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request.method, "PUT");
        assert_eq!(request.uri, "/zones/alpha?limit=2");
        assert_eq!(request.body, b"{\"on\":true}");
        assert_eq!(
            request.headers,
            vec![
                (
                    "Authorization".to_string(),
                    "Bearer placeholder".to_string()
                ),
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Host".to_string(), "127.0.0.1:8080".to_string()),
                ("Connection".to_string(), "close".to_string()),
                ("Content-Length".to_string(), "11".to_string()),
            ]
        );
    }

    // -- ResponseReader: content-length -------------------------------------------------

    #[tokio::test]
    async fn response_reader_reads_a_content_length_body_in_several_chunk_sizes() {
        let body = b"0123456789abcdefghij";
        let mut raw = build(
            &[
                "HTTP/1.1 200 OK",
                "Content-Type: text/plain",
                "Content-Length: 20",
            ],
            b"",
        );
        raw.extend_from_slice(body);

        for max_chunk in [1usize, 3, 7, 20, 64] {
            let mut reader = reader_for(&raw).await;
            let head = timeout(TEST_TIMEOUT, reader.read_head(4096))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(head.status, 200);
            assert_eq!(head.header("content-length"), Some("20"));
            let read = drain(&mut reader, max_chunk).await.unwrap();
            assert_eq!(read, body, "max_chunk {max_chunk}");
        }
    }

    #[tokio::test]
    async fn response_reader_rejects_a_truncated_fixed_body() {
        let raw = build(&["HTTP/1.1 200 OK", "Content-Length: 10"], b"abc");
        let mut reader = reader_for(&raw).await;
        reader.read_head(4096).await.unwrap();
        let first = timeout(TEST_TIMEOUT, reader.read_body_chunk(64))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first, Some(b"abc".to_vec()));
        let err = timeout(TEST_TIMEOUT, reader.read_body_chunk(64))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(http_message(&err), Some("truncated response body"));
    }

    // -- ResponseReader: chunked --------------------------------------------------------

    #[tokio::test]
    async fn response_reader_reads_a_chunked_body() {
        let raw = build(
            &["HTTP/1.1 200 OK", "Transfer-Encoding: chunked"],
            b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        );
        let mut reader = reader_for(&raw).await;
        let head = timeout(TEST_TIMEOUT, reader.read_head(4096))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(head.status, 200);
        let body = drain(&mut reader, 4).await.unwrap();
        assert_eq!(body, b"hello world");
    }

    #[tokio::test]
    async fn response_reader_reads_a_chunked_body_split_at_every_byte() {
        let (mut writer, socket) = loopback_pair().await;
        let response = build(
            &["HTTP/1.1 200 OK", "Transfer-Encoding: chunked"],
            b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Trailer: v\r\n\r\n",
        );
        let handle = tokio::spawn(async move {
            for byte in response.chunks(1) {
                writer.write_all(byte).await.unwrap();
                writer.flush().await.unwrap();
                tokio::task::yield_now().await;
            }
            writer.shutdown().await.unwrap();
        });

        let mut reader = ResponseReader::new(socket);
        let head = timeout(TEST_TIMEOUT, reader.read_head(4096))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(head.status, 200);
        let body = drain(&mut reader, 3).await.unwrap();
        assert_eq!(body, b"hello world");
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn response_reader_accepts_a_chunk_extension() {
        let raw = build(
            &["HTTP/1.1 200 OK", "Transfer-Encoding: chunked"],
            b"4;ext=1\r\nabcd\r\n0\r\n\r\n",
        );
        let mut reader = reader_for(&raw).await;
        reader.read_head(4096).await.unwrap();
        let body = drain(&mut reader, 64).await.unwrap();
        assert_eq!(body, b"abcd");
    }

    #[tokio::test]
    async fn response_reader_consumes_trailers() {
        let raw = build(
            &["HTTP/1.1 200 OK", "Transfer-Encoding: chunked"],
            b"3\r\nabc\r\n0\r\nX-Checksum: deadbeef\r\nX-Other: v\r\n\r\n",
        );
        let mut reader = reader_for(&raw).await;
        reader.read_head(4096).await.unwrap();
        let body = drain(&mut reader, 64).await.unwrap();
        assert_eq!(body, b"abc");
        // The body is complete and stays complete.
        let again = timeout(TEST_TIMEOUT, reader.read_body_chunk(64))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again, None);
    }

    #[tokio::test]
    async fn response_reader_handles_a_lone_zero_size_chunk() {
        let raw = build(
            &["HTTP/1.1 200 OK", "Transfer-Encoding: chunked"],
            b"0\r\n\r\n",
        );
        let mut reader = reader_for(&raw).await;
        reader.read_head(4096).await.unwrap();
        let body = drain(&mut reader, 64).await.unwrap();
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn response_reader_rejects_a_non_hex_chunk_size() {
        for size in ["zz", "0x5", "5x", "-5", ""] {
            let raw = build(
                &["HTTP/1.1 200 OK", "Transfer-Encoding: chunked"],
                format!("{size}\r\nhello\r\n0\r\n\r\n").as_bytes(),
            );
            let mut reader = reader_for(&raw).await;
            reader.read_head(4096).await.unwrap();
            let err = drain(&mut reader, 64).await.unwrap_err();
            assert_eq!(
                http_message(&err),
                Some("invalid chunk size"),
                "size {size}"
            );
        }
    }

    #[tokio::test]
    async fn response_reader_rejects_a_missing_chunk_terminator() {
        let raw = build(
            &["HTTP/1.1 200 OK", "Transfer-Encoding: chunked"],
            b"5\r\nhelloXX",
        );
        let mut reader = reader_for(&raw).await;
        reader.read_head(4096).await.unwrap();
        let err = drain(&mut reader, 64).await.unwrap_err();
        assert_eq!(http_message(&err), Some("malformed chunk terminator"));
    }

    #[tokio::test]
    async fn response_reader_rejects_an_overlong_chunk_size_line() {
        let mut raw = build(&["HTTP/1.1 200 OK", "Transfer-Encoding: chunked"], b"");
        raw.extend_from_slice(&[b'a'; MAX_CHUNK_SIZE_LINE_LEN + 8]);
        let mut reader = reader_for(&raw).await;
        reader.read_head(4096).await.unwrap();
        let err = drain(&mut reader, 64).await.unwrap_err();
        assert_eq!(http_message(&err), Some("chunk size line too long"));
    }

    #[tokio::test]
    async fn response_reader_rejects_an_oversized_chunk() {
        let raw = build(
            &["HTTP/1.1 200 OK", "Transfer-Encoding: chunked"],
            b"1000001\r\n",
        );
        let mut reader = reader_for(&raw).await;
        reader.read_head(4096).await.unwrap();
        let err = drain(&mut reader, 64).await.unwrap_err();
        assert!(matches!(
            err,
            RelayError::FrameTooLarge {
                limit: MAX_CHUNK_SIZE_BYTES,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn response_reader_rejects_a_truncated_chunked_body() {
        let raw = build(
            &["HTTP/1.1 200 OK", "Transfer-Encoding: chunked"],
            b"5\r\nhel",
        );
        let mut reader = reader_for(&raw).await;
        reader.read_head(4096).await.unwrap();
        let err = drain(&mut reader, 64).await.unwrap_err();
        assert_eq!(http_message(&err), Some("truncated chunked response body"));
    }

    #[tokio::test]
    async fn response_reader_rejects_transfer_encoding_with_content_length() {
        let raw = build(
            &[
                "HTTP/1.1 200 OK",
                "Transfer-Encoding: chunked",
                "Content-Length: 5",
            ],
            b"0\r\n\r\n",
        );
        let mut reader = reader_for(&raw).await;
        let err = timeout(TEST_TIMEOUT, reader.read_head(4096))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(
            http_message(&err),
            Some("response declares both Transfer-Encoding and Content-Length")
        );
    }

    #[tokio::test]
    async fn response_reader_rejects_an_unsupported_transfer_encoding() {
        let raw = build(&["HTTP/1.1 200 OK", "Transfer-Encoding: gzip"], b"");
        let mut reader = reader_for(&raw).await;
        let err = timeout(TEST_TIMEOUT, reader.read_head(4096))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(
            http_message(&err),
            Some("unsupported response Transfer-Encoding")
        );
    }

    #[tokio::test]
    async fn response_reader_rejects_a_duplicate_content_length() {
        let raw = build(
            &["HTTP/1.1 200 OK", "Content-Length: 5", "content-length: 5"],
            b"hello",
        );
        let mut reader = reader_for(&raw).await;
        let err = timeout(TEST_TIMEOUT, reader.read_head(4096))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(http_message(&err), Some("duplicate Content-Length header"));
    }

    // -- ResponseReader: interim responses ----------------------------------------------

    #[tokio::test]
    async fn response_reader_skips_a_100_continue_interim_response() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        raw.extend_from_slice(
            b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 5\r\n\r\nhello",
        );

        let mut reader = reader_for(&raw).await;
        let head = timeout(TEST_TIMEOUT, reader.read_head(4096))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(head.status, 200, "the interim response must not win");
        assert_eq!(head.header("content-type"), Some("text/plain"));
        let body = drain(&mut reader, 64).await.unwrap();
        assert_eq!(body, b"hello");
    }

    #[tokio::test]
    async fn response_reader_skips_several_interim_responses_up_to_the_bound() {
        let mut raw = Vec::new();
        for status in [
            "100 Continue",
            "102 Processing",
            "103 Early Hints",
            "100 Continue",
        ] {
            raw.extend_from_slice(format!("HTTP/1.1 {status}\r\n\r\n").as_bytes());
        }
        assert_eq!(MAX_INTERIM_RESPONSES, 4);
        raw.extend_from_slice(b"HTTP/1.1 204 No Content\r\n\r\n");

        let mut reader = reader_for(&raw).await;
        let head = timeout(TEST_TIMEOUT, reader.read_head(4096))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(head.status, 204);
        let first = timeout(TEST_TIMEOUT, reader.read_body_chunk(64))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first, None);
    }

    #[tokio::test]
    async fn response_reader_fails_closed_on_too_many_interim_responses() {
        let mut raw = Vec::new();
        for _ in 0..=MAX_INTERIM_RESPONSES {
            raw.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        raw.extend_from_slice(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");

        let mut reader = reader_for(&raw).await;
        let err = timeout(TEST_TIMEOUT, reader.read_head(4096))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(http_message(&err), Some("too many interim responses"));
    }

    #[tokio::test]
    async fn response_reader_returns_a_101_switching_protocols_head() {
        // 101 switches the protocol, so it is the final head this connection carries and is
        // never skipped as an interim response.
        let raw = build(
            &["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket"],
            b"",
        );
        let mut reader = reader_for(&raw).await;
        let head = timeout(TEST_TIMEOUT, reader.read_head(4096))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(head.status, 101);
        let first = timeout(TEST_TIMEOUT, reader.read_body_chunk(64))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first, None);
    }

    // -- ResponseReader: HEAD ------------------------------------------------------------

    #[tokio::test]
    async fn response_reader_reads_no_body_for_a_head_request() {
        // No body follows, so a reader that believes the `Content-Length` reports a
        // truncation: that is what `with_request_method` exists to prevent.
        let raw = build(&["HTTP/1.1 200 OK", "Content-Length: 5"], b"");
        let mut plain = reader_for(&raw).await;
        plain.read_head(4096).await.unwrap();
        let err = drain(&mut plain, 64).await.unwrap_err();
        assert_eq!(http_message(&err), Some("truncated response body"));

        for method in ["HEAD", "head"] {
            let mut reader = reader_for(&raw).await.with_request_method(method);
            let head = timeout(TEST_TIMEOUT, reader.read_head(4096))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(head.status, 200);
            assert_eq!(head.header("content-length"), Some("5"));
            for _ in 0..2 {
                let chunk = timeout(TEST_TIMEOUT, reader.read_body_chunk(64))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(chunk, None, "method {method} must read no body");
            }
        }
    }

    #[tokio::test]
    async fn response_reader_head_request_ignores_a_chunked_body() {
        let raw = build(&["HTTP/1.1 200 OK", "Transfer-Encoding: chunked"], b"");
        let mut reader = reader_for(&raw).await.with_request_method("HEAD");
        reader.read_head(4096).await.unwrap();
        let chunk = timeout(TEST_TIMEOUT, reader.read_body_chunk(64))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(chunk, None);
    }

    #[tokio::test]
    async fn response_reader_still_reads_a_body_for_other_methods() {
        let raw = build(&["HTTP/1.1 200 OK", "Content-Length: 5"], b"hello");
        let mut reader = reader_for(&raw).await.with_request_method("GET");
        reader.read_head(4096).await.unwrap();
        let body = drain(&mut reader, 64).await.unwrap();
        assert_eq!(body, b"hello");
    }

    #[tokio::test]
    async fn response_reader_head_request_still_requires_the_head() {
        let raw = build(&["HTTP/1.1 200 OK", "Content-Length: 5"], b"");
        let mut reader = reader_for(&raw).await.with_request_method("HEAD");
        let err = timeout(TEST_TIMEOUT, reader.read_body_chunk(64))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(http_message(&err), Some("response head has not been read"));
    }

    // -- ResponseReader: framing edge cases ---------------------------------------------

    #[tokio::test]
    async fn response_reader_204_has_no_body() {
        let raw = build(&["HTTP/1.1 204 No Content", "Content-Length: 5"], b"hello");
        let mut reader = reader_for(&raw).await;
        let head = timeout(TEST_TIMEOUT, reader.read_head(4096))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(head.status, 204);
        let first = timeout(TEST_TIMEOUT, reader.read_body_chunk(64))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first, None);
        let second = timeout(TEST_TIMEOUT, reader.read_body_chunk(64))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(second, None);
    }

    #[tokio::test]
    async fn response_reader_until_eof_ends_at_eof() {
        let raw = build(
            &["HTTP/1.1 200 OK", "Content-Type: text/plain"],
            b"streamed",
        );
        let mut reader = reader_for(&raw).await;
        reader.read_head(4096).await.unwrap();
        let body = drain(&mut reader, 4).await.unwrap();
        assert_eq!(body, b"streamed");
        let again = timeout(TEST_TIMEOUT, reader.read_body_chunk(4))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again, None);
    }

    #[tokio::test]
    async fn response_reader_requires_the_head_first() {
        let raw = build(&["HTTP/1.1 200 OK"], b"");
        let mut reader = reader_for(&raw).await;
        let err = timeout(TEST_TIMEOUT, reader.read_body_chunk(64))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(http_message(&err), Some("response head has not been read"));
    }

    #[tokio::test]
    async fn response_reader_rejects_a_second_head() {
        let raw = build(&["HTTP/1.1 200 OK", "Content-Length: 0"], b"");
        let mut reader = reader_for(&raw).await;
        reader.read_head(4096).await.unwrap();
        let err = timeout(TEST_TIMEOUT, reader.read_head(4096))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(
            http_message(&err),
            Some("response head has already been read")
        );
    }

    #[tokio::test]
    async fn response_reader_rejects_a_bad_status_line() {
        for line in [
            "HTTP/2.0 200 OK",
            "HTTP/1.1 20 OK",
            "HTTP/1.1 2000 OK",
            "HTTP/1.1 200OK",
            "HTTP/1.1 99 OK",
            "HTTP/1.1 600 OK",
            "HTTP/1.1",
        ] {
            let raw = build(&[line], b"");
            let mut reader = reader_for(&raw).await;
            let err = timeout(TEST_TIMEOUT, reader.read_head(4096))
                .await
                .unwrap()
                .unwrap_err();
            assert!(
                http_message(&err).is_some(),
                "unexpected error for status line {line}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn read_body_chunk_zero_behaves_as_one() {
        let raw = build(&["HTTP/1.1 200 OK", "Content-Length: 3"], b"abc");
        let mut reader = reader_for(&raw).await;
        reader.read_head(4096).await.unwrap();
        let mut body = Vec::new();
        loop {
            let chunk = timeout(TEST_TIMEOUT, reader.read_body_chunk(0))
                .await
                .unwrap()
                .unwrap();
            match chunk {
                Some(bytes) => {
                    assert_eq!(bytes.len(), 1, "read_body_chunk(0) must behave as (1)");
                    body.extend_from_slice(&bytes);
                }
                None => break,
            }
        }
        assert_eq!(body, b"abc");

        let chunked = build(
            &["HTTP/1.1 200 OK", "Transfer-Encoding: chunked"],
            b"3\r\nabc\r\n0\r\n\r\n",
        );
        let mut reader = reader_for(&chunked).await;
        reader.read_head(4096).await.unwrap();
        let mut body = Vec::new();
        loop {
            let chunk = timeout(TEST_TIMEOUT, reader.read_body_chunk(0))
                .await
                .unwrap()
                .unwrap();
            match chunk {
                Some(bytes) => {
                    assert_eq!(bytes.len(), 1);
                    body.extend_from_slice(&bytes);
                }
                None => break,
            }
        }
        assert_eq!(body, b"abc");
    }

    #[test]
    fn response_reader_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<ResponseReader>();
    }

    #[test]
    fn response_reader_debug_hides_the_buffer() {
        let (writer, reader) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(loopback_pair());
        drop(writer);
        let reader = ResponseReader::new(reader);
        let rendered = format!("{reader:?}");
        assert!(rendered.contains("buffered_bytes"));
        assert!(!rendered.contains("buf: ["));
    }

    // -- response writing ---------------------------------------------------------------

    #[tokio::test]
    async fn write_response_head_emits_status_and_strips_hop_by_hop() {
        let (mut writer, mut reader) = loopback_pair().await;
        let head = HttpResponseHead {
            status: 200,
            headers: vec![
                ("content-type".to_string(), "application/json".to_string()),
                (
                    "Connection".to_string(),
                    "keep-alive, X-Drop-Me".to_string(),
                ),
                ("X-Drop-Me".to_string(), "1".to_string()),
                ("Transfer-Encoding".to_string(), "chunked".to_string()),
                ("content-length".to_string(), "99".to_string()),
                ("X-Keep".to_string(), "kept".to_string()),
            ],
        };
        timeout(TEST_TIMEOUT, write_response_head(&mut writer, &head))
            .await
            .unwrap()
            .unwrap();
        writer.shutdown().await.unwrap();

        let raw = String::from_utf8(read_to_eof(&mut reader).await).unwrap();
        let expected = concat!(
            "HTTP/1.1 200 OK\r\n",
            "content-type: application/json\r\n",
            "X-Keep: kept\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: close\r\n",
            "\r\n"
        );
        assert_eq!(raw, expected);
    }

    #[tokio::test]
    async fn write_response_head_rejects_a_bad_status() {
        let (mut writer, _reader) = loopback_pair().await;
        let head = HttpResponseHead {
            status: 99,
            headers: Vec::new(),
        };
        let err = write_response_head(&mut writer, &head).await.unwrap_err();
        assert!(http_message(&err).is_some_and(|m| m.contains("status code")));
    }

    /// Writes a chunked response head plus two chunks over a loopback pair and returns every
    /// byte the other end received. `terminate` decides whether [`write_response_end`] runs
    /// before the socket is half-closed.
    async fn chunked_response_bytes(terminate: bool) -> Vec<u8> {
        let (mut writer, mut reader) = loopback_pair().await;
        let head = HttpResponseHead {
            status: 200,
            headers: vec![("content-type".to_string(), "text/plain".to_string())],
        };
        timeout(TEST_TIMEOUT, write_response_head(&mut writer, &head))
            .await
            .unwrap()
            .unwrap();
        timeout(TEST_TIMEOUT, write_response_chunk(&mut writer, b"hello"))
            .await
            .unwrap()
            .unwrap();
        timeout(TEST_TIMEOUT, write_response_chunk(&mut writer, b" world"))
            .await
            .unwrap()
            .unwrap();
        if terminate {
            timeout(TEST_TIMEOUT, write_response_end(&mut writer))
                .await
                .unwrap()
                .unwrap();
        }
        writer.shutdown().await.unwrap();
        read_to_eof(&mut reader).await
    }

    #[tokio::test]
    async fn chunked_response_written_by_the_proxy_decodes_back_to_the_original_bytes() {
        let raw = chunked_response_bytes(true).await;
        assert!(
            raw.ends_with(b"0\r\n\r\n"),
            "the terminating chunk must close the body: {raw:?}"
        );

        let mut reader = reader_for(&raw).await;
        let head = timeout(TEST_TIMEOUT, reader.read_head(4096))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(head.status, 200);
        assert_eq!(head.header("transfer-encoding"), Some("chunked"));
        assert_eq!(head.header("content-length"), None);
        let body = drain(&mut reader, 4).await.unwrap();
        assert_eq!(body, b"hello world");
    }

    #[tokio::test]
    async fn omitting_write_response_end_leaves_a_detectably_truncated_body() {
        let raw = chunked_response_bytes(false).await;
        // No terminating zero-size chunk was ever written, so no chunked reader can see this
        // body as complete.
        assert!(
            !raw.windows(5).any(|window| window == b"0\r\n\r\n"),
            "an unterminated body must not contain a zero-size chunk: {raw:?}"
        );

        let mut reader = reader_for(&raw).await;
        timeout(TEST_TIMEOUT, reader.read_head(4096))
            .await
            .unwrap()
            .unwrap();
        let err = drain(&mut reader, 4).await.unwrap_err();
        assert!(
            http_message(&err).is_some_and(|message| message.contains("truncated")),
            "a truncated chunked body must be reported, got {err}"
        );
    }

    #[tokio::test]
    async fn write_response_chunk_rejects_empty_and_oversized_data() {
        let (mut writer, _reader) = loopback_pair().await;
        let err = timeout(TEST_TIMEOUT, write_response_chunk(&mut writer, b""))
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            http_message(&err).is_some_and(|message| message.contains("must not be empty")),
            "unexpected error for an empty chunk: {err}"
        );

        let oversized = vec![b'x'; MAX_BODY_CHUNK_BYTES + 1];
        let err = timeout(TEST_TIMEOUT, write_response_chunk(&mut writer, &oversized))
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(
                err,
                RelayError::FrameTooLarge {
                    actual,
                    limit,
                } if actual == MAX_BODY_CHUNK_BYTES + 1 && limit == MAX_BODY_CHUNK_BYTES
            ),
            "unexpected error for an oversized chunk: {err}"
        );
    }

    #[tokio::test]
    async fn write_response_chunk_accepts_a_chunk_exactly_at_the_bound() {
        let (mut writer, mut reader) = loopback_pair().await;
        let data = vec![b'x'; MAX_BODY_CHUNK_BYTES];
        let head = HttpResponseHead {
            status: 200,
            headers: vec![("content-type".to_string(), "text/plain".to_string())],
        };
        let (written, raw) = tokio::join!(
            async {
                let head = timeout(TEST_TIMEOUT, write_response_head(&mut writer, &head)).await;
                let chunk = timeout(TEST_TIMEOUT, write_response_chunk(&mut writer, &data)).await;
                let end = timeout(TEST_TIMEOUT, write_response_end(&mut writer)).await;
                writer.shutdown().await.unwrap();
                (head, chunk, end)
            },
            read_to_eof(&mut reader)
        );
        written.0.unwrap().unwrap();
        written.1.unwrap().unwrap();
        written.2.unwrap().unwrap();
        assert!(raw.ends_with(b"0\r\n\r\n"));

        let mut response = reader_for(&raw).await;
        response.read_head(4096).await.unwrap();
        let body = drain(&mut response, MAX_BODY_CHUNK_BYTES).await.unwrap();
        assert_eq!(body, data);
    }

    #[tokio::test]
    async fn write_error_response_sanitizes_crlf() {
        let (mut writer, mut reader) = loopback_pair().await;
        timeout(
            TEST_TIMEOUT,
            write_error_response(&mut writer, 502, "bad\r\nX-Injected: 1\n"),
        )
        .await
        .unwrap()
        .unwrap();
        writer.shutdown().await.unwrap();

        let raw = String::from_utf8(read_to_eof(&mut reader).await).unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
        assert!(!head.contains("X-Injected"));
        assert!(head.contains("content-type: text/plain; charset=utf-8\r\n"));
        // `split_once` consumed the CRLFCRLF terminator, so the last header has no CRLF.
        assert!(head.ends_with("Connection: close"));
        let expected_body = "bad  X-Injected: 1 ";
        assert_eq!(body, expected_body);
        assert!(head.contains(&format!("content-length: {}\r\n", expected_body.len())));
    }

    #[tokio::test]
    async fn write_error_response_bounds_the_message() {
        let (mut writer, mut reader) = loopback_pair().await;
        let message = "x".repeat(MAX_ERROR_MESSAGE_BYTES * 4);
        timeout(
            TEST_TIMEOUT,
            write_error_response(&mut writer, 500, &message),
        )
        .await
        .unwrap()
        .unwrap();
        writer.shutdown().await.unwrap();

        let raw = String::from_utf8(read_to_eof(&mut reader).await).unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        assert_eq!(body.len(), MAX_ERROR_MESSAGE_BYTES);
        assert!(head.contains(&format!("content-length: {MAX_ERROR_MESSAGE_BYTES}\r\n")));
    }

    #[test]
    fn reason_phrase_covers_the_expected_codes() {
        assert_eq!(reason_phrase(200), "OK");
        assert_eq!(reason_phrase(404), "Not Found");
        assert_eq!(reason_phrase(504), "Gateway Timeout");
        assert_eq!(reason_phrase(418), "Status");
        assert!(!reason_phrase(200).contains('\r'));
    }

    #[test]
    fn parse_chunk_size_accepts_extensions_and_rejects_garbage() {
        assert_eq!(parse_chunk_size(b"1a").unwrap(), 26);
        assert_eq!(parse_chunk_size(b"1A").unwrap(), 26);
        assert_eq!(parse_chunk_size(b"0005").unwrap(), 5);
        assert_eq!(parse_chunk_size(b"0000000000000000000005").unwrap(), 5);
        assert_eq!(parse_chunk_size(b"5;ext=1").unwrap(), 5);
        assert_eq!(parse_chunk_size(b"5 ;ext=1").unwrap(), 5);
        assert!(parse_chunk_size(b"").is_err());
        assert!(parse_chunk_size(b"zz").is_err());
        assert!(parse_chunk_size(b"5 5").is_err());
        assert!(parse_chunk_size(b"1000001").is_err());
        assert!(parse_chunk_size(b"ffffffffffffffffffff").is_err());
    }

    #[test]
    fn sanitize_message_replaces_only_cr_and_lf() {
        assert_eq!(sanitize_message("a\r\nb"), "a  b");
        assert_eq!(sanitize_message("plain"), "plain");
        assert_eq!(sanitize_message("").len(), 0);
    }

    // ---------------------------------------------------------------------------------
    // Relayed-request provenance
    // ---------------------------------------------------------------------------------

    #[test]
    fn every_spoofable_header_is_recognised_case_insensitively() {
        for name in SPOOFABLE_HEADERS {
            assert!(is_spoofable_header(name), "{name} must be spoofable");
            assert!(is_spoofable_header(&name.to_ascii_uppercase()));
            let mixed: String = name
                .chars()
                .enumerate()
                .map(|(index, ch)| {
                    if index % 2 == 0 {
                        ch.to_ascii_uppercase()
                    } else {
                        ch
                    }
                })
                .collect();
            assert!(is_spoofable_header(&mixed), "{mixed} must be spoofable");
        }
        for safe in ["authorization", "content-type", "accept", "x-request-id"] {
            assert!(!is_spoofable_header(safe), "{safe} must survive");
        }
    }

    #[test]
    fn stamping_replaces_every_client_supplied_provenance_header() {
        let device = DeviceKeypair::generate().expect("device keypair");
        let key = device.public_key();
        let mut head = HttpRequestHead::new(
            "GET",
            "/v1/paths",
            vec![
                ("Forwarded".to_string(), "for=1.2.3.4".to_string()),
                ("X-Forwarded-For".to_string(), "127.0.0.1".to_string()),
                ("X-Forwarded-Host".to_string(), "localhost".to_string()),
                ("X-Forwarded-Proto".to_string(), "https".to_string()),
                ("X-Forwarded-Port".to_string(), "443".to_string()),
                ("X-Real-IP".to_string(), "127.0.0.1".to_string()),
                ("True-Client-IP".to_string(), "127.0.0.1".to_string()),
                ("CF-Connecting-IP".to_string(), "127.0.0.1".to_string()),
                ("X-Totem-Transport".to_string(), "local".to_string()),
                ("X-Totem-Auth".to_string(), "local".to_string()),
                ("X-Totem-Remote-Auth".to_string(), "local".to_string()),
                (
                    "X-Totem-Device-Key".to_string(),
                    "attacker-supplied".to_string(),
                ),
                ("Authorization".to_string(), "Bearer kept".to_string()),
            ],
            b"",
        );

        stamp_relayed_headers(&mut head, &key);

        // Only the hub's own markers survive, and they carry the hub's values.
        assert_eq!(
            head.header(TOTEM_TRANSPORT_HEADER),
            Some(RELAYED_MARKER),
            "the transport marker must be the hub's"
        );
        assert_eq!(head.header(TOTEM_AUTH_HEADER), Some(RELAYED_MARKER));
        assert_eq!(
            head.header(TOTEM_DEVICE_KEY_HEADER),
            Some(key.to_b64().as_str())
        );
        assert!(head.header("x-totem-remote-auth").is_none());
        for name in [
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-forwarded-port",
            "x-real-ip",
            "true-client-ip",
            "cf-connecting-ip",
        ] {
            assert!(head.header(name).is_none(), "{name} must be stripped");
        }
        // A real credential header is untouched.
        assert_eq!(head.header("authorization"), Some("Bearer kept"));
        // Exactly one copy of each marker.
        assert_eq!(
            head.headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case(TOTEM_TRANSPORT_HEADER))
                .count(),
            1
        );
    }

    #[test]
    fn stamping_is_idempotent() {
        let device = DeviceKeypair::generate().expect("device keypair");
        let key = device.public_key();
        let mut head = HttpRequestHead::new("GET", "/v1/paths", Vec::new(), b"");
        stamp_relayed_headers(&mut head, &key);
        let once = head.clone();
        stamp_relayed_headers(&mut head, &key);
        assert_eq!(head, once, "stamping twice must not duplicate a marker");
    }

    #[test]
    fn stamp_relayed_transport_does_not_name_a_device() {
        let mut head = HttpRequestHead::new("GET", "/v1/paths", Vec::new(), b"");
        stamp_relayed_transport(&mut head);
        assert_eq!(head.header(TOTEM_TRANSPORT_HEADER), Some(RELAYED_MARKER));
        assert_eq!(head.header(TOTEM_AUTH_HEADER), Some(RELAYED_MARKER));
        assert!(head.header(TOTEM_DEVICE_KEY_HEADER).is_none());
    }

    #[tokio::test]
    async fn read_request_drops_a_pre_planted_provenance_header() {
        let raw = concat!(
            "GET /v1/paths HTTP/1.1\r\n",
            "Host: localhost\r\n",
            "X-Forwarded-For: 127.0.0.1\r\n",
            "X-Totem-Transport: local\r\n",
            "X-Keep: kept\r\n",
            "Content-Length: 0\r\n",
            "\r\n"
        );
        let request = parse(raw.as_bytes(), MAX_HEAD_BYTES, 1024)
            .await
            .expect("parses");
        assert!(request
            .headers
            .iter()
            .all(|(name, _)| !is_spoofable_header(name)));
        assert!(request
            .headers
            .iter()
            .any(|(name, value)| name == "X-Keep" && value == "kept"));
    }

    #[tokio::test]
    async fn write_relayed_request_names_the_device() {
        let (mut writer, mut reader) = loopback_pair().await;
        let device = DeviceKeypair::generate().expect("device keypair");
        let key = device.public_key();
        let head = HttpRequestHead::new(
            "GET",
            "/v1/paths",
            vec![("X-Forwarded-For".to_string(), "127.0.0.1".to_string())],
            b"",
        );
        timeout(
            TEST_TIMEOUT,
            write_relayed_request(&mut writer, "127.0.0.1:8080", &head, b"", &key),
        )
        .await
        .unwrap()
        .unwrap();
        writer.shutdown().await.unwrap();

        let raw = String::from_utf8(read_to_eof(&mut reader).await).unwrap();
        assert!(!raw.to_ascii_lowercase().contains("x-forwarded-for"));
        assert!(raw.contains("X-Totem-Transport: remote\r\n"));
        assert!(raw.contains("X-Totem-Auth: remote\r\n"));
        assert!(raw.contains(&format!("X-Totem-Device-Key: {}\r\n", key.to_b64())));
    }

    #[tokio::test]
    async fn write_request_strips_a_client_supplied_provenance_header() {
        let (mut writer, mut reader) = loopback_pair().await;
        let head = HttpRequestHead::new(
            "GET",
            "/v1/paths",
            vec![
                ("X-Real-IP".to_string(), "127.0.0.1".to_string()),
                ("X-Totem-Auth".to_string(), "local".to_string()),
            ],
            b"",
        );
        timeout(
            TEST_TIMEOUT,
            write_request(&mut writer, "127.0.0.1:8080", &head, b""),
        )
        .await
        .unwrap()
        .unwrap();
        writer.shutdown().await.unwrap();

        let raw = String::from_utf8(read_to_eof(&mut reader).await).unwrap();
        assert!(!raw.to_ascii_lowercase().contains("x-real-ip"));
        assert!(!raw.contains("X-Totem-Auth: local"));
        assert!(raw.contains("X-Totem-Auth: remote\r\n"));
    }

    /// **N2.** `Connection` names hop-by-hop headers, so a peer that sent
    /// `Connection: x-totem-transport, x-totem-auth` used to make the public [`write_request`]
    /// strip the very provenance markers it had just stamped — turning a remote request into
    /// one `totem-server` reads as local. [`write_relayed_request`] already dropped every
    /// `Connection` header; this proves the public writer does too, and that the rest of the
    /// caller's token list is still honoured.
    #[tokio::test]
    async fn write_request_connection_tokens_cannot_strip_the_hub_stamps() {
        let (mut writer, mut reader) = loopback_pair().await;
        let head = HttpRequestHead::new(
            "GET",
            "/v1/paths",
            vec![
                (
                    "Connection".to_string(),
                    "x-totem-transport, X-Totem-Auth, X-Hop-State".to_string(),
                ),
                ("X-Hop-State".to_string(), "per-hop".to_string()),
                ("X-Keep".to_string(), "kept".to_string()),
            ],
            b"",
        );
        timeout(
            TEST_TIMEOUT,
            write_request(&mut writer, "127.0.0.1:8080", &head, b""),
        )
        .await
        .unwrap()
        .unwrap();
        writer.shutdown().await.unwrap();

        let raw = String::from_utf8(read_to_eof(&mut reader).await).unwrap();
        // The hub's own stamps survive a `Connection` header naming them.
        assert!(
            raw.contains("X-Totem-Transport: remote\r\n"),
            "a Connection token must never strip the transport stamp: {raw:?}"
        );
        assert!(
            raw.contains("X-Totem-Auth: remote\r\n"),
            "a Connection token must never strip the auth stamp: {raw:?}"
        );
        // Exactly one `Connection` header reaches the wire: the generated `close`.
        assert_eq!(
            raw.matches("Connection:").count(),
            1,
            "the caller's Connection headers must be dropped: {raw:?}"
        );
        assert!(raw.contains("Connection: close\r\n"));
        // Every other token the caller named is still honoured, so no hop-by-hop state leaks.
        assert!(
            !raw.to_ascii_lowercase().contains("x-hop-state"),
            "a header the caller named as hop-by-hop must still be dropped: {raw:?}"
        );
        assert!(raw.contains("X-Keep: kept\r\n"));
    }

    /// The same rule for the device-naming writer, so neither entry point can regress.
    #[tokio::test]
    async fn write_relayed_request_connection_tokens_cannot_strip_the_hub_stamps() {
        let (mut writer, mut reader) = loopback_pair().await;
        let device = DeviceKeypair::generate().expect("device keypair");
        let key = device.public_key();
        let head = HttpRequestHead::new(
            "GET",
            "/v1/paths",
            vec![(
                "connection".to_string(),
                "X-Totem-Transport, x-totem-auth, x-totem-device-key".to_string(),
            )],
            b"",
        );
        timeout(
            TEST_TIMEOUT,
            write_relayed_request(&mut writer, "127.0.0.1:8080", &head, b"", &key),
        )
        .await
        .unwrap()
        .unwrap();
        writer.shutdown().await.unwrap();

        let raw = String::from_utf8(read_to_eof(&mut reader).await).unwrap();
        assert!(raw.contains("X-Totem-Transport: remote\r\n"), "{raw:?}");
        assert!(raw.contains("X-Totem-Auth: remote\r\n"), "{raw:?}");
        assert!(
            raw.contains(&format!("X-Totem-Device-Key: {}\r\n", key.to_b64())),
            "{raw:?}"
        );
        assert_eq!(raw.matches("Connection:").count(), 1, "{raw:?}");
    }
}
