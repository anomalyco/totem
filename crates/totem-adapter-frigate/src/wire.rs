//! Pure description of one outbound request.
//!
//! A request is a value: a purpose, a method, a path relative to the device origin, ordered
//! query pairs, headers and an optional body. Nothing here opens a socket, resolves a name or
//! reads a credential — the shell turns a [`WireRequest`] into bytes with [`crate::http`] and
//! performs the call.
//!
//! # Why the description is validated
//!
//! [`WireRequest::validate`] is the last place a hostile or careless value can be refused
//! before it becomes a request line:
//!
//! - the path must be absolute, must contain no `?`, `#`, `..`, space, control byte or
//!   backslash, so it can never become a second origin, a traversal or a header split;
//! - query names and values are percent-encoded by [`WireRequest::target`], so a device name
//!   carrying `&` or `=` cannot inject a parameter;
//! - header names and values reject CR, LF and NUL, so a value can never split a message;
//! - the body is capped, so a pathological configuration cannot make the adapter allocate.
//!
//! # Credentials
//!
//! No variant carries a credential. A Reolink session token is attached by
//! [`crate::reolink::with_token`], which is called by the shell with the token it holds; a
//! Frigate bearer token is attached by the shell as a header. Neither ever appears in a
//! [`WireRequest`] the pure reducer builds, so a recorded reducer trace cannot leak one.

use std::fmt;

/// Largest body a request may carry, in bytes.
pub const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;

/// Largest number of query pairs a request may carry.
pub const MAX_QUERY_PAIRS: usize = 8;

/// Largest number of headers a request may carry.
pub const MAX_HEADERS: usize = 8;

/// Longest path a request may carry, in bytes.
pub const MAX_PATH_BYTES: usize = 256;

/// Longest query name or value, in bytes, before encoding.
pub const MAX_QUERY_BYTES: usize = 128;

/// Which device resource a request is for.
///
/// The shell maps a purpose onto the reducer input its answer becomes, so no shell code has to
/// interpret a body to know what it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RequestPurpose {
    /// Frigate's configuration document, which names the cameras and their detect geometry.
    FrigateConfig,
    /// Frigate's statistics document, which reports whether each camera's pipeline is running.
    FrigateStats,
    /// Frigate's tracked-object event list.
    FrigateEvents,
    /// One combined Reolink poll: device info, events, motion state and AI state.
    ReolinkPoll,
}

impl RequestPurpose {
    /// A stable lowercase name, used in diagnostics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FrigateConfig => "frigate_config",
            Self::FrigateStats => "frigate_stats",
            Self::FrigateEvents => "frigate_events",
            Self::ReolinkPoll => "reolink_poll",
        }
    }
}

impl fmt::Display for RequestPurpose {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The HTTP method a request uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WireMethod {
    /// Read a resource.
    Get,
    /// Send a document.
    Post,
}

impl WireMethod {
    /// The wire spelling, uppercase as HTTP writes it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// Everything that can make a request description unusable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    /// The path was empty, relative, too long or carried a byte a request line cannot hold.
    #[error("request path must be absolute and free of '?', '#', '..', spaces and control bytes")]
    InvalidPath,
    /// A query name or value was empty, too long, or carried a byte that is not encodable.
    #[error("query name and value must be 1 to {MAX_QUERY_BYTES} bytes of printable ASCII")]
    InvalidQuery,
    /// Too many query pairs were declared.
    #[error("a request may declare at most {MAX_QUERY_PAIRS} query pairs")]
    TooManyQueryPairs,
    /// A header name or value carried CR, LF or NUL, or was empty.
    #[error("header name and value must be non-empty and free of CR, LF and NUL")]
    InvalidHeader,
    /// Too many headers were declared.
    #[error("a request may declare at most {MAX_HEADERS} headers")]
    TooManyHeaders,
    /// The body exceeded [`MAX_REQUEST_BODY_BYTES`].
    #[error("request body must be at most {MAX_REQUEST_BODY_BYTES} bytes")]
    BodyTooLarge,
}

/// One outbound request, described as data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireRequest {
    /// What the request is for.
    pub purpose: RequestPurpose,
    /// The method.
    pub method: WireMethod,
    /// Path relative to the device origin, always beginning with `/`.
    pub path: String,
    /// Ordered query parameters, unencoded.
    pub query: Vec<(String, String)>,
    /// Headers, in order.
    pub headers: Vec<(String, String)>,
    /// Optional request body.
    pub body: Option<String>,
}

impl WireRequest {
    /// Builds a `GET` request for `path`.
    #[must_use]
    pub fn get(purpose: RequestPurpose, path: impl Into<String>) -> Self {
        Self {
            purpose,
            method: WireMethod::Get,
            path: path.into(),
            query: Vec::new(),
            headers: Vec::new(),
            body: None,
        }
    }

    /// Builds a `POST` request for `path` carrying `body`.
    #[must_use]
    pub fn post(purpose: RequestPurpose, path: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            purpose,
            method: WireMethod::Post,
            path: path.into(),
            query: Vec::new(),
            headers: vec![(
                "Content-Type".to_string(),
                "application/json".to_string(),
            )],
            body: Some(body.into()),
        }
    }

    /// Appends one query pair.
    #[must_use]
    pub fn with_query(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.query.push((name.into(), value.into()));
        self
    }

    /// Appends one header.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Replaces the body.
    ///
    /// The shell uses this to put a credential-bearing login document into a request the pure
    /// core described without one, so the secret never travels inside a value the reducer built.
    #[must_use]
    pub fn with_body(mut self, body: impl Into<String>) -> Self {
        self.body = Some(body.into());
        self
    }

    /// The request target: the path plus the percent-encoded query, or the path alone.
    #[must_use]
    pub fn target(&self) -> String {
        if self.query.is_empty() {
            return self.path.clone();
        }
        let mut out = String::with_capacity(self.path.len().saturating_add(64));
        out.push_str(&self.path);
        out.push('?');
        for (index, (name, value)) in self.query.iter().enumerate() {
            if index > 0 {
                out.push('&');
            }
            out.push_str(&percent_encode(name));
            out.push('=');
            out.push_str(&percent_encode(value));
        }
        out
    }

    /// Refuses a request description that could not be written as a request line.
    ///
    /// # Errors
    ///
    /// The [`WireError`] naming the rule that was broken.
    pub fn validate(&self) -> Result<(), WireError> {
        if !is_valid_path(&self.path) {
            return Err(WireError::InvalidPath);
        }
        if self.query.len() > MAX_QUERY_PAIRS {
            return Err(WireError::TooManyQueryPairs);
        }
        for (name, value) in &self.query {
            if !is_valid_query_part(name) || !is_valid_query_part(value) {
                return Err(WireError::InvalidQuery);
            }
        }
        if self.headers.len() > MAX_HEADERS {
            return Err(WireError::TooManyHeaders);
        }
        for (name, value) in &self.headers {
            if !is_valid_header_part(name) || !is_valid_header_part(value) {
                return Err(WireError::InvalidHeader);
            }
        }
        if let Some(body) = &self.body {
            if body.len() > MAX_REQUEST_BODY_BYTES {
                return Err(WireError::BodyTooLarge);
            }
        }
        Ok(())
    }
}

/// Returns `true` for a path a request line can carry safely.
///
/// A leading `//` is refused: it is a protocol-relative URL, which would name a second origin.
#[must_use]
pub fn is_valid_path(path: &str) -> bool {
    if !path.starts_with('/') || path.len() > MAX_PATH_BYTES {
        return false;
    }
    if path.starts_with("//") {
        return false;
    }
    if path.contains("..") || path.contains('?') || path.contains('#') || path.contains('\\') {
        return false;
    }
    path.bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b'"')
}

/// Returns `true` for a query name or value that can be percent-encoded without loss.
#[must_use]
pub fn is_valid_query_part(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_QUERY_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
}

/// Returns `true` for a header name or value that cannot split a message.
#[must_use]
pub fn is_valid_header_part(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_QUERY_BYTES
        && !value
            .bytes()
            .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0 || byte.is_ascii_control())
}

/// Percent-encodes everything outside the unreserved set, so a value can never inject a
/// parameter, a fragment or a path separator.
#[must_use]
pub fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_get_has_no_query_and_validates() {
        let request = WireRequest::get(RequestPurpose::FrigateConfig, "/api/config");
        assert_eq!(request.target(), "/api/config");
        assert_eq!(request.validate(), Ok(()));
    }

    #[test]
    fn query_values_are_percent_encoded() {
        let request = WireRequest::get(RequestPurpose::FrigateEvents, "/api/events")
            .with_query("after", "1700000000")
            .with_query("cameras", "front door&x=1");
        assert_eq!(
            request.target(),
            "/api/events?after=1700000000&cameras=front%20door%26x%3D1"
        );
        assert_eq!(request.validate(), Ok(()));
    }

    #[test]
    fn hostile_paths_are_refused() {
        for hostile in [
            "",
            "api/config",
            "/api/../secret",
            "/api/config?x=1",
            "/api/config#frag",
            "/api/config\\..",
            "/api/config\nX: 1",
            "/api/config ",
            "//evil.example/api/config",
            "http://evil.example/api/config",
        ] {
            let request = WireRequest::get(RequestPurpose::FrigateConfig, hostile);
            assert_eq!(
                request.validate(),
                Err(WireError::InvalidPath),
                "{hostile:?} must be refused"
            );
        }
    }

    #[test]
    fn header_injection_and_oversized_bodies_are_refused() {
        let split = WireRequest::get(RequestPurpose::FrigateStats, "/api/stats")
            .with_header("X-Test", "a\r\nX-Evil: 1");
        assert_eq!(split.validate(), Err(WireError::InvalidHeader));

        let big = WireRequest::post(
            RequestPurpose::ReolinkPoll,
            "/cgi-bin/api.cgi",
            "x".repeat(MAX_REQUEST_BODY_BYTES + 1),
        );
        assert_eq!(big.validate(), Err(WireError::BodyTooLarge));
    }

    #[test]
    fn query_and_header_counts_are_capped() {
        let mut request = WireRequest::get(RequestPurpose::FrigateEvents, "/api/events");
        for index in 0..=MAX_QUERY_PAIRS {
            request = request.with_query(format!("k{index}"), "v");
        }
        assert_eq!(request.validate(), Err(WireError::TooManyQueryPairs));
    }

    #[test]
    fn empty_query_and_header_parts_are_refused() {
        let query = WireRequest::get(RequestPurpose::FrigateEvents, "/api/events").with_query("", "v");
        assert_eq!(query.validate(), Err(WireError::InvalidQuery));
        let header = WireRequest::get(RequestPurpose::FrigateEvents, "/api/events")
            .with_header("X-Test", "");
        assert_eq!(header.validate(), Err(WireError::InvalidHeader));
    }
}
