//! Egress-shaped HTTP descriptions, validated before any socket exists.
//!
//! An adapter never opens a connection. It returns an [`HttpSpec`]: a method, a path relative
//! to its own base URL, query pairs, headers and an optional body. The host resolves auth,
//! checks egress grants and performs the call. Because the spec is a plain value, it can be
//! inspected and rejected without side effects — which is exactly what
//! [`HttpSpec::validate`] is for.
//!
//! ## What validation protects
//!
//! - **No target smuggling.** A relative path cannot become an absolute URL, a
//!   protocol-relative URL or a userinfo trick, so an adapter cannot point the host at a
//!   different origin. `://`, a leading `//`, `\\`, `@`, `?` and `#` are all rejected.
//! - **No traversal.** A `..` segment is rejected, so a path cannot climb out of the prefix
//!   the adapter was granted.
//! - **No secret dereferencing.** `secret://` handles are resolved by the host's vault, never
//!   by an adapter pasting a handle into a URL, a query or a header.
//! - **No auth, hop-by-hop or redaction-bypass headers.** Those are host business: an adapter
//!   cannot set `Authorization`, `Cookie`, `Host`, `Content-Length`, `Range` and friends, and
//!   cannot ask for a transfer encoding that would defeat the egress response recording.
//! - **No header injection.** CR, LF and NUL are rejected everywhere they could split a
//!   message.

use serde::{Deserialize, Serialize};

use crate::error::AlgebraError;

/// Methods an adapter may ask the host to perform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    /// Read.
    Get,
    /// Create.
    Post,
    /// Replace.
    Put,
    /// Partially update.
    Patch,
    /// Delete.
    Delete,
    /// Read headers only.
    Head,
}

impl HttpMethod {
    /// The wire form, uppercase as HTTP writes it.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
        }
    }
}

impl core::fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Headers an adapter may never set.
///
/// Two families: credentials (the host injects them from the vault, and an adapter must not be
/// able to see or override them) and framing/routing headers (setting them would let an
/// adapter change how the host's client behaves, or defeat response-size limits and the
/// redaction of recorded traffic).
const FORBIDDEN_HEADERS: &[&str] = &[
    // Credentials and provenance.
    "authorization",
    "proxy-authorization",
    "cookie",
    "api-key",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "private-token",
    "x-totem-secret-handle",
    // Routing, framing, and proxy spoofing.
    "host",
    "connection",
    "proxy-connection",
    "keep-alive",
    "content-length",
    "content-encoding",
    "transfer-encoding",
    "trailer",
    "expect",
    "upgrade",
    "te",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-http-method-override",
    "x-method-override",
    // Body/charset shaping that could bypass response limits or redaction.
    "accept-encoding",
    "accept-charset",
    "range",
    "if-range",
];

/// The literal that marks a vault handle. Matching is case-insensitive.
const SECRET_SCHEME: &str = "secret://";

/// A complete, pure description of one egress request.
///
/// Build it with the constructors and the `with_*` builders, then call [`HttpSpec::validate`]
/// before handing it to the host. Constructors do not validate: validation is one explicit
/// step so a spec can be assembled and then checked as a whole.
///
/// ```
/// use totem_algebra::{HttpMethod, HttpSpec};
///
/// let spec = HttpSpec::get("/v1/items").with_query("page", "2");
/// assert_eq!(spec.method, HttpMethod::Get);
/// spec.validate().expect("safe spec");
///
/// let unsafe_spec = HttpSpec::get("/v1/items").with_header("Authorization", "Bearer x");
/// assert!(unsafe_spec.validate().is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpSpec {
    /// The method to use.
    pub method: HttpMethod,
    /// The path, relative to the adapter's base URL. Must start with a single `/`.
    pub relative_path: String,
    /// Query pairs, in insertion order, appended to the path.
    pub query: Vec<(String, String)>,
    /// Request headers. Forbidden names are rejected by [`HttpSpec::validate`].
    pub headers: Vec<(String, String)>,
    /// The request body, if any.
    pub body: Option<Vec<u8>>,
}

impl HttpSpec {
    /// A bodyless `GET`.
    #[must_use]
    pub fn get(relative_path: impl Into<String>) -> Self {
        Self::empty(HttpMethod::Get, relative_path)
    }

    /// A `POST` whose body is `body` serialized as JSON, with `Content-Type: application/json`.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::Encode`] if `body` cannot be serialized.
    pub fn post_json<T: Serialize>(
        relative_path: impl Into<String>,
        body: &T,
    ) -> Result<Self, AlgebraError> {
        Self::json_with(HttpMethod::Post, relative_path, body)
    }

    /// A `PUT` whose body is `body` serialized as JSON, with `Content-Type: application/json`.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::Encode`] if `body` cannot be serialized.
    pub fn put_json<T: Serialize>(
        relative_path: impl Into<String>,
        body: &T,
    ) -> Result<Self, AlgebraError> {
        Self::json_with(HttpMethod::Put, relative_path, body)
    }

    /// A `PATCH` whose body is `body` serialized as JSON, with `Content-Type: application/json`.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::Encode`] if `body` cannot be serialized.
    pub fn patch_json<T: Serialize>(
        relative_path: impl Into<String>,
        body: &T,
    ) -> Result<Self, AlgebraError> {
        Self::json_with(HttpMethod::Patch, relative_path, body)
    }

    /// A bodyless `DELETE`.
    #[must_use]
    pub fn delete(relative_path: impl Into<String>) -> Self {
        Self::empty(HttpMethod::Delete, relative_path)
    }

    /// Appends one query pair.
    #[must_use]
    pub fn with_query(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.query.push((key.into(), value.into()));
        self
    }

    /// Appends one header. The name is stored as given; validation compares case-insensitively.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Replaces the body.
    #[must_use]
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = Some(body.into());
        self
    }

    /// Checks every rule in the module documentation.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::InvalidHttpSpec`] naming the first rule the spec breaks. The check is
    /// ordered so the most dangerous problems (absolute targets, traversal, secret handles)
    /// are reported before cosmetic ones.
    pub fn validate(&self) -> Result<(), AlgebraError> {
        self.validate_relative_path()?;
        self.validate_query()?;
        self.validate_headers()?;
        Ok(())
    }

    fn empty(method: HttpMethod, relative_path: impl Into<String>) -> Self {
        Self {
            method,
            relative_path: relative_path.into(),
            query: Vec::new(),
            headers: Vec::new(),
            body: None,
        }
    }

    fn json_with<T: Serialize>(
        method: HttpMethod,
        relative_path: impl Into<String>,
        body: &T,
    ) -> Result<Self, AlgebraError> {
        let encoded = serde_json::to_vec(body).map_err(|err| AlgebraError::Encode {
            message: err.to_string(),
        })?;
        Ok(Self::empty(method, relative_path)
            .with_header("Content-Type", "application/json")
            .with_body(encoded))
    }

    fn validate_relative_path(&self) -> Result<(), AlgebraError> {
        let path = self.relative_path.as_str();

        if !path.starts_with('/') {
            return Err(invalid_spec(format!(
                "relative_path {path:?} must start with '/'"
            )));
        }
        if path.starts_with("//") {
            return Err(invalid_spec(format!(
                "relative_path {path:?} must not start with '//' (protocol-relative URL)"
            )));
        }
        if path.contains("://") {
            return Err(invalid_spec(format!(
                "relative_path {path:?} must not contain '://' (absolute URL)"
            )));
        }
        if path.contains('\\') {
            return Err(invalid_spec(format!(
                "relative_path {path:?} must not contain '\\\\'"
            )));
        }
        if path.contains('@') {
            return Err(invalid_spec(format!(
                "relative_path {path:?} must not contain '@' (userinfo smuggling)"
            )));
        }
        if path.contains('?') {
            return Err(invalid_spec(format!(
                "relative_path {path:?} must not contain '?' (use with_query)"
            )));
        }
        if path.contains('#') {
            return Err(invalid_spec(format!(
                "relative_path {path:?} must not contain '#' (fragment smuggling)"
            )));
        }
        if path.contains(';') {
            return Err(invalid_spec(format!(
                "relative_path {path:?} must not contain ';' (path-parameter traversal)"
            )));
        }
        if path.contains('%') {
            return Err(invalid_spec(format!(
                "relative_path {path:?} must not contain '%' (percent-encoded traversal or delimiter smuggling)"
            )));
        }
        if path
            .split('/')
            .any(|segment| segment == "." || segment.starts_with(".."))
        {
            return Err(invalid_spec(format!(
                "relative_path {path:?} must not contain '.' or '..' traversal segments"
            )));
        }
        if let Some(control) = path.chars().find(|ch| ch.is_ascii_control()) {
            return Err(invalid_spec(format!(
                "relative_path {path:?} must not contain ASCII control character {control:?}"
            )));
        }
        if contains_secret_scheme(path) {
            return Err(invalid_spec(format!(
                "relative_path {path:?} must not contain a secret:// handle"
            )));
        }

        Ok(())
    }

    fn validate_query(&self) -> Result<(), AlgebraError> {
        for (key, value) in &self.query {
            for part in [key, value] {
                if contains_secret_scheme(part) {
                    return Err(invalid_spec(format!(
                        "query value {part:?} must not contain a secret:// handle"
                    )));
                }
                if let Some(control) = part.chars().find(|ch| ch.is_ascii_control()) {
                    return Err(invalid_spec(format!(
                        "query value {part:?} must not contain ASCII control character {control:?}"
                    )));
                }
            }
        }

        Ok(())
    }

    fn validate_headers(&self) -> Result<(), AlgebraError> {
        for (name, value) in &self.headers {
            if !is_rfc7230_token(name) {
                return Err(invalid_spec(format!(
                    "header name {name:?} must be a non-empty RFC 7230 token"
                )));
            }
            // Fold `_` to `-` so CGI/WSGI-style aliases like `X_Auth_Token` cannot shadow
            // host-owned or forbidden headers.
            let folded = name.to_ascii_lowercase().replace('_', "-");
            if FORBIDDEN_HEADERS.contains(&folded.as_str()) {
                return Err(invalid_spec(format!(
                    "header {name:?} is host-owned and must not be set by an adapter"
                )));
            }
            if contains_secret_scheme(name) || contains_secret_scheme(value) {
                return Err(invalid_spec(format!(
                    "header {name:?} must not contain a secret:// handle"
                )));
            }
            for part in [name, value] {
                if let Some(control) = part.chars().find(|ch| ch.is_ascii_control()) {
                    return Err(invalid_spec(format!(
                        "header {name:?} must not contain ASCII control character {control:?}"
                    )));
                }
            }
        }

        Ok(())
    }
}

/// Validates an HTTP header field-name against RFC 7230 `tchar` grammar.
fn is_rfc7230_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// Case-insensitive search for a vault handle marker.
fn contains_secret_scheme(text: &str) -> bool {
    text.to_ascii_lowercase().contains(SECRET_SCHEME)
}

fn invalid_spec(reason: String) -> AlgebraError {
    AlgebraError::InvalidHttpSpec { reason }
}

#[cfg(test)]
mod tests {
    use super::{HttpMethod, HttpSpec};
    use crate::AlgebraError;

    fn assert_valid(spec: &HttpSpec) {
        if let Err(err) = spec.validate() {
            panic!("expected valid spec, got {err:?} for {spec:?}");
        }
    }

    fn assert_invalid(spec: &HttpSpec) {
        assert!(
            matches!(spec.validate(), Err(AlgebraError::InvalidHttpSpec { .. })),
            "expected invalid spec, got {:?} for {spec:?}",
            spec.validate()
        );
    }

    #[test]
    fn get_builds_a_minimal_spec() {
        let spec = HttpSpec::get("/v1/items");
        assert_eq!(spec.method, HttpMethod::Get);
        assert_eq!(spec.relative_path, "/v1/items");
        assert!(spec.query.is_empty());
        assert!(spec.headers.is_empty());
        assert!(spec.body.is_none());
        assert_valid(&spec);
    }

    #[test]
    fn delete_builds_a_bodyless_spec() {
        let spec = HttpSpec::delete("/v1/items/1");
        assert_eq!(spec.method, HttpMethod::Delete);
        assert!(spec.body.is_none());
        assert_valid(&spec);
    }

    #[test]
    fn json_constructors_set_content_type() {
        let body = serde_json::json!({ "value": 1 });

        let post = HttpSpec::post_json("/v1/items", &body).unwrap();
        assert_eq!(post.method, HttpMethod::Post);
        assert_eq!(
            post.headers,
            vec![("Content-Type".to_owned(), "application/json".to_owned())]
        );
        assert_eq!(post.body.as_deref(), Some(br#"{"value":1}"#.as_slice()));
        assert_valid(&post);

        let put = HttpSpec::put_json("/v1/items/1", &body).unwrap();
        assert_eq!(put.method, HttpMethod::Put);
        assert_valid(&put);

        let patch = HttpSpec::patch_json("/v1/items/1", &body).unwrap();
        assert_eq!(patch.method, HttpMethod::Patch);
        assert_valid(&patch);
    }

    #[test]
    fn json_serialization_failure_is_an_encode_error() {
        struct Unserializable;

        impl serde::Serialize for Unserializable {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("nope"))
            }
        }

        let err = HttpSpec::post_json("/v1/items", &Unserializable).unwrap_err();
        assert!(matches!(err, AlgebraError::Encode { .. }));
    }

    #[test]
    fn builders_accumulate_in_order() {
        let spec = HttpSpec::get("/v1/items")
            .with_query("page", "2")
            .with_query("size", "50")
            .with_header("Accept", "application/json")
            .with_body(vec![b'x']);

        assert_eq!(
            spec.query,
            vec![
                ("page".to_owned(), "2".to_owned()),
                ("size".to_owned(), "50".to_owned())
            ]
        );
        assert_eq!(
            spec.headers,
            vec![("Accept".to_owned(), "application/json".to_owned())]
        );
        assert_eq!(spec.body, Some(vec![b'x']));
        assert_valid(&spec);
    }

    #[test]
    fn method_wire_names() {
        assert_eq!(HttpMethod::Get.as_str(), "GET");
        assert_eq!(HttpMethod::Post.as_str(), "POST");
        assert_eq!(HttpMethod::Put.as_str(), "PUT");
        assert_eq!(HttpMethod::Patch.as_str(), "PATCH");
        assert_eq!(HttpMethod::Delete.as_str(), "DELETE");
        assert_eq!(HttpMethod::Head.as_str(), "HEAD");
        assert_eq!(HttpMethod::Head.to_string(), "HEAD");
    }

    #[test]
    fn method_serde_is_uppercase() {
        assert_eq!(
            serde_json::to_string(&HttpMethod::Patch).unwrap(),
            r#""PATCH""#
        );
        assert_eq!(
            serde_json::from_str::<HttpMethod>(r#""DELETE""#).unwrap(),
            HttpMethod::Delete
        );
    }

    #[test]
    fn relative_path_must_be_relative() {
        assert_invalid(&HttpSpec::get("v1/items"));
        assert_invalid(&HttpSpec::get("http://evil.example/v1"));
        assert_invalid(&HttpSpec::get("https://evil.example/v1"));
        assert_invalid(&HttpSpec::get("//evil.example/v1"));
        assert_invalid(&HttpSpec::get("\\\\evil.example\\v1"));
        assert_invalid(&HttpSpec::get("/v1/@evil.example"));
        assert_invalid(&HttpSpec::get("/v1/items?x=1"));
        assert_invalid(&HttpSpec::get("/v1/items#frag"));
        assert_invalid(&HttpSpec::get("/v1/../admin"));
        assert_invalid(&HttpSpec::get("/.."));
        assert_invalid(&HttpSpec::get("/v1/items\r\nHost: evil"));
        assert_invalid(&HttpSpec::get("/v1/\u{0}items"));
        assert_invalid(&HttpSpec::get("/v1/\u{7f}items"));
    }

    #[test]
    fn dot_dot_and_encoded_traversal_are_rejected() {
        // Mid-segment dots are fine, while leading `..`, matrix `;`, and `%` escapes are blocked.
        assert_valid(&HttpSpec::get("/v1/items..json"));
        assert_invalid(&HttpSpec::get("/v1/..."));
        assert_invalid(&HttpSpec::get("/v1/../../admin"));
        assert_invalid(&HttpSpec::get("/v1/./admin"));
        assert_invalid(&HttpSpec::get("/x/..%2f..%2f456/items"));
        assert_invalid(&HttpSpec::get("/..;/456/items"));
        assert_invalid(&HttpSpec::get("/v1/%2e%2e/admin"));
        assert_invalid(&HttpSpec::get("/v1/%252e%252e/admin"));
        assert_invalid(&HttpSpec::get("/v1/a%5cb"));
    }

    #[test]
    fn secret_handles_are_rejected_everywhere() {
        assert_invalid(&HttpSpec::get("/v1/secret://default/token"));
        assert_invalid(&HttpSpec::get("/v1/SECRET://default/token"));
        assert_invalid(&HttpSpec::get("/v1/SeCrEt://default/token"));
        assert_invalid(&HttpSpec::get("/v1/items").with_query("access", "secret://default/token"));
        assert_invalid(&HttpSpec::get("/v1/items").with_query("Secret://default/token", "1"));
        assert_invalid(
            &HttpSpec::get("/v1/items").with_header("X-Trace", "secret://default/token"),
        );
    }

    #[test]
    fn forbidden_auth_headers_are_rejected() {
        for name in [
            "Authorization",
            "authorization",
            "AUTHORIZATION",
            "Proxy-Authorization",
            "Cookie",
            "Api-Key",
            "X-Api-Key",
            "x-api-key",
            "X_Api_Key",
            "X-Auth-Token",
            "X_Auth_Token",
            "X-Access-Token",
            "Private-Token",
            "X-Totem-Secret-Handle",
        ] {
            assert_invalid(&HttpSpec::get("/v1/items").with_header(name, "value"));
        }
    }

    #[test]
    fn forbidden_transport_headers_are_rejected() {
        for name in [
            "Host",
            "hOsT",
            "Accept-Encoding",
            "Accept-Charset",
            "Range",
            "If-Range",
            "TE",
            "Transfer-Encoding",
            "Content-Length",
            "Content_Length",
            "Content-Encoding",
            "Connection",
            "Proxy-Connection",
            "Keep-Alive",
            "Expect",
            "Trailer",
            "Upgrade",
            "Forwarded",
            "X-Forwarded-For",
            "X-Forwarded-Host",
            "X-Forwarded-Proto",
            "X-HTTP-Method-Override",
            " Authorization ",
        ] {
            assert_invalid(&HttpSpec::get("/v1/items").with_header(name, "value"));
        }
    }

    #[test]
    fn ordinary_headers_are_allowed() {
        let spec = HttpSpec::get("/v1/items")
            .with_header("Accept", "application/json")
            .with_header("X-Request-Id", "abc-123")
            .with_header("User-Agent", "totem/0.1");
        assert_valid(&spec);
    }

    #[test]
    fn header_injection_is_rejected() {
        assert_invalid(&HttpSpec::get("/v1/items").with_header("X-Trace", "a\r\nHost: evil"));
        assert_invalid(&HttpSpec::get("/v1/items").with_header("X-Trace", "a\nb"));
        assert_invalid(&HttpSpec::get("/v1/items").with_header("X-Trace", "a\0b"));
        assert_invalid(&HttpSpec::get("/v1/items").with_header("X-Trace", "a\rb"));
        assert_invalid(&HttpSpec::get("/v1/items").with_header("", "value"));
    }

    #[test]
    fn query_injection_is_rejected() {
        assert_invalid(&HttpSpec::get("/v1/items").with_query("a", "b\r\nc"));
        assert_invalid(&HttpSpec::get("/v1/items").with_query("a\nb", "c"));
    }

    #[test]
    fn validation_reports_spec_errors() {
        let err = HttpSpec::get("https://evil.example")
            .validate()
            .unwrap_err();
        match err {
            AlgebraError::InvalidHttpSpec { reason } => {
                assert!(reason.contains("must start with '/'"), "{reason}");
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn spec_is_comparable_and_cloneable() {
        let spec = HttpSpec::get("/v1/items").with_query("page", "2");
        assert_eq!(spec.clone(), spec);
        assert_ne!(spec, HttpSpec::get("/v1/items"));
    }
}
