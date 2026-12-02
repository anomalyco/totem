//! Shared Totem vocabulary types exchanged between the host and a sandboxed Adapter.
//!
//! Every type here is a plain Rust mirror of the `totem:adapter@0.1.0` WIT records so
//! guest Adapters never have to name a generated binding directly, and so the same
//! types can be used in unit tests on the native host build.

use core::fmt;

use serde::{Deserialize, Serialize};

/// Prefix marking an opaque secret handle, e.g. `secret://signing_key`.
pub(crate) const SECRET_URI_PREFIX: &str = "secret://";

/// Result alias used by every fallible SDK operation.
pub type AdapterResult<T> = Result<T, AdapterError>;

/// Machine-readable error returned across the host/guest boundary.
///
/// `code` is a stable, low-cardinality identifier such as ``invalid_payload``;
/// `message` is human-readable diagnostic text and is never parsed by the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterError {
    /// Stable machine-readable error code.
    pub code: String,
    /// Human-readable diagnostic text.
    pub message: String,
}

impl AdapterError {
    /// Build an error from a stable `code` and a human-readable `message`.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for AdapterError {}

/// Severity level for structured host-routed Adapter logs.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Fine-grained internal tracing.
    Trace,
    /// Development diagnostics.
    Debug,
    /// Normal operational messages.
    #[default]
    Info,
    /// Recoverable degradation.
    Warn,
    /// Failed operation.
    Error,
}

impl LogLevel {
    /// Lowercase name used by the host telemetry sink and by structured logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Single HTTP header name/value pair.
///
/// A value may be an opaque `secret://<name>` handle; only the host
/// Capability-Gated Egress Broker resolves it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpHeader {
    /// Header name, e.g. `authorization`.
    pub name: String,
    /// Header value, e.g. `Bearer secret://token`.
    pub value: String,
}

impl HttpHeader {
    /// Build a header pair.
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// Outbound HTTP request submitted to the host Capability-Gated Egress Broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequest {
    /// HTTP method, e.g. `GET` or `POST`.
    pub method: String,
    /// Absolute URL, including scheme and host.
    pub url: String,
    /// Request headers, in emission order.
    pub headers: Vec<HttpHeader>,
    /// Optional request body bytes.
    pub body: Option<Vec<u8>>,
    /// Optional per-request timeout enforced by the host.
    pub timeout_ms: Option<u32>,
}

impl HttpRequest {
    /// Build a request with no headers, no body and no explicit timeout.
    pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            url: url.into(),
            headers: Vec::new(),
            body: None,
            timeout_ms: None,
        }
    }

    /// Build a `GET` request.
    pub fn get(url: impl Into<String>) -> Self {
        Self::new("GET", url)
    }

    /// Build a `POST` request carrying a body.
    pub fn post(url: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        let mut request = Self::new("POST", url);
        request.body = Some(body.into());
        request
    }

    /// Append a header pair.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push(HttpHeader::new(name, value));
        self
    }

    /// Append an `authorization: Bearer secret://<name>` header.
    ///
    /// The handle is normalised, so both `signing_key` and `secret://signing_key`
    /// produce exactly `Bearer secret://signing_key`. Raw secret material never
    /// enters Adapter memory: only the opaque handle is sent, and only the host
    /// Egress Broker resolves it for a host the secret is bound to.
    ///
    /// An empty handle (after trimming whitespace) adds no header.
    pub fn bearer_secret(mut self, secret_handle: &str) -> Self {
        let trimmed = secret_handle.trim();
        let name = trimmed.strip_prefix(SECRET_URI_PREFIX).unwrap_or(trimmed).trim();
        if name.is_empty() {
            return self;
        }
        self.headers.push(HttpHeader::new(
            "authorization",
            format!("Bearer {SECRET_URI_PREFIX}{name}"),
        ));
        self
    }

    /// Set the per-request timeout enforced by the host.
    pub fn timeout_ms(mut self, ms: u32) -> Self {
        self.timeout_ms = Some(ms);
        self
    }
}

/// Redacted HTTP response returned by the host Capability-Gated Egress Broker.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers, in host order.
    pub headers: Vec<HttpHeader>,
    /// Response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// True for `200..=299`.
    pub fn is_success(&self) -> bool {
        (200..=299).contains(&self.status)
    }

    /// Response body as UTF-8 text.
    pub fn body_text(&self) -> AdapterResult<&str> {
        std::str::from_utf8(&self.body).map_err(|err| {
            AdapterError::new(
                "invalid_utf8_body",
                format!("response body is not valid UTF-8: {err}"),
            )
        })
    }

    /// Deserialize the response body as JSON.
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> AdapterResult<T> {
        serde_json::from_slice(&self.body).map_err(|err| {
            AdapterError::new(
                "invalid_json_body",
                format!("response body is not valid JSON: {err}"),
            )
        })
    }

    /// First header value matching `name`, case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value.as_str())
    }
}

/// Request to emit a Schema-valid Event onto the Totem EventBus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmitRequest {
    /// Absolute Path under the Adapter's owned prefix, e.g. `/adapters/demo/sensor-1`.
    pub path: String,
    /// Versioned Schema identifier in `name@major` form, e.g. `reading@1`.
    pub schema: String,
    /// JSON-encoded payload matching the target Schema.
    pub payload_json: String,
    /// Optional causal parent EventId for provenance and trace chaining.
    pub caused_by: Option<String>,
}

impl EmitRequest {
    /// Build an emit request from an already-serialized JSON payload.
    pub fn new(
        path: impl Into<String>,
        schema: impl Into<String>,
        payload_json: impl Into<String>,
    ) -> Self {
        Self {
            path: path.into(),
            schema: schema.into(),
            payload_json: payload_json.into(),
            caused_by: None,
        }
    }

    /// Build an emit request by serializing `payload` to JSON.
    pub fn json<T: Serialize>(
        path: impl Into<String>,
        schema: impl Into<String>,
        payload: &T,
    ) -> AdapterResult<Self> {
        let payload_json = serde_json::to_string(payload).map_err(|err| {
            AdapterError::new(
                "invalid_payload",
                format!("payload cannot be encoded as JSON: {err}"),
            )
        })?;
        Ok(Self::new(path, schema, payload_json))
    }

    /// Mark the EventId that causally caused this Event.
    pub fn caused_by(mut self, event_id: impl Into<String>) -> Self {
        self.caused_by = Some(event_id.into());
        self
    }
}

/// Event envelope delivered to [`GuestAdapter::on_event`](crate::GuestAdapter::on_event).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventEnvelope {
    /// Unique EventId (UUID string).
    pub id: String,
    /// Thing the Event describes.
    pub thing_id: String,
    /// Absolute Path of the Thing.
    pub path: String,
    /// Versioned Schema identifier in `name@major` form.
    pub schema: String,
    /// RFC 3339 timestamp minted by the host.
    pub timestamp: String,
    /// JSON-encoded payload matching `schema`.
    pub payload_json: String,
    /// Trace correlation identifier spanning the whole causal chain.
    pub trace_id: String,
    /// Optional causal parent EventId.
    pub caused_by: Option<String>,
    /// Identity of the Adapter (or host subsystem) that emitted the Event.
    pub emitter: String,
}

impl EventEnvelope {
    /// Deserialize the payload as `T`.
    pub fn payload<T: serde::de::DeserializeOwned>(&self) -> AdapterResult<T> {
        serde_json::from_str(&self.payload_json).map_err(|err| {
            AdapterError::new(
                "invalid_payload",
                format!(
                    "event `{}` payload does not match Schema `{}`: {err}",
                    self.id, self.schema
                ),
            )
        })
    }
}

/// Request for host-side HMAC-SHA256 signing with an opaque secret handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmacSignRequest {
    /// Opaque secret handle (e.g. `secret://signing_key`) or bare secret name.
    pub secret_handle: String,
    /// Host the signature is bound to; checked against manifest and secret bindings.
    pub target_host: String,
    /// Bytes to sign.
    pub payload: Vec<u8>,
}

impl HmacSignRequest {
    /// Build a signing request.
    pub fn new(
        secret_handle: impl Into<String>,
        target_host: impl Into<String>,
        payload: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            secret_handle: secret_handle.into(),
            target_host: target_host.into(),
            payload: payload.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Serialize, Deserialize)]
    struct Reading {
        celsius: f32,
    }

    /// A payload that can never be encoded as JSON.
    struct NotJson;

    impl Serialize for NotJson {
        fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(<S::Error as serde::ser::Error>::custom("payload rejected"))
        }
    }

    fn reading() -> Reading {
        Reading { celsius: 21.5 }
    }

    #[test]
    fn adapter_error_renders_code_and_message() {
        let error = AdapterError::new("denied", "grant missing");
        assert_eq!(error.code, "denied");
        assert_eq!(error.message, "grant missing");
        assert_eq!(error.to_string(), "denied: grant missing");
        assert_eq!(error, AdapterError::new("denied", "grant missing"));
        assert_ne!(error, AdapterError::new("denied", "other"));
        let as_error: &dyn std::error::Error = &error;
        assert_eq!(as_error.to_string(), "denied: grant missing");
    }

    #[test]
    fn log_level_names_and_ordering() {
        assert_eq!(LogLevel::Trace.as_str(), "trace");
        assert_eq!(LogLevel::Debug.as_str(), "debug");
        assert_eq!(LogLevel::Info.as_str(), "info");
        assert_eq!(LogLevel::Warn.as_str(), "warn");
        assert_eq!(LogLevel::Error.as_str(), "error");
        assert_eq!(LogLevel::Warn.to_string(), "warn");
        assert!(LogLevel::Trace < LogLevel::Error);
        assert_eq!(LogLevel::default(), LogLevel::Info);
        assert_eq!(
            serde_json::to_string(&LogLevel::Error).expect("log level is serializable"),
            "\"error\""
        );
    }

    #[test]
    fn http_request_builders() {
        let request = HttpRequest::get("https://example.test/api")
            .header("accept", "application/json")
            .timeout_ms(1_500);
        assert_eq!(request.method, "GET");
        assert_eq!(request.url, "https://example.test/api");
        assert_eq!(
            request.headers,
            vec![HttpHeader::new("accept", "application/json")]
        );
        assert_eq!(request.body, None);
        assert_eq!(request.timeout_ms, Some(1_500));

        let post = HttpRequest::post("https://example.test/api", vec![1_u8, 2, 3]);
        assert_eq!(post.method, "POST");
        assert_eq!(post.body, Some(vec![1, 2, 3]));
        assert_eq!(post.timeout_ms, None);
        assert_eq!(post.headers, Vec::new());
    }

    #[test]
    fn bearer_secret_normalises_the_handle() {
        let bare = HttpRequest::get("https://example.test").bearer_secret("signing_key");
        assert_eq!(
            bare.headers,
            vec![HttpHeader::new(
                "authorization",
                "Bearer secret://signing_key"
            )]
        );

        let prefixed =
            HttpRequest::get("https://example.test").bearer_secret("secret://signing_key");
        assert_eq!(prefixed.headers, bare.headers);

        let padded =
            HttpRequest::get("https://example.test").bearer_secret("  secret://signing_key  ");
        assert_eq!(padded.headers, bare.headers);

        let empty = HttpRequest::get("https://example.test").bearer_secret("   ");
        assert!(empty.headers.is_empty());
    }

    #[test]
    fn http_response_status_bounds() {
        let mut response = HttpResponse {
            status: 199,
            ..HttpResponse::default()
        };
        assert!(!response.is_success());
        response.status = 200;
        assert!(response.is_success());
        response.status = 299;
        assert!(response.is_success());
        response.status = 300;
        assert!(!response.is_success());
        response.status = 500;
        assert!(!response.is_success());
    }

    #[test]
    fn http_response_body_helpers() {
        let response = HttpResponse {
            status: 200,
            headers: vec![HttpHeader::new("Content-Type", "application/json")],
            body: br#"{"celsius":21.5}"#.to_vec(),
        };
        assert_eq!(
            response.body_text().expect("utf-8 body"),
            r#"{"celsius":21.5}"#
        );
        assert_eq!(response.header("content-type"), Some("application/json"));
        assert_eq!(response.header("CONTENT-TYPE"), Some("application/json"));
        assert_eq!(response.header("missing"), None);
        let decoded: Reading = response.json().expect("valid json");
        assert!((decoded.celsius - 21.5).abs() < f32::EPSILON);
    }

    #[test]
    fn http_response_rejects_invalid_bodies() {
        let invalid_utf8 = HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: vec![0xff, 0xfe],
        };
        assert_eq!(
            invalid_utf8.body_text().expect_err("not utf-8").code,
            "invalid_utf8_body"
        );

        let bad_json = HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: b"not json".to_vec(),
        };
        assert_eq!(
            bad_json.json::<Reading>().expect_err("not json").code,
            "invalid_json_body"
        );
    }

    #[test]
    fn emit_request_helpers() {
        let request = EmitRequest::json("/adapters/demo/sensor-1", "reading@1", &reading())
            .expect("payload encodes");
        assert_eq!(request.path, "/adapters/demo/sensor-1");
        assert_eq!(request.schema, "reading@1");
        assert_eq!(request.payload_json, r#"{"celsius":21.5}"#);
        assert_eq!(request.caused_by, None);

        let caused = request.caused_by("0190b7d4-0000-7000-8000-000000000000");
        assert_eq!(
            caused.caused_by.as_deref(),
            Some("0190b7d4-0000-7000-8000-000000000000")
        );

        let error = EmitRequest::json("/adapters/demo/x", "reading@1", &NotJson)
            .expect_err("payload cannot be encoded");
        assert_eq!(error.code, "invalid_payload");
        assert!(error.message.contains("JSON"));
    }

    fn envelope(schema: &str, payload_json: &str) -> EventEnvelope {
        EventEnvelope {
            id: "0190b7d4-1111-7000-8000-000000000000".to_string(),
            thing_id: "0190b7d4-2222-7000-8000-000000000000".to_string(),
            path: "/adapters/demo/sensor-1".to_string(),
            schema: schema.to_string(),
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            payload_json: payload_json.to_string(),
            trace_id: "0190b7d4-3333-7000-8000-000000000000".to_string(),
            caused_by: None,
            emitter: "demo".to_string(),
        }
    }

    #[test]
    fn event_envelope_payload_round_trip() {
        let event = envelope("reading@1", r#"{"celsius":21.5}"#);
        let decoded: Reading = event.payload().expect("payload matches schema");
        assert!((decoded.celsius - 21.5).abs() < f32::EPSILON);
    }

    #[test]
    fn event_envelope_payload_reports_schema_mismatch() {
        let event = envelope("reading@1", "{}");
        let error = event
            .payload::<Reading>()
            .expect_err("missing field should fail");
        assert_eq!(error.code, "invalid_payload");
        assert!(error.message.contains("reading@1"));
        assert!(error.message.contains(&event.id));
    }

    #[test]
    fn types_round_trip_through_json() {
        let event = envelope("reading@1", r#"{"celsius":21.5}"#);
        let json = serde_json::to_string(&event).expect("envelope is serializable");
        let back: EventEnvelope = serde_json::from_str(&json).expect("envelope is deserializable");
        assert_eq!(back, event);

        let request = HttpRequest::get("https://example.test")
            .header("accept", "application/json")
            .timeout_ms(10);
        let json = serde_json::to_string(&request).expect("request is serializable");
        let back: HttpRequest = serde_json::from_str(&json).expect("request is deserializable");
        assert_eq!(back, request);
    }

    #[test]
    fn hmac_sign_request_builder() {
        let request =
            HmacSignRequest::new("secret://signing_key", "api.example.test", b"body".to_vec());
        assert_eq!(request.secret_handle, "secret://signing_key");
        assert_eq!(request.target_host, "api.example.test");
        assert_eq!(request.payload, b"body".to_vec());
    }
}
