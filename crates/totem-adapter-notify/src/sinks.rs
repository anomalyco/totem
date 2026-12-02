//! Notification sinks: ntfy, Pushover, HMAC-signed Webhook, and an inspectable mock sink.
//!
//! # Security design
//! - Every HTTP sink uses [`totem_adapter_sdk::HttpClient`], which enforces
//!   `redirect::Policy::none()`, a DNS-rebinding-safe [`totem_adapter_sdk::EgressPolicy`],
//!   cloud-metadata blocking, request timeouts, and capped response bodies.
//! - Credentials are modelled by [`SinkAuth`]:
//!   [`SinkAuth::OpaqueHandle`] carries only a validated `secret://...` reference that the
//!   vault egress broker resolves out-of-band, while [`SinkAuth::DirectLocal`] holds raw
//!   in-process secret material in a [`zeroize::Zeroizing`] string and declares
//!   [`totem_adapter_sdk::totem_core::SecretMode::DirectLocalOnly`]. `totem-core`'s
//!   Exfiltration Triangle therefore rejects a `DirectLocal` sink combined with internet
//!   egress at `build()` time.
//! - Every sink reports the egress policy and target URL it actually uses, so the Adapter can
//!   refuse to declare a manifest that is narrower than what a configured sink would do.
//! - Credentials are never logged or emitted: `Debug` redacts them, and every failure path
//!   passes through [`redact_secrets`] before it can reach a log or a Totem Event.
//! - The signed Webhook signs the **exact bytes** it puts on the wire: the canonical body is a
//!   `serde_json::Value` serialized with `serde_json::to_vec`, and `HttpClient::request_bytes`
//!   serializes that same value with `req.json(...)` (also `serde_json::to_vec`), so the bytes
//!   covered by the HMAC are byte-for-byte the bytes a receiver verifies.

use std::collections::VecDeque;
use std::fmt;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use totem_adapter_sdk::totem_core::SecretMode;
use totem_adapter_sdk::{EgressPolicy, HttpClient, SdkError, SdkResult};
use zeroize::Zeroizing;

use crate::schemas::{NotifyPriority, NotifySendRequest};

/// Replacement text for every redacted secret.
pub const REDACTED: &str = "[REDACTED]";
/// Hard cap on the length of any sanitised error/log string.
pub const MAX_REDACTED_TEXT_BYTES: usize = 4096;
/// Hard cap on stored provider message identifiers.
pub const MAX_MESSAGE_ID_BYTES: usize = 256;
/// Hard cap on accepted secret material length.
pub const MAX_SECRET_BYTES: usize = 4096;
/// Default Pushover messages endpoint.
pub const DEFAULT_PUSHOVER_API_URL: &str = "https://api.pushover.net/1/messages.json";
/// Pushover `retry` value (seconds) required for emergency priority.
pub const PUSHOVER_RETRY_SECS: u32 = 60;
/// Pushover `expire` value (seconds) required for emergency priority.
pub const PUSHOVER_EXPIRE_SECS: u32 = 3600;
/// Header carrying an opaque `secret://` handle for egress-broker credential injection.
pub const SECRET_HANDLE_HEADER: &str = "x-totem-secret-handle";
/// Header carrying a second opaque `secret://` handle (Pushover's user key).
pub const USER_HANDLE_HEADER: &str = "x-totem-user-handle";
/// ntfy's hard limit on one published `message` (ntfy caps messages at 4 KiB).
pub const NTFY_MAX_MESSAGE_BYTES: usize = 4096;
/// ntfy's hard limit on one published `title`.
pub const NTFY_MAX_TITLE_BYTES: usize = 250;
/// Pushover's hard limit on one message body.
pub const PUSHOVER_MAX_MESSAGE_BYTES: usize = 1024;
/// Pushover's hard limit on one message title.
pub const PUSHOVER_MAX_TITLE_BYTES: usize = 250;
/// Stable label declared for a raw in-process secret (`SecretMode::DirectLocalOnly`).
pub const DIRECT_LOCAL_HANDLE: &str = "local://notify/direct";

/// Replaces every occurrence of each non-empty `secret` in `text` with [`REDACTED`]
/// and caps the result length so error strings can never grow without bound.
pub fn redact_secrets(text: &str, secrets: &[&str]) -> String {
    let mut ordered: Vec<&str> = secrets.iter().copied().filter(|s| !s.is_empty()).collect();
    // Replace longer secrets first so a secret that contains another is fully removed.
    ordered.sort_by_key(|secret| std::cmp::Reverse(secret.len()));

    let mut out = text.to_string();
    for secret in ordered {
        if out.contains(secret) {
            out = out.replace(secret, REDACTED);
        }
    }
    truncate_utf8(out, MAX_REDACTED_TEXT_BYTES)
}

/// Removes every ASCII control character and caps the result length.
///
/// Error strings can echo provider-controlled bytes; stripping control characters keeps them
/// single-line and header/log safe even when an upstream response is hostile.
pub fn strip_control_chars(text: &str) -> String {
    let cleaned: String = text.chars().filter(|c| !c.is_control()).collect();
    truncate_utf8(cleaned, MAX_REDACTED_TEXT_BYTES)
}

fn truncate_utf8(mut text: String, max_bytes: usize) -> String {
    if text.len() > max_bytes {
        let mut end = max_bytes;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// A sink's acknowledgement for one delivery attempt.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SinkReceipt {
    /// Upstream HTTP status code, when the transport reported one.
    pub status_code: Option<u16>,
    /// Provider-assigned message identifier, when the provider reported one.
    pub message_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Sink authentication
// ---------------------------------------------------------------------------

/// How a sink obtains the credential one delivery needs.
///
/// The variant is *declared* honestly on the Adapter manifest, so `totem-core`'s Exfiltration
/// Triangle can reject an unsafe combination instead of trusting the Adapter's word:
///
/// | Variant | Wire form | Declared [`SecretMode`] | Internet egress |
/// | --- | --- | --- | --- |
/// | [`SinkAuth::OpaqueHandle`] | `x-totem-secret-handle` header | `OpaqueHandle` | allowed |
/// | [`SinkAuth::DirectLocal`] | in-process credential (e.g. `Authorization: Bearer`) | `DirectLocalOnly` | rejected |
pub enum SinkAuth {
    /// Validated `secret://...` reference; the vault egress broker injects the real credential.
    OpaqueHandle(String),
    /// Raw credential held in process; zeroized on drop and only legal under local-only egress.
    DirectLocal(Zeroizing<String>),
}

impl SinkAuth {
    /// Creates an opaque vault handle, validated with the same rules as `totem-adapter-aladdin`.
    pub fn opaque(handle: impl Into<String>) -> SdkResult<Self> {
        let handle = handle.into();
        validate_secret_handle("opaque secret handle", &handle)?;
        Ok(Self::OpaqueHandle(handle))
    }

    /// Creates a raw in-process credential (local-only egress).
    pub fn direct_local(secret: impl Into<String>) -> SdkResult<Self> {
        let secret = secret.into();
        validate_secret_value("direct local secret", &secret)?;
        Ok(Self::DirectLocal(Zeroizing::new(secret)))
    }

    /// Returns `true` when this auth mode holds raw secret material in process.
    pub fn is_direct_local(&self) -> bool {
        matches!(self, Self::DirectLocal(_))
    }

    /// The [`SecretMode`] this auth mode must declare on the Adapter manifest.
    pub fn secret_mode(&self, kind: &str) -> SecretMode {
        match self {
            Self::OpaqueHandle(handle) => SecretMode::OpaqueHandle {
                handle: handle.clone(),
            },
            // Never place raw secret material in a manifest: only a stable local label.
            Self::DirectLocal(_) => SecretMode::DirectLocalOnly {
                handle: format!("{DIRECT_LOCAL_HANDLE}/{kind}"),
            },
        }
    }

    /// The credential or handle to put on the wire.
    fn credential(&self) -> &str {
        match self {
            Self::OpaqueHandle(handle) => handle.as_str(),
            Self::DirectLocal(secret) => secret.as_str(),
        }
    }

    /// Tokens that must be scrubbed from this sink's error strings.
    fn redaction_refs(&self) -> Option<&str> {
        match self {
            // A handle is a reference, not a credential, but redacting it is still safe.
            Self::OpaqueHandle(handle) => Some(handle.as_str()),
            Self::DirectLocal(secret) => Some(secret.as_str()),
        }
    }
}

impl fmt::Debug for SinkAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpaqueHandle(_) => f.write_str("SinkAuth::OpaqueHandle([REDACTED])"),
            Self::DirectLocal(_) => f.write_str("SinkAuth::DirectLocal([REDACTED])"),
        }
    }
}

/// Validates an opaque `secret://...` handle exactly like `totem-adapter-aladdin` does:
/// the scheme is mandatory and the remainder is a bounded path of safe characters.
pub fn validate_secret_handle(label: &str, handle: &str) -> SdkResult<()> {
    let Some(rest) = handle.strip_prefix("secret://") else {
        return Err(SdkError::Protocol(format!(
            "{label} must be an opaque 'secret://...' reference (raw tokens are forbidden)"
        )));
    };
    if rest.is_empty() || rest.len() > MAX_SECRET_BYTES {
        return Err(SdkError::Protocol(format!(
            "{label} must have a non-empty, bounded 'secret://' path"
        )));
    }
    if !rest
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'))
    {
        return Err(SdkError::Protocol(format!(
            "{label} contains invalid characters"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Sink trait
// ---------------------------------------------------------------------------

/// A destination that can deliver a validated [`NotifySendRequest`].
#[async_trait]
pub trait NotifySink: Send + Sync {
    /// Stable sink kind (`"ntfy"`, `"pushover"`, `"webhook"`, `"mock"`).
    fn kind(&self) -> &'static str;

    /// Delivers `req` on the already-resolved `channel`.
    async fn send(&self, channel: &str, req: &NotifySendRequest) -> SdkResult<SinkReceipt>;

    /// Removes this sink's secrets from a message before it is logged or emitted.
    ///
    /// Sinks that hold credentials must override this; the default redacts nothing because
    /// the trait cannot know the sink's secret material.
    fn sanitize_error(&self, message: &str) -> String {
        redact_secrets(message, &[])
    }

    /// Secret access modes this sink needs declared on the Adapter manifest.
    ///
    /// The Adapter declares exactly this set, so a raw in-process credential can never be
    /// papered over as an opaque handle.
    fn required_secrets(&self) -> Vec<SecretMode> {
        Vec::new()
    }

    /// Egress policy this sink actually enforces, or `None` for sinks that never reach a network.
    fn egress_policy(&self) -> Option<&EgressPolicy> {
        None
    }

    /// The URL this sink delivers to, or `None` for non-network sinks.
    fn target_url(&self) -> Option<&str> {
        None
    }
}

fn sanitize_sink_error(err: SdkError, secrets: &[&str]) -> SdkError {
    // Preserve the error kind where it carries meaning for callers (notably `EgressDenied`),
    // redacting every string field so credentials can never leak through it.
    match err {
        SdkError::HttpStatus { status, detail } => SdkError::HttpStatus {
            status,
            detail: redact_secrets(&detail, secrets),
        },
        SdkError::InvalidUrl(message) => SdkError::InvalidUrl(redact_secrets(&message, secrets)),
        SdkError::EgressDenied(message) => {
            SdkError::EgressDenied(redact_secrets(&message, secrets))
        }
        SdkError::HttpTransport(message) => {
            SdkError::HttpTransport(redact_secrets(&message, secrets))
        }
        SdkError::Timeout(message) => SdkError::Timeout(redact_secrets(&message, secrets)),
        SdkError::PayloadTooLarge { limit, actual } => SdkError::PayloadTooLarge { limit, actual },
        SdkError::Protocol(message) => SdkError::Protocol(redact_secrets(&message, secrets)),
        SdkError::Disconnected(message) => {
            SdkError::Disconnected(redact_secrets(&message, secrets))
        }
        SdkError::Tls(message) => SdkError::Tls(redact_secrets(&message, secrets)),
        SdkError::Handler { code, message } => SdkError::Handler {
            code,
            message: redact_secrets(&message, secrets),
        },
        other => SdkError::handler(
            other.error_code(),
            redact_secrets(&other.to_string(), secrets),
        ),
    }
}

fn header_value(value: &str) -> Option<HeaderValue> {
    HeaderValue::from_str(value).ok()
}

fn sanitize_message_id(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_MESSAGE_ID_BYTES)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Returns `true` when `value` contains any ASCII control character (CR/LF/NUL included).
fn contains_control(value: &str) -> bool {
    value.chars().any(char::is_control)
}

fn validate_secret_value(label: &str, value: &str) -> SdkResult<()> {
    if value.is_empty() {
        return Err(SdkError::Protocol(format!("{label} must not be empty")));
    }
    if value.len() > MAX_SECRET_BYTES {
        return Err(SdkError::Protocol(format!(
            "{label} exceeds the maximum of {MAX_SECRET_BYTES} bytes"
        )));
    }
    if contains_control(value) {
        return Err(SdkError::Protocol(format!(
            "{label} contains forbidden control characters"
        )));
    }
    Ok(())
}

fn validate_body_cap(body: &str, limit: usize) -> SdkResult<()> {
    if body.len() > limit {
        return Err(SdkError::PayloadTooLarge {
            limit,
            actual: Some(body.len()),
        });
    }
    Ok(())
}

fn validate_title_cap(title: Option<&str>, limit: usize) -> SdkResult<()> {
    if let Some(title) = title {
        if title.len() > limit {
            return Err(SdkError::PayloadTooLarge {
                limit,
                actual: Some(title.len()),
            });
        }
    }
    Ok(())
}

fn validate_http_url(label: &str, raw: &str, max_bytes: usize, allow_query: bool) -> SdkResult<()> {
    if raw.is_empty() || raw.len() > max_bytes {
        return Err(SdkError::InvalidUrl(format!(
            "{label} must be 1..={max_bytes} bytes"
        )));
    }
    if contains_control(raw) {
        return Err(SdkError::InvalidUrl(format!(
            "{label} contains forbidden control characters"
        )));
    }
    let parsed = url::Url::parse(raw)
        .map_err(|_| SdkError::InvalidUrl(format!("{label} is not a valid URL")))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(SdkError::InvalidUrl(format!(
                "{label} scheme '{other}' is not allowed; only http and https are accepted"
            )))
        }
    }
    if parsed.host_str().is_none() {
        return Err(SdkError::InvalidUrl(format!("{label} is missing a host")));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SdkError::InvalidUrl(format!(
            "{label} must not embed user credentials"
        )));
    }
    if parsed.fragment().is_some() {
        return Err(SdkError::InvalidUrl(format!(
            "{label} must not contain a fragment"
        )));
    }
    if !allow_query && parsed.query().is_some() {
        return Err(SdkError::InvalidUrl(format!(
            "{label} must not contain a query string"
        )));
    }
    Ok(())
}

fn validate_topic(topic: &str) -> SdkResult<()> {
    let valid = !topic.is_empty()
        && topic.len() <= 64
        && topic != "."
        && topic != ".."
        && !topic.contains("..")
        && topic
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(SdkError::Protocol(
            "ntfy topic must be 1..=64 bytes of ASCII letters, digits, '_' or '-' (no '/', '..', '?', '#', or whitespace)"
                .to_string(),
        ))
    }
}

fn validate_pushover_device(device: &str) -> SdkResult<()> {
    let valid = !device.is_empty()
        && device.len() <= 64
        && device
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'));
    if valid {
        Ok(())
    } else {
        Err(SdkError::Protocol(
            "pushover device must be 1..=64 bytes of ASCII letters, digits, '_', '-', '.' or ':'"
                .to_string(),
        ))
    }
}

fn redacted_endpoint(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(parsed) if parsed.query().is_some() => {
            format!(
                "{}?{REDACTED}",
                parsed.as_str().split('?').next().unwrap_or_default()
            )
        }
        Ok(parsed) => parsed.as_str().to_string(),
        Err(_) => "[invalid URL]".to_string(),
    }
}

// ---------------------------------------------------------------------------
// ntfy
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct NtfyPublish<'a> {
    topic: &'a str,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<&'a str>,
    priority: u8,
    #[serde(skip_serializing_if = "slice_is_empty")]
    tags: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    click: Option<&'a str>,
}

fn slice_is_empty<T>(slice: &[T]) -> bool {
    slice.is_empty()
}

#[derive(Deserialize)]
struct NtfyPublishResponse {
    #[serde(default)]
    id: Option<String>,
}

/// ntfy publishing sink (JSON publish to the server root: `POST {base_url}`).
pub struct NtfySink {
    client: HttpClient,
    base_url: String,
    topic: String,
    auth: Option<SinkAuth>,
}

impl fmt::Debug for NtfySink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NtfySink")
            .field("base_url", &self.base_url)
            // Topics are delivery capabilities in their own right: never print them.
            .field("topic", &REDACTED)
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl NtfySink {
    /// Creates an ntfy sink. `base_url` must be `http(s)` without query/fragment.
    ///
    /// `auth` selects the wire form; see [`SinkAuth`] for the egress each mode permits.
    pub fn new(
        base_url: impl Into<String>,
        topic: impl Into<String>,
        auth: Option<SinkAuth>,
        client: HttpClient,
    ) -> SdkResult<Self> {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        validate_http_url("ntfy base_url", &base_url, 2048, false)?;
        let topic = topic.into();
        validate_topic(&topic)?;
        Ok(Self {
            client,
            base_url,
            topic,
            auth,
        })
    }

    /// Creates an ntfy sink authenticated by an opaque `secret://...` vault handle
    /// (internet-safe: the egress broker injects the real credential).
    pub fn with_opaque_handle(
        base_url: impl Into<String>,
        topic: impl Into<String>,
        handle: impl Into<String>,
        client: HttpClient,
    ) -> SdkResult<Self> {
        let auth = SinkAuth::opaque(handle)?;
        Self::new(base_url, topic, Some(auth), client)
    }

    /// Creates an ntfy sink authenticated by a raw in-process access token
    /// (`DirectLocalOnly`: local-only egress, e.g. a LAN ntfy server or loopback tests).
    pub fn with_direct_token(
        base_url: impl Into<String>,
        topic: impl Into<String>,
        token: impl Into<String>,
        client: HttpClient,
    ) -> SdkResult<Self> {
        let auth = SinkAuth::direct_local(token)?;
        Self::new(base_url, topic, Some(auth), client)
    }

    /// Configured base URL (the JSON publish endpoint).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Configured topic.
    pub fn topic(&self) -> &str {
        &self.topic
    }

    /// Returns `true` when this sink holds raw credential material in process.
    pub fn uses_direct_local_secret(&self) -> bool {
        self.auth.as_ref().is_some_and(SinkAuth::is_direct_local)
    }

    fn secret_refs(&self) -> Vec<&str> {
        self.auth
            .as_ref()
            .and_then(SinkAuth::redaction_refs)
            .into_iter()
            .collect()
    }

    fn build_headers(&self) -> SdkResult<HeaderMap> {
        let mut headers = HeaderMap::new();
        match self.auth.as_ref() {
            None => {}
            Some(SinkAuth::OpaqueHandle(handle)) => {
                let value = header_value(handle).ok_or_else(|| {
                    SdkError::Protocol(
                        "ntfy secret handle is not a valid HTTP header value".to_string(),
                    )
                })?;
                headers.insert(SECRET_HANDLE_HEADER, value);
            }
            Some(SinkAuth::DirectLocal(token)) => {
                let value =
                    header_value(&format!("Bearer {}", token.as_str())).ok_or_else(|| {
                        SdkError::Protocol(
                            "ntfy access token is not a valid HTTP header value".to_string(),
                        )
                    })?;
                headers.insert(AUTHORIZATION, value);
            }
        }
        Ok(headers)
    }
}

#[async_trait]
impl NotifySink for NtfySink {
    fn kind(&self) -> &'static str {
        "ntfy"
    }

    fn sanitize_error(&self, message: &str) -> String {
        redact_secrets(message, &self.secret_refs())
    }

    fn required_secrets(&self) -> Vec<SecretMode> {
        self.auth
            .as_ref()
            .map(|auth| auth.secret_mode(self.kind()))
            .into_iter()
            .collect()
    }

    fn egress_policy(&self) -> Option<&EgressPolicy> {
        Some(self.client.egress_policy())
    }

    fn target_url(&self) -> Option<&str> {
        Some(&self.base_url)
    }

    async fn send(&self, _channel: &str, req: &NotifySendRequest) -> SdkResult<SinkReceipt> {
        validate_body_cap(&req.body, NTFY_MAX_MESSAGE_BYTES)?;
        validate_title_cap(req.title.as_deref(), NTFY_MAX_TITLE_BYTES)?;

        let headers = self.build_headers()?;
        let payload = NtfyPublish {
            topic: &self.topic,
            message: &req.body,
            title: req.title.as_deref(),
            priority: req.priority.to_ntfy_priority(),
            tags: &req.tags,
            click: req.click_url.as_deref(),
        };

        let bytes = self
            .client
            .request_bytes(Method::POST, &self.base_url, Some(&payload), Some(&headers))
            .await
            .map_err(|err| sanitize_sink_error(err, &self.secret_refs()))?;

        let message_id = serde_json::from_slice::<NtfyPublishResponse>(&bytes)
            .ok()
            .and_then(|parsed| parsed.id)
            .as_deref()
            .and_then(sanitize_message_id);

        Ok(SinkReceipt {
            status_code: None,
            message_id,
        })
    }
}

// ---------------------------------------------------------------------------
// Pushover
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct PushoverMessage<'a> {
    token: &'a str,
    user: &'a str,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<&'a str>,
    priority: i8,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expire: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device: Option<&'a str>,
}

#[derive(Deserialize)]
struct PushoverResponse {
    #[serde(default)]
    status: Option<i64>,
    #[serde(default)]
    request: Option<String>,
}

/// Pushover messages API sink.
pub struct PushoverSink {
    client: HttpClient,
    api_url: String,
    app_token: SinkAuth,
    user_key: SinkAuth,
    device: Option<String>,
}

impl fmt::Debug for PushoverSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushoverSink")
            .field("api_url", &self.api_url)
            .field("app_token", &self.app_token)
            .field("user_key", &self.user_key)
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

impl PushoverSink {
    /// Creates a sink for the default Pushover endpoint using raw in-process keys
    /// (`DirectLocalOnly`; internet egress is therefore rejected by `totem-core`).
    pub fn new(
        app_token: impl Into<String>,
        user_key: impl Into<String>,
        client: HttpClient,
    ) -> SdkResult<Self> {
        Self::with_api_url(DEFAULT_PUSHOVER_API_URL, app_token, user_key, None, client)
    }

    /// Creates a sink with an explicit API endpoint and raw in-process keys
    /// (`DirectLocalOnly`: local-only egress, e.g. loopback tests).
    pub fn with_api_url(
        api_url: impl Into<String>,
        app_token: impl Into<String>,
        user_key: impl Into<String>,
        device: Option<String>,
        client: HttpClient,
    ) -> SdkResult<Self> {
        let app_token = SinkAuth::direct_local(app_token)?;
        let user_key = SinkAuth::direct_local(user_key)?;
        Self::build(api_url, app_token, user_key, device, client)
    }

    /// Creates a sink that references two opaque `secret://...` vault handles
    /// (internet-safe: the egress broker injects `token` and `user` out-of-band).
    pub fn with_opaque_handles(
        api_url: impl Into<String>,
        app_token_handle: impl Into<String>,
        user_key_handle: impl Into<String>,
        device: Option<String>,
        client: HttpClient,
    ) -> SdkResult<Self> {
        let app_token = SinkAuth::opaque(app_token_handle)?;
        let user_key = SinkAuth::opaque(user_key_handle)?;
        Self::build(api_url, app_token, user_key, device, client)
    }

    fn build(
        api_url: impl Into<String>,
        app_token: SinkAuth,
        user_key: SinkAuth,
        device: Option<String>,
        client: HttpClient,
    ) -> SdkResult<Self> {
        let api_url = api_url.into();
        validate_http_url("pushover api_url", &api_url, 2048, false)?;
        if app_token.is_direct_local() != user_key.is_direct_local() {
            return Err(SdkError::Protocol(
                "pushover app token and user key must use the same secret mode".to_string(),
            ));
        }
        if let Some(device) = device.as_deref() {
            validate_pushover_device(device)?;
        }
        Ok(Self {
            client,
            api_url,
            app_token,
            user_key,
            device,
        })
    }

    /// Configured API endpoint.
    pub fn api_url(&self) -> &str {
        &self.api_url
    }

    /// Returns `true` when this sink holds raw credential material in process.
    pub fn uses_direct_local_secret(&self) -> bool {
        self.app_token.is_direct_local()
    }

    fn secret_refs(&self) -> Vec<&str> {
        self.app_token
            .redaction_refs()
            .into_iter()
            .chain(self.user_key.redaction_refs())
            .collect()
    }
}

#[async_trait]
impl NotifySink for PushoverSink {
    fn kind(&self) -> &'static str {
        "pushover"
    }

    fn sanitize_error(&self, message: &str) -> String {
        redact_secrets(message, &self.secret_refs())
    }

    fn required_secrets(&self) -> Vec<SecretMode> {
        vec![
            self.app_token.secret_mode(self.kind()),
            self.user_key.secret_mode(self.kind()),
        ]
    }

    fn egress_policy(&self) -> Option<&EgressPolicy> {
        Some(self.client.egress_policy())
    }

    fn target_url(&self) -> Option<&str> {
        Some(&self.api_url)
    }

    async fn send(&self, _channel: &str, req: &NotifySendRequest) -> SdkResult<SinkReceipt> {
        validate_body_cap(&req.body, PUSHOVER_MAX_MESSAGE_BYTES)?;
        validate_title_cap(req.title.as_deref(), PUSHOVER_MAX_TITLE_BYTES)?;

        let priority = req.priority.to_pushover_priority();
        let emergency = priority == 2;
        // In opaque mode these fields carry the `secret://` handles; the egress broker
        // replaces them (and the handle headers) with the real application credentials.
        let payload = PushoverMessage {
            token: self.app_token.credential(),
            user: self.user_key.credential(),
            message: &req.body,
            title: req.title.as_deref(),
            priority,
            url: req.click_url.as_deref(),
            retry: emergency.then_some(PUSHOVER_RETRY_SECS),
            expire: emergency.then_some(PUSHOVER_EXPIRE_SECS),
            device: self.device.as_deref(),
        };

        let headers = if self.app_token.is_direct_local() {
            None
        } else {
            let mut headers = HeaderMap::new();
            headers.insert(
                SECRET_HANDLE_HEADER,
                header_value(self.app_token.credential()).ok_or_else(|| {
                    SdkError::Protocol(
                        "pushover app token handle is not a valid HTTP header value".to_string(),
                    )
                })?,
            );
            headers.insert(
                USER_HANDLE_HEADER,
                header_value(self.user_key.credential()).ok_or_else(|| {
                    SdkError::Protocol(
                        "pushover user key handle is not a valid HTTP header value".to_string(),
                    )
                })?,
            );
            Some(headers)
        };

        let bytes = self
            .client
            .request_bytes(
                Method::POST,
                &self.api_url,
                Some(&payload),
                headers.as_ref(),
            )
            .await
            .map_err(|err| sanitize_sink_error(err, &self.secret_refs()))?;

        let message_id = serde_json::from_slice::<PushoverResponse>(&bytes)
            .ok()
            .filter(|parsed| parsed.status == Some(1))
            .and_then(|parsed| parsed.request)
            .as_deref()
            .and_then(sanitize_message_id);

        Ok(SinkReceipt {
            status_code: None,
            message_id,
        })
    }
}

// ---------------------------------------------------------------------------
// Signed Webhook
// ---------------------------------------------------------------------------

/// HMAC-signed Webhook sink.
///
/// Sends `POST` with headers `X-Totem-Timestamp`, `X-Totem-Signature: sha256=<hex>`,
/// `X-Totem-Priority` and `X-Totem-Channel`, where the signature is
/// `HMAC-SHA256(signing_secret, "{timestamp}." + canonical_body_bytes)`.
///
/// Signing needs the key in process, so [`SignedWebhookSink::new`] holds it as
/// [`SinkAuth::DirectLocal`] and is therefore only usable with local-only egress.
/// [`SignedWebhookSink::with_opaque_handle`] instead sends the `x-totem-secret-handle`
/// header and leaves signing to the vault egress broker, which makes internet delivery
/// legal under the Exfiltration Triangle.
pub struct SignedWebhookSink {
    client: HttpClient,
    url: String,
    auth: SinkAuth,
}

impl fmt::Debug for SignedWebhookSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedWebhookSink")
            .field("url", &redacted_endpoint(&self.url))
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl SignedWebhookSink {
    /// Creates a signed Webhook sink holding the HMAC key in process (`DirectLocalOnly`).
    ///
    /// The key must be non-empty UTF-8 text of at most [`MAX_SECRET_BYTES`] bytes.
    pub fn new(
        url: impl Into<String>,
        signing_secret: impl Into<String>,
        client: HttpClient,
    ) -> SdkResult<Self> {
        let auth = SinkAuth::direct_local(signing_secret)?;
        Self::build(url, auth, client)
    }

    /// Creates a Webhook sink that references an opaque `secret://...` signing key
    /// (internet-safe: the egress broker signs the request out-of-band).
    pub fn with_opaque_handle(
        url: impl Into<String>,
        handle: impl Into<String>,
        client: HttpClient,
    ) -> SdkResult<Self> {
        let auth = SinkAuth::opaque(handle)?;
        Self::build(url, auth, client)
    }

    fn build(url: impl Into<String>, auth: SinkAuth, client: HttpClient) -> SdkResult<Self> {
        let url = url.into();
        validate_http_url("webhook url", &url, 2048, true)?;
        Ok(Self { client, url, auth })
    }

    /// Configured endpoint.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Returns `true` when this sink holds raw signing material in process.
    pub fn uses_direct_local_secret(&self) -> bool {
        self.auth.is_direct_local()
    }

    fn secret_refs(&self) -> Vec<&str> {
        self.auth.redaction_refs().into_iter().collect()
    }
}

#[async_trait]
impl NotifySink for SignedWebhookSink {
    fn kind(&self) -> &'static str {
        "webhook"
    }

    fn sanitize_error(&self, message: &str) -> String {
        redact_secrets(message, &self.secret_refs())
    }

    fn required_secrets(&self) -> Vec<SecretMode> {
        vec![self.auth.secret_mode(self.kind())]
    }

    fn egress_policy(&self) -> Option<&EgressPolicy> {
        Some(self.client.egress_policy())
    }

    fn target_url(&self) -> Option<&str> {
        Some(&self.url)
    }

    async fn send(&self, channel: &str, req: &NotifySendRequest) -> SdkResult<SinkReceipt> {
        let timestamp = Utc::now().timestamp();
        // Canonical body: a `serde_json::Value`, so `serde_json::to_vec` is deterministic
        // (map keys sorted) and matches what `reqwest`'s `.json(...)` puts on the wire.
        let canonical_body = serde_json::json!({
            "schema": "notify.send.request@1",
            "channel": channel,
            "body": req.body,
            "title": req.title,
            "priority": req.priority,
            "tags": req.tags,
            "click_url": req.click_url,
            "dedup_key": req.dedup_key,
            "sent_at": Utc::now(),
        });
        let body_bytes = serde_json::to_vec(&canonical_body)?;

        let mut headers = HeaderMap::new();
        headers.insert("x-totem-timestamp", static_or_skip(&timestamp.to_string()));
        headers.insert(
            "x-totem-priority",
            static_or_skip(req.priority.as_wire_name()),
        );
        headers.insert("x-totem-channel", static_or_skip(channel));

        match &self.auth {
            SinkAuth::DirectLocal(signing_secret) => {
                let signature =
                    compute_signature(signing_secret.as_bytes(), timestamp, &body_bytes)
                        .ok_or_else(|| {
                            SdkError::Protocol("signing key rejected by HMAC-SHA256".to_string())
                        })?;
                headers.insert(
                    "x-totem-signature",
                    static_or_skip(&format!("sha256={}", to_hex(&signature))),
                );
            }
            SinkAuth::OpaqueHandle(handle) => {
                // The broker holds the key and adds `X-Totem-Signature` out-of-band.
                headers.insert(
                    SECRET_HANDLE_HEADER,
                    header_value(handle).ok_or_else(|| {
                        SdkError::Protocol(
                            "webhook secret handle is not a valid HTTP header value".to_string(),
                        )
                    })?,
                );
            }
        }

        self.client
            .request_bytes(
                Method::POST,
                &self.url,
                Some(&canonical_body),
                Some(&headers),
            )
            .await
            .map_err(|err| sanitize_sink_error(err, &self.secret_refs()))?;

        Ok(SinkReceipt {
            status_code: None,
            message_id: None,
        })
    }
}

fn static_or_skip(value: &str) -> HeaderValue {
    // All call sites pass validated ASCII values; fall back to an empty value rather than
    // panicking if an unexpected character slips through.
    header_value(value).unwrap_or_else(|| HeaderValue::from_static(""))
}

/// Verifies `X-Totem-Signature` (`sha256=<hex>` or bare hex) against the raw received body.
///
/// Uses constant-time comparison; returns `false` on any malformed input.
pub fn verify_webhook_signature(
    secret: &[u8],
    timestamp: i64,
    body: &[u8],
    signature_header: &str,
) -> bool {
    let Some(expected) = compute_signature(secret, timestamp, body) else {
        return false;
    };
    let trimmed = signature_header.trim();
    let provided_hex = trimmed.strip_prefix("sha256=").unwrap_or(trimmed);
    let Some(provided) = decode_hex(provided_hex) else {
        return false;
    };
    if provided.len() != expected.len() {
        return false;
    }
    bool::from(expected.ct_eq(provided.as_slice()))
}

type HmacSha256 = Hmac<Sha256>;

fn compute_signature(secret: &[u8], timestamp: i64, body: &[u8]) -> Option<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(format!("{timestamp}.").as_bytes());
    mac.update(body);
    let digest = mac.finalize().into_bytes();
    if digest.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_slice());
    Some(out)
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn decode_hex(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let high = hex_nibble(pair[0])?;
        let low = hex_nibble(pair[1])?;
        out.push((high << 4) | low);
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Mock sink
// ---------------------------------------------------------------------------

/// One notification recorded by [`MockSink`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedNotification {
    /// Channel the notification was routed to.
    pub channel: String,
    /// Short title, if supplied.
    pub title: Option<String>,
    /// Notification body.
    pub body: String,
    /// Requested priority.
    pub priority: NotifyPriority,
    /// Tags supplied with the request.
    pub tags: Vec<String>,
    /// Click URL supplied with the request.
    pub click_url: Option<String>,
    /// Dedup key supplied with the request, if any.
    pub dedup_key: Option<String>,
    /// When the mock sink recorded it.
    pub recorded_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct MockFailure {
    code: String,
    message: String,
    status: Option<u16>,
}

struct MockInner {
    records: VecDeque<RecordedNotification>,
    failure: Option<MockFailure>,
    next_id: u64,
}

/// In-memory sink that records deliveries for tests and observability.
pub struct MockSink {
    inner: Mutex<MockInner>,
    max_records: usize,
}

impl fmt::Debug for MockSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.inner.lock();
        f.debug_struct("MockSink")
            .field("max_records", &self.max_records)
            .field("recorded", &inner.records.len())
            .field("failing", &inner.failure.is_some())
            .finish()
    }
}

impl Default for MockSink {
    fn default() -> Self {
        Self::new(256)
    }
}

impl MockSink {
    /// Creates a mock sink retaining at most `max_records` notifications (clamped to 1..=4096).
    pub fn new(max_records: usize) -> Self {
        Self {
            inner: Mutex::new(MockInner {
                records: VecDeque::new(),
                failure: None,
                next_id: 0,
            }),
            max_records: max_records.clamp(1, 4096),
        }
    }

    /// Makes every subsequent delivery fail with a handler error.
    pub fn with_failure(mut self, message: impl Into<String>) -> Self {
        self.inner.get_mut().failure = Some(MockFailure {
            code: "mock_sink_failure".to_string(),
            message: message.into(),
            status: None,
        });
        self
    }

    /// Makes every subsequent delivery fail with an explicit HTTP status.
    pub fn with_failure_status(mut self, status: u16, message: impl Into<String>) -> Self {
        self.inner.get_mut().failure = Some(MockFailure {
            code: "mock_sink_failure".to_string(),
            message: message.into(),
            status: Some(status),
        });
        self
    }

    /// Starts failing every subsequent delivery with a handler error.
    pub fn set_failure(&self, message: impl Into<String>) {
        self.inner.lock().failure = Some(MockFailure {
            code: "mock_sink_failure".to_string(),
            message: message.into(),
            status: None,
        });
    }

    /// Stops failing deliveries so the next attempt can succeed.
    pub fn clear_failure(&self) {
        self.inner.lock().failure = None;
    }

    /// Returns a snapshot of the recorded notifications, oldest first.
    pub fn records(&self) -> Vec<RecordedNotification> {
        self.inner.lock().records.iter().cloned().collect()
    }

    /// Number of currently recorded notifications.
    pub fn count(&self) -> usize {
        self.inner.lock().records.len()
    }

    /// Most recently recorded notification, if any.
    pub fn last(&self) -> Option<RecordedNotification> {
        self.inner.lock().records.back().cloned()
    }

    /// Drops every recorded notification.
    pub fn clear(&self) {
        self.inner.lock().records.clear();
    }
}

#[async_trait]
impl NotifySink for MockSink {
    fn kind(&self) -> &'static str {
        "mock"
    }

    async fn send(&self, channel: &str, req: &NotifySendRequest) -> SdkResult<SinkReceipt> {
        let failure = self.inner.lock().failure.clone();
        if let Some(failure) = failure {
            return Err(match failure.status {
                Some(status) => SdkError::HttpStatus {
                    status,
                    detail: failure.message,
                },
                None => SdkError::handler(failure.code, failure.message),
            });
        }

        let mut inner = self.inner.lock();
        inner.next_id = inner.next_id.wrapping_add(1);
        let message_id = format!("mock-{}", inner.next_id);
        inner.records.push_back(RecordedNotification {
            channel: channel.to_string(),
            title: req.title.clone(),
            body: req.body.clone(),
            priority: req.priority,
            tags: req.tags.clone(),
            click_url: req.click_url.clone(),
            dedup_key: req.dedup_key.clone(),
            recorded_at: Utc::now(),
        });
        while inner.records.len() > self.max_records {
            inner.records.pop_front();
        }
        drop(inner);

        Ok(SinkReceipt {
            status_code: Some(200),
            message_id: Some(message_id),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_adapter_sdk::totem_core::EgressRule;

    #[test]
    fn redaction_removes_secrets_and_caps_length() {
        let text = "failed for token abc123 and key s3cr3t";
        let redacted = redact_secrets(text, &["abc123", "s3cr3t"]);
        assert!(!redacted.contains("abc123"));
        assert!(!redacted.contains("s3cr3t"));
        assert_eq!(redacted.matches(REDACTED).count(), 2);

        let long = "x".repeat(MAX_REDACTED_TEXT_BYTES * 2);
        assert!(redact_secrets(&long, &[]).len() <= MAX_REDACTED_TEXT_BYTES);
    }

    #[test]
    fn control_characters_are_stripped_from_error_text() {
        let hostile = "upstream said \r\nSet-Cookie: x\u{0}\u{7}done";
        let cleaned = strip_control_chars(hostile);
        assert!(!cleaned.chars().any(char::is_control));
        assert!(cleaned.contains("upstream said"));
        assert!(cleaned.contains("done"));

        let long = "y".repeat(MAX_REDACTED_TEXT_BYTES * 2);
        assert!(strip_control_chars(&long).len() <= MAX_REDACTED_TEXT_BYTES);
    }

    #[test]
    fn sink_auth_validates_handles_and_declares_honest_secret_modes() {
        assert!(SinkAuth::opaque("raw-bearer-token").is_err());
        assert!(SinkAuth::opaque("secret://").is_err());
        assert!(SinkAuth::opaque("secret://bad handle").is_err());
        assert!(SinkAuth::opaque("secret://ntfy_prod/token-1").is_ok());
        assert!(SinkAuth::direct_local("").is_err());
        assert!(SinkAuth::direct_local("line\nbreak").is_err());

        let opaque = SinkAuth::opaque("secret://ntfy_prod").expect("valid handle");
        assert_eq!(
            opaque.secret_mode("ntfy"),
            SecretMode::OpaqueHandle {
                handle: "secret://ntfy_prod".to_string()
            }
        );
        assert!(!opaque.is_direct_local());

        let direct = SinkAuth::direct_local("token-abc").expect("valid token");
        assert_eq!(
            direct.secret_mode("ntfy"),
            SecretMode::DirectLocalOnly {
                handle: format!("{DIRECT_LOCAL_HANDLE}/ntfy")
            }
        );
        assert!(direct.is_direct_local());

        // Debug output never carries the credential or the handle.
        let debug = format!("{direct:?}");
        assert!(!debug.contains("token-abc"));
        assert!(!format!("{opaque:?}").contains("secret://ntfy_prod"));
    }

    #[test]
    fn ntfy_debug_redacts_topic_and_credentials() {
        let client = HttpClient::new(totem_adapter_sdk::HttpClientConfig::new(
            EgressPolicy::local_only(["127.0.0.1/32"]),
        ))
        .expect("client builds");
        let sink = NtfySink::with_direct_token(
            "http://127.0.0.1:8080",
            "secret-topic",
            "token-abc-123",
            client,
        )
        .expect("sink builds");
        let debug = format!("{sink:?}");
        assert!(!debug.contains("secret-topic"));
        assert!(!debug.contains("token-abc-123"));
        assert!(debug.contains(REDACTED));
        assert_eq!(sink.topic(), "secret-topic");
    }

    #[test]
    fn ntfy_and_pushover_body_caps_are_enforced() {
        let client = HttpClient::new(totem_adapter_sdk::HttpClientConfig::new(
            EgressPolicy::local_only(["127.0.0.1/32"]),
        ))
        .expect("client builds");

        let oversized = "x".repeat(NTFY_MAX_MESSAGE_BYTES + 1);
        assert!(matches!(
            validate_body_cap(&oversized, NTFY_MAX_MESSAGE_BYTES),
            Err(SdkError::PayloadTooLarge { .. })
        ));
        assert!(matches!(
            validate_body_cap(
                &"y".repeat(PUSHOVER_MAX_MESSAGE_BYTES + 1),
                PUSHOVER_MAX_MESSAGE_BYTES
            ),
            Err(SdkError::PayloadTooLarge { .. })
        ));
        assert!(validate_body_cap("hi", NTFY_MAX_MESSAGE_BYTES).is_ok());

        let sink = NtfySink::with_opaque_handle(
            "https://ntfy.example.invalid",
            "totem",
            "secret://notify_ntfy",
            client,
        )
        .expect("sink builds");
        assert_eq!(
            sink.required_secrets(),
            vec![SecretMode::OpaqueHandle {
                handle: "secret://notify_ntfy".to_string()
            }]
        );
        assert_eq!(sink.target_url(), Some("https://ntfy.example.invalid"));
        assert_eq!(
            sink.egress_policy().map(|policy| policy.rule.clone()),
            Some(EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()]
            })
        );
    }

    #[test]
    fn webhook_signature_round_trips_and_rejects_tampering() {
        let secret = b"webhook-test-secret";
        let body = br#"{"a":1}"#;
        let timestamp = 1_700_000_000i64;
        let signature = compute_signature(secret, timestamp, body).expect("hmac");
        let header = format!("sha256={}", to_hex(&signature));

        assert!(verify_webhook_signature(secret, timestamp, body, &header));
        assert!(verify_webhook_signature(
            secret,
            timestamp,
            body,
            &to_hex(&signature)
        ));
        assert!(!verify_webhook_signature(
            secret,
            timestamp + 1,
            body,
            &header
        ));
        assert!(!verify_webhook_signature(
            secret,
            timestamp,
            b"{\"a\":2}",
            &header
        ));
        assert!(!verify_webhook_signature(
            b"other", timestamp, body, &header
        ));
        assert!(!verify_webhook_signature(
            secret,
            timestamp,
            body,
            "sha256=zz"
        ));
    }
}
