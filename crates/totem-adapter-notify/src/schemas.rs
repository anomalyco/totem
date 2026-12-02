//! Versioned Schemas and typed payloads for the Notification Adapter.
//!
//! - `notify.send.request@1`: a Request asking the Adapter to deliver a notification.
//! - `notify.delivery@1`: the outcome of one delivery attempt (emitted both as a causally
//!   linked `Fact` and as the correlated `Response`).
//!
//! Every payload is strictly bounded so a Flow or a misbehaving caller can never grow the
//! Adapter's memory without limit, and every string that ends up in an HTTP header is
//! validated to reject **all** ASCII control characters (CR, LF, NUL, VT, ...), so a caller
//! cannot smuggle an obs-fold, a terminal escape or an injected header into a sink request.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::{SdkError, SdkResult, TypedSchema};

/// Maximum accepted `body` length in bytes.
pub const MAX_BODY_BYTES: usize = 8192;
/// Maximum accepted `title` length in bytes.
pub const MAX_TITLE_BYTES: usize = 256;
/// Maximum accepted `click_url` length in bytes.
pub const MAX_CLICK_URL_BYTES: usize = 2048;
/// Maximum accepted `dedup_key` length in bytes.
pub const MAX_DEDUP_KEY_BYTES: usize = 128;
/// Maximum accepted `channel` name length in bytes.
pub const MAX_CHANNEL_BYTES: usize = 64;
/// Maximum number of `tags` accepted in one request.
pub const MAX_TAGS: usize = 16;
/// Maximum accepted length of one `tag` in bytes.
pub const MAX_TAG_BYTES: usize = 64;

/// Normalised notification urgency shared by every sink.
///
/// Maps onto the native scales of the supported providers:
/// ntfy `1..=5` and Pushover `-2..=2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotifyPriority {
    /// Minimum importance.
    Min,
    /// Low importance.
    Low,
    /// Provider default importance.
    #[default]
    Default,
    /// High importance.
    High,
    /// Urgent importance; bypasses the normal rate limit through a bounded reserve.
    Urgent,
}

impl NotifyPriority {
    /// Maps to ntfy's `1..=5` priority scale.
    pub const fn to_ntfy_priority(self) -> u8 {
        match self {
            Self::Min => 1,
            Self::Low => 2,
            Self::Default => 3,
            Self::High => 4,
            Self::Urgent => 5,
        }
    }

    /// Maps to Pushover's `-2..=2` priority scale (`2` requires `retry`/`expire`).
    pub const fn to_pushover_priority(self) -> i8 {
        match self {
            Self::Min => -2,
            Self::Low => -1,
            Self::Default => 0,
            Self::High => 1,
            Self::Urgent => 2,
        }
    }

    /// Returns the canonical snake_case wire name (also used for `X-Totem-Priority`).
    pub const fn as_wire_name(self) -> &'static str {
        match self {
            Self::Min => "min",
            Self::Low => "low",
            Self::Default => "default",
            Self::High => "high",
            Self::Urgent => "urgent",
        }
    }

    /// Returns `true` when this priority may draw from the emergency reserve.
    pub const fn is_urgent(self) -> bool {
        matches!(self, Self::Urgent)
    }
}

/// Canonical Schema name for `notify.send.request@1`.
pub fn notify_send_request() -> SchemaName {
    SchemaName::parse("notify.send.request@1").expect("static schema name is valid")
}

/// Canonical Schema name for `notify.delivery@1`.
pub fn notify_delivery() -> SchemaName {
    SchemaName::parse("notify.delivery@1").expect("static schema name is valid")
}

/// Descriptor for `notify.send.request@1` (non-retained, `SafetyClass::Standard`).
pub fn notify_send_request_schema() -> Schema {
    Schema::new(
        notify_send_request(),
        json!({
            "type": "object",
            "required": ["body"],
            "additionalProperties": false,
            "properties": {
                "channel": { "type": ["string", "null"], "maxLength": MAX_CHANNEL_BYTES },
                "title": { "type": ["string", "null"], "maxLength": MAX_TITLE_BYTES },
                "body": { "type": "string", "minLength": 1, "maxLength": MAX_BODY_BYTES },
                "priority": {
                    "type": "string",
                    "enum": ["min", "low", "default", "high", "urgent"]
                },
                "tags": {
                    "type": "array",
                    "maxItems": MAX_TAGS,
                    "items": { "type": "string", "maxLength": MAX_TAG_BYTES }
                },
                "click_url": { "type": ["string", "null"], "maxLength": MAX_CLICK_URL_BYTES },
                "dedup_key": { "type": ["string", "null"], "maxLength": MAX_DEDUP_KEY_BYTES }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Request to deliver one notification through a configured Adapter channel")
}

/// Descriptor for `notify.delivery@1` (non-retained, `SafetyClass::Standard`).
pub fn notify_delivery_schema() -> Schema {
    Schema::new(
        notify_delivery(),
        json!({
            "type": "object",
            "required": [
                "channel", "sink", "delivered", "priority", "deduplicated", "sent_at"
            ],
            "properties": {
                "channel": { "type": "string" },
                "sink": { "type": "string" },
                "delivered": { "type": "boolean" },
                "priority": { "type": "string" },
                "status_code": { "type": ["integer", "null"] },
                "deduplicated": { "type": "boolean" },
                "message_id": { "type": ["string", "null"] },
                "error": { "type": ["string", "null"] },
                "sent_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Outcome of one notification delivery attempt (secrets always redacted)")
}

/// A Request to deliver one notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifySendRequest {
    /// Optional target channel name; the mounted Thing path takes precedence when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// Optional short title (validated free of CR/LF/NUL for header safety).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Notification body.
    pub body: String,
    /// Normalised urgency.
    #[serde(default)]
    pub priority: NotifyPriority,
    /// Provider-agnostic tags/labels.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Optional `http`/`https` URL attached to the notification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub click_url: Option<String>,
    /// Optional idempotency key suppressing duplicate deliveries within the dedup TTL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedup_key: Option<String>,
}

impl NotifySendRequest {
    /// Creates a default-priority request with `body`.
    pub fn new(body: impl Into<String>) -> Self {
        Self {
            channel: None,
            title: None,
            body: body.into(),
            priority: NotifyPriority::Default,
            tags: Vec::new(),
            click_url: None,
            dedup_key: None,
        }
    }

    /// Validates every bounded field and rejects HTTP header injection attempts.
    pub fn validate(&self) -> SdkResult<()> {
        if self.body.is_empty() {
            return Err(invalid("body must not be empty"));
        }
        if self.body.len() > MAX_BODY_BYTES {
            return Err(invalid(format!(
                "body exceeds the maximum of {MAX_BODY_BYTES} bytes"
            )));
        }

        if let Some(title) = self.title.as_deref() {
            if title.len() > MAX_TITLE_BYTES {
                return Err(invalid(format!(
                    "title exceeds the maximum of {MAX_TITLE_BYTES} bytes"
                )));
            }
            if contains_control(title) {
                return Err(invalid(
                    "title must not contain control characters (header injection)",
                ));
            }
        }

        if let Some(channel) = self.channel.as_deref() {
            validate_channel_name(channel)?;
        }

        if self.tags.len() > MAX_TAGS {
            return Err(invalid(format!(
                "tags must contain at most {MAX_TAGS} entries"
            )));
        }
        for (index, tag) in self.tags.iter().enumerate() {
            if !is_valid_tag(tag) {
                return Err(invalid(format!(
                    "tag at index {index} must be 1..={MAX_TAG_BYTES} bytes of printable ASCII without ','"
                )));
            }
        }

        if let Some(click_url) = self.click_url.as_deref() {
            if click_url.len() > MAX_CLICK_URL_BYTES {
                return Err(invalid(format!(
                    "click_url exceeds the maximum of {MAX_CLICK_URL_BYTES} bytes"
                )));
            }
            if contains_control(click_url) {
                return Err(invalid("click_url must not contain control characters"));
            }
            let parsed = url::Url::parse(click_url)
                .map_err(|_| invalid("click_url must be a valid absolute URL"))?;
            match parsed.scheme() {
                "http" | "https" => {}
                other => {
                    return Err(invalid(format!(
                    "click_url scheme '{other}' is not allowed; only http and https are accepted"
                )))
                }
            }
        }

        if let Some(dedup_key) = self.dedup_key.as_deref() {
            if dedup_key.is_empty() {
                return Err(invalid("dedup_key must not be empty when present"));
            }
            if dedup_key.len() > MAX_DEDUP_KEY_BYTES {
                return Err(invalid(format!(
                    "dedup_key exceeds the maximum of {MAX_DEDUP_KEY_BYTES} bytes"
                )));
            }
            if contains_control(dedup_key) {
                return Err(invalid("dedup_key must not contain control characters"));
            }
        }

        Ok(())
    }
}

impl TypedSchema for NotifySendRequest {
    fn schema_name() -> SchemaName {
        notify_send_request()
    }

    fn schema_descriptor() -> Schema {
        notify_send_request_schema()
    }
}

/// Outcome of one delivery attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyDelivery {
    /// Channel the notification was routed to.
    pub channel: String,
    /// Sink kind that handled the attempt (e.g. `ntfy`, `pushover`, `webhook`, `mock`).
    pub sink: String,
    /// `true` only when the sink accepted the notification.
    pub delivered: bool,
    /// Priority that was requested.
    pub priority: NotifyPriority,
    /// Upstream HTTP status code, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    /// `true` when the request was suppressed as a duplicate within the dedup TTL.
    pub deduplicated: bool,
    /// Provider-assigned message identifier, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    /// Sanitised, secret-free failure detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// When the attempt finished.
    pub sent_at: DateTime<Utc>,
}

impl NotifyDelivery {
    /// Creates a successful delivery record.
    pub fn success(
        channel: impl Into<String>,
        sink: impl Into<String>,
        priority: NotifyPriority,
        status_code: Option<u16>,
        message_id: Option<String>,
    ) -> Self {
        Self {
            channel: channel.into(),
            sink: sink.into(),
            delivered: true,
            priority,
            status_code,
            deduplicated: false,
            message_id,
            error: None,
            sent_at: Utc::now(),
        }
    }

    /// Creates a failure delivery record carrying a sanitised (secret-free) message.
    pub fn failure(
        channel: impl Into<String>,
        sink: impl Into<String>,
        priority: NotifyPriority,
        status_code: Option<u16>,
        error: impl Into<String>,
    ) -> Self {
        Self {
            channel: channel.into(),
            sink: sink.into(),
            delivered: false,
            priority,
            status_code,
            deduplicated: false,
            message_id: None,
            error: Some(error.into()),
            sent_at: Utc::now(),
        }
    }

    /// Creates a suppressed-duplicate record.
    pub fn deduplicated(
        channel: impl Into<String>,
        sink: impl Into<String>,
        priority: NotifyPriority,
    ) -> Self {
        Self {
            channel: channel.into(),
            sink: sink.into(),
            delivered: false,
            priority,
            status_code: None,
            deduplicated: true,
            message_id: None,
            error: None,
            sent_at: Utc::now(),
        }
    }
}

impl TypedSchema for NotifyDelivery {
    fn schema_name() -> SchemaName {
        notify_delivery()
    }

    fn schema_descriptor() -> Schema {
        notify_delivery_schema()
    }
}

/// Validates that `name` is a safe single Totem path segment usable as a channel.
pub fn validate_channel_name(name: &str) -> SdkResult<()> {
    let valid = !name.is_empty()
        && name.len() <= MAX_CHANNEL_BYTES
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(SdkError::handler(
            "invalid_channel",
            "channel must be a safe single Totem path segment (ASCII letters, digits, '.', '_', '-')",
        ))
    }
}

fn invalid(message: impl Into<String>) -> SdkError {
    SdkError::handler("invalid_notification", message)
}

/// Rejects **every** ASCII control character, not just CR/LF/NUL (L14).
fn contains_control(value: &str) -> bool {
    value.chars().any(char::is_control)
}

fn is_valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= MAX_TAG_BYTES
        && tag.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b',')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priority_scales_are_consistent() {
        assert_eq!(NotifyPriority::default(), NotifyPriority::Default);
        assert_eq!(NotifyPriority::Min.to_ntfy_priority(), 1);
        assert_eq!(NotifyPriority::Urgent.to_ntfy_priority(), 5);
        assert_eq!(NotifyPriority::Min.to_pushover_priority(), -2);
        assert_eq!(NotifyPriority::Urgent.to_pushover_priority(), 2);
        assert_eq!(
            serde_json::to_string(&NotifyPriority::High).expect("serializes"),
            "\"high\""
        );
    }

    #[test]
    fn rejects_header_injection_and_unsafe_urls() {
        let mut req = NotifySendRequest::new("hello");
        req.title = Some("hello\r\nX-Injected: 1".to_string());
        assert!(req.validate().is_err());

        req.title = Some("ok".to_string());
        req.click_url = Some("javascript:alert(1)".to_string());
        assert!(req.validate().is_err());

        req.click_url = Some("https://example.invalid/path".to_string());
        assert!(req.validate().is_ok());
    }

    #[test]
    fn rejects_every_ascii_control_character_in_header_bound_fields() {
        for control in [
            '\u{0}', '\u{1}', '\u{7}', '\t', '\u{b}', '\u{1f}', '\u{7f}', '\u{85}', '\r', '\n',
        ] {
            let mut req = NotifySendRequest::new("hello");
            req.title = Some(format!("bad{control}title"));
            assert!(req.validate().is_err(), "title must reject {control:?}");

            let mut req = NotifySendRequest::new("hello");
            req.title = Some("ok".to_string());
            req.click_url = Some(format!("https://example.invalid/a{control}b"));
            assert!(req.validate().is_err(), "click_url must reject {control:?}");

            let mut req = NotifySendRequest::new("hello");
            req.dedup_key = Some(format!("bad{control}key"));
            assert!(req.validate().is_err(), "dedup_key must reject {control:?}");
        }

        // Tags are restricted to printable ASCII, so control characters never survive either.
        let mut req = NotifySendRequest::new("hello");
        req.tags = vec!["ok\u{7}".to_string()];
        assert!(req.validate().is_err());
    }

    #[test]
    fn rejects_oversized_and_malformed_fields() {
        assert!(NotifySendRequest::new("").validate().is_err());
        assert!(NotifySendRequest::new("x".repeat(MAX_BODY_BYTES + 1))
            .validate()
            .is_err());

        let mut req = NotifySendRequest::new("hello");
        req.tags = vec!["ok".to_string(), "bad,tag".to_string()];
        assert!(req.validate().is_err());

        req.tags = vec!["ok".to_string()];
        req.dedup_key = Some("k".repeat(MAX_DEDUP_KEY_BYTES + 1));
        assert!(req.validate().is_err());
    }

    #[test]
    fn channel_names_must_be_safe_segments() {
        assert!(validate_channel_name("alerts").is_ok());
        assert!(validate_channel_name("ops.alerts-1").is_ok());
        assert!(validate_channel_name("").is_err());
        assert!(validate_channel_name("..").is_err());
        assert!(validate_channel_name("a/b").is_err());
    }
}
