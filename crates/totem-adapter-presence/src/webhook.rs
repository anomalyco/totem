//! Signed GPS geofence webhook receiver.
//!
//! `POST /webhook/presence/{person}` accepts a `presence.signal@1` payload only when:
//! - `{person}` is a configured tracked slug **and** has its own configured secret;
//! - `X-Totem-Timestamp` is within ±300 seconds of the adapter clock;
//! - `X-Totem-Signature: sha256=<hex>` matches HMAC-SHA256, in constant time, over
//!   `"{timestamp}.POST./webhook/presence/{person}.{raw body}"` — so a signature minted for
//!   one person or one path can never be replayed against another;
//! - the exact `(person, timestamp, signature)` triple was not already seen inside the
//!   replay window (a bounded cache);
//! - the body is valid JSON carrying a **GPS** fix; `Wi-Fi`, `BLE` and `Manual` never arrive
//!   over HTTP and are refused.
//!
//! Authentication runs before anything else and every authentication failure returns the
//! same `401 Unauthorized` body, so an unauthenticated caller cannot enumerate person slugs.
//! Bodies are capped at [`PRESENCE_WEBHOOK_MAX_BODY_BYTES`]; concurrency and request time
//! are bounded, and internal error text is never echoed to the client.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::json;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use totem_adapter_sdk::AdapterRuntime;
use totem_adapter_sdk::totem_core::Origin;

use crate::schemas::{PresenceSignal, SignalPayload};
use crate::{PresenceClock, PresenceHub};

type HmacSha256 = Hmac<Sha256>;

/// Maximum accepted webhook body size (16 KiB).
pub const PRESENCE_WEBHOOK_MAX_BODY_BYTES: usize = 16 * 1024;

/// Maximum accepted clock skew / replay window for the timestamp header (5 minutes).
pub const PRESENCE_WEBHOOK_MAX_SKEW_SECS: i64 = 300;

/// Replay-cache entry lifetime: two skew windows, so a replayed request always lands inside it.
pub const PRESENCE_WEBHOOK_REPLAY_TTL_SECS: i64 = 2 * PRESENCE_WEBHOOK_MAX_SKEW_SECS;

/// Hard cap on replay-cache entries kept in memory.
pub const MAX_REPLAY_ENTRIES: usize = 4_096;

/// Maximum number of webhook requests processed at once.
pub const PRESENCE_WEBHOOK_MAX_CONCURRENCY: usize = 16;

/// Maximum time a single webhook request may take.
pub const PRESENCE_WEBHOOK_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Header carrying the Unix epoch timestamp bound into the signature.
pub const PRESENCE_TIMESTAMP_HEADER: &str = "x-totem-timestamp";

/// Header carrying `sha256=<hex>`.
pub const PRESENCE_SIGNATURE_HEADER: &str = "x-totem-signature";

/// Path prefix of the presence webhook; the person slug completes it.
pub const PRESENCE_WEBHOOK_PATH_PREFIX: &str = "/webhook/presence/";

/// Decoded HMAC-SHA256 tag length in bytes.
const SHA256_TAG_LEN: usize = 32;

/// Maximum accepted length of the `X-Totem-Signature` header value.
const MAX_SIGNATURE_HEADER_LEN: usize = 128;

/// Maximum accepted person slug length in the URL path.
const MAX_PERSON_SLUG_LEN: usize = 64;

/// Per-person HMAC-SHA256 secret for the signed presence webhook.
///
/// The bytes are never printed (`Debug` redacts them) and are zeroed on drop.
#[derive(Clone)]
pub struct WebhookSecret(Vec<u8>);

impl WebhookSecret {
    /// Minimum accepted secret length in bytes.
    pub const MIN_LEN: usize = 32;
    /// Maximum accepted secret length in bytes.
    pub const MAX_LEN: usize = 4_096;

    /// Wraps raw secret bytes.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// Borrows the raw secret bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns `true` when the secret length is within the accepted bounds.
    pub fn is_valid_length(&self) -> bool {
        (Self::MIN_LEN..=Self::MAX_LEN).contains(&self.0.len())
    }
}

impl fmt::Debug for WebhookSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebhookSecret(<redacted>)")
    }
}

impl Drop for WebhookSecret {
    fn drop(&mut self) {
        self.0.fill(0);
        // Keep the compiler from removing the scrub as a dead store.
        let _ = core::hint::black_box(&self.0);
    }
}

/// Bounded replay cache keyed by `(person, timestamp, signature)`.
#[derive(Debug, Default)]
struct ReplayCache {
    entries: BTreeMap<(String, i64, String), i64>,
}

impl ReplayCache {
    /// Records `(person, timestamp, signature)` and returns `false` when it was already seen
    /// inside the replay window (i.e. the request is a replay).
    fn check_and_record(
        &mut self,
        person: &str,
        timestamp: i64,
        signature: &str,
        now_secs: i64,
        ttl_secs: i64,
    ) -> bool {
        self.entries.retain(|_, expiry| *expiry >= now_secs);

        let key = (person.to_string(), timestamp, signature.to_string());
        if self.entries.contains_key(&key) {
            return false;
        }

        while self.entries.len() >= MAX_REPLAY_ENTRIES {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, expiry)| **expiry)
                .map(|(key, _)| key.clone());
            match oldest {
                Some(oldest) => {
                    self.entries.remove(&oldest);
                }
                None => break,
            }
        }

        self.entries
            .insert(key, now_secs.saturating_add(ttl_secs.max(1)));
        true
    }
}

#[derive(Clone)]
struct WebhookState {
    runtime: AdapterRuntime,
    hub: Arc<PresenceHub>,
    secrets: Arc<BTreeMap<String, WebhookSecret>>,
    people: Arc<BTreeSet<String>>,
    clock: PresenceClock,
    replay: Arc<Mutex<ReplayCache>>,
    permits: Arc<Semaphore>,
}

#[derive(Debug, Serialize)]
struct WebhookErrorResponse {
    ok: bool,
    code: String,
    message: String,
}

fn error_response(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(WebhookErrorResponse {
            ok: false,
            code: code.to_string(),
            message: message.into(),
        }),
    )
        .into_response()
}

/// The single indistinguishable response for every authentication failure.
fn unauthorized() -> Response {
    error_response(
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        "presence webhook authentication failed",
    )
}

/// Builds the Axum router for the signed GPS webhook.
pub(crate) fn build_presence_router(
    runtime: AdapterRuntime,
    hub: Arc<PresenceHub>,
    secrets: BTreeMap<String, WebhookSecret>,
    people: Arc<BTreeSet<String>>,
    clock: PresenceClock,
) -> Router {
    let state = WebhookState {
        runtime,
        hub,
        secrets: Arc::new(secrets),
        people,
        clock,
        replay: Arc::new(Mutex::new(ReplayCache::default())),
        permits: Arc::new(Semaphore::new(PRESENCE_WEBHOOK_MAX_CONCURRENCY)),
    };
    Router::new()
        .route("/webhook/presence/{person}", post(handle_presence_webhook))
        .layer(DefaultBodyLimit::max(PRESENCE_WEBHOOK_MAX_BODY_BYTES))
        .with_state(state)
}

/// Canonical string signed by the presence webhook.
///
/// Binding the HTTP method and the full path (person included) means a signature is only
/// valid for exactly one request target.
fn canonical_request(person: &str, timestamp: i64) -> String {
    format!("{timestamp}.POST.{PRESENCE_WEBHOOK_PATH_PREFIX}{person}.")
}

/// Computes `sha256=<lowercase-hex>` HMAC-SHA256 over
/// `"<timestamp>.POST./webhook/presence/<person>.<body>"`.
pub fn sign_presence_webhook(secret: &[u8], person: &str, timestamp: i64, body: &[u8]) -> String {
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        // Unreachable for HMAC-SHA256 (any key length is valid), but never panic here.
        return String::new();
    };
    mac.update(canonical_request(person, timestamp).as_bytes());
    mac.update(body);
    let tag = mac.finalize().into_bytes();

    let mut out = String::with_capacity(7 + tag.len() * 2);
    out.push_str("sha256=");
    for byte in tag {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn strip_sha256_prefix(value: &str) -> &str {
    match value.get(..7) {
        Some(prefix) if prefix.eq_ignore_ascii_case("sha256=") => value.get(7..).unwrap_or(""),
        _ => value,
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Decodes a hex-encoded HMAC-SHA256 tag, accepting upper, lower or mixed case.
fn decode_signature_hex(value: &str) -> Option<[u8; SHA256_TAG_LEN]> {
    let bytes = value.as_bytes();
    if bytes.len() != SHA256_TAG_LEN * 2 {
        return None;
    }
    let mut tag = [0u8; SHA256_TAG_LEN];
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    for (index, pair) in pairs.iter().enumerate() {
        let high = hex_value(pair[0])?;
        let low = hex_value(pair[1])?;
        tag[index] = (high << 4) | low;
    }
    Some(tag)
}

/// Constant-time comparison of an expected `sha256=<hex>` tag with a provided one.
fn signatures_match(expected: &str, provided: &str) -> bool {
    let expected = strip_sha256_prefix(expected.trim());
    let provided = strip_sha256_prefix(provided.trim());
    if provided.len() != SHA256_TAG_LEN * 2 {
        return false;
    }
    let (Some(expected), Some(provided)) = (
        decode_signature_hex(expected),
        decode_signature_hex(provided),
    ) else {
        return false;
    };
    bool::from(expected.as_slice().ct_eq(provided.as_slice()))
}

/// Returns `true` for rejections caused by the caller's signal rather than by this adapter.
fn is_signal_rejection(code: &str) -> bool {
    matches!(
        code,
        "invalid_signal"
            | "invalid_observed_at"
            | "future_observed_at"
            | "stale_observed_at"
            | "out_of_order_observed_at"
            | "unknown_person"
            | "forbidden_origin"
    )
}

async fn handle_presence_webhook(
    State(state): State<WebhookState>,
    AxumPath(person): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok(permit) = Arc::clone(&state.permits).try_acquire_owned() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "presence webhook is busy; retry shortly",
        );
    };

    let response = tokio::time::timeout(
        PRESENCE_WEBHOOK_REQUEST_TIMEOUT,
        process_presence_webhook(state, person, headers, body),
    )
    .await;
    drop(permit);

    match response {
        Ok(response) => response,
        Err(_) => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "timeout",
            "presence webhook timed out",
        ),
    }
}

async fn process_presence_webhook(
    state: WebhookState,
    person: String,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let now = (state.clock)();
    let now_secs = now.timestamp();

    // 1. Authentication first, and uniformly: unknown person, bad timestamp, bad signature
    //    and replayed request are indistinguishable to the caller.
    if person.len() > MAX_PERSON_SLUG_LEN || !state.people.contains(&person) {
        return unauthorized();
    }
    let Some(secret) = state.secrets.get(&person) else {
        return unauthorized();
    };
    let Some(timestamp) = headers
        .get(PRESENCE_TIMESTAMP_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<i64>().ok())
    else {
        return unauthorized();
    };
    if now_secs.saturating_sub(timestamp).abs() > PRESENCE_WEBHOOK_MAX_SKEW_SECS {
        return unauthorized();
    }
    let Some(signature) = headers
        .get(PRESENCE_SIGNATURE_HEADER)
        .and_then(|value| value.to_str().ok())
    else {
        return unauthorized();
    };
    let signature = signature.trim();
    if signature.len() > MAX_SIGNATURE_HEADER_LEN {
        return unauthorized();
    }

    let expected = sign_presence_webhook(secret.as_bytes(), &person, timestamp, &body);
    if !signatures_match(&expected, signature) {
        return unauthorized();
    }

    let replay_key = strip_sha256_prefix(signature).to_ascii_lowercase();
    if !state.replay.lock().check_and_record(
        &person,
        timestamp,
        &replay_key,
        now_secs,
        PRESENCE_WEBHOOK_REPLAY_TTL_SECS,
    ) {
        return unauthorized();
    }

    // 2. Only now is the body looked at.
    let signal: PresenceSignal = match serde_json::from_slice(&body) {
        Ok(signal) => signal,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "request body is not a valid presence signal",
            );
        }
    };
    if let Err(err) = signal.validate() {
        return error_response(StatusCode::BAD_REQUEST, "invalid_signal", err.to_string());
    }
    if !matches!(&signal.signal, SignalPayload::Gps { .. }) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "gps_only",
            "the presence webhook only accepts GPS signals",
        );
    }

    match state.hub.ingest_and_emit(
        &state.runtime,
        &person,
        signal,
        now,
        None,
        Origin::ExternalUntrusted,
    ) {
        Ok(presence) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "ok": true,
                "person": person,
                "presence": presence,
            })),
        )
            .into_response(),
        Err(err) => {
            // Never leak internal error text (or SDK internals) to an HTTP caller.
            tracing::warn!(
                person = %person,
                code = err.error_code(),
                "presence webhook ingest failed"
            );
            if is_signal_rejection(err.error_code()) {
                error_response(
                    StatusCode::BAD_REQUEST,
                    err.error_code(),
                    "presence signal was rejected",
                )
            } else {
                error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "presence signal could not be processed",
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"presence-webhook-test-secret-0123456789";

    #[test]
    fn signs_and_verifies_path_bound_payloads() {
        let body = br#"{"source_id":"phone_gps"}"#;
        let timestamp = 1_764_600_000i64;
        let signature = sign_presence_webhook(SECRET, "alice", timestamp, body);

        assert!(signature.starts_with("sha256="));
        assert!(signatures_match(&signature, &signature));
        assert!(signatures_match(
            &signature,
            signature.trim_start_matches("sha256=")
        ));
        assert!(!signatures_match(&signature, "sha256=deadbeef"));
        let other = sign_presence_webhook(
            b"different-secret-0123456789abcdef",
            "alice",
            timestamp,
            body,
        );
        assert!(!signatures_match(&signature, &other));
    }

    #[test]
    fn signature_is_bound_to_timestamp_method_path_and_body() {
        let body = br#"{"source_id":"phone_gps"}"#;
        let timestamp = 1_764_600_000i64;
        let signature = sign_presence_webhook(SECRET, "alice", timestamp, body);

        // Another person's path, another timestamp and another body all invalidate it.
        let bob = sign_presence_webhook(SECRET, "bob", timestamp, body);
        assert!(!signatures_match(&signature, &bob));
        let later = sign_presence_webhook(SECRET, "alice", timestamp + 1, body);
        assert!(!signatures_match(&signature, &later));
        let changed = sign_presence_webhook(SECRET, "alice", timestamp, b"{}");
        assert!(!signatures_match(&signature, &changed));

        assert!(canonical_request("alice", timestamp).contains(".POST./webhook/presence/alice."));
    }

    #[test]
    fn signature_comparison_accepts_uppercase_hex() {
        let body = br#"{"source_id":"phone_gps"}"#;
        let signature = sign_presence_webhook(SECRET, "alice", 1_764_600_000, body);
        let upper = signature.to_uppercase();
        assert!(signatures_match(&signature, &upper));
        assert!(signatures_match(&upper, &signature));

        let mixed = {
            let mut mixed = String::new();
            for (index, ch) in signature.chars().enumerate() {
                if index % 2 == 0 {
                    mixed.push(ch.to_ascii_uppercase());
                } else {
                    mixed.push(ch);
                }
            }
            mixed
        };
        assert!(signatures_match(&signature, &mixed));

        // Malformed / truncated tags never match (and never panic).
        assert!(!signatures_match(&signature, ""));
        assert!(!signatures_match(&signature, "sha256="));
        assert!(!signatures_match(&signature, "sha256=zz"));
        assert!(!signatures_match(&signature, &"a".repeat(1_000)));
    }

    #[test]
    fn replay_cache_rejects_duplicates_within_the_window() {
        let mut cache = ReplayCache::default();
        let now = 1_764_600_000i64;
        assert!(cache.check_and_record("alice", now, "abc", now, 600));
        assert!(!cache.check_and_record("alice", now, "abc", now, 600));
        // A different person, timestamp or signature is a different request.
        assert!(cache.check_and_record("bob", now, "abc", now, 600));
        assert!(cache.check_and_record("alice", now + 1, "abc", now, 600));
        assert!(cache.check_and_record("alice", now, "abd", now, 600));

        // Entries expire once the replay window has passed.
        assert!(cache.check_and_record("alice", now, "abc", now + 601, 600));
    }

    #[test]
    fn replay_cache_stays_bounded() {
        let mut cache = ReplayCache::default();
        for index in 0..(MAX_REPLAY_ENTRIES + 128) {
            assert!(cache.check_and_record(
                "alice",
                1_764_600_000 + index as i64,
                "sig",
                1_764_600_000,
                10_000
            ));
        }
        assert!(cache.entries.len() <= MAX_REPLAY_ENTRIES);
    }

    #[test]
    fn webhook_secret_debug_is_redacted_and_length_is_bounded() {
        let secret = WebhookSecret::new(vec![7u8; 32]);
        assert!(!format!("{secret:?}").contains('7'));
        assert!(secret.is_valid_length());
        assert!(!WebhookSecret::new(vec![0u8; 31]).is_valid_length());
        assert!(!WebhookSecret::new(vec![0u8; WebhookSecret::MAX_LEN + 1]).is_valid_length());
    }
}
