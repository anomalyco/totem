//! Error type shared by every `totem-relay` component.

use thiserror::Error;

/// Every failure mode surfaced by the household, invite, relay and tunnel layers.
///
/// # What an error may contain
///
/// Every variant is deliberately coarse. **No variant embeds key material, a bearer token, a
/// header value, a request or response body, or any other secret**, so an operator can log a
/// `RelayError` verbatim. Concretely:
///
/// * no variant carries a plaintext or ciphertext byte, a session key, a nonce or a signature;
/// * no variant carries a header value, a cookie or an `Authorization` token;
/// * no variant carries a request or response body, or any part of one;
/// * a `serde_json` failure is reduced to its line and column (see
///   [`RelayError::serialization`]), because `serde_json`'s own message can quote the offending
///   value — which, inside this crate, may be a decrypted header or body;
/// * text that originates from an unauthenticated or peer-controlled source (a relay-level
///   reason, a role string, a stream-reset reason) is truncated and sanitised with
///   [`crate::wire::sanitize_untrusted_text`] before it is placed in a variant, so it can
///   neither flood a log nor inject control characters into one;
/// * failures that come from a cryptographic or TLS library (`snow`, `rustls`) are reduced to
///   that library's own fixed category string — see [`RelayError::noise`] and
///   [`RelayError::tls`] — so no byte of key material, nonce, ciphertext or plaintext can
///   reach an error message through them.
#[derive(Debug, Error)]
pub enum RelayError {
    /// A frame could not be parsed, or violated a fixed-length / structural invariant.
    #[error("invalid frame: {0}")]
    InvalidFrame(String),

    /// The peer spoke a protocol version this build does not implement.
    #[error("unsupported protocol version: expected {expected}, got {actual}")]
    UnsupportedVersion {
        /// The version this build speaks.
        expected: u8,
        /// The version observed on the wire.
        actual: u8,
    },

    /// A frame exceeded a hard size bound.
    #[error("frame too large: {actual} bytes exceeds limit {limit}")]
    FrameTooLarge {
        /// Observed size in bytes.
        actual: usize,
        /// Configured hard limit in bytes.
        limit: usize,
    },

    /// A sealed frame carried a counter that was not strictly greater than the last
    /// accepted counter for its direction (replay or reorder).
    #[error("replay or out-of-order frame: counter {counter} is not greater than {last}")]
    Replay {
        /// The counter observed on the offending frame.
        counter: u64,
        /// The highest counter previously accepted on this direction.
        last: u64,
    },

    /// The monotonic send counter reached the end of its safe range.
    #[error("frame counter space exhausted")]
    CounterExhausted,

    /// AEAD sealing or opening failed. Never carries the ciphertext or the key.
    #[error("aead failure: {0}")]
    Aead(String),

    /// The E2EE handshake could not be completed.
    #[error("handshake failed: {0}")]
    Handshake(String),

    /// A Noise (`Noise_XK_25519_ChaChaPoly_SHA256`) handshake or transport step failed.
    ///
    /// Carries `snow`'s own static description of the failure (for example "decrypt failed"
    /// or "handshake not finished"), never a key, a nonce, a ciphertext or a plaintext.
    #[error("noise failure: {0}")]
    Noise(String),

    /// The home hub's pinned Ed25519 identity could not be authenticated.
    #[error("hub identity verification failed: {0}")]
    IdentityVerification(String),

    /// A hub failed the relay's proof-of-possession challenge, or the registration it
    /// presented was structurally invalid.
    #[error("hub registration proof rejected: {0}")]
    HubRegistration(String),

    /// A hub-issued client admission ticket was missing, malformed, expired, replayed, or not
    /// signed by the hub that owns the requested slot.
    #[error("client admission ticket rejected: {0}")]
    AdmissionTicket(String),

    /// A padded payload did not have the constant-format shape this build produces.
    #[error("invalid padding: {0}")]
    Padding(String),

    /// A relay URL was rejected before any socket was opened.
    #[error("invalid relay url: {0}")]
    RelayUrl(String),

    /// A TLS configuration, server-name or handshake step failed.
    #[error("tls error: {0}")]
    Tls(String),

    /// The session was evicted by the home hub or by the relay.
    #[error("session evicted: {0}")]
    Evicted(String),

    /// A tunnel message could not be encoded or decoded.
    #[error("invalid tunnel message: {0}")]
    InvalidMessage(String),

    /// A tunnel stream id was reused while still open.
    #[error("tunnel stream {0} is already open")]
    StreamAlreadyOpen(u32),

    /// A response referenced a stream id that was never opened.
    #[error("unknown tunnel stream {0}")]
    UnknownStream(u32),

    /// The peer exceeded the concurrent tunnel stream bound.
    #[error("too many concurrent tunnel streams (limit {0})")]
    TooManyStreams(usize),

    /// The relay refused the rendezvous connection.
    #[error("relay rejected the connection: {0}")]
    RelayRejected(String),

    /// The relay connection closed unexpectedly.
    #[error("relay connection closed: {0}")]
    RelayClosed(String),

    /// A bounded resource (connections, hubs, sessions, rate) was exhausted.
    #[error("resource limit exceeded: {0}")]
    ResourceExhausted(String),

    /// A local or tunneled HTTP/1.1 exchange failed.
    #[error("http error: {0}")]
    Http(String),

    /// A credential was missing, malformed, expired or revoked.
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    /// A household role or membership operation failed.
    #[error("household error: {0}")]
    Household(String),

    /// A household invite could not be minted, parsed or redeemed.
    #[error("invite error: {0}")]
    Invite(String),

    /// Configuration was rejected before any I/O happened.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// A capability that is **off by default** was reached without the owner having opted in.
    ///
    /// Distinct from [`RelayError::InvalidConfig`] on purpose: nothing about the supplied
    /// configuration is malformed, the capability is simply disabled by this crate's default
    /// security posture — a Totem hub is LAN/localhost-only and never internet-exposed unless
    /// somebody says so out loud — and the caller has to enable it explicitly. It is returned
    /// **before any socket is opened, bound or dialled**, so a forgotten opt-in can never leak a
    /// packet, a listener or a relay connection.
    #[error("disabled by default: {0}")]
    Config(String),

    /// An operation exceeded its deadline.
    #[error("timed out: {0}")]
    Timeout(String),

    /// An underlying I/O operation failed.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON encoding or decoding failed.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// A `totem-core` operation failed.
    #[error("core error: {0}")]
    Core(#[from] totem_core::CoreError),

    /// A WebSocket transport operation failed.
    #[error("websocket error: {0}")]
    WebSocket(String),
}

impl RelayError {
    /// Wraps a `serde_json` failure as a [`RelayError::Serialization`].
    ///
    /// The message carries the error's line, column and category only — never
    /// `serde_json`'s own rendering of the failure. `serde_json` can quote the offending
    /// value in its message ("invalid type: string \"…\" at line 1 column 5"), and inside this
    /// crate that value may be a decrypted header, a bearer token or a response body. Reducing
    /// the failure to its position keeps [`RelayError`] safe to log verbatim while still
    /// telling an operator where to look.
    pub fn serialization(err: serde_json::Error) -> Self {
        Self::Serialization(format!(
            "json error at line {} column {}",
            err.line(),
            err.column()
        ))
    }

    /// Wraps a `tokio_tungstenite` failure as a [`RelayError::WebSocket`].
    pub fn websocket(err: tokio_tungstenite::tungstenite::Error) -> Self {
        Self::WebSocket(err.to_string())
    }

    /// Wraps a `snow` failure as a [`RelayError::Noise`].
    ///
    /// `snow::Error`'s own `Display` output is a fixed phrase chosen by the library ("decrypt
    /// failed", "handshake not finished", "transport state has no more nonces", …). It never
    /// contains key material, a nonce, a ciphertext or a plaintext, so it is safe to log.
    pub fn noise(err: snow::Error) -> Self {
        Self::Noise(err.to_string())
    }

    /// Wraps a `rustls` failure as a [`RelayError::Tls`].
    ///
    /// `rustls::Error`'s `Display` output names the failure category and, at most, a
    /// certificate or alert description. It never contains key material.
    pub fn tls(err: rustls::Error) -> Self {
        Self::Tls(err.to_string())
    }
}

impl From<snow::Error> for RelayError {
    fn from(err: snow::Error) -> Self {
        Self::noise(err)
    }
}

impl From<rustls::Error> for RelayError {
    fn from(err: rustls::Error) -> Self {
        Self::tls(err)
    }
}

impl From<serde_json::Error> for RelayError {
    fn from(err: serde_json::Error) -> Self {
        Self::serialization(err)
    }
}

impl From<tokio_tungstenite::tungstenite::Error> for RelayError {
    fn from(err: tokio_tungstenite::tungstenite::Error) -> Self {
        Self::websocket(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A marker shaped like a credential. If any part of a decrypted payload reaches an error
    /// message, this string is what an operator would find in their logs.
    const MARKER: &str = "Bearer sekret-marker-do-not-log";

    #[test]
    fn a_json_failure_never_quotes_the_offending_value() {
        // A payload that is valid JSON up to the point where a marker-bearing value would be
        // reported by `serde_json`'s own message.
        let payload = format!("{{\"authorization\":\"{MARKER}\",\"n\":}}");
        let err = serde_json::from_str::<serde_json::Value>(&payload)
            .expect_err("the payload must not parse");
        let message = RelayError::serialization(err).to_string();
        assert!(
            !message.contains(MARKER),
            "serialization error leaked the payload: {message}"
        );
        assert!(!message.contains("sekret"), "leaked: {message}");
        assert!(message.contains("line 1 column"), "unexpected: {message}");
    }

    #[test]
    fn a_json_type_failure_never_quotes_the_offending_value() {
        // A well-formed document whose *value* is the wrong type: this is the case where
        // `serde_json`'s own message names the value it saw
        // ("invalid type: string \"…\", expected u64").
        let payload = format!("{{\"n\":\"{MARKER}\"}}");
        let err = serde_json::from_str::<std::collections::BTreeMap<String, u64>>(&payload)
            .expect_err("a string is not a u64");
        // Guard the premise of this test: the raw `serde_json` message really does leak.
        assert!(
            err.to_string().contains("sekret"),
            "premise broken: serde_json no longer quotes the value"
        );
        let message = RelayError::serialization(err).to_string();
        assert!(
            !message.contains(MARKER),
            "serialization error leaked the value: {message}"
        );
        assert!(!message.contains("sekret"), "leaked: {message}");
    }

    #[test]
    fn a_json_failure_still_reports_its_position() {
        let err = serde_json::from_str::<serde_json::Value>("{\n  \"a\": }")
            .expect_err("the payload must not parse");
        let message = RelayError::serialization(err).to_string();
        assert!(message.starts_with("serialization error: json error at line 2 column "));
    }

    #[test]
    fn a_noise_failure_is_reduced_to_snows_own_category() {
        // `snow`'s error is a fixed category chosen by the library, so wrapping it cannot
        // smuggle a payload into a log line.
        let message = RelayError::from(snow::Error::Decrypt).to_string();
        assert!(message.starts_with("noise failure: "), "unexpected: {message}");
        assert!(!message.contains(MARKER));
        assert!(!message.contains("sekret"));
    }

    #[test]
    fn a_tls_failure_is_reduced_to_rustls_own_category() {
        let message = RelayError::from(rustls::Error::DecryptError).to_string();
        assert!(message.starts_with("tls error: "), "unexpected: {message}");
        assert!(!message.contains(MARKER));
    }

    #[test]
    fn the_new_variants_never_carry_key_material_by_construction() {
        // Every new variant is a `String` built by this crate from a fixed phrase. This test
        // pins that shape so a future edit that embeds a byte slice has to change it.
        let noise = RelayError::Noise("decrypt failed".to_string());
        assert_eq!(noise.to_string(), "noise failure: decrypt failed");
        let ticket = RelayError::AdmissionTicket("ticket expired".to_string());
        assert_eq!(
            ticket.to_string(),
            "client admission ticket rejected: ticket expired"
        );
        let padding = RelayError::Padding("non-zero padding".to_string());
        assert_eq!(padding.to_string(), "invalid padding: non-zero padding");
        let url = RelayError::RelayUrl("ws:// is not allowed off loopback".to_string());
        assert_eq!(
            url.to_string(),
            "invalid relay url: ws:// is not allowed off loopback"
        );
        let evicted = RelayError::Evicted("revoked by the hub".to_string());
        assert_eq!(evicted.to_string(), "session evicted: revoked by the hub");
    }
}
