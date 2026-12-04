//! Typed errors for `totem-adapter-camera`.
//!
//! Every failure this adapter can produce is one of the variants of [`CameraError`], so a
//! caller never has to parse a string to decide what to do, and no failure mode is silently
//! swallowed. The type is deliberately small: transport, protocol and configuration problems
//! are folded into a handful of cases that map one-to-one onto the adapter's own
//! responsibilities (talking to a backend, validating what a camera or a bus peer sent,
//! brokering a stream offer) plus pass-through conversions for the SDK and the core.
//!
//! # Invariants upheld
//!
//! - Nothing here ever carries a credential. The strings in these variants are adapter
//!   configuration names, backend names, offer handle ids and static explanations; camera
//!   credentials, capability tokens and upstream URLs never reach an error, a log line or a
//!   `Debug` rendering.
//! - Rejections are typed and explicit: an invalid payload is [`CameraError::InvalidPayload`]
//!   rather than a silently truncated or coerced value.
//! - An unusable offer is [`CameraError::UnknownOffer`], and a redemption by a principal the
//!   offer was not issued to is [`CameraError::TokenRejected`] without consuming the offer. The
//!   two are deliberately **distinguishable**: a caller that guesses a handle id can tell a live
//!   handle from a dead one, but can never redeem either and never learns anything about the
//!   token. What a refusal never reveals is the token, its signature or its bearer form.
//! - No variant carries a network address: a transport or egress failure is reported as a
//!   fixed phrase ([`CameraError::Backend`]) or as [`CameraError::EgressDenied`], whose
//!   message never names a host, an IP or a port, and a configuration refusal never echoes the
//!   operator's own CIDR or URL string back.

use totem_adapter_sdk::SdkError;
use totem_adapter_sdk::totem_core::CoreError;

/// Result alias used throughout `totem-adapter-camera`.
pub type CameraResult<T> = Result<T, CameraError>;

/// Every failure `totem-adapter-camera` can produce.
#[derive(Debug, thiserror::Error)]
pub enum CameraError {
    /// A camera backend (ONVIF, mock, or a future protocol) failed to answer or answered
    /// with something unusable. `backend` is the adapter's own backend label and `message`
    /// a credential-free explanation.
    #[error("camera backend '{backend}' failed: {message}")]
    Backend {
        /// Label of the backend that failed, as configured by the operator.
        backend: String,
        /// Credential-free description of the failure.
        message: String,
    },
    /// The adapter configuration is unusable; the adapter refuses to start rather than
    /// running with a value it had to guess.
    #[error("invalid camera configuration: {0}")]
    InvalidConfig(String),
    /// A payload from a camera, a network peer or the bus failed validation. The payload is
    /// rejected whole; it is never truncated into a value that would pass.
    #[error("invalid camera payload: {0}")]
    InvalidPayload(String),
    /// A stream offer handle is unknown, was already redeemed, or has expired. The three cases
    /// share one message on purpose. A handle that exists but was issued to another principal
    /// is reported as [`CameraError::TokenRejected`] instead, so the two are distinguishable;
    /// see the module documentation.
    #[error("stream offer {0} is unknown, already redeemed or expired")]
    UnknownOffer(String),
    /// A stream capability token failed verification (signature, expiry or grant epoch), or
    /// the redeeming principal is not the principal the offer was issued to. The message
    /// never names the handle, the token or the signature.
    #[error("stream capability token rejected: {0}")]
    TokenRejected(String),
    /// A new stream offer was refused because the requesting principal already holds its
    /// per-principal cap of outstanding offers, or because the offer table is full and no
    /// principal holds more than its fair share. The message never reports how full the table
    /// is; see [`crate::stream`].
    #[error("stream offer refused: {0}")]
    OfferLimit(String),
    /// The configured egress policy refused an outbound connection. The message is a fixed
    /// phrase and never names a host, an IP address or a port.
    #[error("camera egress denied: {0}")]
    EgressDenied(String),
    /// The camera or the backend does not support the requested capability, for example PTZ
    /// on a fixed camera or two-way audio on a device that never advertised it.
    #[error("camera capability unsupported: {0}")]
    Unsupported(String),
    /// `totem-media-proxy` refused to register, resolve or serve the media source behind an
    /// offer.
    #[error("camera media source rejected: {0}")]
    SourceRejected(String),
    /// An error surfaced by `totem-adapter-sdk`.
    #[error("sdk error: {0}")]
    Sdk(#[from] SdkError),
    /// An error surfaced by `totem-core`, for example a schema conflict or a denied grant.
    #[error("core error: {0}")]
    Core(#[from] CoreError),
}
