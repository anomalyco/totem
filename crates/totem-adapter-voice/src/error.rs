//! Error and result types for `totem-adapter-voice`.
//!
//! One error enum covers the four voice stages (wake satellite, speech-to-text, intent
//! matching and guard, text-to-speech) so a caller can tell a misconfiguration from a
//! rejected payload from a refused actuation without string matching.
//!
//! # Invariants upheld here
//!
//! - **Invariant 11 (secrets stay off the bus).** No variant carries a credential. A backend
//!   failure is reported as the backend's name plus a message the adapter composes itself, and
//!   the SDK and core errors are wrapped verbatim because both already redact. Callers must
//!   never build a [`VoiceError::Backend`] message out of a token, a header or a URL that
//!   contains one.
//! - **Invariant 9 (provenance is never laundered).** A refusal by [`VoiceError::GuardRefused`]
//!   is a typed failure, not a silent downgrade: an unverified speaker's request for a critical
//!   target fails loudly instead of being quietly treated as an ordinary request.
//! - **RULES.md rule 4 (everything is observable, except what must not be kept).** Validation
//!   failures are [`VoiceError::InvalidPayload`] and are reported, never silently repaired:
//!   nothing is truncated into a value that would then be used for a security decision.
//!   `RULES.md` has no separate "reject, never silently repair" rule; this is the closest one.
//! - This module never panics: every variant is data, and the conversion from
//!   [`totem_adapter_sdk::SdkError`] and [`totem_adapter_sdk::totem_core::CoreError`] is derived, not hand-rolled.

/// Errors produced by the voice pipeline adapters, backends and payload validation.
#[derive(Debug, thiserror::Error)]
pub enum VoiceError {
    /// A speech backend (wake source, STT or TTS) failed; carries the backend name and a
    /// message that must never contain a credential.
    #[error("voice backend '{backend}' failed: {message}")]
    Backend { backend: String, message: String },
    /// The adapter configuration is unusable (bad path, bad glob, bad limit).
    #[error("invalid voice configuration: {0}")]
    InvalidConfig(String),
    /// A payload from a satellite, a backend or the bus failed validation.
    #[error("invalid voice payload: {0}")]
    InvalidPayload(String),
    /// The requested capability is not supported by this adapter or backend.
    #[error("unsupported voice capability: {0}")]
    Unsupported(String),
    /// The audio clip handle is unknown, was already taken, or has expired.
    #[error("audio clip {0} is unknown, already taken or expired")]
    UnknownClip(String),
    /// The voice guard refused the actuation (unverified speaker on a critical target).
    #[error("voice guard refused: {0}")]
    GuardRefused(String),
    /// An error raised by `totem-adapter-sdk` (bus, HTTP, egress, JSON).
    #[error("sdk error: {0}")]
    Sdk(#[from] totem_adapter_sdk::SdkError),
    /// An error raised by `totem-core` (path, schema, grant, manifest).
    #[error("core error: {0}")]
    Core(#[from] totem_adapter_sdk::totem_core::CoreError),
}

/// Result alias used throughout `totem-adapter-voice`.
pub type VoiceResult<T> = Result<T, VoiceError>;
