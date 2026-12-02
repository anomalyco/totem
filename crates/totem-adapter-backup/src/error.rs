//! Error type for `totem-adapter-backup`.
//!
//! Every failure mode of the backup pipeline is one [`BackupError`] variant with a stable
//! snake_case [`BackupError::code`] that travels in `adapter.error@1` responses. Messages are
//! deliberately free of secret material: passphrase bytes, derived keys and plaintext never
//! appear in an error string (RULES.md rule 4).

use totem_adapter_sdk::SdkError;

/// Result alias used throughout `totem-adapter-backup`.
pub type BackupResult<T> = Result<T, BackupError>;

/// Everything that can go wrong while creating, storing, verifying or restoring a backup.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    /// A path failed the strict relative-path or host-directory guard.
    #[error("unsafe path '{path}': {reason}")]
    UnsafePath {
        /// The offending path exactly as it was supplied.
        path: String,
        /// Why the guard rejected it (no secret material).
        reason: String,
    },

    /// A symlink was found where only regular files and directories are allowed.
    #[error("symlink rejected at '{0}'")]
    Symlink(String),

    /// A size, count or depth cap was exceeded.
    #[error("size limit exceeded: {0}")]
    TooLarge(String),

    /// The container declares a format version this build does not implement.
    #[error("unsupported archive format version {0}")]
    UnsupportedVersion(u32),

    /// The container or plaintext framing is structurally invalid.
    #[error("malformed archive: {0}")]
    Malformed(String),

    /// AEAD authentication failed: wrong passphrase or tampered archive.
    ///
    /// The variant deliberately carries no detail so an attacker learns nothing about which
    /// check failed.
    #[error("authentication failed: wrong passphrase or tampered archive")]
    AuthFailed,

    /// A re-hashed file does not match the authenticated manifest.
    #[error("integrity mismatch for '{path}': expected {expected}, actual {actual}")]
    IntegrityMismatch {
        /// Relative path of the file that failed verification.
        path: String,
        /// Value recorded in the authenticated manifest.
        expected: String,
        /// Value computed from the archive contents.
        actual: String,
    },

    /// The requested backup archive does not exist in the store.
    #[error("backup archive not found: {0}")]
    NotFound(String),

    /// The supplied passphrase does not satisfy the passphrase policy.
    #[error("weak passphrase: {0}")]
    WeakPassphrase(String),

    /// The key-derivation parameters are outside the accepted bounds.
    #[error("invalid key derivation parameters: {0}")]
    KdfParams(String),

    /// The request named a key id this adapter was not configured with.
    #[error("unknown key id: {0}")]
    UnknownKeyId(String),

    /// The restore destination was rejected (unsafe location or overwrite not permitted).
    #[error("restore target rejected: {0}")]
    RestoreTarget(String),

    /// An I/O operation failed; the path records where.
    #[error("i/o error at '{path}': {source}")]
    Io {
        /// Path the failing operation was working on.
        path: String,
        /// Underlying operating system error.
        #[source]
        source: std::io::Error,
    },

    /// JSON serialisation or deserialisation failed.
    #[error("serialization error: {0}")]
    Serde(String),

    /// The request was rejected for a policy reason that has no dedicated variant.
    #[error("request rejected: {0}")]
    Rejected(String),
}

impl BackupError {
    /// Returns the stable snake_case code used in `adapter.error@1` responses.
    ///
    /// Codes are part of this crate's public contract: flows and clients may match on them.
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsafePath { .. } => "unsafe_path",
            Self::Symlink(_) => "symlink_rejected",
            Self::TooLarge(_) => "size_limit_exceeded",
            Self::UnsupportedVersion(_) => "unsupported_version",
            Self::Malformed(_) => "malformed_archive",
            Self::AuthFailed => "auth_failed",
            Self::IntegrityMismatch { .. } => "integrity_mismatch",
            Self::NotFound(_) => "archive_not_found",
            Self::WeakPassphrase(_) => "weak_passphrase",
            Self::KdfParams(_) => "invalid_kdf_params",
            Self::UnknownKeyId(_) => "unknown_key_id",
            Self::RestoreTarget(_) => "restore_target_rejected",
            Self::Io { .. } => "io_error",
            Self::Serde(_) => "serde_error",
            Self::Rejected(_) => "request_rejected",
        }
    }

    /// Wraps an [`std::io::Error`] together with the path it happened on.
    pub fn io(path: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

impl From<BackupError> for SdkError {
    fn from(err: BackupError) -> Self {
        SdkError::handler(err.code(), err.to_string())
    }
}

impl From<serde_json::Error> for BackupError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serde(err.to_string())
    }
}
