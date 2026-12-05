//! Error types for the removable vault adapter and Capability-Gated Egress Broker.

use thiserror::Error;
use totem_core::ManifestError;

/// Errors returned by vault storage, OAuth token brokerage, and capability-gated egress.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("manifest validation failed: {0}")]
    Manifest(#[from] ManifestError),

    #[error("secret '{secret_name}' not found for adapter '{adapter_id}'")]
    SecretNotFound {
        adapter_id: String,
        secret_name: String,
    },

    #[error("adapter '{adapter_id}' manifest does not declare opaque handle for secret '{secret_name}'")]
    ManifestSecretDenied {
        adapter_id: String,
        secret_name: String,
    },

    #[error("host '{host}' is not permitted by adapter manifest egress rules")]
    ManifestHostDenied { host: String },

    #[error("host '{host}' is not bound to secret '{secret_name}'")]
    SecretHostDenied { secret_name: String, host: String },

    #[error("secret '{secret_name}' has expired")]
    SecretExpired { secret_name: String },

    #[error("secret '{secret_name}' has kind '{actual}', expected '{expected}'")]
    SecretKindMismatch {
        secret_name: String,
        expected: String,
        actual: String,
    },

    #[error("unsupported Content-Encoding '{encoding}' on response for secret-injected request")]
    UnsupportedResponseEncoding { encoding: String },

    #[error("SSRF blocked: destination IP '{ip}' for host '{host}' is in a restricted range")]
    SsrfBlocked { host: String, ip: String },

    #[error("invalid URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },

    #[error("invalid HTTP method '{0}'")]
    InvalidMethod(String),

    #[error("invalid HTTP header '{name}': {reason}")]
    InvalidHeader { name: String, reason: String },

    #[error("invalid secret placeholder '{0}'")]
    InvalidPlaceholder(String),

    #[error("DNS resolution failed for '{host}': {reason}")]
    DnsResolutionFailed { host: String, reason: String },

    #[error("redirect limit ({max_redirects}) exceeded")]
    TooManyRedirects { max_redirects: usize },

    #[error("HTTP request timed out after {timeout_ms}ms")]
    Timeout { timeout_ms: u64 },

    #[error("response body exceeded limit of {max_bytes} bytes")]
    ResponseTooLarge { max_bytes: usize },

    #[error("HTTP transport error: {0}")]
    HttpTransport(String),

    #[error("TLS error: {0}")]
    TlsError(String),

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    /// The key given does not open what the vault already holds. Nothing was read or written.
    #[error(
        "this is not the key that sealed this vault ({path}); nothing was read from it or written \
         to it. Put back the vault key or passphrase that sealed it, for example from a backup"
    )]
    WrongKey { path: String },

    #[error("vault storage I/O failed: {0}")]
    StorageIo(String),

    #[error("OAuth token refresh failed for '{secret_name}': {reason}")]
    OAuthRefreshFailed { secret_name: String, reason: String },
}
