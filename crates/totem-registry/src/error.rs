//! Error types for `totem-registry`.

use thiserror::Error;
use totem_core::ManifestError;

use crate::manifest::TrustTier;

/// Deterministic error returned by registry verification, signing, diffing, and matching.
#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("invalid adapter package id '{id}': {reason}")]
    InvalidPackageId { id: String, reason: String },

    #[error(
        "version mismatch: package version '{package_version}' does not match manifest version '{manifest_version}'"
    )]
    VersionMismatch {
        package_version: String,
        manifest_version: String,
    },

    #[error("invalid SHA-256 digest '{digest}': {reason}")]
    InvalidDigest { digest: String, reason: String },

    #[error("artifact SHA-256 digest mismatch: expected '{expected}', computed '{actual}'")]
    DigestMismatch { expected: String, actual: String },

    #[error("artifact size mismatch: expected {expected} bytes, got {actual} bytes")]
    ArtifactSizeMismatch { expected: u64, actual: u64 },

    #[error("artifact bytes cannot be empty")]
    EmptyArtifact,

    #[error("missing Ed25519 signature on {subject}")]
    MissingSignature { subject: String },

    #[error("untrusted signing key '{key_id}' for {subject}")]
    UntrustedKey { key_id: String, subject: String },

    #[error("signing key '{key_id}' is not authorized for trust tier '{tier:?}'")]
    KeyNotAuthorizedForTier { key_id: String, tier: TrustTier },

    #[error("signing key '{key_id}' is not authorized for role '{role}'")]
    KeyNotAuthorizedForRole { key_id: String, role: String },

    #[error("signing key '{key_id}' is inactive (revoked or expired)")]
    KeyInactive { key_id: String },

    #[error("invalid Ed25519 signature for {subject} (key '{key_id}'): {reason}")]
    InvalidSignature {
        subject: String,
        key_id: String,
        reason: String,
    },

    #[error("invalid cryptographic key '{key_id}': {reason}")]
    InvalidKey { key_id: String, reason: String },

    #[error("adapter package '{adapter_id}@{version}' is revoked: {reason}")]
    Revoked {
        adapter_id: String,
        version: String,
        reason: String,
        advisory_id: Option<String>,
    },

    #[error("revocation list expired at {expired_at}")]
    RevocationListExpired { expired_at: String },

    #[error("revocation list rollback detected: version {observed} is below required floor {min_required}")]
    RevocationListRollback { observed: u64, min_required: u64 },

    #[error("registry index expired at {expired_at}")]
    IndexExpired { expired_at: String },

    #[error("registry index rollback detected: version {observed} is below required floor {min_required}")]
    IndexRollback { observed: u64, min_required: u64 },

    #[error("missing required expiration timestamp on {subject}")]
    MissingExpiration { subject: String },

    #[error("invalid revocation entry: {0}")]
    InvalidRevocationEntry(String),

    #[error("invalid provenance attestation: {0}")]
    InvalidProvenance(String),

    #[error(
        "exfiltration triangle violation: direct secret '{secret_handle}' cannot be combined with internet egress '{egress}'"
    )]
    ExfiltrationTriangleViolation {
        secret_handle: String,
        egress: String,
    },

    #[error("unsafe local-only egress CIDR '{cidr}': {reason}")]
    UnsafeLocalEgressCidr { cidr: String, reason: String },

    #[error("core manifest validation failed: {0}")]
    CoreManifest(#[from] ManifestError),

    #[error("WASM binary validation failed: {0}")]
    WasmValidation(String),

    #[error("WASM import '{import}' is forbidden in sandboxed adapters: {reason}")]
    ForbiddenWasmImport { import: String, reason: String },

    #[error("WASM import '{import}' requires undeclared sandbox capability: {required_capability}")]
    UndeclaredWasmCapability {
        import: String,
        required_capability: String,
    },

    #[error("invalid discovery fingerprint: {0}")]
    InvalidDiscoveryFingerprint(String),

    #[error("invalid semver requirement '{raw}': {reason}")]
    InvalidSemver { raw: String, reason: String },

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
