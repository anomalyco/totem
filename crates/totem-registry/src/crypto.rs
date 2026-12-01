//! Cryptographic primitives: SHA-256 digesting, deterministic canonical JSON,
//! domain-separated Ed25519 signing, and trusted keyring verification.

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::RegistryError;
use crate::manifest::TrustTier;

/// Domain separation prefix for `AdapterPackageManifest` signatures.
pub const DOMAIN_PACKAGE_V1: &[u8] = b"totem-registry:package:v1\0";

/// Domain separation prefix for `RevocationList` signatures.
pub const DOMAIN_REVOCATION_LIST_V1: &[u8] = b"totem-registry:revocation-list:v1\0";

/// Domain separation prefix for `RegistryIndex` signatures.
pub const DOMAIN_INDEX_V1: &[u8] = b"totem-registry:index:v1\0";

/// Supported signature algorithm identifier.
pub const ALGORITHM_ED25519: &str = "ed25519";

/// Computes the lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Validates that `digest` is a well-formed 64-character lowercase SHA-256 hex digest.
pub fn validate_sha256_hex(digest: &str) -> Result<(), RegistryError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(RegistryError::InvalidDigest {
            digest: digest.to_string(),
            reason: "expected 64 lowercase hexadecimal characters".to_string(),
        });
    }
    Ok(())
}

/// Constant-time comparison for two equal-length byte slices.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Serializes any `Serialize` value into deterministic canonical JSON bytes
/// with all object keys recursively sorted lexicographically.
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, RegistryError> {
    let raw = serde_json::to_value(value)?;
    let normalized = canonicalize_value(raw);
    Ok(serde_json::to_vec(&normalized)?)
}

fn canonicalize_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_value(v)))
                .collect();
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(canonicalize_value).collect()),
        other => other,
    }
}

/// Builds a domain-separated signing message from `domain` and canonical JSON of `payload`.
pub fn domain_signing_message<T: Serialize>(
    domain: &[u8],
    payload: &T,
) -> Result<Vec<u8>, RegistryError> {
    let canonical = canonical_json_bytes(payload)?;
    let mut msg = Vec::with_capacity(domain.len() + canonical.len());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(&canonical);
    Ok(msg)
}

/// Authorized signing roles for a trusted registry key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyRole {
    PackageSigner,
    RevocationSigner,
    IndexSigner,
}

impl KeyRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PackageSigner => "package_signer",
            Self::RevocationSigner => "revocation_signer",
            Self::IndexSigner => "index_signer",
        }
    }

    /// Returns all defined signing roles (for explicit opt-in when provisioning root/CI keys).
    pub fn all() -> Vec<Self> {
        vec![Self::PackageSigner, Self::RevocationSigner, Self::IndexSigner]
    }
}

/// Detached Ed25519 signature envelope embedded on signed registry objects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureEnvelope {
    pub key_id: String,
    pub algorithm: String,
    pub signature_base64: String,
    pub signed_at: DateTime<Utc>,
}

/// Public Ed25519 verification key entry stored in a `TrustedKeyRing`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKey {
    pub key_id: String,
    /// Base64-encoded 32-byte Ed25519 verifying key.
    pub public_key_base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Explicit set of `TrustTier`s this key may sign. Empty = NONE (fail-closed).
    #[serde(default)]
    pub allowed_tiers: Vec<TrustTier>,
    /// Explicit set of `KeyRole`s this key may sign. Empty = NONE (fail-closed).
    #[serde(default)]
    pub roles: Vec<KeyRole>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

impl TrustedKey {
    /// Decodes the raw 32-byte Ed25519 verifying key.
    pub fn verifying_key(&self) -> Result<VerifyingKey, RegistryError> {
        let bytes = STANDARD
            .decode(&self.public_key_base64)
            .map_err(|e| RegistryError::InvalidKey {
                key_id: self.key_id.clone(),
                reason: format!("invalid base64 public key: {e}"),
            })?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| RegistryError::InvalidKey {
            key_id: self.key_id.clone(),
            reason: "Ed25519 public key must be exactly 32 bytes".to_string(),
        })?;
        VerifyingKey::from_bytes(&arr).map_err(|e| RegistryError::InvalidKey {
            key_id: self.key_id.clone(),
            reason: format!("invalid Ed25519 curve point: {e}"),
        })
    }

    /// Returns `true` if this key is neither revoked nor expired at `now`.
    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        if self.revoked {
            return false;
        }
        if let Some(exp) = self.expires_at {
            if now >= exp {
                return false;
            }
        }
        true
    }

    /// Returns `true` if this key is explicitly permitted for `role` (fail-closed when empty).
    pub fn allows_role(&self, role: KeyRole) -> bool {
        self.roles.contains(&role)
    }

    /// Returns `true` if this key is explicitly permitted for `tier` (fail-closed when empty).
    pub fn allows_tier(&self, tier: TrustTier) -> bool {
        self.allowed_tiers.contains(&tier)
    }
}

/// Context parameters for verifying a detached Ed25519 `SignatureEnvelope`.
#[derive(Debug, Clone, Copy)]
pub struct VerificationContext<'a> {
    pub domain: &'a [u8],
    pub subject: &'a str,
    pub required_role: KeyRole,
    pub required_tier: Option<TrustTier>,
    pub now: DateTime<Utc>,
}

/// Set of trusted Ed25519 public keys used to verify packages, revocations, and indexes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKeyRing {
    pub keys: Vec<TrustedKey>,
}

impl TrustedKeyRing {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_key(&mut self, key: TrustedKey) {
        self.keys.retain(|k| k.key_id != key.key_id);
        self.keys.push(key);
    }

    pub fn find(&self, key_id: &str) -> Option<&TrustedKey> {
        self.keys.iter().find(|k| k.key_id == key_id)
    }

    /// Strictly verifies an Ed25519 `SignatureEnvelope` over a domain-separated canonical payload.
    pub fn verify_envelope<T: Serialize>(
        &self,
        payload: &T,
        envelope: &SignatureEnvelope,
        ctx: VerificationContext<'_>,
    ) -> Result<(), RegistryError> {
        if envelope.algorithm != ALGORITHM_ED25519 {
            return Err(RegistryError::InvalidSignature {
                subject: ctx.subject.to_string(),
                key_id: envelope.key_id.clone(),
                reason: format!("unsupported algorithm '{}'", envelope.algorithm),
            });
        }

        let key = self
            .find(&envelope.key_id)
            .ok_or_else(|| RegistryError::UntrustedKey {
                key_id: envelope.key_id.clone(),
                subject: ctx.subject.to_string(),
            })?;

        if !key.is_active(ctx.now) {
            return Err(RegistryError::KeyInactive {
                key_id: key.key_id.clone(),
            });
        }

        if !key.allows_role(ctx.required_role) {
            return Err(RegistryError::KeyNotAuthorizedForRole {
                key_id: key.key_id.clone(),
                role: ctx.required_role.as_str().to_string(),
            });
        }

        if let Some(tier) = ctx.required_tier {
            if !key.allows_tier(tier) {
                return Err(RegistryError::KeyNotAuthorizedForTier {
                    key_id: key.key_id.clone(),
                    tier,
                });
            }
        }

        let sig_bytes = STANDARD.decode(&envelope.signature_base64).map_err(|e| {
            RegistryError::InvalidSignature {
                subject: ctx.subject.to_string(),
                key_id: envelope.key_id.clone(),
                reason: format!("invalid base64 signature: {e}"),
            }
        })?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            RegistryError::InvalidSignature {
                subject: ctx.subject.to_string(),
                key_id: envelope.key_id.clone(),
                reason: "Ed25519 signature must be exactly 64 bytes".to_string(),
            }
        })?;
        let signature = Signature::from_bytes(&sig_arr);
        let verifying_key = key.verifying_key()?;
        let message = domain_signing_message(ctx.domain, payload)?;

        verifying_key
            .verify_strict(&message, &signature)
            .map_err(|e| RegistryError::InvalidSignature {
                subject: ctx.subject.to_string(),
                key_id: envelope.key_id.clone(),
                reason: format!("Ed25519 verification failed: {e}"),
            })
    }
}

/// Serializable Ed25519 signing keypair for local/CI signing workflows.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigningKeyPair {
    pub key_id: String,
    /// Base64-encoded 32-byte Ed25519 secret seed.
    pub private_key_base64: String,
    /// Base64-encoded 32-byte Ed25519 verifying key.
    pub public_key_base64: String,
    #[serde(default)]
    pub allowed_tiers: Vec<TrustTier>,
    #[serde(default)]
    pub roles: Vec<KeyRole>,
}

impl SigningKeyPair {
    /// Generates a new cryptographically random Ed25519 signing keypair.
    pub fn generate(key_id: impl Into<String>) -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        let verifying = signing.verifying_key();
        Self {
            key_id: key_id.into(),
            private_key_base64: STANDARD.encode(signing.to_bytes()),
            public_key_base64: STANDARD.encode(verifying.to_bytes()),
            allowed_tiers: Vec::new(),
            roles: Vec::new(),
        }
    }

    /// Creates a deterministic keypair from a 32-byte seed (useful for reproducible test vectors).
    pub fn from_seed(key_id: impl Into<String>, seed: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        let verifying = signing.verifying_key();
        Self {
            key_id: key_id.into(),
            private_key_base64: STANDARD.encode(signing.to_bytes()),
            public_key_base64: STANDARD.encode(verifying.to_bytes()),
            allowed_tiers: Vec::new(),
            roles: Vec::new(),
        }
    }

    pub fn with_allowed_tiers(mut self, tiers: Vec<TrustTier>) -> Self {
        self.allowed_tiers = tiers;
        self
    }

    pub fn with_roles(mut self, roles: Vec<KeyRole>) -> Self {
        self.roles = roles;
        self
    }

    /// Extracts the public `TrustedKey` representation for distribution in a keyring.
    pub fn to_trusted_key(&self, description: Option<String>) -> TrustedKey {
        TrustedKey {
            key_id: self.key_id.clone(),
            public_key_base64: self.public_key_base64.clone(),
            description,
            allowed_tiers: self.allowed_tiers.clone(),
            roles: self.roles.clone(),
            revoked: false,
            expires_at: None,
        }
    }

    fn signing_key(&self) -> Result<SigningKey, RegistryError> {
        let bytes = STANDARD
            .decode(&self.private_key_base64)
            .map_err(|e| RegistryError::InvalidKey {
                key_id: self.key_id.clone(),
                reason: format!("invalid base64 private key: {e}"),
            })?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| RegistryError::InvalidKey {
            key_id: self.key_id.clone(),
            reason: "Ed25519 private key must be exactly 32 bytes".to_string(),
        })?;
        Ok(SigningKey::from_bytes(&arr))
    }

    /// Produces a domain-separated Ed25519 `SignatureEnvelope` over `payload`.
    pub fn sign_domain_payload<T: Serialize>(
        &self,
        domain: &[u8],
        payload: &T,
    ) -> Result<SignatureEnvelope, RegistryError> {
        let signing = self.signing_key()?;
        let message = domain_signing_message(domain, payload)?;
        let signature = signing.sign(&message);
        Ok(SignatureEnvelope {
            key_id: self.key_id.clone(),
            algorithm: ALGORITHM_ED25519.to_string(),
            signature_base64: STANDARD.encode(signature.to_bytes()),
            signed_at: Utc::now(),
        })
    }
}
