//! Zero-on-drop secret values, host-bound secret metadata, and placeholder parsing.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use totem_core::PrincipalId;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::VaultError;

/// Prefix for opaque secret placeholders injected by the Capability-Gated Egress Broker.
pub const SECRET_SCHEME_PREFIX: &str = "secret://";

/// Internal reserved prefix used to seal full OAuth credential bundles inside `VaultStore`.
///
/// Contains `:` which is rejected by [`is_valid_secret_name`], so adapters can never
/// address or inject an internal OAuth bundle via `secret://` placeholders.
pub(crate) const INTERNAL_OAUTH_BUNDLE_PREFIX: &str = "__oauth_bundle:";

/// Zero-on-drop secret byte buffer whose `Debug` output is always redacted.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretValue {
    bytes: Zeroizing<Vec<u8>>,
}

impl SecretValue {
    /// Wraps raw secret bytes in a zero-on-drop container.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: Zeroizing::new(bytes.into()),
        }
    }

    /// Wraps a UTF-8 secret string in a zero-on-drop container.
    pub fn from_utf8(secret: impl Into<String>) -> Self {
        Self::new(secret.into().into_bytes())
    }

    /// Exposes the raw secret bytes strictly inside host-side vault/broker code.
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Returns the secret as UTF-8 if valid.
    pub fn as_str(&self) -> Result<&str, VaultError> {
        std::str::from_utf8(self.bytes.as_slice())
            .map_err(|e| VaultError::Crypto(format!("secret value is not valid UTF-8: {e}")))
    }

    /// Returns `true` if the secret buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Returns the byte length of the secret.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

/// Composite key scoping every sealed secret strictly to `(adapter_id, secret_name)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SecretKey {
    pub adapter_id: PrincipalId,
    pub secret_name: String,
}

impl SecretKey {
    pub fn new(adapter_id: PrincipalId, secret_name: impl Into<String>) -> Self {
        Self {
            adapter_id,
            secret_name: secret_name.into(),
        }
    }
}

/// Classification of a sealed secret held by the vault adapter.
///
/// Explicitly separates re-authorizable cloud credentials ([`Self::CloudToken`] /
/// [`Self::OAuthToken`]) from persistent local radio/fabric keys ([`Self::RadioKey`])
/// that MUST survive reboot on no-TPM hosts without re-pairing every node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SecretKind {
    /// Static API key, bearer token, or header credential.
    StaticToken,
    /// Cloud account token that may stay ephemeral and be re-authorized on no-TPM hosts.
    CloudToken,
    /// Persistent local radio or fabric key (e.g. Z-Wave S2, Zigbee network key, Matter fabric)
    /// that MUST survive host reboot without re-pairing every node.
    RadioKey { protocol: String },
    /// Shared secret used exclusively for host-side HMAC-SHA256 signing.
    HmacSigningKey,
    /// OAuth 2.0 credential whose refresh token remains sealed inside the vault.
    OAuthToken {
        token_url: String,
        #[serde(default)]
        scopes: Vec<String>,
    },
}

impl SecretKind {
    /// Returns `true` if this secret MUST survive host reboots (for example, local radio
    /// network/fabric keys on no-TPM hosts).
    pub fn requires_persistence(&self) -> bool {
        matches!(self, Self::RadioKey { .. })
    }

    /// Returns `true` if this secret is a persistent radio or fabric key.
    pub fn is_radio_key(&self) -> bool {
        matches!(self, Self::RadioKey { .. })
    }

    /// Returns `true` if this secret is a cloud credential that can be re-authorized
    /// if ephemeral storage is cleared.
    pub fn is_cloud_reauthorizable(&self) -> bool {
        matches!(self, Self::CloudToken | Self::OAuthToken { .. })
    }

    /// Returns a stable machine-readable label for this secret kind.
    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::StaticToken => "static_token",
            Self::CloudToken => "cloud_token",
            Self::RadioKey { .. } => "radio_key",
            Self::HmacSigningKey => "hmac_signing_key",
            Self::OAuthToken { .. } => "oauth_token",
        }
    }
}

/// Observable, non-secret metadata for a sealed credential.
///
/// Safe to emit in audit events or list responses because it never holds secret bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub adapter_id: PrincipalId,
    pub secret_name: String,
    pub allowed_hosts: Vec<String>,
    pub kind: SecretKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl SecretMetadata {
    /// Returns `true` if `host` matches at least one `allowed_hosts` pattern on this secret.
    pub fn allows_host(&self, host: &str) -> bool {
        self.allowed_hosts
            .iter()
            .any(|pattern| host_matches_pattern(pattern, host))
    }
}

/// A secret entry combining zero-on-drop value and host-bound metadata.
#[derive(Clone, Debug)]
pub struct SecretEntry {
    pub metadata: SecretMetadata,
    pub value: SecretValue,
}

impl SecretEntry {
    pub fn new(
        adapter_id: PrincipalId,
        secret_name: impl Into<String>,
        allowed_hosts: Vec<String>,
        kind: SecretKind,
        value: SecretValue,
        expires_at: Option<DateTime<Utc>>,
    ) -> Self {
        let now = Utc::now();
        Self {
            metadata: SecretMetadata {
                adapter_id,
                secret_name: secret_name.into(),
                allowed_hosts,
                kind,
                expires_at,
                created_at: now,
                updated_at: now,
            },
            value,
        }
    }
}

/// Validates and strips an optional `secret://` prefix, returning the bare secret name.
pub fn normalize_secret_name(handle_or_name: &str) -> Result<&str, VaultError> {
    let name = handle_or_name
        .strip_prefix(SECRET_SCHEME_PREFIX)
        .unwrap_or(handle_or_name);
    if is_valid_secret_name(name) {
        Ok(name)
    } else {
        Err(VaultError::InvalidPlaceholder(handle_or_name.to_string()))
    }
}

/// Returns `true` if `name` is a safe secret identifier (`[A-Za-z0-9._-]+`).
pub fn is_valid_secret_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Matches a destination `host` against a host allowlist pattern.
///
/// Supports exact case-insensitive hostname/IP matches and single-level or
/// multi-level subdomain wildcards `*.example.com` (never matching bare `evil-example.com`).
/// Wildcard `*` alone is rejected by default to prevent accidental open binding.
pub fn host_matches_pattern(pattern: &str, host: &str) -> bool {
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();

    if pat.is_empty() || h.is_empty() || pat == "*" {
        return false;
    }

    if pat == h {
        return true;
    }

    if let Some(suffix) = pat.strip_prefix("*.") {
        if suffix.is_empty() || suffix.contains('*') {
            return false;
        }
        // Require a dot boundary so `evil-example.com` cannot match `*.example.com`.
        return h.len() > suffix.len() + 1
            && h.ends_with(suffix)
            && h.as_bytes()[h.len() - suffix.len() - 1] == b'.';
    }

    false
}

/// Finds all `secret://<name>` placeholders embedded in a header value string.
///
/// Returns each `(byte_start, byte_end, secret_name)` span in left-to-right order.
pub fn find_secret_placeholders(input: &str) -> Result<Vec<(usize, usize, String)>, VaultError> {
    let mut results = Vec::new();
    let mut cursor = 0;

    while let Some(rel) = input[cursor..].find(SECRET_SCHEME_PREFIX) {
        let start = cursor + rel;
        let name_start = start + SECRET_SCHEME_PREFIX.len();
        let rest = &input[name_start..];
        let name_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            .count();

        if name_len == 0 {
            return Err(VaultError::InvalidPlaceholder(
                input[start..].chars().take(32).collect(),
            ));
        }

        let end = name_start + name_len;
        let name = input[name_start..end].to_string();
        if !is_valid_secret_name(&name) {
            return Err(VaultError::InvalidPlaceholder(name));
        }
        results.push((start, end, name));
        cursor = end;
    }

    Ok(results)
}

/// Redacts all exact occurrences of every secret byte slice from `haystack`,
/// replacing each match with `[REDACTED]`.
pub fn redact_bytes(haystack: &[u8], secrets: &[&[u8]]) -> Vec<u8> {
    if haystack.is_empty() || secrets.is_empty() {
        return haystack.to_vec();
    }

    // Sort longest first so overlapping prefixes are redacted cleanly.
    let mut needles: Vec<&[u8]> = secrets
        .iter()
        .copied()
        .filter(|s| !s.is_empty())
        .collect();
    needles.sort_by_key(|b| std::cmp::Reverse(b.len()));

    if needles.is_empty() {
        return haystack.to_vec();
    }

    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        let mut matched_len = None;
        for needle in &needles {
            if haystack[i..].starts_with(needle) {
                matched_len = Some(needle.len());
                break;
            }
        }
        if let Some(len) = matched_len {
            out.extend_from_slice(b"[REDACTED]");
            i += len;
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

/// Redacts all exact occurrences of every secret from a UTF-8 string.
pub fn redact_str(input: &str, secrets: &[&[u8]]) -> String {
    let redacted = redact_bytes(input.as_bytes(), secrets);
    String::from_utf8_lossy(&redacted).into_owned()
}
