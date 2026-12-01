//! Signed Registry Index, Adapter Package Bundle Spec, Provenance Attestation,
//! Discovery Fingerprints, and Revocation List data structures.

use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Duration, Utc};
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use totem_core::{AdapterManifest, Schema};

use crate::crypto::{
    constant_time_eq, validate_sha256_hex, KeyRole, SignatureEnvelope, SigningKeyPair,
    TrustedKeyRing, VerificationContext, DOMAIN_INDEX_V1, DOMAIN_PACKAGE_V1,
    DOMAIN_REVOCATION_LIST_V1,
};
use crate::error::RegistryError;

/// Execution runtime for a packaged adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeKind {
    /// WebAssembly Component Model (or core WASM) adapter executed in a zero-ambient-authority sandbox.
    WasmComponent,
    /// Out-of-process OS-sandboxed executable adapter (for native radio/driver needs).
    SandboxedProcess,
}

impl fmt::Display for RuntimeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WasmComponent => f.write_str("wasm_component"),
            Self::SandboxedProcess => f.write_str("sandboxed_process"),
        }
    }
}

/// Trust tier assigned to a packaged adapter.
///
/// Ordered from lowest to highest trust:
/// `LocalUnverified < SandboxedCommunity < Verified < Core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    /// Local developer build without remote registry verification.
    LocalUnverified,
    /// Community adapter verified by automated zero-human-review sandbox and capability gates.
    SandboxedCommunity,
    /// Vendor- or maintainer-verified adapter with audited provenance and signing keys.
    Verified,
    /// First-party adapter maintained alongside Totem (still uses the exact same public API).
    Core,
}

impl TrustTier {
    /// Returns all defined trust tiers (for explicit opt-in when provisioning root/CI keys).
    pub fn all() -> Vec<Self> {
        vec![
            Self::LocalUnverified,
            Self::SandboxedCommunity,
            Self::Verified,
            Self::Core,
        ]
    }
}

impl fmt::Display for TrustTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalUnverified => f.write_str("local_unverified"),
            Self::SandboxedCommunity => f.write_str("sandboxed_community"),
            Self::Verified => f.write_str("verified"),
            Self::Core => f.write_str("core"),
        }
    }
}

/// Build provenance metadata linking a signed artifact back to source and CI builder identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceAttestation {
    /// Public source repository URL (e.g. `https://github.com/example/totem-adapter-acme`).
    pub repository_url: String,
    /// Full Git commit SHA (40 hex chars for SHA-1 or 64 hex chars for SHA-256).
    pub commit_sha: String,
    /// OIDC issuer of the automated CI builder (e.g. `https://token.actions.githubusercontent.com`).
    pub builder_oidc_issuer: String,
    /// Optional workflow or build pipeline reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_ref: Option<String>,
    /// UTC timestamp when the artifact was built.
    pub built_at: DateTime<Utc>,
    /// Optional transparency log entry identifier (e.g. Rekor log UUID/index).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transparency_log_id: Option<String>,
}

impl ProvenanceAttestation {
    /// Validates repository URL, commit SHA format, and builder OIDC issuer.
    pub fn validate(&self, require_https_builder: bool) -> Result<(), RegistryError> {
        let repo = self.repository_url.trim();
        if repo.is_empty() {
            return Err(RegistryError::InvalidProvenance(
                "repository_url must not be empty".to_string(),
            ));
        }
        if require_https_builder && !repo.starts_with("https://") {
            return Err(RegistryError::InvalidProvenance(format!(
                "repository_url '{repo}' must use https://"
            )));
        }

        let sha = self.commit_sha.trim();
        let valid_sha_len = sha.len() == 40 || sha.len() == 64;
        if !valid_sha_len
            || !sha
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(RegistryError::InvalidProvenance(format!(
                "commit_sha '{sha}' must be 40 or 64 lowercase hexadecimal characters"
            )));
        }

        let issuer = self.builder_oidc_issuer.trim();
        if issuer.is_empty() {
            return Err(RegistryError::InvalidProvenance(
                "builder_oidc_issuer must not be empty".to_string(),
            ));
        }
        if require_https_builder && !issuer.starts_with("https://") {
            return Err(RegistryError::InvalidProvenance(format!(
                "builder_oidc_issuer '{issuer}' must use https://"
            )));
        }

        Ok(())
    }
}

/// Auto-discovery fingerprint declared by an adapter package or observed by a transport adapter.
///
/// Community adapters declare these fingerprints in their package manifest so Totem can
/// suggest and install them with zero manual setup whenever matching hardware or services appear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "transport", rename_all = "snake_case")]
pub enum DiscoveryFingerprint {
    /// mDNS / DNS-SD service advertisement (e.g. `_hap._tcp.local.`).
    Mdns {
        service_type: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        instance_name: Option<String>,
        #[serde(default)]
        txt_records: BTreeMap<String, String>,
    },
    /// SSDP / UPnP announcement headers and description metadata.
    Ssdp {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        st: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        usn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        manufacturer: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server: Option<String>,
    },
    /// USB descriptor match (`idVendor`, optional `idProduct` and string descriptors).
    Usb {
        vid: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        manufacturer: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        product: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
    },
    /// Bluetooth Low Energy advertisement fingerprint.
    Ble {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service_uuid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        manufacturer_id: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local_name: Option<String>,
    },
}

impl DiscoveryFingerprint {
    /// Validates that the discovery fingerprint is non-empty and structurally well-formed.
    pub fn validate(&self) -> Result<(), RegistryError> {
        match self {
            Self::Mdns { service_type, .. } => {
                if service_type.trim().is_empty() {
                    return Err(RegistryError::InvalidDiscoveryFingerprint(
                        "mDNS service_type must not be empty".to_string(),
                    ));
                }
            }
            Self::Ssdp {
                st,
                usn,
                manufacturer,
                model_name,
                server,
            } => {
                let any_present = [st, usn, manufacturer, model_name, server]
                    .iter()
                    .any(|field| field.as_deref().is_some_and(|v| !v.trim().is_empty()));
                if !any_present {
                    return Err(RegistryError::InvalidDiscoveryFingerprint(
                        "SSDP fingerprint must specify at least one matcher field".to_string(),
                    ));
                }
            }
            Self::Usb { vid, .. } => {
                if *vid == 0 {
                    return Err(RegistryError::InvalidDiscoveryFingerprint(
                        "USB vid must be non-zero".to_string(),
                    ));
                }
            }
            Self::Ble {
                service_uuid,
                manufacturer_id,
                local_name,
            } => {
                let has_uuid = service_uuid
                    .as_deref()
                    .is_some_and(|v| !v.trim().is_empty());
                let has_name = local_name.as_deref().is_some_and(|v| !v.trim().is_empty());
                if !has_uuid && manufacturer_id.is_none() && !has_name {
                    return Err(RegistryError::InvalidDiscoveryFingerprint(
                        "BLE fingerprint must specify at least one of service_uuid, manufacturer_id, or local_name".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Validates an adapter package identifier (e.g. `org.totem.solar-inverter` or `community/acme-meter`).
pub fn validate_package_id(id: &str) -> Result<(), RegistryError> {
    if id.is_empty() || id.len() > 128 {
        return Err(RegistryError::InvalidPackageId {
            id: id.to_string(),
            reason: "must be between 1 and 128 characters".to_string(),
        });
    }
    if id.starts_with('/') || id.ends_with('/') || id.contains("..") || id.contains("//") {
        return Err(RegistryError::InvalidPackageId {
            id: id.to_string(),
            reason: "must not contain leading/trailing '/', '//', or '..'".to_string(),
        });
    }
    if !id
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return Err(RegistryError::InvalidPackageId {
            id: id.to_string(),
            reason: "must start with a lowercase ASCII letter or digit".to_string(),
        });
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '_' | '/'))
    {
        return Err(RegistryError::InvalidPackageId {
            id: id.to_string(),
            reason: "contains unsupported characters (allowed: a-z, 0-9, '.', '-', '_', '/')"
                .to_string(),
        });
    }
    Ok(())
}

/// Complete signed registry manifest for a published Totem adapter package version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterPackageManifest {
    /// Globally unique adapter package identifier (e.g. `community/acme-sensor`).
    pub id: String,
    /// Semantic version of this adapter release.
    pub version: Version,
    /// Lowercase hex SHA-256 digest of the packaged artifact bytes.
    pub artifact_sha256: String,
    /// Optional exact byte length of the artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_size_bytes: Option<u64>,
    /// Execution runtime (`wasm_component` or `sandboxed_process`).
    pub runtime: RuntimeKind,
    /// Core Totem adapter manifest (schemas, bus grants, and sandbox egress/secret/hardware capabilities).
    pub manifest: AdapterManifest,
    /// Optional full `Schema` descriptors declared by this adapter (including `SafetyClass` and `ephemeral`).
    #[serde(default)]
    pub schema_definitions: Vec<Schema>,
    /// Auto-discovery fingerprints enabling zero-config adapter recommendations.
    #[serde(default)]
    pub discovery_fingerprints: Vec<DiscoveryFingerprint>,
    /// Trust tier assigned to this package.
    pub trust_tier: TrustTier,
    /// Source repository, commit, and builder OIDC provenance attestation.
    pub provenance: ProvenanceAttestation,
    /// Human-readable summary of what this adapter connects to or provides.
    #[serde(default)]
    pub description: String,
    /// Searchable topic tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional homepage or documentation URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage_url: Option<String>,
    /// Optional SPDX license expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    /// Detached Ed25519 signature over the canonical signing view of this manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureEnvelope>,
}

/// Canonical unsigned view of `AdapterPackageManifest` hashed and signed by Ed25519.
#[derive(Serialize)]
struct PackageSigningView<'a> {
    id: &'a str,
    version: &'a Version,
    artifact_sha256: &'a str,
    artifact_size_bytes: Option<u64>,
    runtime: RuntimeKind,
    manifest: &'a AdapterManifest,
    schema_definitions: &'a [Schema],
    discovery_fingerprints: &'a [DiscoveryFingerprint],
    trust_tier: TrustTier,
    provenance: &'a ProvenanceAttestation,
    description: &'a str,
    tags: &'a [String],
    homepage_url: &'a Option<String>,
    license: &'a Option<String>,
}

impl AdapterPackageManifest {
    fn signing_view(&self) -> PackageSigningView<'_> {
        PackageSigningView {
            id: &self.id,
            version: &self.version,
            artifact_sha256: &self.artifact_sha256,
            artifact_size_bytes: self.artifact_size_bytes,
            runtime: self.runtime,
            manifest: &self.manifest,
            schema_definitions: &self.schema_definitions,
            discovery_fingerprints: &self.discovery_fingerprints,
            trust_tier: self.trust_tier,
            provenance: &self.provenance,
            description: &self.description,
            tags: &self.tags,
            homepage_url: &self.homepage_url,
            license: &self.license,
        }
    }

    /// Signs this package manifest with `keypair` and stores the resulting `SignatureEnvelope`.
    pub fn sign(&mut self, keypair: &SigningKeyPair) -> Result<(), RegistryError> {
        let envelope = keypair.sign_domain_payload(DOMAIN_PACKAGE_V1, &self.signing_view())?;
        self.signature = Some(envelope);
        Ok(())
    }

    /// Verifies this package's Ed25519 signature against `trusted_keys` at timestamp `now`.
    pub fn verify_signature(
        &self,
        trusted_keys: &TrustedKeyRing,
        now: DateTime<Utc>,
    ) -> Result<&SignatureEnvelope, RegistryError> {
        let subject = format!("package '{}@{}'", self.id, self.version);
        let envelope = self
            .signature
            .as_ref()
            .ok_or_else(|| RegistryError::MissingSignature {
                subject: subject.clone(),
            })?;
        trusted_keys.verify_envelope(
            &self.signing_view(),
            envelope,
            VerificationContext {
                domain: DOMAIN_PACKAGE_V1,
                subject: &subject,
                required_role: KeyRole::PackageSigner,
                required_tier: Some(self.trust_tier),
                now,
            },
        )?;
        Ok(envelope)
    }

    /// Validates structural metadata (ID, semver consistency, digest format, provenance, fingerprints).
    pub fn validate_metadata(&self) -> Result<(), RegistryError> {
        validate_package_id(&self.id)?;
        if self.version.to_string() != self.manifest.version {
            return Err(RegistryError::VersionMismatch {
                package_version: self.version.to_string(),
                manifest_version: self.manifest.version.clone(),
            });
        }
        validate_sha256_hex(&self.artifact_sha256)?;
        let require_https = self.trust_tier != TrustTier::LocalUnverified;
        self.provenance.validate(require_https)?;
        for fp in &self.discovery_fingerprints {
            fp.validate()?;
        }
        Ok(())
    }
}

/// Severity classification of a revocation kill-switch entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationSeverity {
    Moderate,
    High,
    Critical,
}

/// Single kill-switch rule halting compromised adapter releases by `(adapter_id, version_req)` or `artifact_sha256`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationEntry {
    /// Target adapter package ID (optional when revoking purely by SHA-256 digest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_id: Option<String>,
    /// Optional semver version requirement (e.g. `">=1.2.0, <1.2.5"` or `"*"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_req: Option<VersionReq>,
    /// Optional exact lowercase SHA-256 artifact digest kill-switch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    /// Human-readable reason for the revocation.
    pub reason: String,
    /// Severity level of the security or safety advisory.
    pub severity: RevocationSeverity,
    /// UTC timestamp when the revocation was issued.
    pub revoked_at: DateTime<Utc>,
    /// Optional advisory or CVE identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_id: Option<String>,
}

impl RevocationEntry {
    /// Validates that the revocation entry has well-formed targeting criteria.
    pub fn validate(&self) -> Result<(), RegistryError> {
        if self.adapter_id.is_none() && self.artifact_sha256.is_none() {
            return Err(RegistryError::InvalidRevocationEntry(
                "entry must specify adapter_id, artifact_sha256, or both".to_string(),
            ));
        }
        if self.version_req.is_some() && self.adapter_id.is_none() {
            return Err(RegistryError::InvalidRevocationEntry(
                "version_req requires adapter_id to be set".to_string(),
            ));
        }
        if let Some(ref id) = self.adapter_id {
            validate_package_id(id)?;
        }
        if let Some(ref digest) = self.artifact_sha256 {
            validate_sha256_hex(digest)?;
        }
        if self.reason.trim().is_empty() {
            return Err(RegistryError::InvalidRevocationEntry(
                "reason must not be empty".to_string(),
            ));
        }
        Ok(())
    }

    /// Returns `true` if this entry revokes `(adapter_id, version, sha256)`.
    ///
    /// Semver requirements are checked against both the exact `version` and `version`
    /// with its pre-release/build metadata stripped, preventing pre-release tags such
    /// as `1.2.4-rc.1` from bypassing ranges like `"*"` or `">=1.2.0, <1.2.5"`.
    pub fn matches(&self, adapter_id: &str, version: &Version, sha256: &str) -> bool {
        if let Some(ref revoked_hash) = self.artifact_sha256 {
            if constant_time_eq(revoked_hash.as_bytes(), sha256.as_bytes()) {
                return true;
            }
        }
        if let Some(ref target_id) = self.adapter_id {
            if target_id == adapter_id {
                if let Some(ref req) = self.version_req {
                    if version_req_matches_including_prerelease(req, version) {
                        return true;
                    }
                } else if self.artifact_sha256.is_none() {
                    // Adapter-wide revocation (all versions).
                    return true;
                }
            }
        }
        false
    }
}

fn version_req_matches_including_prerelease(req: &VersionReq, version: &Version) -> bool {
    if req.matches(version) {
        return true;
    }
    if !version.pre.is_empty() || !version.build.is_empty() {
        let stripped = Version::new(version.major, version.minor, version.patch);
        if req.matches(&stripped) {
            return true;
        }
    }
    false
}

/// Default freshness window for newly constructed revocation lists and registry indexes.
pub const DEFAULT_METADATA_TTL_DAYS: i64 = 7;

/// Signed instant kill-switch revocation list halting compromised adapter versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationList {
    /// Monotonic revision number to protect clients against rollback attacks.
    pub list_version: u64,
    /// Timestamp when this revocation list was generated.
    pub issued_at: DateTime<Utc>,
    /// Mandatory expiration timestamp after which clients must reject stale lists and refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// Active revocation entries.
    #[serde(default)]
    pub entries: Vec<RevocationEntry>,
    /// Detached Ed25519 signature over the canonical signing view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureEnvelope>,
}

#[derive(Serialize)]
struct RevocationListSigningView<'a> {
    list_version: u64,
    issued_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    entries: &'a [RevocationEntry],
}

impl RevocationList {
    /// Creates a new unsigned revocation list with a default bounded expiration window.
    pub fn new(list_version: u64, entries: Vec<RevocationEntry>) -> Self {
        let issued_at = Utc::now();
        Self {
            list_version,
            issued_at,
            expires_at: Some(issued_at + Duration::days(DEFAULT_METADATA_TTL_DAYS)),
            entries,
            signature: None,
        }
    }

    /// Sets an explicit expiration timestamp on this revocation list.
    pub fn with_expires_at(mut self, expires_at: DateTime<Utc>) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    fn signing_view(&self) -> RevocationListSigningView<'_> {
        RevocationListSigningView {
            list_version: self.list_version,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            entries: &self.entries,
        }
    }

    /// Signs this revocation list using `keypair`. Requires `expires_at` to be set.
    pub fn sign(&mut self, keypair: &SigningKeyPair) -> Result<(), RegistryError> {
        if self.expires_at.is_none() {
            return Err(RegistryError::MissingExpiration {
                subject: format!("revocation list v{}", self.list_version),
            });
        }
        for entry in &self.entries {
            entry.validate()?;
        }
        let envelope =
            keypair.sign_domain_payload(DOMAIN_REVOCATION_LIST_V1, &self.signing_view())?;
        self.signature = Some(envelope);
        Ok(())
    }

    /// Verifies revocation list rollback floor, mandatory expiration, entry validity,
    /// and strict Ed25519 signature.
    pub fn verify(
        &self,
        trusted_keys: &TrustedKeyRing,
        min_list_version: u64,
        now: DateTime<Utc>,
    ) -> Result<&SignatureEnvelope, RegistryError> {
        let subject = format!("revocation list v{}", self.list_version);
        if self.list_version < min_list_version {
            return Err(RegistryError::RevocationListRollback {
                observed: self.list_version,
                min_required: min_list_version,
            });
        }
        let exp = self
            .expires_at
            .ok_or_else(|| RegistryError::MissingExpiration {
                subject: subject.clone(),
            })?;
        if now >= exp || exp <= self.issued_at {
            return Err(RegistryError::RevocationListExpired {
                expired_at: exp.to_rfc3339(),
            });
        }
        for entry in &self.entries {
            entry.validate()?;
        }
        let envelope = self
            .signature
            .as_ref()
            .ok_or_else(|| RegistryError::MissingSignature {
                subject: subject.clone(),
            })?;
        trusted_keys.verify_envelope(
            &self.signing_view(),
            envelope,
            VerificationContext {
                domain: DOMAIN_REVOCATION_LIST_V1,
                subject: &subject,
                required_role: KeyRole::RevocationSigner,
                required_tier: None,
                now,
            },
        )?;
        Ok(envelope)
    }

    /// Checks whether `(adapter_id, version, sha256)` is matched by any revocation entry.
    pub fn find_match(
        &self,
        adapter_id: &str,
        version: &Version,
        sha256: &str,
    ) -> Option<&RevocationEntry> {
        self.entries
            .iter()
            .find(|entry| entry.matches(adapter_id, version, sha256))
    }

    /// Checks a package manifest (and optional computed digest) against this revocation list.
    pub fn check_package(
        &self,
        pkg: &AdapterPackageManifest,
        computed_sha256: Option<&str>,
    ) -> Option<&RevocationEntry> {
        if let Some(entry) = self.find_match(&pkg.id, &pkg.version, &pkg.artifact_sha256) {
            return Some(entry);
        }
        if let Some(actual) = computed_sha256 {
            if let Some(entry) = self.find_match(&pkg.id, &pkg.version, actual) {
                return Some(entry);
            }
        }
        None
    }
}

/// Filter criteria for searching a `RegistryIndex`.
#[derive(Debug, Clone, Default)]
pub struct SearchQuery {
    pub text: Option<String>,
    pub trust_tier: Option<TrustTier>,
    pub runtime: Option<RuntimeKind>,
    pub tag: Option<String>,
    pub schema: Option<String>,
    pub include_revoked: bool,
}

/// Signed catalog of published adapter package manifests and optional embedded revocation list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryIndex {
    pub index_version: u64,
    pub generated_at: DateTime<Utc>,
    /// Mandatory expiration timestamp preventing stale index replay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub packages: Vec<AdapterPackageManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocations: Option<RevocationList>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureEnvelope>,
}

#[derive(Serialize)]
struct RegistryIndexSigningView<'a> {
    index_version: u64,
    generated_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    packages: &'a [AdapterPackageManifest],
    revocations: &'a Option<RevocationList>,
}

impl RegistryIndex {
    /// Creates a new unsigned registry index with a default bounded expiration window.
    pub fn new(index_version: u64, packages: Vec<AdapterPackageManifest>) -> Self {
        let generated_at = Utc::now();
        Self {
            index_version,
            generated_at,
            expires_at: Some(generated_at + Duration::days(DEFAULT_METADATA_TTL_DAYS)),
            packages,
            revocations: None,
            signature: None,
        }
    }

    /// Sets an explicit expiration timestamp on this registry index.
    pub fn with_expires_at(mut self, expires_at: DateTime<Utc>) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    pub fn with_revocations(mut self, revocations: RevocationList) -> Self {
        self.revocations = Some(revocations);
        self
    }

    fn signing_view(&self) -> RegistryIndexSigningView<'_> {
        RegistryIndexSigningView {
            index_version: self.index_version,
            generated_at: self.generated_at,
            expires_at: self.expires_at,
            packages: &self.packages,
            revocations: &self.revocations,
        }
    }

    /// Signs the entire registry index using `keypair`. Requires `expires_at` to be set.
    pub fn sign(&mut self, keypair: &SigningKeyPair) -> Result<(), RegistryError> {
        if self.expires_at.is_none() {
            return Err(RegistryError::MissingExpiration {
                subject: format!("registry index v{}", self.index_version),
            });
        }
        let envelope = keypair.sign_domain_payload(DOMAIN_INDEX_V1, &self.signing_view())?;
        self.signature = Some(envelope);
        Ok(())
    }

    /// Verifies index rollback floor, mandatory expiration, strict Ed25519 signature,
    /// and (when present) embedded `RevocationList` authenticity and rollback floor.
    pub fn verify(
        &self,
        trusted_keys: &TrustedKeyRing,
        min_index_version: u64,
        min_revocation_version: u64,
        now: DateTime<Utc>,
    ) -> Result<&SignatureEnvelope, RegistryError> {
        let subject = format!("registry index v{}", self.index_version);
        if self.index_version < min_index_version {
            return Err(RegistryError::IndexRollback {
                observed: self.index_version,
                min_required: min_index_version,
            });
        }
        let exp = self
            .expires_at
            .ok_or_else(|| RegistryError::MissingExpiration {
                subject: subject.clone(),
            })?;
        if now >= exp || exp <= self.generated_at {
            return Err(RegistryError::IndexExpired {
                expired_at: exp.to_rfc3339(),
            });
        }
        let envelope = self
            .signature
            .as_ref()
            .ok_or_else(|| RegistryError::MissingSignature {
                subject: subject.clone(),
            })?;
        trusted_keys.verify_envelope(
            &self.signing_view(),
            envelope,
            VerificationContext {
                domain: DOMAIN_INDEX_V1,
                subject: &subject,
                required_role: KeyRole::IndexSigner,
                required_tier: None,
                now,
            },
        )?;
        if let Some(ref rev) = self.revocations {
            rev.verify(trusted_keys, min_revocation_version, now)?;
        }
        Ok(envelope)
    }

    /// Convenience alias for verifying a registry index at `now` with version floors of 1.
    pub fn verify_signature(
        &self,
        trusted_keys: &TrustedKeyRing,
        now: DateTime<Utc>,
    ) -> Result<&SignatureEnvelope, RegistryError> {
        self.verify(trusted_keys, 1, 1, now)
    }

    /// Returns whether `pkg` is revoked by this index's embedded `RevocationList`, if any.
    pub fn is_revoked(&self, pkg: &AdapterPackageManifest) -> bool {
        self.revocations
            .as_ref()
            .is_some_and(|rev| rev.check_package(pkg, None).is_some())
    }

    /// Searches packages matching `query`, sorted by trust tier descending, then id and version descending.
    pub fn search(&self, query: &SearchQuery) -> Vec<&AdapterPackageManifest> {
        let text_lower = query.text.as_deref().map(|s| s.to_ascii_lowercase());
        let tag_lower = query.tag.as_deref().map(|s| s.to_ascii_lowercase());
        let schema_lower = query.schema.as_deref().map(|s| s.to_ascii_lowercase());

        let mut results: Vec<&AdapterPackageManifest> = self
            .packages
            .iter()
            .filter(|pkg| {
                if !query.include_revoked && self.is_revoked(pkg) {
                    return false;
                }
                if let Some(tier) = query.trust_tier {
                    if pkg.trust_tier != tier {
                        return false;
                    }
                }
                if let Some(runtime) = query.runtime {
                    if pkg.runtime != runtime {
                        return false;
                    }
                }
                if let Some(ref tag) = tag_lower {
                    if !pkg.tags.iter().any(|t| t.to_ascii_lowercase() == *tag) {
                        return false;
                    }
                }
                if let Some(ref schema) = schema_lower {
                    let matches_schema = pkg
                        .manifest
                        .schemas_emitted
                        .iter()
                        .chain(pkg.manifest.schemas_accepted.iter())
                        .any(|s| {
                            let full = s.as_str().to_ascii_lowercase();
                            let fam = s.family().to_ascii_lowercase();
                            full == *schema || fam == *schema
                        });
                    if !matches_schema {
                        return false;
                    }
                }
                if let Some(ref needle) = text_lower {
                    let in_id = pkg.id.to_ascii_lowercase().contains(needle);
                    let in_name = pkg.manifest.name.to_ascii_lowercase().contains(needle);
                    let in_desc = pkg.description.to_ascii_lowercase().contains(needle);
                    let in_tags = pkg
                        .tags
                        .iter()
                        .any(|t| t.to_ascii_lowercase().contains(needle));
                    if !(in_id || in_name || in_desc || in_tags) {
                        return false;
                    }
                }
                true
            })
            .collect();

        results.sort_by(|a, b| {
            b.trust_tier
                .cmp(&a.trust_tier)
                .then_with(|| a.id.cmp(&b.id))
                .then_with(|| b.version.cmp(&a.version))
        });
        results
    }
}
