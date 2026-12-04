//! `totem-registry`: Adapter Marketplace Registry & Zero-Human-Review Verification Engine for Totem.
//!
//! Enables thousands of community adapters with automated per-version security gates:
//! - **Signed Registry Index & Package Bundle Spec** ([`AdapterPackageManifest`], [`RevocationList`],
//!   [`RegistryIndex`], [`ProvenanceAttestation`], [`DiscoveryFingerprint`])
//! - **Deterministic Verification Engine** ([`verify_package`], [`verify_package_at`]):
//!   SHA-256 digesting, strict Ed25519 signatures, signed revocation kill-switches,
//!   `totem-core` Exfiltration Triangle enforcement, safe local-CIDR validation, and
//!   WebAssembly binary magic & sandbox import inspection
//! - **Capability-Diff Engine** ([`diff_capabilities`], [`diff_capabilities_with_schemas`],
//!   [`diff_package_capabilities`]): classifies every version bump into
//!   [`CapabilityChangeLevel::SafePatch`], [`CapabilityChangeLevel::MinorExpansion`], or
//!   [`CapabilityChangeLevel::EscalationRequired`]
//! - **Auto-Discovery Matcher** ([`match_discovery`]): recommends community adapters from
//!   mDNS, SSDP, USB VID:PID, and BLE discovery fingerprints.

pub mod crypto;
pub mod diff;
pub mod discovery;
pub mod error;
pub mod manifest;
pub mod verify;
pub mod wasm;

pub use crypto::{
    canonical_json_bytes, constant_time_eq, domain_signing_message, sha256_hex,
    validate_sha256_hex, KeyRole, SignatureEnvelope, SigningKeyPair, TrustedKey, TrustedKeyRing,
    VerificationContext, ALGORITHM_ED25519, DOMAIN_INDEX_V1, DOMAIN_PACKAGE_V1,
    DOMAIN_REVOCATION_LIST_V1,
};
pub use diff::{
    diff_capabilities, diff_capabilities_with_schemas, diff_package_capabilities,
    CapabilityChange, CapabilityChangeLevel, CapabilityDiffReport, ChangeCategory,
};
pub use discovery::{
    glob_match_ci, match_discovery, match_discovery_in_packages, parse_discovery_shorthand,
    AdapterSuggestion,
};
pub use error::RegistryError;
pub use manifest::{
    validate_package_id, AdapterPackageManifest, DiscoveryFingerprint, ProvenanceAttestation,
    RegistryIndex, RevocationEntry, RevocationList, RevocationSeverity, RuntimeKind, SearchQuery,
    TrustTier, DEFAULT_METADATA_TTL_DAYS,
};
pub use verify::{
    validate_host_pattern, validate_local_only_cidr, verify_package, verify_package_at,
    verify_package_with_floor, VerificationReport,
};
pub use wasm::{
    inspect_and_verify_wasm, CoreImportNeeds, WasmBinaryFormat, WasmImport, WasmInspection,
    HOST_LINKED_CORE_IMPORTS, HOST_LINKED_WIT_INTERFACES, WASM_MAGIC,
};
