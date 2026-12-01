//! Deterministic package verification engine.
//!
//! Enforces every automated zero-human-review gate:
//! 1. Package metadata, semver alignment, and provenance validation
//! 2. Signed revocation list rollback floor, mandatory expiration, and instant kill-switch check
//! 3. Artifact SHA-256 digest and byte-length verification
//! 4. Strict Ed25519 signature and fail-closed key role/trust-tier authorization
//! 5. Core `AdapterManifest` validation and Exfiltration Triangle enforcement
//! 6. Local-only CIDR and normalized egress host safety verification (blocking IPv4/IPv6 cloud IMDS
//!    while permitting RFC 1918/ULA/loopback and explicit mDNS/SSDP discovery multicast CIDRs)
//! 7. WebAssembly binary magic, format, and strict allowlist import verification

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use chrono::{DateTime, Utc};
use semver::Version;
use serde::{Deserialize, Serialize};
use totem_core::{EgressRule, ManifestError, SandboxCapability, SecretMode};

use crate::crypto::{constant_time_eq, sha256_hex, TrustedKeyRing};
use crate::error::RegistryError;
use crate::manifest::{AdapterPackageManifest, RevocationList, RuntimeKind, TrustTier};
use crate::wasm::{inspect_and_verify_wasm, WasmBinaryFormat, WasmImport};

/// AWS/cloud IPv4 Instance Metadata Service (IMDS) address (always forbidden).
const IPV4_IMDS: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);

/// AWS IPv6 Instance Metadata Service (IMDS) address `fd00:ec2::254` (always forbidden).
const IPV6_IMDS: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Explicit IPv4 mDNS multicast discovery endpoint (`224.0.0.251/32`).
const IPV4_MDNS_MULTICAST: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);

/// Explicit IPv4 SSDP multicast discovery endpoint (`239.255.255.250/32`).
const IPV4_SSDP_MULTICAST: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

/// Explicit IPv6 mDNS multicast discovery endpoint (`ff02::fb/128`).
const IPV6_MDNS_MULTICAST: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x00fb);

/// Explicit IPv6 SSDP multicast discovery endpoint (`ff02::c/128`).
const IPV6_SSDP_MULTICAST: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x000c);

/// Detailed audit report returned when a package passes all verification gates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub adapter_id: String,
    pub version: Version,
    pub trust_tier: TrustTier,
    pub runtime: RuntimeKind,
    pub verified_sha256: String,
    pub artifact_bytes: u64,
    pub signer_key_id: String,
    pub revocation_list_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_format: Option<WasmBinaryFormat>,
    #[serde(default)]
    pub wasm_imports: Vec<WasmImport>,
    #[serde(default)]
    pub checks_passed: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Deterministically verifies a packaged adapter against its binary bytes, trusted keys,
/// and signed revocation list using `min_list_version = 1` and current UTC time.
pub fn verify_package(
    pkg: &AdapterPackageManifest,
    artifact_bytes: &[u8],
    trusted_keys: &TrustedKeyRing,
    revocations: &RevocationList,
) -> Result<VerificationReport, RegistryError> {
    verify_package_with_floor(pkg, artifact_bytes, trusted_keys, revocations, 1)
}

/// Deterministically verifies a packaged adapter enforcing a monotone `min_list_version`
/// rollback floor on `revocations` at the current UTC time.
pub fn verify_package_with_floor(
    pkg: &AdapterPackageManifest,
    artifact_bytes: &[u8],
    trusted_keys: &TrustedKeyRing,
    revocations: &RevocationList,
    min_list_version: u64,
) -> Result<VerificationReport, RegistryError> {
    verify_package_at(
        pkg,
        artifact_bytes,
        trusted_keys,
        revocations,
        min_list_version,
        Utc::now(),
    )
}

/// Deterministically verifies a packaged adapter at an explicit `min_list_version` floor
/// and UTC timestamp `now`.
pub fn verify_package_at(
    pkg: &AdapterPackageManifest,
    artifact_bytes: &[u8],
    trusted_keys: &TrustedKeyRing,
    revocations: &RevocationList,
    min_list_version: u64,
    now: DateTime<Utc>,
) -> Result<VerificationReport, RegistryError> {
    let mut checks_passed = Vec::new();
    let mut warnings = Vec::new();

    if artifact_bytes.is_empty() {
        return Err(RegistryError::EmptyArtifact);
    }

    // 1. Validate package metadata, semver alignment, provenance, and fingerprints.
    pkg.validate_metadata()?;
    checks_passed.push("metadata_and_provenance".to_string());

    // 2. Verify revocation list rollback floor, mandatory expiration, and Ed25519 signature.
    revocations.verify(trusted_keys, min_list_version, now)?;
    checks_passed.push("revocation_list_signature_and_floor".to_string());

    // 3. Compute actual artifact digest and run instant revocation kill-switch check
    //    against BOTH declared digest and actual artifact digest.
    let actual_sha256 = sha256_hex(artifact_bytes);
    if let Some(entry) = revocations.check_package(pkg, Some(&actual_sha256)) {
        return Err(RegistryError::Revoked {
            adapter_id: pkg.id.clone(),
            version: pkg.version.to_string(),
            reason: entry.reason.clone(),
            advisory_id: entry.advisory_id.clone(),
        });
    }
    checks_passed.push("revocation_kill_switch".to_string());

    // 4. Verify artifact byte length (if declared) and SHA-256 digest.
    let actual_len = artifact_bytes.len() as u64;
    if let Some(expected_len) = pkg.artifact_size_bytes {
        if expected_len != actual_len {
            return Err(RegistryError::ArtifactSizeMismatch {
                expected: expected_len,
                actual: actual_len,
            });
        }
    }
    if !constant_time_eq(pkg.artifact_sha256.as_bytes(), actual_sha256.as_bytes()) {
        return Err(RegistryError::DigestMismatch {
            expected: pkg.artifact_sha256.clone(),
            actual: actual_sha256,
        });
    }
    checks_passed.push("sha256_digest".to_string());

    // 5. Verify strict Ed25519 signature and fail-closed key role/trust-tier authorization.
    let sig_envelope = pkg.verify_signature(trusted_keys, now)?;
    checks_passed.push("ed25519_signature".to_string());

    // 6. Validate totem-core AdapterManifest (including Exfiltration Triangle invariant)
    //    plus strict LocalOnly CIDR and normalized HostPattern safety checks.
    validate_manifest_and_sandbox(pkg)?;
    checks_passed.push("core_manifest_and_exfiltration_triangle".to_string());

    // 7. Validate runtime binary (WASM magic + section parse + allowlist import checks).
    let (wasm_format, wasm_imports) = match pkg.runtime {
        RuntimeKind::WasmComponent => {
            let inspection = inspect_and_verify_wasm(artifact_bytes, &pkg.manifest.sandbox)?;
            checks_passed.push("wasm_magic_and_import_allowlist".to_string());
            (Some(inspection.format), inspection.imports)
        }
        RuntimeKind::SandboxedProcess => {
            warnings.push(
                "sandboxed_process runtime requires host OS sandbox isolation at launch"
                    .to_string(),
            );
            checks_passed.push("sandboxed_process_artifact_present".to_string());
            (None, Vec::new())
        }
    };

    if pkg.trust_tier == TrustTier::LocalUnverified {
        warnings.push(
            "package is marked local_unverified; do not install from remote registries".to_string(),
        );
    }

    Ok(VerificationReport {
        adapter_id: pkg.id.clone(),
        version: pkg.version.clone(),
        trust_tier: pkg.trust_tier,
        runtime: pkg.runtime,
        verified_sha256: actual_sha256,
        artifact_bytes: actual_len,
        signer_key_id: sig_envelope.key_id.clone(),
        revocation_list_version: revocations.list_version,
        wasm_format,
        wasm_imports,
        checks_passed,
        warnings,
    })
}

fn validate_manifest_and_sandbox(pkg: &AdapterPackageManifest) -> Result<(), RegistryError> {
    // 1. Run registry-level strict CIDR and normalized host checks first so IPv4/IPv6 IMDS,
    //    IPv4-mapped IPv6 bypasses, and public CIDRs produce precise registry errors.
    let first_direct_secret = pkg.manifest.sandbox.iter().find_map(|cap| match cap {
        SandboxCapability::Secret(SecretMode::DirectLocalOnly { handle }) => Some(handle.as_str()),
        _ => None,
    });

    for cap in &pkg.manifest.sandbox {
        match cap {
            SandboxCapability::Egress(EgressRule::LocalOnly { cidrs }) => {
                for cidr in cidrs {
                    if let Err(reason) = validate_local_only_cidr(cidr) {
                        if let Some(secret_handle) = first_direct_secret {
                            return Err(RegistryError::ExfiltrationTriangleViolation {
                                secret_handle: secret_handle.to_string(),
                                egress: format!("unsafe local_only CIDR '{cidr}': {reason}"),
                            });
                        }
                        return Err(RegistryError::UnsafeLocalEgressCidr {
                            cidr: cidr.clone(),
                            reason,
                        });
                    }
                }
            }
            SandboxCapability::Egress(EgressRule::HostPattern { hosts }) => {
                for host in hosts {
                    validate_host_pattern(host)?;
                }
            }
            _ => {}
        }
    }

    // 2. Delegate full core manifest validation (name, version, principal_kind, Exfiltration
    //    Triangle, and core CIDR rules). Strip only the four explicitly allowlisted local
    //    multicast discovery /32 or /128 endpoints (already verified above) so discovery
    //    adapters declaring mDNS/SSDP multicast CIDRs pass core's unicast-only CIDR filter.
    let mut core_manifest = pkg.manifest.clone();
    for cap in &mut core_manifest.sandbox {
        if let SandboxCapability::Egress(EgressRule::LocalOnly { cidrs }) = cap {
            cidrs.retain(|c| !is_explicit_discovery_multicast_cidr(c));
        }
    }

    if let Err(err) = core_manifest.validate() {
        return match err {
            ManifestError::ExfiltrationTriangleViolation {
                secret_handle,
                egress,
            } => Err(RegistryError::ExfiltrationTriangleViolation {
                secret_handle,
                egress,
            }),
            other => Err(RegistryError::CoreManifest(other)),
        };
    }

    Ok(())
}

fn is_explicit_discovery_multicast_cidr(cidr: &str) -> bool {
    let Some((ip_str, prefix_str)) = cidr.trim().split_once('/') else {
        return false;
    };
    let ip_clean = ip_str
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(ip_str.trim());
    let Ok(ip) = ip_clean.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.trim().parse::<u8>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => prefix == 32 && (v4 == IPV4_MDNS_MULTICAST || v4 == IPV4_SSDP_MULTICAST),
        IpAddr::V6(v6) => {
            prefix == 128 && (v6 == IPV6_MDNS_MULTICAST || v6 == IPV6_SSDP_MULTICAST)
        }
    }
}

/// Validates and normalizes an internet egress host pattern, blocking malformed values,
/// local/loopback/link-local targets, and IPv4/IPv6 cloud metadata endpoints.
pub fn validate_host_pattern(host: &str) -> Result<(), RegistryError> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.contains('/')
    {
        return Err(RegistryError::CoreManifest(ManifestError::Invalid(format!(
            "invalid egress host pattern '{host}'"
        ))));
    }

    // Normalize optional surrounding IPv6 brackets and trailing DNS dot.
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let normalized = unbracketed.trim_end_matches('.').to_ascii_lowercase();

    if normalized.is_empty() {
        return Err(RegistryError::CoreManifest(ManifestError::Invalid(format!(
            "invalid egress host pattern '{host}'"
        ))));
    }

    // Block well-known local and cloud metadata hostnames.
    if matches!(
        normalized.as_str(),
        "localhost"
            | "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) || normalized.ends_with(".localhost")
    {
        return Err(RegistryError::UnsafeLocalEgressCidr {
            cidr: normalized,
            reason: "local or cloud metadata hostname is forbidden in internet egress rules"
                .to_string(),
        });
    }

    // If the host is an IP literal (IPv4, IPv6, or IPv4-mapped IPv6), check against
    // IMDS, loopback, unspecified, and link-local addresses.
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        validate_internet_ip_literal(ip, &normalized)?;
        return Ok(());
    }

    // Reject ambiguous numeric/hex/octal IPv4 encodings (e.g. `2852039166`, `0xa9fea9fe`,
    // `0251.0376.0251.0376`) that bypass standard dotted-quad parsing.
    if looks_like_non_canonical_numeric_ip(&normalized) {
        return Err(RegistryError::CoreManifest(ManifestError::Invalid(format!(
            "non-canonical numeric IP encoding '{host}' is forbidden in egress rules"
        ))));
    }

    // Reject unexpected colons in non-IPv6 hostnames (e.g. embedded ports).
    if normalized.contains(':') {
        return Err(RegistryError::CoreManifest(ManifestError::Invalid(format!(
            "host pattern '{host}' must not contain a port or malformed IPv6 literal"
        ))));
    }

    Ok(())
}

fn validate_internet_ip_literal(ip: IpAddr, raw: &str) -> Result<(), RegistryError> {
    match ip {
        IpAddr::V4(v4) => validate_internet_ipv4_literal(v4, raw),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return validate_internet_ipv4_literal(mapped, raw);
            }
            if v6 == IPV6_IMDS {
                return Err(RegistryError::UnsafeLocalEgressCidr {
                    cidr: format!("{v6}/128"),
                    reason: "IPv6 cloud metadata address fd00:ec2::254 is forbidden in egress rules"
                        .to_string(),
                });
            }
            if v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return Err(RegistryError::UnsafeLocalEgressCidr {
                    cidr: format!("{v6}/128"),
                    reason: format!(
                        "loopback, unspecified, or link-local IPv6 literal '{raw}' is forbidden in internet egress rules"
                    ),
                });
            }
            Ok(())
        }
    }
}

fn validate_internet_ipv4_literal(v4: Ipv4Addr, raw: &str) -> Result<(), RegistryError> {
    if v4 == IPV4_IMDS {
        return Err(RegistryError::UnsafeLocalEgressCidr {
            cidr: "169.254.169.254/32".to_string(),
            reason: "cloud metadata address 169.254.169.254 is forbidden in egress rules"
                .to_string(),
        });
    }
    if v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() {
        return Err(RegistryError::UnsafeLocalEgressCidr {
            cidr: format!("{v4}/32"),
            reason: format!(
                "loopback, unspecified, or link-local IPv4 literal '{raw}' is forbidden in internet egress rules"
            ),
        });
    }
    Ok(())
}

fn looks_like_non_canonical_numeric_ip(host: &str) -> bool {
    let candidate = host.strip_prefix("*.").unwrap_or(host);
    let labels: Vec<&str> = candidate.split('.').collect();
    if labels.is_empty() || labels.len() > 4 {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && (label.bytes().all(|b| b.is_ascii_digit())
                || label
                    .strip_prefix("0x")
                    .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())))
    })
}

/// Validates that `cidr` is strictly within local/private/loopback address space
/// or an explicit mDNS/SSDP discovery multicast endpoint (`224.0.0.251/32`,
/// `239.255.255.250/32`, `ff02::fb/128`, `ff02::c/128`), and never overlaps
/// IPv4 (`169.254.169.254`) or IPv6 (`fd00:ec2::254`) cloud metadata addresses.
pub fn validate_local_only_cidr(cidr: &str) -> Result<(), String> {
    let (ip_str, prefix_str) = cidr
        .trim()
        .split_once('/')
        .ok_or_else(|| "must be formatted as <ip>/<prefix_len>".to_string())?;
    let ip_clean = ip_str
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(ip_str.trim());
    let ip: IpAddr = ip_clean
        .parse()
        .map_err(|e| format!("invalid IP address '{ip_str}': {e}"))?;
    let prefix: u8 = prefix_str
        .trim()
        .parse()
        .map_err(|e| format!("invalid prefix length '{prefix_str}': {e}"))?;

    match ip {
        IpAddr::V4(v4) => validate_local_ipv4_cidr(v4, prefix),
        IpAddr::V6(v6) => validate_local_ipv6_cidr(v6, prefix),
    }
}

fn validate_local_ipv4_cidr(ip: Ipv4Addr, prefix: u8) -> Result<(), String> {
    if prefix > 32 {
        return Err(format!("IPv4 prefix length {prefix} exceeds 32"));
    }
    if prefix == 0 {
        return Err("0.0.0.0/0 permits public internet egress".to_string());
    }
    let mask: u32 = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    let raw = u32::from(ip);
    let start = raw & mask;
    let end = start | !mask;

    // Cloud instance metadata service (IMDS) IP must never be reachable.
    let imds = u32::from(IPV4_IMDS);
    if start <= imds && imds <= end {
        return Err("CIDR covers cloud metadata address 169.254.169.254".to_string());
    }

    // Permit exact /32 mDNS and SSDP multicast discovery CIDRs.
    if prefix == 32 && (ip == IPV4_MDNS_MULTICAST || ip == IPV4_SSDP_MULTICAST) {
        return Ok(());
    }

    // Permitted local ranges: RFC 1918 private + loopback.
    let local_ranges: &[(u32, u32)] = &[
        (
            u32::from(Ipv4Addr::new(10, 0, 0, 0)),
            u32::from(Ipv4Addr::new(10, 255, 255, 255)),
        ),
        (
            u32::from(Ipv4Addr::new(172, 16, 0, 0)),
            u32::from(Ipv4Addr::new(172, 31, 255, 255)),
        ),
        (
            u32::from(Ipv4Addr::new(192, 168, 0, 0)),
            u32::from(Ipv4Addr::new(192, 168, 255, 255)),
        ),
        (
            u32::from(Ipv4Addr::new(127, 0, 0, 0)),
            u32::from(Ipv4Addr::new(127, 255, 255, 255)),
        ),
    ];

    let contained = local_ranges
        .iter()
        .any(|&(range_start, range_end)| start >= range_start && end <= range_end);
    if !contained {
        return Err(
            "CIDR extends outside RFC 1918 private, loopback, or explicit mDNS/SSDP discovery multicast endpoints"
                .to_string(),
        );
    }

    Ok(())
}

fn validate_local_ipv6_cidr(ip: Ipv6Addr, prefix: u8) -> Result<(), String> {
    if prefix > 128 {
        return Err(format!("IPv6 prefix length {prefix} exceeds 128"));
    }
    if prefix == 0 {
        return Err("::/0 permits public internet egress".to_string());
    }

    // Reject IPv4-mapped IPv6 addresses masquerading inside LocalOnly CIDRs unless
    // checked strictly as IPv4 (preventing ::ffff:169.254.169.254 bypasses).
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        if prefix < 96 {
            return Err("IPv4-mapped IPv6 CIDR prefix must be >= 96".to_string());
        }
        return validate_local_ipv4_cidr(mapped_v4, prefix - 96);
    }

    let mask: u128 = u128::MAX
        .checked_shl(128 - u32::from(prefix))
        .unwrap_or(0);
    let raw = u128::from(ip);
    let start = raw & mask;
    let end = start | !mask;

    // AWS IPv6 cloud metadata address fd00:ec2::254 must never be reachable.
    let ipv6_imds = u128::from(IPV6_IMDS);
    if start <= ipv6_imds && ipv6_imds <= end {
        return Err("CIDR covers IPv6 cloud metadata address fd00:ec2::254".to_string());
    }

    // Permit exact /128 IPv6 mDNS and SSDP multicast discovery endpoints.
    if prefix == 128 && (ip == IPV6_MDNS_MULTICAST || ip == IPV6_SSDP_MULTICAST) {
        return Ok(());
    }

    let is_loopback = start == 1 && end == 1; // ::1/128
    let ula_start = u128::from(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0));
    let ula_end = u128::from(Ipv6Addr::new(
        0xfdff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
    ));
    let ll_start = u128::from(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0));
    let ll_end = u128::from(Ipv6Addr::new(
        0xfebf, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
    ));

    let is_ula = start >= ula_start && end <= ula_end;
    let is_link_local = start >= ll_start && end <= ll_end;

    if !(is_loopback || is_ula || is_link_local) {
        return Err(
            "IPv6 CIDR extends outside loopback (::1), ULA (fc00::/7), link-local (fe80::/10), or explicit mDNS/SSDP discovery multicast endpoints"
                .to_string(),
        );
    }

    Ok(())
}
