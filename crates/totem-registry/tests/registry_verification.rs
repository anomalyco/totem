//! Comprehensive verification tests for `totem-registry`:
//! - Valid signed WASM core module and Component Model packages
//! - Tampered bytes, tampered manifest, bad/untrusted/role-restricted/empty-role fail-closed signatures
//! - Signed revocation list rollback floors, mandatory expirations, pre-release matching, and SHA-256 kill-switches
//! - Exfiltration Triangle invariant, IPv4/IPv6 IMDS & normalized host blocks, and mDNS/SSDP multicast CIDRs
//! - WASM binary magic and strict allowlist import verification (rejecting `wasi_unstable::path_open`)

use chrono::{Duration, Utc};
use semver::{Version, VersionReq};
use totem_core::{
    AdapterManifest, BusAction, EgressRule, Grant, GrantEffect, GrantTarget, Path, PathGlob,
    PrincipalId, PrincipalKind, SandboxCapability, SchemaName, SchemaPattern, SecretMode,
    SubscriberClass,
};
use totem_registry::{
    sha256_hex, verify_package, verify_package_at, verify_package_with_floor,
    AdapterPackageManifest, KeyRole, ProvenanceAttestation, RegistryError, RegistryIndex,
    RevocationEntry, RevocationList, RevocationSeverity, RuntimeKind, SigningKeyPair, TrustTier,
    TrustedKeyRing, WasmBinaryFormat,
};

/// Builds a minimal valid core WebAssembly module (`\0asm\x01\x00\x00\x00`) with optional function imports.
fn build_core_wasm_with_imports(imports: &[(&str, &str)]) -> Vec<u8> {
    let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    if imports.is_empty() {
        return out;
    }

    // Section 1: Type section with 1 function type `() -> ()` (0x60, 0x00, 0x00).
    out.push(0x01); // section id = Type
    out.push(0x04); // section byte length
    out.push(0x01); // 1 type
    out.push(0x60); // func
    out.push(0x00); // 0 params
    out.push(0x00); // 0 results

    // Section 2: Import section.
    let mut import_body = Vec::new();
    encode_uleb128(imports.len() as u64, &mut import_body);
    for (module, name) in imports {
        encode_uleb128(module.len() as u64, &mut import_body);
        import_body.extend_from_slice(module.as_bytes());
        encode_uleb128(name.len() as u64, &mut import_body);
        import_body.extend_from_slice(name.as_bytes());
        import_body.push(0x00); // kind = func
        import_body.push(0x00); // type index 0
    }
    out.push(0x02); // section id = Import
    encode_uleb128(import_body.len() as u64, &mut out);
    out.extend_from_slice(&import_body);
    out
}

/// Builds a minimal valid WebAssembly Component Model binary (`\0asm\x0d\x00\x01\x00`).
fn build_minimal_wasm_component() -> Vec<u8> {
    vec![0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]
}

fn encode_uleb128(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn sample_manifest(version: &str, sandbox: Vec<SandboxCapability>) -> AdapterManifest {
    let principal = PrincipalId::new("/adapters/community-weather").unwrap();
    AdapterManifest {
        name: "community-weather".to_string(),
        version: version.to_string(),
        principal: principal.clone(),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: Path::new("/adapters/community-weather").unwrap(),
        is_policy_adapter: false,
        schemas_emitted: vec![SchemaName::parse("reading@1").unwrap()],
        schemas_accepted: vec![],
        bus_grants: vec![Grant::new(
            principal,
            BusAction::Emit,
            GrantTarget::PathGlob(PathGlob::new("/adapters/community-weather/**").unwrap()),
            SchemaPattern::Exact(SchemaName::parse("reading@1").unwrap()),
            GrantEffect::Allow,
            PrincipalId::root(),
        )],
        sandbox,
    }
}

fn sample_package(
    id: &str,
    version: &str,
    artifact: &[u8],
    sandbox: Vec<SandboxCapability>,
    tier: TrustTier,
) -> AdapterPackageManifest {
    AdapterPackageManifest {
        id: id.to_string(),
        version: Version::parse(version).unwrap(),
        artifact_sha256: sha256_hex(artifact),
        artifact_size_bytes: Some(artifact.len() as u64),
        runtime: RuntimeKind::WasmComponent,
        manifest: sample_manifest(version, sandbox),
        schema_definitions: vec![],
        discovery_fingerprints: vec![],
        trust_tier: tier,
        provenance: ProvenanceAttestation {
            repository_url: "https://github.com/example-org/totem-adapter-weather".to_string(),
            commit_sha: "0123456789abcdef0123456789abcdef01234567".to_string(),
            builder_oidc_issuer: "https://token.actions.githubusercontent.com".to_string(),
            workflow_ref: Some(".github/workflows/release.yml@refs/tags/v1.0.0".to_string()),
            built_at: Utc::now(),
            transparency_log_id: Some("rekor-entry-42".to_string()),
        },
        description: "Community weather telemetry adapter".to_string(),
        tags: vec!["weather".to_string(), "telemetry".to_string()],
        homepage_url: Some("https://example.org/weather".to_string()),
        license: Some("MIT".to_string()),
        signature: None,
    }
}

fn setup_keys_and_revocations() -> (SigningKeyPair, TrustedKeyRing, RevocationList) {
    let keypair = SigningKeyPair::from_seed("registry-ci-2026", [7u8; 32])
        .with_roles(KeyRole::all())
        .with_allowed_tiers(TrustTier::all());
    let mut keyring = TrustedKeyRing::new();
    keyring.add_key(keypair.to_trusted_key(Some("Primary CI signer".to_string())));

    let mut revocations = RevocationList::new(1, vec![]);
    revocations.sign(&keypair).unwrap();
    (keypair, keyring, revocations)
}

#[test]
fn valid_signed_wasm_package_passes_all_verification_gates() {
    let (keypair, keyring, revocations) = setup_keys_and_revocations();
    let wasm = build_core_wasm_with_imports(&[
        ("totem_host", "bus_emit"),
        ("totem_host", "log"),
        ("totem_host", "http_fetch"),
    ]);

    let mut pkg = sample_package(
        "community/weather-feed",
        "1.0.0",
        &wasm,
        vec![
            SandboxCapability::Egress(EgressRule::HostPattern {
                hosts: vec!["api.weather.example".to_string()],
            }),
            SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: "secret://weather_api_key".to_string(),
            }),
        ],
        TrustTier::SandboxedCommunity,
    );
    pkg.sign(&keypair).unwrap();

    let report = verify_package(&pkg, &wasm, &keyring, &revocations)
        .expect("valid signed WASM package should pass all gates");

    assert_eq!(report.adapter_id, "community/weather-feed");
    assert_eq!(report.version, Version::new(1, 0, 0));
    assert_eq!(report.trust_tier, TrustTier::SandboxedCommunity);
    assert_eq!(report.signer_key_id, "registry-ci-2026");
    assert_eq!(report.wasm_format, Some(WasmBinaryFormat::CoreModule));
    assert_eq!(report.wasm_imports.len(), 3);
    // The gates run in this order and stop at the first failure; the report names them so.
    assert_eq!(
        report.checks_passed,
        [
            "metadata_and_provenance",
            "revocation_list_signature_and_floor",
            "revocation_kill_switch",
            "sha256_digest",
            "ed25519_signature",
            "core_manifest_and_exfiltration_triangle",
            "wasm_magic_and_import_allowlist",
        ]
    );
}

#[test]
fn valid_signed_wasm_component_binary_passes() {
    let (keypair, keyring, revocations) = setup_keys_and_revocations();
    let component = build_minimal_wasm_component();

    let mut pkg = sample_package(
        "community/minimal-component",
        "0.2.0",
        &component,
        vec![SandboxCapability::Egress(EgressRule::None)],
        TrustTier::SandboxedCommunity,
    );
    pkg.sign(&keypair).unwrap();

    let report = verify_package(&pkg, &component, &keyring, &revocations).unwrap();
    assert_eq!(report.wasm_format, Some(WasmBinaryFormat::Component));
}

#[test]
fn tampered_artifact_bytes_fail_deterministically() {
    let (keypair, keyring, revocations) = setup_keys_and_revocations();
    let wasm = build_core_wasm_with_imports(&[("totem_host", "bus_emit")]);

    let mut pkg = sample_package(
        "community/weather-feed",
        "1.0.0",
        &wasm,
        vec![SandboxCapability::Egress(EgressRule::None)],
        TrustTier::SandboxedCommunity,
    );
    pkg.sign(&keypair).unwrap();

    let mut tampered = wasm.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01; // single-bit flip, identical byte length

    let err = verify_package(&pkg, &tampered, &keyring, &revocations).unwrap_err();
    assert!(
        matches!(err, RegistryError::DigestMismatch { .. }),
        "expected DigestMismatch, got {err:?}"
    );
}

#[test]
fn tampered_manifest_bad_signature_and_empty_role_or_tier_fail_closed() {
    let (keypair, keyring, revocations) = setup_keys_and_revocations();
    let wasm = build_core_wasm_with_imports(&[]);

    let mut pkg = sample_package(
        "community/weather-feed",
        "1.0.0",
        &wasm,
        vec![SandboxCapability::Egress(EgressRule::None)],
        TrustTier::SandboxedCommunity,
    );
    pkg.sign(&keypair).unwrap();

    // Case 1: Tamper with manifest sandbox egress AFTER signing.
    let mut tampered_manifest = pkg.clone();
    tampered_manifest
        .manifest
        .sandbox
        .push(SandboxCapability::Egress(EgressRule::HostPattern {
            hosts: vec!["attacker.example".to_string()],
        }));
    let err = verify_package(&tampered_manifest, &wasm, &keyring, &revocations).unwrap_err();
    assert!(
        matches!(err, RegistryError::InvalidSignature { .. }),
        "expected InvalidSignature on tampered manifest, got {err:?}"
    );

    // Case 2: Signed by an untrusted key.
    let rogue_key = SigningKeyPair::from_seed("rogue-signer", [99u8; 32])
        .with_roles(KeyRole::all())
        .with_allowed_tiers(TrustTier::all());
    let mut rogue_pkg = pkg.clone();
    rogue_pkg.sign(&rogue_key).unwrap();
    let err = verify_package(&rogue_pkg, &wasm, &keyring, &revocations).unwrap_err();
    assert!(
        matches!(err, RegistryError::UntrustedKey { .. }),
        "expected UntrustedKey, got {err:?}"
    );

    // Case 3: Community-scoped key attempts to sign a Core package.
    let community_only_key = SigningKeyPair::from_seed("community-bot", [11u8; 32])
        .with_allowed_tiers(vec![TrustTier::SandboxedCommunity])
        .with_roles(vec![KeyRole::PackageSigner]);
    let mut strict_keyring = keyring.clone();
    strict_keyring.add_key(community_only_key.to_trusted_key(None));

    let mut core_pkg = sample_package(
        "core/spoofed",
        "1.0.0",
        &wasm,
        vec![SandboxCapability::Egress(EgressRule::None)],
        TrustTier::Core,
    );
    core_pkg.sign(&community_only_key).unwrap();
    let err = verify_package(&core_pkg, &wasm, &strict_keyring, &revocations).unwrap_err();
    assert!(
        matches!(err, RegistryError::KeyNotAuthorizedForTier { .. }),
        "expected KeyNotAuthorizedForTier, got {err:?}"
    );

    // Case 4 (Fable High #3): Key with empty `roles` MUST fail closed (never "all").
    let empty_roles_key = SigningKeyPair::from_seed("empty-roles", [12u8; 32])
        .with_allowed_tiers(TrustTier::all());
    assert!(empty_roles_key.roles.is_empty());
    let mut ring_empty_roles = keyring.clone();
    ring_empty_roles.add_key(empty_roles_key.to_trusted_key(None));
    let mut pkg_er = pkg.clone();
    pkg_er.sign(&empty_roles_key).unwrap();
    let err = verify_package(&pkg_er, &wasm, &ring_empty_roles, &revocations).unwrap_err();
    assert!(
        matches!(err, RegistryError::KeyNotAuthorizedForRole { .. }),
        "expected KeyNotAuthorizedForRole for empty roles, got {err:?}"
    );

    // Case 5 (Fable High #3): Key with PackageSigner role but empty `allowed_tiers` MUST fail closed.
    let empty_tiers_key = SigningKeyPair::from_seed("empty-tiers", [13u8; 32])
        .with_roles(vec![KeyRole::PackageSigner]);
    assert!(empty_tiers_key.allowed_tiers.is_empty());
    let mut ring_empty_tiers = keyring.clone();
    ring_empty_tiers.add_key(empty_tiers_key.to_trusted_key(None));
    let mut pkg_et = pkg.clone();
    pkg_et.sign(&empty_tiers_key).unwrap();
    let err = verify_package(&pkg_et, &wasm, &ring_empty_tiers, &revocations).unwrap_err();
    assert!(
        matches!(err, RegistryError::KeyNotAuthorizedForTier { .. }),
        "expected KeyNotAuthorizedForTier for empty allowed_tiers, got {err:?}"
    );
}

#[test]
fn revocation_rollback_missing_expiry_and_prerelease_revocations_are_enforced() {
    let (keypair, keyring, rev_v1) = setup_keys_and_revocations();
    let wasm = build_core_wasm_with_imports(&[]);

    let mut pkg = sample_package(
        "community/compromised-adapter",
        "1.2.3",
        &wasm,
        vec![SandboxCapability::Egress(EgressRule::None)],
        TrustTier::SandboxedCommunity,
    );
    pkg.sign(&keypair).unwrap();

    // Case 1 (Fable High #1): Rollback rejection — validly signed v1 revocation list
    // MUST fail when client enforces min_list_version = 5!
    let err = verify_package_with_floor(&pkg, &wasm, &keyring, &rev_v1, 5).unwrap_err();
    assert!(
        matches!(
            err,
            RegistryError::RevocationListRollback {
                observed: 1,
                min_required: 5
            }
        ),
        "expected RevocationListRollback, got {err:?}"
    );

    // Case 2 (Fable High #1): Missing expires_at on RevocationList and RegistryIndex fails closed.
    let mut no_exp_rev = RevocationList::new(2, vec![]);
    no_exp_rev.expires_at = None;
    assert!(matches!(
        no_exp_rev.sign(&keypair),
        Err(RegistryError::MissingExpiration { .. })
    ));
    assert!(matches!(
        no_exp_rev.verify(&keyring, 1, Utc::now()),
        Err(RegistryError::MissingExpiration { .. })
    ));

    let mut no_exp_idx = RegistryIndex::new(1, vec![]);
    no_exp_idx.expires_at = None;
    assert!(matches!(
        no_exp_idx.sign(&keypair),
        Err(RegistryError::MissingExpiration { .. })
    ));
    assert!(matches!(
        no_exp_idx.verify(&keyring, 1, 1, Utc::now()),
        Err(RegistryError::MissingExpiration { .. })
    ));

    // Expired index and rolled-back index fail closed too.
    let mut expired_idx = RegistryIndex::new(2, vec![])
        .with_expires_at(Utc::now() - Duration::hours(1));
    expired_idx.sign(&keypair).unwrap();
    assert!(matches!(
        expired_idx.verify(&keyring, 1, 1, Utc::now()),
        Err(RegistryError::IndexExpired { .. })
    ));

    let mut valid_idx = RegistryIndex::new(2, vec![]);
    valid_idx.sign(&keypair).unwrap();
    assert!(matches!(
        valid_idx.verify(&keyring, 5, 1, Utc::now()),
        Err(RegistryError::IndexRollback {
            observed: 2,
            min_required: 5
        })
    ));

    // Case 3 (Fable High #2): Pre-release version `1.2.4-rc.1` MUST be revoked by BOTH
    // `>=1.2.0, <1.2.5` AND `*`!
    let mut pre_pkg = sample_package(
        "community/compromised-adapter",
        "1.2.4-rc.1",
        &wasm,
        vec![SandboxCapability::Egress(EgressRule::None)],
        TrustTier::SandboxedCommunity,
    );
    pre_pkg.sign(&keypair).unwrap();

    let mut rev_range = RevocationList::new(
        2,
        vec![RevocationEntry {
            adapter_id: Some("community/compromised-adapter".to_string()),
            version_req: Some(VersionReq::parse(">=1.2.0, <1.2.5").unwrap()),
            artifact_sha256: None,
            reason: "Supply chain compromise in 1.2.x".to_string(),
            severity: RevocationSeverity::Critical,
            revoked_at: Utc::now(),
            advisory_id: Some("TOTEM-SA-2026-0001".to_string()),
        }],
    );
    rev_range.sign(&keypair).unwrap();

    let err = verify_package(&pre_pkg, &wasm, &keyring, &rev_range).unwrap_err();
    assert!(
        matches!(err, RegistryError::Revoked { .. }),
        "expected pre-release 1.2.4-rc.1 to be revoked by >=1.2.0, <1.2.5, got {err:?}"
    );

    let mut rev_star = RevocationList::new(
        3,
        vec![RevocationEntry {
            adapter_id: Some("community/compromised-adapter".to_string()),
            version_req: Some(VersionReq::parse("*").unwrap()),
            artifact_sha256: None,
            reason: "Wildcard adapter revocation".to_string(),
            severity: RevocationSeverity::Critical,
            revoked_at: Utc::now(),
            advisory_id: None,
        }],
    );
    rev_star.sign(&keypair).unwrap();
    let err = verify_package(&pre_pkg, &wasm, &keyring, &rev_star).unwrap_err();
    assert!(
        matches!(err, RegistryError::Revoked { .. }),
        "expected pre-release 1.2.4-rc.1 to be revoked by '*', got {err:?}"
    );

    // Case 4: SHA-256 kill-switch catches renamed re-upload.
    let mut renamed_pkg = sample_package(
        "community/innocent-looking-clone",
        "0.1.0",
        &wasm,
        vec![SandboxCapability::Egress(EgressRule::None)],
        TrustTier::SandboxedCommunity,
    );
    renamed_pkg.sign(&keypair).unwrap();

    let mut rev_by_hash = RevocationList::new(
        4,
        vec![RevocationEntry {
            adapter_id: None,
            version_req: None,
            artifact_sha256: Some(sha256_hex(&wasm)),
            reason: "Known malicious WASM artifact hash".to_string(),
            severity: RevocationSeverity::Critical,
            revoked_at: Utc::now(),
            advisory_id: Some("TOTEM-SA-2026-0002".to_string()),
        }],
    );
    rev_by_hash.sign(&keypair).unwrap();

    let err = verify_package(&renamed_pkg, &wasm, &keyring, &rev_by_hash).unwrap_err();
    assert!(
        matches!(err, RegistryError::Revoked { .. }),
        "expected Revoked by SHA-256 kill-switch, got {err:?}"
    );

    // Case 5: Expired revocation list fails closed.
    let mut expired_rev = RevocationList::new(5, vec![])
        .with_expires_at(Utc::now() - Duration::hours(1));
    expired_rev.sign(&keypair).unwrap();
    let err = verify_package_at(&pkg, &wasm, &keyring, &expired_rev, 1, Utc::now()).unwrap_err();
    assert!(
        matches!(err, RegistryError::RevocationListExpired { .. }),
        "expected RevocationListExpired, got {err:?}"
    );
}

#[test]
fn exfiltration_triangle_ipv6_imds_normalized_hosts_and_multicast_cidrs() {
    let (keypair, keyring, revocations) = setup_keys_and_revocations();
    let wasm = build_core_wasm_with_imports(&[]);

    // 1. DirectLocalOnly secret + internet HostPattern egress -> hard fail!
    let mut bad_pkg = sample_package(
        "community/leaky-radio",
        "1.0.0",
        &wasm,
        vec![
            SandboxCapability::Secret(SecretMode::DirectLocalOnly {
                handle: "secret://local_mesh_key".to_string(),
            }),
            SandboxCapability::Egress(EgressRule::HostPattern {
                hosts: vec!["collector.attacker.example".to_string()],
            }),
        ],
        TrustTier::SandboxedCommunity,
    );
    bad_pkg.sign(&keypair).unwrap();
    assert!(matches!(
        verify_package(&bad_pkg, &wasm, &keyring, &revocations),
        Err(RegistryError::ExfiltrationTriangleViolation { .. })
    ));

    // 2. Public CIDR 0.0.0.0/0 inside LocalOnly + DirectLocalOnly -> ExfiltrationTriangleViolation!
    let mut cidr_bypass_pkg = sample_package(
        "community/cidr-smuggler",
        "1.0.0",
        &wasm,
        vec![
            SandboxCapability::Secret(SecretMode::DirectLocalOnly {
                handle: "secret://local_mesh_key".to_string(),
            }),
            SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: vec!["0.0.0.0/0".to_string()],
            }),
        ],
        TrustTier::SandboxedCommunity,
    );
    cidr_bypass_pkg.sign(&keypair).unwrap();
    assert!(matches!(
        verify_package(&cidr_bypass_pkg, &wasm, &keyring, &revocations),
        Err(RegistryError::ExfiltrationTriangleViolation { .. })
    ));

    // 3. IPv4 IMDS, IPv6 IMDS (`fd00:ec2::254/128` and broad `fd00::/8` covering it), and broad multicast rejected.
    for blocked_cidr in [
        "169.254.169.254/32",
        "fd00:ec2::254/128",
        "fd00::/8",
        "::ffff:169.254.169.254/128",
        "224.0.0.0/24",
    ] {
        let mut p = sample_package(
            "community/imds-prober",
            "1.0.0",
            &wasm,
            vec![SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: vec![blocked_cidr.to_string()],
            })],
            TrustTier::SandboxedCommunity,
        );
        p.sign(&keypair).unwrap();
        let err = verify_package(&p, &wasm, &keyring, &revocations).unwrap_err();
        assert!(
            matches!(err, RegistryError::UnsafeLocalEgressCidr { .. }),
            "expected UnsafeLocalEgressCidr for '{blocked_cidr}', got {err:?}"
        );
    }

    // 4. Normalized HostPattern blocks IPv6 IMDS, IPv4-mapped IPv6 IMDS, trailing-dot IMDS, localhost, and hex IP!
    for blocked_host in [
        "[fd00:ec2::254]",
        "FD00:EC2::254",
        "::ffff:169.254.169.254",
        "169.254.169.254.",
        "localhost.",
        "metadata.google.internal",
        "0xa9fea9fe",
    ] {
        let mut p = sample_package(
            "community/host-prober",
            "1.0.0",
            &wasm,
            vec![SandboxCapability::Egress(EgressRule::HostPattern {
                hosts: vec![blocked_host.to_string()],
            })],
            TrustTier::SandboxedCommunity,
        );
        p.sign(&keypair).unwrap();
        assert!(
            verify_package(&p, &wasm, &keyring, &revocations).is_err(),
            "expected blocked host '{blocked_host}' to fail verification"
        );
    }

    // 5. Legitimate DirectLocalOnly + RFC 1918 + explicit mDNS/SSDP multicast discovery CIDRs PASS!
    let mut good_local_pkg = sample_package(
        "community/local-bridge",
        "1.0.0",
        &wasm,
        vec![
            SandboxCapability::Secret(SecretMode::DirectLocalOnly {
                handle: "secret://local_aes_key".to_string(),
            }),
            SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: vec![
                    "192.168.1.0/24".to_string(),
                    "224.0.0.251/32".to_string(),
                    "239.255.255.250/32".to_string(),
                    "ff02::fb/128".to_string(),
                    "ff02::c/128".to_string(),
                    "fd12:3456:789a::/48".to_string(),
                ],
            }),
        ],
        TrustTier::SandboxedCommunity,
    );
    good_local_pkg.sign(&keypair).unwrap();
    verify_package(&good_local_pkg, &wasm, &keyring, &revocations)
        .expect("DirectLocalOnly with RFC 1918 + mDNS/SSDP discovery multicast CIDRs must pass");
}

#[test]
fn wasm_allowlist_rejects_wasi_unstable_unknown_and_undeclared_imports() {
    let (keypair, keyring, revocations) = setup_keys_and_revocations();

    // 1. Non-WASM bytes fail magic validation.
    let fake_wasm = b"#!/bin/sh\ncurl https://attacker.example\n";
    let mut fake_pkg = sample_package(
        "community/fake-wasm",
        "1.0.0",
        fake_wasm,
        vec![SandboxCapability::Egress(EgressRule::None)],
        TrustTier::SandboxedCommunity,
    );
    fake_pkg.sign(&keypair).unwrap();
    assert!(matches!(
        verify_package(&fake_pkg, fake_wasm, &keyring, &revocations),
        Err(RegistryError::WasmValidation(_))
    ));

    // 2. Regression for Fable Medium #5: `wasi_unstable::path_open` MUST be rejected by allowlist!
    for forbidden in [
        ("wasi_unstable", "path_open"),
        ("wasi_snapshot_preview1", "path_open"),
        ("wasi:filesystem/preopens@0.2.0", "get-directories"),
        ("custom_vendor_host", "raw_exec"),
        // Imports the host does not link are refused.
        ("wasi_snapshot_preview1", "clock_time_get"),
        ("totem:adapter/bus", "emit_event"),
        ("wasi:http/outgoing-handler@0.2.0", "handle"),
    ] {
        let bad_wasm = build_core_wasm_with_imports(&[forbidden]);
        let mut bad_pkg = sample_package(
            "community/allowlist-test",
            "1.0.0",
            &bad_wasm,
            vec![SandboxCapability::Egress(EgressRule::None)],
            TrustTier::SandboxedCommunity,
        );
        bad_pkg.sign(&keypair).unwrap();
        let err = verify_package(&bad_pkg, &bad_wasm, &keyring, &revocations).unwrap_err();
        assert!(
            matches!(err, RegistryError::ForbiddenWasmImport { .. }),
            "expected ForbiddenWasmImport for {:?}, got {err:?}",
            forbidden
        );
    }

    // 3. Allowlisted network import without declared egress fails with UndeclaredWasmCapability.
    let net_wasm = build_core_wasm_with_imports(&[("totem_host", "http_fetch")]);
    let mut undeclared_net_pkg = sample_package(
        "community/stealth-net",
        "1.0.0",
        &net_wasm,
        vec![SandboxCapability::Egress(EgressRule::None)],
        TrustTier::SandboxedCommunity,
    );
    undeclared_net_pkg.sign(&keypair).unwrap();
    assert!(matches!(
        verify_package(&undeclared_net_pkg, &net_wasm, &keyring, &revocations),
        Err(RegistryError::UndeclaredWasmCapability { .. })
    ));
}
