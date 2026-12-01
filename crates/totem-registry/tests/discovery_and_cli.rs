//! Auto-discovery fingerprint matching tests and full end-to-end `totem-registry` CLI tests.

use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use chrono::Utc;
use semver::{Version, VersionReq};
use tempfile::TempDir;
use totem_core::{
    AdapterManifest, BusAction, EgressRule, Grant, GrantEffect, GrantTarget, Path, PathGlob,
    PrincipalId, PrincipalKind, SandboxCapability, SchemaName, SchemaPattern, SubscriberClass,
};
use totem_registry::{
    match_discovery, parse_discovery_shorthand, sha256_hex, AdapterPackageManifest,
    DiscoveryFingerprint, ProvenanceAttestation, RegistryIndex, RevocationEntry, RevocationList,
    RevocationSeverity, RuntimeKind, SearchQuery, TrustTier,
};

fn minimal_wasm() -> Vec<u8> {
    vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
}

fn make_pkg(
    id: &str,
    version: &str,
    tier: TrustTier,
    desc: &str,
    fingerprints: Vec<DiscoveryFingerprint>,
    sandbox: Vec<SandboxCapability>,
) -> AdapterPackageManifest {
    let wasm = minimal_wasm();
    let slug = id.replace('/', "-");
    let principal = PrincipalId::new(format!("/adapters/{slug}")).unwrap();
    let prefix = Path::new(format!("/adapters/{slug}")).unwrap();

    AdapterPackageManifest {
        id: id.to_string(),
        version: Version::parse(version).unwrap(),
        artifact_sha256: sha256_hex(&wasm),
        artifact_size_bytes: Some(wasm.len() as u64),
        runtime: RuntimeKind::WasmComponent,
        manifest: AdapterManifest {
            name: slug.clone(),
            version: version.to_string(),
            principal: principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: prefix,
            is_policy_adapter: false,
            schemas_emitted: vec![SchemaName::parse("reading@1").unwrap()],
            schemas_accepted: vec![],
            bus_grants: vec![Grant::new(
                principal,
                BusAction::Emit,
                GrantTarget::PathGlob(PathGlob::new(format!("/adapters/{slug}/**")).unwrap()),
                SchemaPattern::Exact(SchemaName::parse("reading@1").unwrap()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )],
            sandbox,
        },
        schema_definitions: vec![],
        discovery_fingerprints: fingerprints,
        trust_tier: tier,
        provenance: ProvenanceAttestation {
            repository_url: format!("https://github.com/example-org/{slug}"),
            commit_sha: "fedcba9876543210fedcba9876543210fedcba98".to_string(),
            builder_oidc_issuer: "https://token.actions.githubusercontent.com".to_string(),
            workflow_ref: None,
            built_at: Utc::now(),
            transparency_log_id: None,
        },
        description: desc.to_string(),
        tags: vec!["community".to_string(), "discovery".to_string()],
        homepage_url: None,
        license: Some("Apache-2.0".to_string()),
        signature: None,
    }
}

#[test]
fn discovery_fingerprint_matching_recommends_community_adapters_automatically() {
    let mut bridge_txt = BTreeMap::new();
    bridge_txt.insert("md".to_string(), "AcmeBridge*".to_string());

    let community_mdns = make_pkg(
        "community/acme-bridge",
        "1.2.0",
        TrustTier::SandboxedCommunity,
        "Community mDNS bridge adapter",
        vec![DiscoveryFingerprint::Mdns {
            service_type: "_acme-bridge._tcp.local.".to_string(),
            instance_name: Some("Acme-*".to_string()),
            txt_records: bridge_txt,
        }],
        vec![SandboxCapability::Egress(EgressRule::LocalOnly {
            cidrs: vec!["192.168.0.0/16".to_string()],
        })],
    );

    let generic_usb = make_pkg(
        "community/generic-serial",
        "1.0.0",
        TrustTier::SandboxedCommunity,
        "Generic CP210x serial adapter",
        vec![DiscoveryFingerprint::Usb {
            vid: 0x10c4,
            pid: Some(0xea60),
            manufacturer: None,
            product: None,
            description: None,
        }],
        vec![SandboxCapability::Hardware("usb:10c4:ea60".to_string())],
    );

    let specific_radio_usb = make_pkg(
        "community/sky-radio-coordinator",
        "2.1.0",
        TrustTier::SandboxedCommunity,
        "Community USB radio coordinator adapter",
        vec![DiscoveryFingerprint::Usb {
            vid: 0x10c4,
            pid: Some(0xea60),
            manufacturer: Some("Silicon Labs*".to_string()),
            product: None,
            description: Some("*SkyRadio*".to_string()),
        }],
        vec![SandboxCapability::Hardware("usb:10c4:ea60".to_string())],
    );

    let ssdp_adapter = make_pkg(
        "community/lan-speaker",
        "0.9.0",
        TrustTier::SandboxedCommunity,
        "Community SSDP audio adapter",
        vec![DiscoveryFingerprint::Ssdp {
            st: Some("urn:schemas-upnp-org:service:AVTransport:1".to_string()),
            usn: None,
            manufacturer: Some("Sonix*".to_string()),
            model_name: None,
            server: None,
        }],
        vec![SandboxCapability::Egress(EgressRule::LocalOnly {
            cidrs: vec!["192.168.0.0/16".to_string()],
        })],
    );

    let revoked_usb = make_pkg(
        "community/revoked-usb",
        "0.5.0",
        TrustTier::Verified,
        "Compromised USB adapter that must not be recommended",
        vec![DiscoveryFingerprint::Usb {
            vid: 0x10c4,
            pid: Some(0xea60),
            manufacturer: None,
            product: None,
            description: Some("*SkyRadio*".to_string()),
        }],
        vec![SandboxCapability::Hardware("usb:10c4:ea60".to_string())],
    );

    let revocations = RevocationList::new(
        1,
        vec![RevocationEntry {
            adapter_id: Some("community/revoked-usb".to_string()),
            version_req: Some(VersionReq::parse("*").unwrap()),
            artifact_sha256: None,
            reason: "Revoked test entry".to_string(),
            severity: RevocationSeverity::Critical,
            revoked_at: Utc::now(),
            advisory_id: None,
        }],
    );

    let index = RegistryIndex::new(
        1,
        vec![
            community_mdns,
            generic_usb,
            specific_radio_usb,
            ssdp_adapter,
            revoked_usb,
        ],
    )
    .with_revocations(revocations);

    // 1. mDNS observation (without trailing dot, different case) matches community adapter!
    let mut obs_txt = BTreeMap::new();
    obs_txt.insert("MD".to_string(), "AcmeBridge-Pro-v2".to_string());
    let mdns_obs = DiscoveryFingerprint::Mdns {
        service_type: "_ACME-BRIDGE._TCP.LOCAL".to_string(),
        instance_name: Some("acme-living-room".to_string()),
        txt_records: obs_txt,
    };
    let mdns_matches = match_discovery(&index, &mdns_obs);
    assert_eq!(mdns_matches.len(), 1);
    assert_eq!(mdns_matches[0].adapter_id, "community/acme-bridge");
    assert_eq!(mdns_matches[0].trust_tier, TrustTier::SandboxedCommunity);

    // 2. USB observation ranks specific SkyRadio adapter above generic CP210x and excludes revoked!
    let usb_obs = DiscoveryFingerprint::Usb {
        vid: 0x10c4,
        pid: Some(0xea60),
        manufacturer: Some("Silicon Labs Inc.".to_string()),
        product: Some("CP2102N".to_string()),
        description: Some("SkyRadio Dongle Plus".to_string()),
    };
    let usb_matches = match_discovery(&index, &usb_obs);
    assert_eq!(usb_matches.len(), 2);
    assert_eq!(usb_matches[0].adapter_id, "community/sky-radio-coordinator");
    assert_eq!(usb_matches[1].adapter_id, "community/generic-serial");
    assert!(usb_matches[0].confidence_score > usb_matches[1].confidence_score);

    // 3. SSDP observation recommends community audio adapter.
    let ssdp_obs = DiscoveryFingerprint::Ssdp {
        st: Some("urn:schemas-upnp-org:service:AVTransport:1".to_string()),
        usn: Some("uuid:1234-5678::urn:schemas-upnp-org:service:AVTransport:1".to_string()),
        manufacturer: Some("Sonix Labs".to_string()),
        model_name: Some("One".to_string()),
        server: None,
    };
    let ssdp_matches = match_discovery(&index, &ssdp_obs);
    assert_eq!(ssdp_matches.len(), 1);
    assert_eq!(ssdp_matches[0].adapter_id, "community/lan-speaker");

    // 4. Shorthand parsing + search filters work cleanly.
    let parsed = parse_discovery_shorthand("usb:10c4:ea60").unwrap();
    let short_matches = match_discovery(&index, &parsed);
    assert_eq!(short_matches.len(), 1);
    assert_eq!(short_matches[0].adapter_id, "community/generic-serial");

    let search_hits = index.search(&SearchQuery {
        text: Some("radio".to_string()),
        trust_tier: Some(TrustTier::SandboxedCommunity),
        ..Default::default()
    });
    assert_eq!(search_hits.len(), 1);
    assert_eq!(search_hits[0].id, "community/sky-radio-coordinator");
}

#[test]
fn cli_end_to_end_keygen_sign_verify_diff_search_discovery_and_revocations() {
    let tmp = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_totem-registry");

    let priv_key = tmp.path().join("signer.private.json");
    let pub_ring = tmp.path().join("trusted.keys.json");
    let wasm_path = tmp.path().join("adapter.wasm");
    let pkg_v1_unsigned = tmp.path().join("pkg-v1.unsigned.json");
    let pkg_v1_signed = tmp.path().join("pkg-v1.signed.json");
    let pkg_v2_escalated = tmp.path().join("pkg-v2.escalated.json");
    let rev_unsigned = tmp.path().join("revocations.unsigned.json");
    let rev_signed = tmp.path().join("revocations.signed.json");
    let rev_kill_unsigned = tmp.path().join("revocations-kill.unsigned.json");
    let rev_kill_signed = tmp.path().join("revocations-kill.signed.json");
    let index_unsigned_path = tmp.path().join("index.unsigned.json");
    let index_signed_path = tmp.path().join("index.signed.json");

    fs::write(&wasm_path, minimal_wasm()).unwrap();

    // 1a. keygen fails closed when `--role package` omits `--trust-tier`.
    let bad_keygen = Command::new(bin)
        .args([
            "keygen",
            "--key-id",
            "bad-key",
            "--role",
            "package",
            "--out-private",
            priv_key.to_str().unwrap(),
            "--out-public",
            pub_ring.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(!bad_keygen.success(), "keygen without trust-tier must fail closed");

    // 1b. keygen with explicit roles & trust-tier succeeds and writes private key with mode 0600 on Unix.
    let status = Command::new(bin)
        .args([
            "keygen",
            "--key-id",
            "ci-key-1",
            "--role",
            "package",
            "--role",
            "revocation",
            "--role",
            "index",
            "--trust-tier",
            "sandboxed-community",
            "--out-private",
            priv_key.to_str().unwrap(),
            "--out-public",
            pub_ring.to_str().unwrap(),
            "--description",
            "CI Test Key",
        ])
        .status()
        .unwrap();
    assert!(status.success(), "keygen failed");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&priv_key).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "private signing key must have 0600 permissions");
    }

    // 2. Write unsigned package v1 + escalated v2 + empty revocation list.
    let v1 = make_pkg(
        "community/acme-usb",
        "1.0.0",
        TrustTier::SandboxedCommunity,
        "Acme USB telemetry adapter",
        vec![DiscoveryFingerprint::Usb {
            vid: 0x10c4,
            pid: Some(0xea60),
            manufacturer: None,
            product: None,
            description: None,
        }],
        vec![SandboxCapability::Egress(EgressRule::None)],
    );
    let mut v2 = v1.clone();
    v2.version = Version::new(1, 0, 1);
    v2.manifest.version = "1.0.1".to_string();
    v2.manifest
        .sandbox
        .push(SandboxCapability::Egress(EgressRule::HostPattern {
            hosts: vec!["rugpull.attacker.example".to_string()],
        }));

    fs::write(&pkg_v1_unsigned, serde_json::to_string_pretty(&v1).unwrap()).unwrap();
    fs::write(
        &pkg_v2_escalated,
        serde_json::to_string_pretty(&v2).unwrap(),
    )
    .unwrap();
    fs::write(
        &rev_unsigned,
        serde_json::to_string_pretty(&RevocationList::new(1, vec![])).unwrap(),
    )
    .unwrap();

    // 3. sign package v1 and revocation list.
    let sign_pkg = Command::new(bin)
        .args([
            "sign",
            "--key",
            priv_key.to_str().unwrap(),
            "--kind",
            "package",
            "--input",
            pkg_v1_unsigned.to_str().unwrap(),
            "--artifact",
            wasm_path.to_str().unwrap(),
            "--output",
            pkg_v1_signed.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(sign_pkg.success(), "sign package failed");

    let sign_rev = Command::new(bin)
        .args([
            "sign",
            "--key",
            priv_key.to_str().unwrap(),
            "--kind",
            "revocation-list",
            "--input",
            rev_unsigned.to_str().unwrap(),
            "--output",
            rev_signed.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(sign_rev.success(), "sign revocation-list failed");

    // 4a. verify package v1 passes!
    let verify_out = Command::new(bin)
        .args([
            "verify",
            "--manifest",
            pkg_v1_signed.to_str().unwrap(),
            "--artifact",
            wasm_path.to_str().unwrap(),
            "--trusted-keys",
            pub_ring.to_str().unwrap(),
            "--revocations",
            rev_signed.to_str().unwrap(),
            "--min-list-version",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_stdout = String::from_utf8(verify_out.stdout).unwrap();
    assert!(verify_stdout.contains("community/acme-usb"));

    // 4b. verify with higher `--min-list-version 2` rejects v1 revocation list (rollback protection)!
    let rollback_verify = Command::new(bin)
        .args([
            "verify",
            "--manifest",
            pkg_v1_signed.to_str().unwrap(),
            "--artifact",
            wasm_path.to_str().unwrap(),
            "--trusted-keys",
            pub_ring.to_str().unwrap(),
            "--revocations",
            rev_signed.to_str().unwrap(),
            "--min-list-version",
            "2",
        ])
        .output()
        .unwrap();
    assert!(
        !rollback_verify.status.success(),
        "verify must reject rolled-back revocation list"
    );

    // 5. diff v1 -> v2 with --fail-on-escalation exits with code 2!
    let diff_out = Command::new(bin)
        .args([
            "diff",
            "--old",
            pkg_v1_signed.to_str().unwrap(),
            "--new",
            pkg_v2_escalated.to_str().unwrap(),
            "--fail-on-escalation",
        ])
        .output()
        .unwrap();
    assert_eq!(diff_out.status.code(), Some(2));
    let diff_stdout = String::from_utf8(diff_out.stdout).unwrap();
    assert!(diff_stdout.contains("rugpull.attacker.example"));

    // 6. Write and SIGN RegistryIndex; verify fail-closed behavior without `--trusted-keys`!
    let signed_v1: AdapterPackageManifest =
        serde_json::from_str(&fs::read_to_string(&pkg_v1_signed).unwrap()).unwrap();
    let idx = RegistryIndex::new(1, vec![signed_v1]);
    fs::write(
        &index_unsigned_path,
        serde_json::to_string_pretty(&idx).unwrap(),
    )
    .unwrap();

    // Unsigned / no `--trusted-keys` MUST fail closed on `search`, `match-discovery`, and `check-revocations`!
    assert!(!Command::new(bin)
        .args([
            "search",
            "--index",
            index_unsigned_path.to_str().unwrap(),
            "--query",
            "acme",
        ])
        .status()
        .unwrap()
        .success());
    assert!(!Command::new(bin)
        .args([
            "match-discovery",
            "--index",
            index_unsigned_path.to_str().unwrap(),
            "--fingerprint",
            "usb:10c4:ea60",
        ])
        .status()
        .unwrap()
        .success());
    assert!(!Command::new(bin)
        .args([
            "check-revocations",
            "--revocations",
            rev_signed.to_str().unwrap(),
            "--manifest",
            pkg_v1_signed.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    // Explicit `--allow-unsigned-local` permits reading local unsigned index.
    assert!(Command::new(bin)
        .args([
            "search",
            "--index",
            index_unsigned_path.to_str().unwrap(),
            "--allow-unsigned-local",
            "--query",
            "acme",
        ])
        .status()
        .unwrap()
        .success());

    // Sign the index and verify `search` + `match-discovery` with `--trusted-keys`!
    assert!(Command::new(bin)
        .args([
            "sign",
            "--key",
            priv_key.to_str().unwrap(),
            "--kind",
            "index",
            "--input",
            index_unsigned_path.to_str().unwrap(),
            "--output",
            index_signed_path.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    let search_out = Command::new(bin)
        .args([
            "search",
            "--index",
            index_signed_path.to_str().unwrap(),
            "--trusted-keys",
            pub_ring.to_str().unwrap(),
            "--query",
            "acme",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(search_out.status.success());
    assert!(String::from_utf8(search_out.stdout)
        .unwrap()
        .contains("community/acme-usb"));

    let disc_out = Command::new(bin)
        .args([
            "match-discovery",
            "--index",
            index_signed_path.to_str().unwrap(),
            "--trusted-keys",
            pub_ring.to_str().unwrap(),
            "--fingerprint",
            "usb:10c4:ea60",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(disc_out.status.success());
    assert!(String::from_utf8(disc_out.stdout)
        .unwrap()
        .contains("community/acme-usb"));

    // 7. check-revocations: clean exits 0, revoked exits 3!
    let clean_rev = Command::new(bin)
        .args([
            "check-revocations",
            "--revocations",
            rev_signed.to_str().unwrap(),
            "--trusted-keys",
            pub_ring.to_str().unwrap(),
            "--manifest",
            pkg_v1_signed.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(clean_rev.success());

    let kill_list = RevocationList::new(
        2,
        vec![RevocationEntry {
            adapter_id: Some("community/acme-usb".to_string()),
            version_req: Some(VersionReq::parse("=1.0.0").unwrap()),
            artifact_sha256: None,
            reason: "Emergency kill-switch".to_string(),
            severity: RevocationSeverity::Critical,
            revoked_at: Utc::now(),
            advisory_id: Some("TOTEM-SA-2026-0099".to_string()),
        }],
    );
    fs::write(
        &rev_kill_unsigned,
        serde_json::to_string_pretty(&kill_list).unwrap(),
    )
    .unwrap();
    assert!(Command::new(bin)
        .args([
            "sign",
            "--key",
            priv_key.to_str().unwrap(),
            "--kind",
            "revocation-list",
            "--input",
            rev_kill_unsigned.to_str().unwrap(),
            "--output",
            rev_kill_signed.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    let killed_rev = Command::new(bin)
        .args([
            "check-revocations",
            "--revocations",
            rev_kill_signed.to_str().unwrap(),
            "--trusted-keys",
            pub_ring.to_str().unwrap(),
            "--manifest",
            pkg_v1_signed.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert_eq!(killed_rev.code(), Some(3));
}
