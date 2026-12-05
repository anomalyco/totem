//! Command-level tests for `totem adapter search`.
//!
//! Every test spawns the real `totem` binary against fixtures written into a
//! `tempfile::TempDir`. No server is started and no socket is opened: `totem adapter search` is
//! strictly offline, and these tests would fail loudly if it ever stopped being offline.

use std::fs;
use std::path::{Path as FsPath, PathBuf};
use std::process::{Command, Output};

use chrono::{Duration, Utc};
use semver::{Version, VersionReq};
use serde::Serialize;
use tempfile::TempDir;
use totem_core::{
    AdapterManifest, Path as TotemPath, PrincipalId, PrincipalKind, SchemaName, SubscriberClass,
};
use totem_registry::{
    sha256_hex, AdapterPackageManifest, KeyRole, ProvenanceAttestation, RegistryIndex,
    RevocationEntry, RevocationList, RevocationSeverity, RuntimeKind, SigningKeyPair, TrustTier,
    TrustedKeyRing,
};

fn totem_bin() -> &'static str {
    env!("CARGO_BIN_EXE_totem")
}

/// Spawns `totem` with `args` and captures its output.
fn cli(args: &[String]) -> Output {
    Command::new(totem_bin())
        .args(args)
        .output()
        .expect("failed to spawn the totem binary")
}

/// Deterministic keypair used to sign indexes, embedded revocation lists and packages.
///
/// It holds every role so the same trusted keyring can vouch for the catalogue *and* for each
/// package's own signature, which is what lets the tests tell the two apart.
fn index_keypair() -> SigningKeyPair {
    SigningKeyPair::from_seed("registry-index-2026", [11u8; 32])
        .with_roles(vec![
            KeyRole::IndexSigner,
            KeyRole::RevocationSigner,
            KeyRole::PackageSigner,
        ])
        .with_allowed_tiers(TrustTier::all())
}

/// A second deterministic keypair that is never published in the trusted keyring.
fn stranger_keypair() -> SigningKeyPair {
    SigningKeyPair::from_seed("stranger-2026", [23u8; 32])
        .with_roles(vec![KeyRole::IndexSigner, KeyRole::RevocationSigner])
        .with_allowed_tiers(TrustTier::all())
}

/// Builds a well-formed, unsigned package manifest for use inside an index.
fn sample_package(
    id: &str,
    name: &str,
    version: &str,
    tier: TrustTier,
    runtime: RuntimeKind,
    description: &str,
    tags: &[&str],
) -> AdapterPackageManifest {
    let artifact = format!("artifact-bytes-for-{id}");
    AdapterPackageManifest {
        id: id.to_string(),
        version: Version::parse(version).expect("static version parses"),
        artifact_sha256: sha256_hex(artifact.as_bytes()),
        artifact_size_bytes: Some(artifact.len() as u64),
        runtime,
        manifest: AdapterManifest {
            name: name.to_string(),
            version: version.to_string(),
            principal: PrincipalId::new(format!("/adapters/{name}")).expect("principal path"),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: TotemPath::new(format!("/adapters/{name}")).expect("owned prefix"),
            is_policy_adapter: false,
            schemas_emitted: vec![SchemaName::parse("reading@1").expect("schema name")],
            schemas_accepted: vec![],
            bus_grants: vec![],
            sandbox: vec![],
        },
        schema_definitions: vec![],
        discovery_fingerprints: vec![],
        trust_tier: tier,
        provenance: ProvenanceAttestation {
            repository_url: format!("https://github.com/example-org/totem-adapter-{name}"),
            commit_sha: "0123456789abcdef0123456789abcdef01234567".to_string(),
            builder_oidc_issuer: "https://token.actions.githubusercontent.com".to_string(),
            workflow_ref: None,
            built_at: Utc::now(),
            transparency_log_id: None,
        },
        description: description.to_string(),
        tags: tags.iter().map(|t| (*t).to_string()).collect(),
        homepage_url: None,
        license: Some("MIT".to_string()),
        signature: None,
    }
}

/// Writes a JSON fixture into `dir` and returns its path.
fn write_fixture<T: Serialize>(dir: &TempDir, name: &str, value: &T) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(
        &path,
        serde_json::to_string_pretty(value).expect("fixture serializes"),
    )
    .expect("fixture written");
    path
}

/// The three packages every search test starts from.
fn sample_packages() -> Vec<AdapterPackageManifest> {
    vec![
        sample_package(
            "community/alpha-feed",
            "alpha-feed",
            "1.0.0",
            TrustTier::SandboxedCommunity,
            RuntimeKind::WasmComponent,
            "Alpha telemetry feed",
            &["telemetry", "alpha"],
        ),
        sample_package(
            "community/beta-relay",
            "beta-relay",
            "2.1.0",
            TrustTier::Verified,
            RuntimeKind::SandboxedProcess,
            "Beta relay bridge",
            &["relay", "beta"],
        ),
        sample_package(
            "org.totem.gamma-core",
            "gamma-core",
            "3.0.0",
            TrustTier::Core,
            RuntimeKind::WasmComponent,
            "Gamma core aggregator",
            &["telemetry", "core"],
        ),
    ]
}

/// Signs every package in `packages` with `keypair`.
fn sign_packages(keypair: &SigningKeyPair, packages: &mut [AdapterPackageManifest]) {
    for pkg in packages.iter_mut() {
        pkg.sign(keypair).expect("package signs");
    }
}

/// The three sample packages, each carrying its own signature from `keypair`.
fn signed_sample_packages(keypair: &SigningKeyPair) -> Vec<AdapterPackageManifest> {
    let mut packages = sample_packages();
    sign_packages(keypair, &mut packages);
    packages
}

/// An empty but signed revocation list, as a searchable index must embed.
fn empty_revocations(keypair: &SigningKeyPair) -> RevocationList {
    let mut list = RevocationList::new(1, vec![]);
    list.sign(keypair).expect("revocation list signs");
    list
}

/// Signs `index` with `keypair` and writes both the index and `keyring` into `dir`.
fn write_index(
    dir: &TempDir,
    index: &RegistryIndex,
    keyring: &TrustedKeyRing,
) -> (PathBuf, PathBuf) {
    let index_path = write_fixture(dir, "index.json", index);
    let keyring_path = write_fixture(dir, "keys.json", keyring);
    (index_path, keyring_path)
}

/// Builds a trusted keyring holding only `keypair`'s public key.
fn keyring_for(keypair: &SigningKeyPair) -> TrustedKeyRing {
    let mut keyring = TrustedKeyRing::new();
    keyring.add_key(keypair.to_trusted_key(Some("Test index signer".to_string())));
    keyring
}

/// Runs `totem adapter search` with the positional query, both required paths and `extra` flags.
fn search(index: &FsPath, keys: &FsPath, query: &str, extra: &[&str]) -> Output {
    let mut args: Vec<String> = vec![
        "dev".to_string(),
        "adapter".to_string(),
        "search".to_string(),
        query.to_string(),
        "--index".to_string(),
        index.display().to_string(),
        "--trusted-keys".to_string(),
        keys.display().to_string(),
    ];
    args.extend(extra.iter().map(|flag| (*flag).to_string()));
    cli(&args)
}

fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

/// Counts rendered result rows in human output (`<id>@<version> [<tier> | <runtime>] - ...`).
fn count_result_rows(human: &str) -> usize {
    human.lines().filter(|line| line.contains("] - ")).count()
}

/// A signed index (v1, embedded empty revocation list, signed packages) plus its trusted keyring.
fn signed_index_fixture(dir: &TempDir) -> (PathBuf, PathBuf) {
    let keypair = index_keypair();
    let mut index = RegistryIndex::new(1, signed_sample_packages(&keypair))
        .with_revocations(empty_revocations(&keypair));
    index.sign(&keypair).expect("index signs");
    write_index(dir, &index, &keyring_for(&keypair))
}

#[test]
fn verified_index_returns_expected_match_for_a_text_query() {
    let dir = TempDir::new().expect("temp dir");
    let (index_path, keys_path) = signed_index_fixture(&dir);

    let out = search(&index_path, &keys_path, "alpha", &[]);
    assert!(
        out.status.success(),
        "search must succeed on a verified index, stderr: {}",
        stderr_of(&out)
    );

    let text = stdout_of(&out);
    let mut lines = text.lines();
    let header = lines.next().expect("header line");
    assert!(
        header.contains("index v1") && header.contains("3 packages"),
        "header must name the verified index version and package count, got: {header:?}"
    );
    assert!(
        header.contains("embedded revocation list v1"),
        "header must name the embedded revocation list version, got: {header:?}"
    );
    assert!(
        header.contains("authenticates the catalogue, not each package's own signature"),
        "header must state what the index signature does not prove, got: {header:?}"
    );

    let rows: Vec<&str> = lines.collect();
    assert_eq!(rows.len(), 1, "exactly one match expected, got: {rows:?}");
    assert!(
        rows[0].starts_with("community/alpha-feed@1.0.0 [sandboxed_community | wasm_component] - Alpha telemetry feed"),
        "unexpected row: {:?}",
        rows[0]
    );
    assert!(
        !rows[0].contains("[SIGNATURE UNVERIFIED]") && !rows[0].contains("[REVOKED]"),
        "a signed, unrevoked package must carry no marking, got: {:?}",
        rows[0]
    );
}

#[test]
fn index_without_an_embedded_revocation_list_is_refused() {
    let dir = TempDir::new().expect("temp dir");
    let keypair = index_keypair();

    // A correctly signed index that simply embeds no revocation list: `verify` accepts it, so
    // only the explicit fail-closed check can stop the revocation gate from being skipped.
    let mut index = RegistryIndex::new(1, signed_sample_packages(&keypair));
    index.sign(&keypair).expect("index signs");
    let (index_path, keys_path) = write_index(&dir, &index, &keyring_for(&keypair));

    let out = search(&index_path, &keys_path, "alpha", &[]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "an index with no embedded revocation list must fail closed, stdout: {}",
        stdout_of(&out)
    );
    let err = stderr_of(&out);
    assert!(
        err.contains("revocation list"),
        "stderr must explain the missing revocation list, got: {err}"
    );
    assert!(
        stdout_of(&out).is_empty(),
        "a refused index must produce no search output"
    );

    // `--min-list-version` is meaningless without a list, so the refusal must not depend on it.
    let with_floor = search(
        &index_path,
        &keys_path,
        "alpha",
        &["--min-list-version", "7"],
    );
    assert_eq!(with_floor.status.code(), Some(1));
    assert!(stdout_of(&with_floor).is_empty());

    // `--json` must not become an escape hatch either.
    // It prints the refusal as its one JSON document, and no results.
    let as_json = search(&index_path, &keys_path, "alpha", &["--json"]);
    assert_eq!(as_json.status.code(), Some(1));
    let refused: serde_json::Value = serde_json::from_str(&stdout_of(&as_json)).expect("one JSON document");
    assert!(refused["error"]["message"].is_string(), "{refused}");
    assert_eq!(refused.as_object().map(serde_json::Map::len), Some(1), "{refused}");
}

#[test]
fn unsigned_index_fails_closed() {
    let dir = TempDir::new().expect("temp dir");
    let keypair = index_keypair();
    // Never signed: `signature` stays `None`.
    let index = RegistryIndex::new(1, sample_packages());
    let (index_path, keys_path) = write_index(&dir, &index, &keyring_for(&keypair));

    let out = search(&index_path, &keys_path, "alpha", &[]);
    assert!(
        !out.status.success(),
        "an unsigned index must never be searched, stdout: {}",
        stdout_of(&out)
    );
    assert!(
        stderr_of(&out).contains("signature"),
        "stderr must explain the missing signature, got: {}",
        stderr_of(&out)
    );
    assert!(
        stdout_of(&out).is_empty(),
        "a rejected index must produce no search output"
    );
}

#[test]
fn index_signed_by_an_unknown_key_fails_closed() {
    let dir = TempDir::new().expect("temp dir");
    let trusted = index_keypair();
    let stranger = stranger_keypair();

    let mut index = RegistryIndex::new(1, sample_packages());
    index.sign(&stranger).expect("index signs");
    let (index_path, keys_path) = write_index(&dir, &index, &keyring_for(&trusted));

    let out = search(&index_path, &keys_path, "alpha", &[]);
    assert!(
        !out.status.success(),
        "an index signed by a key outside the keyring must fail"
    );
    assert!(
        stderr_of(&out).contains("stranger-2026"),
        "stderr must name the untrusted key, got: {}",
        stderr_of(&out)
    );
}

#[test]
fn expired_index_fails_closed() {
    let dir = TempDir::new().expect("temp dir");
    let keypair = index_keypair();

    let mut index =
        RegistryIndex::new(1, sample_packages()).with_expires_at(Utc::now() - Duration::hours(1));
    index.sign(&keypair).expect("index signs");
    let (index_path, keys_path) = write_index(&dir, &index, &keyring_for(&keypair));

    let out = search(&index_path, &keys_path, "alpha", &[]);
    assert!(!out.status.success(), "an expired index must fail");
    assert!(
        stderr_of(&out).contains("expired"),
        "stderr must explain the expiry, got: {}",
        stderr_of(&out)
    );
}

#[test]
fn index_below_the_rollback_floor_fails_closed() {
    let dir = TempDir::new().expect("temp dir");
    let (index_path, keys_path) = signed_index_fixture(&dir);

    let out = search(
        &index_path,
        &keys_path,
        "alpha",
        &["--min-index-version", "2"],
    );
    assert!(
        !out.status.success(),
        "an index below the monotone floor must fail"
    );
    assert!(
        stderr_of(&out).contains("rollback"),
        "stderr must explain the rollback floor, got: {}",
        stderr_of(&out)
    );
}

#[test]
fn missing_trusted_keys_flag_is_rejected() {
    let dir = TempDir::new().expect("temp dir");
    let (index_path, _keys_path) = signed_index_fixture(&dir);

    let args = vec![
        "dev".to_string(),
        "adapter".to_string(),
        "search".to_string(),
        "alpha".to_string(),
        "--index".to_string(),
        index_path.display().to_string(),
    ];
    let out = cli(&args);
    assert!(
        !out.status.success(),
        "search has no unsigned escape hatch: --trusted-keys is required"
    );
    assert!(
        stderr_of(&out).contains("--trusted-keys"),
        "stderr must name the missing flag, got: {}",
        stderr_of(&out)
    );
}

#[test]
fn revoked_package_is_hidden_by_default_and_shown_with_include_revoked() {
    let dir = TempDir::new().expect("temp dir");
    let keypair = index_keypair();

    let entry = RevocationEntry {
        adapter_id: Some("community/alpha-feed".to_string()),
        version_req: Some(VersionReq::parse("*").expect("version requirement")),
        artifact_sha256: None,
        reason: "compromised release pipeline".to_string(),
        severity: RevocationSeverity::Critical,
        revoked_at: Utc::now(),
        advisory_id: Some("TOTEM-2026-0001".to_string()),
    };
    let mut revocations = RevocationList::new(1, vec![entry]);
    revocations.sign(&keypair).expect("revocation list signs");

    let mut index =
        RegistryIndex::new(1, signed_sample_packages(&keypair)).with_revocations(revocations);
    index.sign(&keypair).expect("index signs");
    let (index_path, keys_path) = write_index(&dir, &index, &keyring_for(&keypair));

    let hidden = search(&index_path, &keys_path, "alpha", &[]);
    assert!(
        hidden.status.success(),
        "a verified index with revocations still searches, stderr: {}",
        stderr_of(&hidden)
    );
    let hidden_text = stdout_of(&hidden);
    assert!(
        hidden_text.contains("No matching adapters found."),
        "the revoked package must be hidden by default, got: {hidden_text:?}"
    );
    assert_eq!(count_result_rows(&hidden_text), 0);

    let shown = search(&index_path, &keys_path, "alpha", &["--include-revoked"]);
    assert!(shown.status.success(), "stderr: {}", stderr_of(&shown));
    let shown_text = stdout_of(&shown);
    assert_eq!(
        count_result_rows(&shown_text),
        1,
        "--include-revoked must reveal the package, got: {shown_text:?}"
    );
    assert!(shown_text.contains("community/alpha-feed@1.0.0"));
    // The revealed row must say that it is revoked, not merely appear.
    let row = shown_text
        .lines()
        .find(|line| line.contains("community/alpha-feed@1.0.0"))
        .expect("revoked row");
    assert!(
        row.ends_with(" [REVOKED]"),
        "an --include-revoked row must be marked as revoked, got: {row:?}"
    );

    // The unrevoked sibling stays unmarked.
    let both = search(&index_path, &keys_path, "", &["--include-revoked"]);
    assert!(both.status.success(), "stderr: {}", stderr_of(&both));
    let both_text = stdout_of(&both);
    let beta = both_text
        .lines()
        .find(|line| line.contains("community/beta-relay@2.1.0"))
        .expect("unrevoked row");
    assert!(
        !beta.contains("[REVOKED]"),
        "an unrevoked package must not be marked, got: {beta:?}"
    );
}

#[test]
fn json_marks_revocation_only_with_include_revoked() {
    let dir = TempDir::new().expect("temp dir");
    let keypair = index_keypair();

    let entry = RevocationEntry {
        adapter_id: Some("community/alpha-feed".to_string()),
        version_req: Some(VersionReq::parse("*").expect("version requirement")),
        artifact_sha256: None,
        reason: "compromised release pipeline".to_string(),
        severity: RevocationSeverity::Critical,
        revoked_at: Utc::now(),
        advisory_id: Some("TOTEM-2026-0001".to_string()),
    };
    let mut revocations = RevocationList::new(1, vec![entry]);
    revocations.sign(&keypair).expect("revocation list signs");

    let mut index =
        RegistryIndex::new(1, signed_sample_packages(&keypair)).with_revocations(revocations);
    index.sign(&keypair).expect("index signs");
    let (index_path, keys_path) = write_index(&dir, &index, &keyring_for(&keypair));

    // Without --include-revoked: a bare package array, for parity with `totem-registry search
    // --json`. The revoked package is not present at all.
    let bare = search(&index_path, &keys_path, "", &["--json"]);
    assert!(bare.status.success(), "stderr: {}", stderr_of(&bare));
    let bare_packages: Vec<AdapterPackageManifest> = serde_json::from_slice(&bare.stdout)
        .expect("without --include-revoked, --json must stay a bare package array");
    let bare_ids: Vec<&str> = bare_packages.iter().map(|pkg| pkg.id.as_str()).collect();
    assert_eq!(bare_ids.len(), 2, "got: {bare_ids:?}");
    assert!(!bare_ids.contains(&"community/alpha-feed"));

    // With --include-revoked: every hit is wrapped and carries the revoked flag.
    let marked = search(
        &index_path,
        &keys_path,
        "",
        &["--include-revoked", "--json"],
    );
    assert!(marked.status.success(), "stderr: {}", stderr_of(&marked));
    let rows: Vec<serde_json::Value> =
        serde_json::from_slice(&marked.stdout).expect("--json must emit a pure JSON array");
    assert_eq!(rows.len(), 3, "got: {rows:?}");

    let mut seen_revoked = 0;
    for row in &rows {
        let obj = row.as_object().expect("each hit must be a wrapper object");
        assert_eq!(
            obj.len(),
            3,
            "wrapper must hold package, revoked and signature_verified"
        );
        assert!(obj.contains_key("package"));
        assert!(obj.contains_key("revoked"));
        assert!(obj.contains_key("signature_verified"));

        let id = obj["package"]["id"].as_str().expect("package id");
        let revoked = obj["revoked"].as_bool().expect("revoked must be a boolean");
        assert_eq!(
            revoked,
            id == "community/alpha-feed",
            "the revoked flag must match the embedded list for {id}"
        );
        if revoked {
            seen_revoked += 1;
        }
    }
    assert_eq!(seen_revoked, 1, "exactly one package is revoked");
}

#[test]
fn trust_tier_and_tag_filters_narrow_the_result_set() {
    let dir = TempDir::new().expect("temp dir");
    let (index_path, keys_path) = signed_index_fixture(&dir);

    // `--trust-tier verified` keeps only the verified package.
    let by_tier = search(&index_path, &keys_path, "", &["--trust-tier", "verified"]);
    assert!(by_tier.status.success(), "stderr: {}", stderr_of(&by_tier));
    let tier_text = stdout_of(&by_tier);
    assert_eq!(count_result_rows(&tier_text), 1, "got: {tier_text:?}");
    assert!(tier_text.contains("community/beta-relay@2.1.0"));

    // `--tag telemetry` keeps the two packages with that exact tag.
    let by_tag = search(&index_path, &keys_path, "", &["--tag", "telemetry"]);
    assert!(by_tag.status.success(), "stderr: {}", stderr_of(&by_tag));
    let tag_text = stdout_of(&by_tag);
    assert_eq!(count_result_rows(&tag_text), 2, "got: {tag_text:?}");
    assert!(tag_text.contains("community/alpha-feed@1.0.0"));
    assert!(tag_text.contains("org.totem.gamma-core@3.0.0"));

    // Combined filters intersect.
    let both = search(
        &index_path,
        &keys_path,
        "",
        &["--tag", "telemetry", "--trust-tier", "core"],
    );
    assert!(both.status.success(), "stderr: {}", stderr_of(&both));
    let both_text = stdout_of(&both);
    assert_eq!(count_result_rows(&both_text), 1, "got: {both_text:?}");
    assert!(both_text.contains("org.totem.gamma-core@3.0.0"));

    // `--runtime sandboxed-process` keeps only the out-of-process package.
    let by_runtime = search(
        &index_path,
        &keys_path,
        "",
        &["--runtime", "sandboxed-process"],
    );
    assert!(
        by_runtime.status.success(),
        "stderr: {}",
        stderr_of(&by_runtime)
    );
    assert_eq!(count_result_rows(&stdout_of(&by_runtime)), 1);
}

#[test]
fn json_output_parses_and_matches_the_human_result_count() {
    let dir = TempDir::new().expect("temp dir");
    let (index_path, keys_path) = signed_index_fixture(&dir);

    let human = search(&index_path, &keys_path, "telemetry", &[]);
    assert_eq!(
        human.status.code(),
        Some(0),
        "stderr: {}",
        stderr_of(&human)
    );
    let human_rows = count_result_rows(&stdout_of(&human));
    assert_eq!(human_rows, 2, "got: {}", stdout_of(&human));

    let as_json = search(&index_path, &keys_path, "telemetry", &["--json"]);
    assert_eq!(
        as_json.status.code(),
        Some(0),
        "stderr: {}",
        stderr_of(&as_json)
    );

    // Pure JSON array, nothing else: parsing the whole stdout proves there is no header.
    let parsed: Vec<AdapterPackageManifest> =
        serde_json::from_slice(&as_json.stdout).expect("--json must emit a pure JSON array");
    // Every package here carries its own valid signature, so nothing is filtered and the two
    // shapes agree.
    assert_eq!(parsed.len(), human_rows);
    let ids: Vec<&str> = parsed.iter().map(|pkg| pkg.id.as_str()).collect();
    assert!(ids.contains(&"community/alpha-feed"));
    assert!(ids.contains(&"org.totem.gamma-core"));
}

#[test]
fn default_json_drops_a_hit_whose_own_signature_fails() {
    let dir = TempDir::new().expect("temp dir");
    let keypair = index_keypair();
    let stranger = stranger_keypair();

    // A correctly signed index whose catalogue holds one package signed by a key outside the
    // trusted keyring: the index signature authenticates the catalogue, not that package.
    let mut packages = signed_sample_packages(&keypair);
    packages[2]
        .sign(&stranger)
        .expect("stranger signature is well formed");

    let mut index = RegistryIndex::new(1, packages).with_revocations(empty_revocations(&keypair));
    index.sign(&keypair).expect("index signs");
    let (index_path, keys_path) = write_index(&dir, &index, &keyring_for(&keypair));

    // Human output keeps the hit and marks it.
    let human = search(&index_path, &keys_path, "telemetry", &[]);
    assert_eq!(
        human.status.code(),
        Some(0),
        "stderr: {}",
        stderr_of(&human)
    );
    let human_text = stdout_of(&human);
    assert_eq!(count_result_rows(&human_text), 2, "got: {human_text:?}");
    let unverified = human_text
        .lines()
        .find(|line| line.starts_with("org.totem.gamma-core@3.0.0"))
        .expect("the unverified package must still be listed for a human");
    assert!(
        unverified.ends_with(" [SIGNATURE UNVERIFIED]"),
        "the human row must mark the unverified package, got: {unverified:?}"
    );

    // Default `--json` cannot carry that marking, so the hit is dropped rather than emitted as
    // a bare package object that looks identical to a verified one.
    let as_json = search(&index_path, &keys_path, "telemetry", &["--json"]);
    assert_eq!(
        as_json.status.code(),
        Some(0),
        "stderr: {}",
        stderr_of(&as_json)
    );
    let parsed: Vec<AdapterPackageManifest> =
        serde_json::from_slice(&as_json.stdout).expect("--json must emit a pure JSON array");
    let ids: Vec<&str> = parsed.iter().map(|pkg| pkg.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["community/alpha-feed"],
        "the default JSON array must hold only packages whose own signature verified, got: {ids:?}"
    );
    assert!(
        !stdout_of(&as_json).contains("SIGNATURE UNVERIFIED"),
        "the bare array shape carries no marking"
    );

    // The wrapped shape still reports the same hit with its signature_verified flag.
    let marked = search(
        &index_path,
        &keys_path,
        "telemetry",
        &["--include-revoked", "--json"],
    );
    assert_eq!(
        marked.status.code(),
        Some(0),
        "stderr: {}",
        stderr_of(&marked)
    );
    let rows: Vec<serde_json::Value> =
        serde_json::from_slice(&marked.stdout).expect("pure JSON array");
    assert_eq!(rows.len(), 2, "got: {rows:?}");
    for row in &rows {
        let id = row["package"]["id"].as_str().expect("package id");
        let verified = row["signature_verified"]
            .as_bool()
            .expect("signature_verified must be a boolean");
        assert_eq!(
            verified,
            id == "community/alpha-feed",
            "signature_verified must reflect the package's own signature for {id}"
        );
    }
}

#[test]
fn a_query_with_no_matches_prints_the_empty_message() {
    let dir = TempDir::new().expect("temp dir");
    let (index_path, keys_path) = signed_index_fixture(&dir);

    let out = search(&index_path, &keys_path, "no-such-adapter-anywhere", &[]);
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    let text = stdout_of(&out);
    assert!(
        text.contains("No matching adapters found."),
        "got: {text:?}"
    );
    assert_eq!(count_result_rows(&text), 0);

    let as_json = search(
        &index_path,
        &keys_path,
        "no-such-adapter-anywhere",
        &["--json"],
    );
    assert!(as_json.status.success(), "stderr: {}", stderr_of(&as_json));
    let parsed: Vec<AdapterPackageManifest> =
        serde_json::from_slice(&as_json.stdout).expect("pure JSON array");
    assert!(parsed.is_empty());
}

#[test]
fn a_package_whose_own_signature_fails_is_marked() {
    let dir = TempDir::new().expect("temp dir");
    let keypair = index_keypair();
    let stranger = stranger_keypair();

    // A perfectly valid, correctly signed index whose catalogue contains packages the index
    // signer never signed: one with no signature at all and one signed by an untrusted key.
    let mut packages = signed_sample_packages(&keypair);
    packages[0].signature = None;
    packages[1]
        .sign(&stranger)
        .expect("stranger signature is well formed");

    let mut index = RegistryIndex::new(1, packages).with_revocations(empty_revocations(&keypair));
    index.sign(&keypair).expect("index signs");
    let (index_path, keys_path) = write_index(&dir, &index, &keyring_for(&keypair));

    let out = search(&index_path, &keys_path, "", &[]);
    assert!(
        out.status.success(),
        "an unsigned embedded package must be reported, not hidden: stderr: {}",
        stderr_of(&out)
    );
    let text = stdout_of(&out);
    assert_eq!(count_result_rows(&text), 3, "got: {text:?}");

    let row_for = |id: &str| -> String {
        text.lines()
            .find(|line| line.starts_with(id))
            .unwrap_or_else(|| panic!("row for {id} missing in {text:?}"))
            .to_string()
    };

    let unsigned = row_for("community/alpha-feed@1.0.0");
    assert!(
        unsigned.ends_with(" [SIGNATURE UNVERIFIED]"),
        "a package with no signature must be marked, got: {unsigned:?}"
    );
    let untrusted = row_for("community/beta-relay@2.1.0");
    assert!(
        untrusted.ends_with(" [SIGNATURE UNVERIFIED]"),
        "a package signed by an untrusted key must be marked, got: {untrusted:?}"
    );
    let good = row_for("org.totem.gamma-core@3.0.0");
    assert!(
        !good.contains("[SIGNATURE UNVERIFIED]"),
        "a package whose own signature verifies must not be marked, got: {good:?}"
    );

    // The same distinction must be machine-readable.
    let as_json = search(
        &index_path,
        &keys_path,
        "",
        &["--include-revoked", "--json"],
    );
    assert!(as_json.status.success(), "stderr: {}", stderr_of(&as_json));
    let rows: Vec<serde_json::Value> =
        serde_json::from_slice(&as_json.stdout).expect("pure JSON array");
    assert_eq!(rows.len(), 3, "got: {rows:?}");
    for row in &rows {
        let id = row["package"]["id"].as_str().expect("package id");
        let verified = row["signature_verified"]
            .as_bool()
            .expect("signature_verified must be a boolean");
        assert_eq!(
            verified,
            id == "org.totem.gamma-core",
            "signature_verified must reflect the package's own signature for {id}"
        );
    }

    // Default `--json` cannot carry the marking, so the two unverified hits are dropped and only
    // the package whose own signature verified remains.
    let bare = search(&index_path, &keys_path, "", &["--json"]);
    assert_eq!(bare.status.code(), Some(0), "stderr: {}", stderr_of(&bare));
    let bare_packages: Vec<AdapterPackageManifest> =
        serde_json::from_slice(&bare.stdout).expect("pure JSON array");
    let bare_ids: Vec<&str> = bare_packages.iter().map(|pkg| pkg.id.as_str()).collect();
    assert_eq!(bare_ids, vec!["org.totem.gamma-core"], "got: {bare_ids:?}");
}

#[test]
fn human_output_strips_control_characters_from_index_supplied_text() {
    let dir = TempDir::new().expect("temp dir");
    let keypair = index_keypair();

    let mut packages = sample_packages();
    packages[0].description = "\u{1b}[31mAlpha\u{1b}[0m \u{7}feed".to_string();
    sign_packages(&keypair, &mut packages);
    let mut index = RegistryIndex::new(1, packages).with_revocations(empty_revocations(&keypair));
    index.sign(&keypair).expect("index signs");
    let (index_path, keys_path) = write_index(&dir, &index, &keyring_for(&keypair));

    let out = search(&index_path, &keys_path, "alpha", &[]);
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    let text = stdout_of(&out);
    assert!(
        !text.contains('\u{1b}') && !text.contains('\u{7}'),
        "escape sequences from index content must never reach the terminal: {text:?}"
    );
    assert!(text.contains("Alpha feed"), "got: {text:?}");
}
