//! End-to-end tests for `totem adapter verify`.
//!
//! Every test spawns the real `totem` binary against fixtures built in a `TempDir` with a
//! deterministic Ed25519 seed. No test needs a running server or network access.

use std::path::PathBuf;
use std::process::Command;

use chrono::Utc;
use semver::{Version, VersionReq};
use serde_json::Value;
use tempfile::TempDir;
use totem_cli::adapter::MAX_METADATA_BYTES;
use totem_core::{
    AdapterManifest, BusAction, EgressRule, Grant, GrantEffect, GrantTarget, Path, PathGlob,
    PrincipalId, PrincipalKind, SandboxCapability, SchemaName, SchemaPattern, SecretMode,
    SubscriberClass,
};
use totem_registry::{
    sha256_hex, AdapterPackageManifest, KeyRole, ProvenanceAttestation, RevocationEntry,
    RevocationList, RevocationSeverity, RuntimeKind, SigningKeyPair, TrustTier, TrustedKeyRing,
};

const PACKAGE_ID: &str = "community/weather-feed";
const PACKAGE_VERSION: &str = "1.0.0";
const KEY_ID: &str = "registry-ci-2026";

fn totem_bin() -> &'static str {
    env!("CARGO_BIN_EXE_totem")
}

/// The smallest valid core WebAssembly module: the 8-byte header and nothing else.
fn minimal_core_wasm() -> Vec<u8> {
    vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
}

/// Builds a core WebAssembly module declaring `imports` as function imports.
fn core_wasm_with_imports(imports: &[(&str, &str)]) -> Vec<u8> {
    let mut out = minimal_core_wasm();
    if imports.is_empty() {
        return out;
    }

    // Section 1 (type): one function type `() -> ()`.
    out.push(0x01);
    out.push(0x04);
    out.push(0x01);
    out.push(0x60);
    out.push(0x00);
    out.push(0x00);

    // Section 2 (import): one entry per requested import, all of type index 0.
    let mut body = Vec::new();
    encode_uleb128(imports.len() as u64, &mut body);
    for (module, name) in imports {
        encode_uleb128(module.len() as u64, &mut body);
        body.extend_from_slice(module.as_bytes());
        encode_uleb128(name.len() as u64, &mut body);
        body.extend_from_slice(name.as_bytes());
        body.push(0x00); // kind = function
        body.push(0x00); // type index
    }
    out.push(0x02);
    encode_uleb128(body.len() as u64, &mut out);
    out.extend_from_slice(&body);
    out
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

fn sandbox_default() -> Vec<SandboxCapability> {
    vec![
        SandboxCapability::Egress(EgressRule::HostPattern {
            hosts: vec!["api.weather.example".to_string()],
        }),
        SandboxCapability::Secret(SecretMode::OpaqueHandle {
            handle: "secret://weather_api_key".to_string(),
        }),
    ]
}

fn sample_core_manifest(version: &str, sandbox: Vec<SandboxCapability>) -> AdapterManifest {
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

fn sample_package(artifact: &[u8], sandbox: Vec<SandboxCapability>) -> AdapterPackageManifest {
    AdapterPackageManifest {
        id: PACKAGE_ID.to_string(),
        version: Version::parse(PACKAGE_VERSION).unwrap(),
        artifact_sha256: sha256_hex(artifact),
        artifact_size_bytes: Some(artifact.len() as u64),
        runtime: RuntimeKind::WasmComponent,
        manifest: sample_core_manifest(PACKAGE_VERSION, sandbox),
        schema_definitions: vec![],
        discovery_fingerprints: vec![],
        trust_tier: TrustTier::SandboxedCommunity,
        provenance: ProvenanceAttestation {
            repository_url: "https://github.com/example-org/totem-adapter-weather".to_string(),
            commit_sha: "0123456789abcdef0123456789abcdef01234567".to_string(),
            builder_oidc_issuer: "https://token.actions.githubusercontent.com".to_string(),
            workflow_ref: Some(".github/workflows/release.yml@refs/tags/v1.0.0".to_string()),
            built_at: Utc::now(),
            transparency_log_id: None,
        },
        description: "Community weather telemetry adapter".to_string(),
        tags: vec!["weather".to_string()],
        homepage_url: Some("https://example.org/weather".to_string()),
        license: Some("MIT".to_string()),
        signature: None,
    }
}

fn signing_keypair() -> SigningKeyPair {
    SigningKeyPair::from_seed(KEY_ID, [7u8; 32])
        .with_roles(KeyRole::all())
        .with_allowed_tiers(TrustTier::all())
}

fn keyring_for(keypair: &SigningKeyPair) -> TrustedKeyRing {
    let mut keyring = TrustedKeyRing::new();
    keyring.add_key(keypair.to_trusted_key(Some("Test CI signer".to_string())));
    keyring
}

fn signed_revocation_list(
    keypair: &SigningKeyPair,
    entries: Vec<RevocationEntry>,
) -> RevocationList {
    let mut list = RevocationList::new(1, entries);
    list.sign(keypair).unwrap();
    list
}

struct Fixture {
    dir: TempDir,
    manifest: PathBuf,
    wasm: PathBuf,
    keys: PathBuf,
    revocations: PathBuf,
}

impl Fixture {
    fn new(
        pkg: &AdapterPackageManifest,
        artifact: &[u8],
        keyring: &TrustedKeyRing,
        revocations: &RevocationList,
    ) -> Self {
        let dir = TempDir::new().unwrap();
        let manifest = dir.path().join("package.json");
        let wasm = dir.path().join("adapter.wasm");
        let keys = dir.path().join("trusted-keys.json");
        let revocations_path = dir.path().join("revocations.json");

        std::fs::write(&manifest, serde_json::to_string_pretty(pkg).unwrap()).unwrap();
        std::fs::write(&wasm, artifact).unwrap();
        std::fs::write(&keys, serde_json::to_string_pretty(keyring).unwrap()).unwrap();
        std::fs::write(
            &revocations_path,
            serde_json::to_string_pretty(revocations).unwrap(),
        )
        .unwrap();

        Self {
            dir,
            manifest,
            wasm,
            keys,
            revocations: revocations_path,
        }
    }

    fn signed_args(&self) -> Vec<String> {
        vec![
            self.manifest.display().to_string(),
            self.wasm.display().to_string(),
            "--trusted-keys".to_string(),
            self.keys.display().to_string(),
            "--revocations".to_string(),
            self.revocations.display().to_string(),
        ]
    }

    fn preflight_args(&self) -> Vec<String> {
        vec![
            self.manifest.display().to_string(),
            self.wasm.display().to_string(),
            "--allow-unsigned-local".to_string(),
        ]
    }
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run_verify(args: &[String]) -> Run {
    let mut command = Command::new(totem_bin());
    command.arg("dev")
        .arg("adapter").arg("verify");
    for arg in args {
        command.arg(arg);
    }
    let output = command.output().expect("totem binary should be spawnable");
    Run {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn with_flag(mut args: Vec<String>, flag: &str) -> Vec<String> {
    args.insert(0, flag.to_string());
    args
}

/// The three gates an unsigned local preflight can never run.
const SIGNATURE_GATES: [&str; 3] = [
    "ed25519_signature",
    "revocation_list_signature_and_floor",
    "revocation_kill_switch",
];

/// Names of every gate the human report marked `SKIP`, sorted for set comparison.
fn skipped_gate_names(stdout: &str) -> Vec<String> {
    let mut names: Vec<String> = stdout
        .lines()
        .filter_map(|line| line.strip_prefix("SKIP  "))
        .map(|rest| rest.split(" (").next().unwrap_or(rest).trim().to_string())
        .collect();
    names.sort();
    names
}

/// Names of every gate the `--json` report listed in `skipped_gates`, sorted for set comparison.
fn json_skipped_gate_names(value: &Value) -> Vec<String> {
    let mut names: Vec<String> = value["skipped_gates"]
        .as_array()
        .expect("skipped_gates must be an array")
        .iter()
        .map(|v| v.as_str().expect("gate name must be a string").to_string())
        .collect();
    names.sort();
    names
}

fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names
}

/// A fully signed, valid package fixture.
fn happy_fixture() -> (Fixture, SigningKeyPair, Vec<u8>) {
    let keypair = signing_keypair();
    let artifact = core_wasm_with_imports(&[("totem_host", "bus_emit"), ("totem_host", "log")]);
    let mut pkg = sample_package(&artifact, sandbox_default());
    pkg.sign(&keypair).unwrap();
    let revocations = signed_revocation_list(&keypair, vec![]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring_for(&keypair), &revocations);
    (fixture, keypair, artifact)
}

#[test]
fn signed_happy_path_prints_verified_human_report() {
    let (fixture, _keypair, artifact) = happy_fixture();
    let run = run_verify(&fixture.signed_args());

    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    assert!(run.stderr.is_empty(), "stderr: {}", run.stderr);
    assert!(
        run.stdout
            .starts_with(&format!("VERIFIED {PACKAGE_ID}@{PACKAGE_VERSION}")),
        "stdout: {}",
        run.stdout
    );
    assert!(
        run.stdout.contains(&format!(
            "{PACKAGE_ID}@{PACKAGE_VERSION} (signed; publishable)"
        )),
        "stdout: {}",
        run.stdout
    );
    assert!(run.stdout.contains("PASS  sha256_digest"), "{}", run.stdout);
    assert!(
        run.stdout.contains("PASS  ed25519_signature"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains("PASS  revocation_kill_switch"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout
            .contains("PASS  core_manifest_and_exfiltration_triangle"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains("PASS  wasm_magic_and_import_allowlist"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains(&sha256_hex(&artifact)),
        "{}",
        run.stdout
    );
    assert!(run.stdout.contains(&format!("signer_key_id:   {KEY_ID}")));
    assert!(run.stdout.contains("wasm_format:     core_module"));
    assert!(
        run.stdout.contains("totem_host::bus_emit"),
        "{}",
        run.stdout
    );
    assert!(!run.stdout.contains("SKIP  "), "{}", run.stdout);
    assert!(!run.stdout.contains('\u{1b}'), "{}", run.stdout);
    let gates: Vec<&str> = run
        .stdout
        .lines()
        .filter_map(|line| line.strip_prefix("PASS  "))
        .collect();
    assert_eq!(
        gates,
        [
            "metadata_and_provenance",
            "revocation_list_signature_and_floor",
            "revocation_kill_switch",
            "sha256_digest",
            "ed25519_signature",
            "core_manifest_and_exfiltration_triangle",
            "wasm_magic_and_import_allowlist",
        ],
        "the signed gates, in the order they run"
    );
}

#[test]
fn signed_happy_path_json_is_one_pure_json_object() {
    let (fixture, _keypair, artifact) = happy_fixture();
    let run = run_verify(&with_flag(fixture.signed_args(), "--json"));

    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    let value: Value =
        serde_json::from_str(&run.stdout).expect("stdout must be exactly one JSON object");

    assert_eq!(value["signed"], Value::Bool(true));
    assert_eq!(value["publishable"], Value::Bool(true));
    assert_eq!(value["adapter_id"], Value::String(PACKAGE_ID.to_string()));
    assert_eq!(value["version"], Value::String(PACKAGE_VERSION.to_string()));
    assert_eq!(
        value["trust_tier"],
        Value::String("sandboxed_community".to_string())
    );
    assert_eq!(
        value["runtime"],
        Value::String("wasm_component".to_string())
    );
    assert_eq!(
        value["verified_sha256"],
        Value::String(sha256_hex(&artifact))
    );
    assert_eq!(value["artifact_bytes"], Value::from(artifact.len()));
    assert_eq!(value["signer_key_id"], Value::String(KEY_ID.to_string()));
    assert_eq!(value["revocation_list_version"], Value::from(1));
    assert_eq!(
        value["wasm_format"],
        Value::String("core_module".to_string())
    );
    assert_eq!(value["wasm_imports"].as_array().unwrap().len(), 2);
    assert_eq!(
        value["skipped_gates"].as_array().expect("empty array"),
        &Vec::<Value>::new()
    );

    let checks: Vec<&str> = value["checks_passed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    for expected in [
        "metadata_and_provenance",
        "revocation_list_signature_and_floor",
        "revocation_kill_switch",
        "sha256_digest",
        "ed25519_signature",
        "core_manifest_and_exfiltration_triangle",
        "wasm_magic_and_import_allowlist",
    ] {
        assert!(checks.contains(&expected), "missing {expected}: {checks:?}");
    }
}

#[test]
fn tampered_artifact_fails_the_digest_gate() {
    let (fixture, _keypair, _artifact) = happy_fixture();

    // Flip one byte, keeping the length identical so the size gate still passes.
    let mut tampered = std::fs::read(&fixture.wasm).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    std::fs::write(&fixture.wasm, &tampered).unwrap();

    let run = run_verify(&fixture.signed_args());
    assert_ne!(run.code, Some(0));
    assert_eq!(run.code, Some(1), "stderr: {}", run.stderr);
    assert!(
        run.stderr.contains("digest mismatch"),
        "stderr: {}",
        run.stderr
    );
    assert!(run.stdout.is_empty(), "stdout: {}", run.stdout);

    let preflight = run_verify(&fixture.preflight_args());
    assert_eq!(preflight.code, Some(1), "stderr: {}", preflight.stderr);
    assert!(
        preflight.stderr.contains("digest mismatch"),
        "stderr: {}",
        preflight.stderr
    );
}

#[test]
fn unsigned_preflight_passes_and_names_every_skipped_gate() {
    let keypair = signing_keypair();
    let artifact = minimal_core_wasm();
    // Never signed: `signature` stays `None`.
    let pkg = sample_package(&artifact, sandbox_default());
    let revocations = signed_revocation_list(&keypair, vec![]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring_for(&keypair), &revocations);

    let run = run_verify(&fixture.preflight_args());
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    assert!(run.stderr.is_empty(), "stderr: {}", run.stderr);
    assert!(
        run.stdout.starts_with(&format!(
            "UNSIGNED LOCAL PREFLIGHT {PACKAGE_ID}@{PACKAGE_VERSION}"
        )),
        "stdout: {}",
        run.stdout
    );
    assert!(run.stdout.contains("NOT PUBLISHABLE"), "{}", run.stdout);
    // This manifest declares artifact_size_bytes, so the size gate really ran and passed.
    assert!(run.stdout.contains("PASS  artifact_size"), "{}", run.stdout);
    assert_eq!(
        skipped_gate_names(&run.stdout),
        sorted(SIGNATURE_GATES.iter().map(|g| g.to_string()).collect()),
        "skipped-gate set: {}",
        run.stdout
    );
    assert!(run.stdout.contains("PASS  sha256_digest"), "{}", run.stdout);
    assert!(
        run.stdout
            .contains("PASS  core_manifest_and_exfiltration_triangle"),
        "{}",
        run.stdout
    );
    assert!(!run.stdout.contains("signer_key_id"), "{}", run.stdout);
    let gates: Vec<&str> = run
        .stdout
        .lines()
        .filter_map(|line| line.strip_prefix("PASS  ").or_else(|| line.strip_prefix("SKIP  ")))
        .map(|rest| rest.split(' ').next().unwrap_or(rest))
        .collect();
    assert_eq!(
        gates,
        [
            "artifact_non_empty",
            "metadata_and_provenance",
            "revocation_list_signature_and_floor",
            "revocation_kill_switch",
            "artifact_size",
            "sha256_digest",
            "ed25519_signature",
            "core_manifest_and_exfiltration_triangle",
            "wasm_magic_and_import_allowlist",
        ],
        "the preflight gates, in the order they run: {}",
        run.stdout
    );
}

#[test]
fn unsigned_preflight_json_reports_signed_false_and_skipped_gates() {
    let keypair = signing_keypair();
    let artifact = minimal_core_wasm();
    let pkg = sample_package(&artifact, sandbox_default());
    let revocations = signed_revocation_list(&keypair, vec![]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring_for(&keypair), &revocations);

    let run = run_verify(&with_flag(fixture.preflight_args(), "--json"));
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);

    let value: Value = serde_json::from_str(&run.stdout).expect("one JSON object");
    assert_eq!(value["signed"], Value::Bool(false));
    assert_eq!(value["publishable"], Value::Bool(false));
    assert!(value.get("signer_key_id").is_none(), "{}", run.stdout);
    assert!(
        value.get("revocation_list_version").is_none(),
        "{}",
        run.stdout
    );

    let skipped: Vec<&str> = value["skipped_gates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    for expected in SIGNATURE_GATES {
        assert!(skipped.contains(&expected), "missing {expected}");
    }
    // Exactly the three signature gates: this manifest declares artifact_size_bytes.
    assert_eq!(
        json_skipped_gate_names(&value),
        sorted(SIGNATURE_GATES.iter().map(|g| g.to_string()).collect()),
        "skipped-gate set: {}",
        run.stdout
    );
    assert!(
        value["checks_passed"]
            .as_array()
            .expect("checks_passed array")
            .iter()
            .any(|v| v.as_str() == Some("artifact_size")),
        "{}",
        run.stdout
    );
}

#[test]
fn preflight_without_a_declared_artifact_size_skips_the_size_gate() {
    let keypair = signing_keypair();
    let artifact = minimal_core_wasm();
    let mut pkg = sample_package(&artifact, sandbox_default());
    pkg.artifact_size_bytes = None;
    let revocations = signed_revocation_list(&keypair, vec![]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring_for(&keypair), &revocations);

    let run = run_verify(&fixture.preflight_args());
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    assert!(
        run.stdout
            .contains("SKIP  artifact_size (manifest declares no artifact_size_bytes)"),
        "stdout: {}",
        run.stdout
    );
    assert!(
        !run.stdout.contains("PASS  artifact_size"),
        "an undeclared size must never read as a pass: {}",
        run.stdout
    );
    assert_eq!(
        skipped_gate_names(&run.stdout),
        sorted(
            SIGNATURE_GATES
                .iter()
                .map(|g| g.to_string())
                .chain(std::iter::once("artifact_size".to_string()))
                .collect()
        ),
        "skipped-gate set: {}",
        run.stdout
    );

    let json = run_verify(&with_flag(fixture.preflight_args(), "--json"));
    assert_eq!(json.code, Some(0), "stderr: {}", json.stderr);
    let value: Value = serde_json::from_str(&json.stdout).expect("one JSON object");
    assert_eq!(
        json_skipped_gate_names(&value),
        sorted(
            SIGNATURE_GATES
                .iter()
                .map(|g| g.to_string())
                .chain(std::iter::once("artifact_size".to_string()))
                .collect()
        ),
        "skipped-gate set: {}",
        json.stdout
    );
}

#[test]
fn no_trust_inputs_and_no_flag_is_rejected() {
    let keypair = signing_keypair();
    let artifact = minimal_core_wasm();
    let pkg = sample_package(&artifact, sandbox_default());
    let revocations = signed_revocation_list(&keypair, vec![]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring_for(&keypair), &revocations);

    let args = vec![
        fixture.manifest.display().to_string(),
        fixture.wasm.display().to_string(),
    ];
    let run = run_verify(&args);

    assert_eq!(run.code, Some(1), "stderr: {}", run.stderr);
    assert!(run.stdout.is_empty(), "stdout: {}", run.stdout);
    assert!(
        run.stderr.contains("--trusted-keys") && run.stderr.contains("--revocations"),
        "stderr: {}",
        run.stderr
    );
    assert!(
        run.stderr.contains("--allow-unsigned-local"),
        "stderr: {}",
        run.stderr
    );
}

#[test]
fn exactly_one_trust_input_is_always_rejected() {
    let (fixture, _keypair, _artifact) = happy_fixture();

    let keys_only = vec![
        fixture.manifest.display().to_string(),
        fixture.wasm.display().to_string(),
        "--trusted-keys".to_string(),
        fixture.keys.display().to_string(),
        "--allow-unsigned-local".to_string(),
    ];
    let revocations_only = vec![
        fixture.manifest.display().to_string(),
        fixture.wasm.display().to_string(),
        "--revocations".to_string(),
        fixture.revocations.display().to_string(),
        "--allow-unsigned-local".to_string(),
    ];

    for args in [keys_only, revocations_only] {
        let run = run_verify(&args);
        assert_eq!(run.code, Some(1), "stderr: {}", run.stderr);
        assert!(run.stdout.is_empty(), "stdout: {}", run.stdout);
        assert!(
            run.stderr.contains("half-trusted"),
            "stderr: {}",
            run.stderr
        );
    }
}

#[test]
fn exfiltration_triangle_fails_in_signed_and_preflight_mode() {
    let keypair = signing_keypair();
    let artifact = minimal_core_wasm();
    let triangle = vec![
        SandboxCapability::Secret(SecretMode::DirectLocalOnly {
            handle: "secret://local_pairing_key".to_string(),
        }),
        SandboxCapability::Egress(EgressRule::HostPattern {
            hosts: vec!["api.weather.example".to_string()],
        }),
    ];

    let mut pkg = sample_package(&artifact, triangle);
    pkg.sign(&keypair).unwrap();
    let revocations = signed_revocation_list(&keypair, vec![]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring_for(&keypair), &revocations);

    let signed = run_verify(&fixture.signed_args());
    assert_eq!(signed.code, Some(1), "stderr: {}", signed.stderr);
    assert!(
        signed.stderr.contains("exfiltration triangle"),
        "stderr: {}",
        signed.stderr
    );
    assert!(signed.stdout.is_empty(), "stdout: {}", signed.stdout);

    let preflight = run_verify(&fixture.preflight_args());
    assert_eq!(preflight.code, Some(1), "stderr: {}", preflight.stderr);
    assert!(
        preflight.stderr.contains("exfiltration triangle"),
        "stderr: {}",
        preflight.stderr
    );
    assert!(
        preflight.stderr.contains("secret://local_pairing_key"),
        "stderr: {}",
        preflight.stderr
    );
}

#[test]
fn revoked_package_exits_with_code_three() {
    let keypair = signing_keypair();
    let artifact = minimal_core_wasm();
    let mut pkg = sample_package(&artifact, sandbox_default());
    pkg.sign(&keypair).unwrap();

    let by_id = RevocationEntry {
        adapter_id: Some(PACKAGE_ID.to_string()),
        version_req: Some(VersionReq::parse("*").unwrap()),
        artifact_sha256: None,
        reason: "compromised release channel".to_string(),
        severity: RevocationSeverity::Critical,
        revoked_at: Utc::now(),
        advisory_id: Some("TOTEM-2026-0001".to_string()),
    };
    let revocations = signed_revocation_list(&keypair, vec![by_id]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring_for(&keypair), &revocations);

    let human = run_verify(&fixture.signed_args());
    assert_eq!(human.code, Some(3), "stderr: {}", human.stderr);
    assert!(
        human
            .stdout
            .starts_with(&format!("REVOKED {PACKAGE_ID}@{PACKAGE_VERSION}")),
        "stdout: {}",
        human.stdout
    );
    assert!(
        human.stdout.contains("compromised release channel"),
        "stdout: {}",
        human.stdout
    );
    assert!(
        human.stdout.contains("TOTEM-2026-0001"),
        "stdout: {}",
        human.stdout
    );

    let json = run_verify(&with_flag(fixture.signed_args(), "--json"));
    assert_eq!(json.code, Some(3), "stderr: {}", json.stderr);
    let value: Value = serde_json::from_str(&json.stdout).expect("one JSON object");
    assert_eq!(value["revoked"], Value::Bool(true));
    assert_eq!(value["adapter_id"], Value::String(PACKAGE_ID.to_string()));
    assert_eq!(value["version"], Value::String(PACKAGE_VERSION.to_string()));
    assert_eq!(
        value["reason"],
        Value::String("compromised release channel".to_string())
    );
    assert_eq!(
        value["advisory_id"],
        Value::String("TOTEM-2026-0001".to_string())
    );
}

#[test]
fn revoked_by_artifact_digest_exits_with_code_three() {
    let keypair = signing_keypair();
    let artifact = minimal_core_wasm();
    let mut pkg = sample_package(&artifact, sandbox_default());
    pkg.sign(&keypair).unwrap();

    let by_digest = RevocationEntry {
        adapter_id: None,
        version_req: None,
        artifact_sha256: Some(sha256_hex(&artifact)),
        reason: "artifact matches a known-bad build".to_string(),
        severity: RevocationSeverity::High,
        revoked_at: Utc::now(),
        advisory_id: None,
    };
    let revocations = signed_revocation_list(&keypair, vec![by_digest]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring_for(&keypair), &revocations);

    let run = run_verify(&fixture.signed_args());
    assert_eq!(run.code, Some(3), "stderr: {}", run.stderr);
    assert!(run.stdout.contains("REVOKED"), "stdout: {}", run.stdout);
    assert!(
        run.stdout.contains("known-bad build"),
        "stdout: {}",
        run.stdout
    );
    assert!(run.stdout.contains("(none)"), "stdout: {}", run.stdout);
}

#[test]
fn forbidden_wasm_import_fails_the_allowlist_gate() {
    let keypair = signing_keypair();
    let artifact = core_wasm_with_imports(&[("wasi_unstable", "path_open")]);
    let mut pkg = sample_package(&artifact, sandbox_default());
    pkg.sign(&keypair).unwrap();
    let revocations = signed_revocation_list(&keypair, vec![]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring_for(&keypair), &revocations);

    let signed = run_verify(&fixture.signed_args());
    assert_eq!(signed.code, Some(1), "stderr: {}", signed.stderr);
    assert!(
        signed.stderr.contains("wasi_unstable::path_open"),
        "stderr: {}",
        signed.stderr
    );
    assert!(
        signed.stderr.contains("forbidden"),
        "stderr: {}",
        signed.stderr
    );

    let preflight = run_verify(&fixture.preflight_args());
    assert_eq!(preflight.code, Some(1), "stderr: {}", preflight.stderr);
    assert!(
        preflight.stderr.contains("wasi_unstable::path_open"),
        "stderr: {}",
        preflight.stderr
    );
}

#[test]
fn non_wasm_artifact_fails_the_runtime_binary_gate() {
    let keypair = signing_keypair();
    let artifact = b"this is not a WebAssembly binary".to_vec();
    let mut pkg = sample_package(&artifact, sandbox_default());
    pkg.sign(&keypair).unwrap();
    let revocations = signed_revocation_list(&keypair, vec![]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring_for(&keypair), &revocations);

    let run = run_verify(&fixture.signed_args());
    assert_eq!(run.code, Some(1), "stderr: {}", run.stderr);
    assert!(
        run.stderr.contains("WebAssembly magic"),
        "stderr: {}",
        run.stderr
    );

    let preflight = run_verify(&fixture.preflight_args());
    assert_eq!(preflight.code, Some(1), "stderr: {}", preflight.stderr);
    assert!(
        preflight.stderr.contains("WebAssembly magic"),
        "stderr: {}",
        preflight.stderr
    );
}

#[test]
fn key_not_authorized_for_the_package_trust_tier_fails() {
    // The same deterministic seed, but the published keyring only authorizes local_unverified.
    let keypair = SigningKeyPair::from_seed(KEY_ID, [7u8; 32])
        .with_roles(KeyRole::all())
        .with_allowed_tiers(vec![TrustTier::LocalUnverified]);
    let artifact = minimal_core_wasm();
    let mut pkg = sample_package(&artifact, sandbox_default());
    pkg.sign(&keypair).unwrap();
    let revocations = signed_revocation_list(&keypair, vec![]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring_for(&keypair), &revocations);

    let run = run_verify(&fixture.signed_args());
    assert_eq!(run.code, Some(1), "stderr: {}", run.stderr);
    assert!(
        run.stderr.contains("not authorized for trust tier"),
        "stderr: {}",
        run.stderr
    );
    assert!(run.stdout.is_empty(), "stdout: {}", run.stdout);
}

#[test]
fn revocation_rollback_floor_is_enforced_and_never_zero() {
    let keypair = signing_keypair();
    let artifact = core_wasm_with_imports(&[("totem_host", "bus_emit"), ("totem_host", "log")]);
    let mut pkg = sample_package(&artifact, sandbox_default());
    pkg.sign(&keypair).unwrap();
    let keyring = keyring_for(&keypair);

    // A floor above the list version is refused.
    let v1 = signed_revocation_list(&keypair, vec![]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring, &v1);
    let mut raised = fixture.signed_args();
    raised.push("--min-list-version".to_string());
    raised.push("2".to_string());
    let rollback = run_verify(&raised);
    assert_eq!(rollback.code, Some(1), "stderr: {}", rollback.stderr);
    assert!(
        rollback.stderr.contains("rollback"),
        "stderr: {}",
        rollback.stderr
    );

    // A floor of 0 must be clamped to 1: a signed v0 list is still refused as a rollback, which
    // is what proves the clamp is there (a v1 list alone would pass with or without it).
    let mut v0 = RevocationList::new(0, vec![]);
    v0.sign(&keypair).unwrap();
    let zero_fixture = Fixture::new(&pkg, &artifact, &keyring, &v0);
    let mut zero = zero_fixture.signed_args();
    zero.push("--min-list-version".to_string());
    zero.push("0".to_string());
    let clamped = run_verify(&zero);
    assert_eq!(clamped.code, Some(1), "stderr: {}", clamped.stderr);
    assert!(
        clamped.stderr.contains("rollback"),
        "stderr: {}",
        clamped.stderr
    );
    assert!(
        clamped.stdout.is_empty(),
        "a rolled-back list must produce no report: {}",
        clamped.stdout
    );
}

#[test]
fn sandboxed_process_runtime_warns_and_is_not_parsed_as_wasm() {
    let keypair = signing_keypair();
    let artifact = b"\x7fELF not really inspected".to_vec();
    let mut pkg = sample_package(&artifact, sandbox_default());
    pkg.runtime = RuntimeKind::SandboxedProcess;
    pkg.sign(&keypair).unwrap();
    let revocations = signed_revocation_list(&keypair, vec![]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring_for(&keypair), &revocations);

    let run = run_verify(&fixture.signed_args());
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    assert!(
        run.stdout.contains("sandboxed_process_artifact_present"),
        "stdout: {}",
        run.stdout
    );
    assert!(
        run.stdout.contains("host OS sandbox isolation"),
        "stdout: {}",
        run.stdout
    );
    assert!(
        !run.stdout.contains("wasm_format"),
        "stdout: {}",
        run.stdout
    );

    let preflight = run_verify(&fixture.preflight_args());
    assert_eq!(preflight.code, Some(0), "stderr: {}", preflight.stderr);
    assert!(
        preflight.stdout.contains("host OS sandbox isolation"),
        "stdout: {}",
        preflight.stdout
    );
}

#[test]
fn allowlisted_discovery_multicast_cidrs_pass_both_modes() {
    let keypair = signing_keypair();
    let artifact = minimal_core_wasm();
    let sandbox = vec![SandboxCapability::Egress(EgressRule::LocalOnly {
        cidrs: vec![
            "192.168.0.0/16".to_string(),
            "224.0.0.251/32".to_string(),
            "239.255.255.250/32".to_string(),
            "[ff02::fb]/128".to_string(),
            "ff02::c/128".to_string(),
        ],
    })];
    let mut pkg = sample_package(&artifact, sandbox);
    pkg.sign(&keypair).unwrap();
    let revocations = signed_revocation_list(&keypair, vec![]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring_for(&keypair), &revocations);

    let signed = run_verify(&fixture.signed_args());
    assert_eq!(signed.code, Some(0), "stderr: {}", signed.stderr);

    let preflight = run_verify(&fixture.preflight_args());
    assert_eq!(preflight.code, Some(0), "stderr: {}", preflight.stderr);
}

#[test]
fn public_local_only_cidr_is_rejected_in_both_modes() {
    let keypair = signing_keypair();
    let artifact = minimal_core_wasm();
    let sandbox = vec![SandboxCapability::Egress(EgressRule::LocalOnly {
        cidrs: vec!["8.8.8.0/24".to_string()],
    })];
    let mut pkg = sample_package(&artifact, sandbox);
    pkg.sign(&keypair).unwrap();
    let revocations = signed_revocation_list(&keypair, vec![]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring_for(&keypair), &revocations);

    let signed = run_verify(&fixture.signed_args());
    assert_eq!(signed.code, Some(1), "stderr: {}", signed.stderr);
    assert!(
        signed.stderr.contains("8.8.8.0/24"),
        "stderr: {}",
        signed.stderr
    );

    let preflight = run_verify(&fixture.preflight_args());
    assert_eq!(preflight.code, Some(1), "stderr: {}", preflight.stderr);
    assert!(
        preflight.stderr.contains("8.8.8.0/24"),
        "stderr: {}",
        preflight.stderr
    );
}

#[test]
fn oversized_metadata_and_missing_files_are_refused() {
    let (fixture, _keypair, _artifact) = happy_fixture();

    let mut missing = fixture.signed_args();
    missing[0] = fixture
        .dir
        .path()
        .join("does-not-exist.json")
        .display()
        .to_string();
    let run = run_verify(&missing);
    assert_eq!(run.code, Some(1), "stderr: {}", run.stderr);
    assert!(
        run.stderr.contains("failed to read"),
        "stderr: {}",
        run.stderr
    );

    // A directory is not a regular file and must be refused before any read.
    let mut directory = fixture.signed_args();
    directory[0] = fixture.dir.path().display().to_string();
    let dir_run = run_verify(&directory);
    assert_eq!(dir_run.code, Some(1), "stderr: {}", dir_run.stderr);
    assert!(
        dir_run.stderr.contains("not a regular file"),
        "stderr: {}",
        dir_run.stderr
    );

    // One byte over the bounded metadata limit must be refused, not read.
    let oversized = fixture.dir.path().join("oversized.json");
    let file = std::fs::File::create(&oversized).unwrap();
    file.set_len(MAX_METADATA_BYTES + 1).unwrap();
    drop(file);
    let mut big = fixture.signed_args();
    big[0] = oversized.display().to_string();
    let big_run = run_verify(&big);
    assert_eq!(big_run.code, Some(1), "stderr: {}", big_run.stderr);
    assert!(
        big_run.stderr.contains("exceeds the"),
        "stderr: {}",
        big_run.stderr
    );
    assert!(
        big_run.stdout.is_empty(),
        "an oversized manifest must produce no report: {}",
        big_run.stdout
    );
}

#[test]
fn signed_local_unverified_package_is_not_publishable() {
    let keypair = signing_keypair();
    let artifact = minimal_core_wasm();
    let mut pkg = sample_package(&artifact, sandbox_default());
    pkg.trust_tier = TrustTier::LocalUnverified;
    pkg.sign(&keypair).unwrap();
    let revocations = signed_revocation_list(&keypair, vec![]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring_for(&keypair), &revocations);

    let human = run_verify(&fixture.signed_args());
    assert_eq!(human.code, Some(0), "stderr: {}", human.stderr);
    assert!(
        human.stdout.starts_with(&format!(
            "VERIFIED {PACKAGE_ID}@{PACKAGE_VERSION} (signed; NOT publishable: local_unverified)"
        )),
        "stdout: {}",
        human.stdout
    );
    assert!(
        !human.stdout.contains("(signed; publishable)"),
        "a local_unverified package must never read as publishable: {}",
        human.stdout
    );
    assert!(
        human.stdout.contains(
            "WARN  package is marked local_unverified; do not install from remote registries"
        ),
        "stdout: {}",
        human.stdout
    );
    assert!(
        human.stdout.contains("PASS  ed25519_signature"),
        "the signature gate still ran: {}",
        human.stdout
    );

    let json = run_verify(&with_flag(fixture.signed_args(), "--json"));
    assert_eq!(json.code, Some(0), "stderr: {}", json.stderr);
    let value: Value = serde_json::from_str(&json.stdout).expect("one JSON object");
    assert_eq!(value["signed"], Value::Bool(true));
    assert_eq!(value["publishable"], Value::Bool(false));
    assert_eq!(
        value["trust_tier"],
        Value::String("local_unverified".to_string())
    );
}

#[test]
fn clap_usage_error_exits_64_while_escalation_still_exits_two() {
    // An unknown flag is a usage error: exit 64, never the escalation code 2.
    let usage = Command::new(totem_bin())
        .args(["dev", "adapter", "verify", "--no-such-flag"])
        .output()
        .expect("totem binary should be spawnable");
    assert_eq!(
        usage.status.code(),
        Some(64),
        "stderr: {}",
        String::from_utf8_lossy(&usage.stderr)
    );
    assert!(
        usage.stdout.is_empty(),
        "stdout: {}",
        String::from_utf8_lossy(&usage.stdout)
    );
    assert!(
        String::from_utf8_lossy(&usage.stderr).contains("--no-such-flag"),
        "stderr: {}",
        String::from_utf8_lossy(&usage.stderr)
    );

    // `--help` is not a usage error and still exits 0.
    let help = Command::new(totem_bin())
        .arg("--help")
        .output()
        .expect("totem binary should be spawnable");
    assert_eq!(help.status.code(), Some(0));
    assert!(
        !help.stdout.is_empty(),
        "help must be printed to stdout: {}",
        String::from_utf8_lossy(&help.stderr)
    );

    // A real capability escalation keeps its own exit code, exactly 2.
    let dir = TempDir::new().unwrap();
    let old = sample_core_manifest(PACKAGE_VERSION, vec![]);
    let new = sample_core_manifest(PACKAGE_VERSION, sandbox_default());
    let old_path = dir.path().join("old.json");
    let new_path = dir.path().join("new.json");
    std::fs::write(&old_path, serde_json::to_string_pretty(&old).unwrap()).unwrap();
    std::fs::write(&new_path, serde_json::to_string_pretty(&new).unwrap()).unwrap();

    let escalation = Command::new(totem_bin())
        .arg("dev")
        .arg("adapter")
        .arg("diff")
        .arg(&old_path)
        .arg(&new_path)
        .arg("--fail-on-escalation")
        .output()
        .expect("totem binary should be spawnable");
    assert_eq!(
        escalation.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&escalation.stderr)
    );
    assert!(
        String::from_utf8_lossy(&escalation.stdout).contains("ESCALATION REQUIRED"),
        "stdout: {}",
        String::from_utf8_lossy(&escalation.stdout)
    );
}

#[test]
fn ansi_escape_in_a_revocation_reason_never_reaches_stdout() {
    let keypair = signing_keypair();
    let artifact = minimal_core_wasm();
    let mut pkg = sample_package(&artifact, sandbox_default());
    pkg.sign(&keypair).unwrap();

    let hostile = RevocationEntry {
        adapter_id: Some(PACKAGE_ID.to_string()),
        version_req: Some(VersionReq::parse("*").unwrap()),
        artifact_sha256: None,
        reason: "compromised channel \u{1b}[31mDO NOT TRUST\u{1b}[0m".to_string(),
        severity: RevocationSeverity::Critical,
        revoked_at: Utc::now(),
        advisory_id: Some("TOTEM-2026-0002\u{1b}[2J".to_string()),
    };
    let revocations = signed_revocation_list(&keypair, vec![hostile]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring_for(&keypair), &revocations);

    let run = run_verify(&fixture.signed_args());
    assert_eq!(run.code, Some(3), "stderr: {}", run.stderr);
    assert!(
        !run.stdout.contains('\u{1b}'),
        "stdout kept an escape: {:?}",
        run.stdout
    );
    assert!(
        run.stdout
            .contains("reason:     compromised channel DO NOT TRUST"),
        "stdout: {}",
        run.stdout
    );
    assert!(
        run.stdout.contains("advisory_id: TOTEM-2026-0002"),
        "stdout: {}",
        run.stdout
    );
}

#[test]
fn bidi_override_in_an_adapter_name_never_reaches_stdout() {
    // `totem adapter diff` renders the adapter name from the manifest through the shared
    // sanitizing writer, so a bidi override or zero-width character must not survive.
    let dir = TempDir::new().unwrap();
    let hostile_name = "community-weather\u{202E}reversed\u{200B}";
    let mut old = sample_core_manifest(PACKAGE_VERSION, vec![]);
    old.name = hostile_name.to_string();
    let mut new = old.clone();
    new.sandbox = sandbox_default();

    let old_path = dir.path().join("old.json");
    let new_path = dir.path().join("new.json");
    std::fs::write(&old_path, serde_json::to_string_pretty(&old).unwrap()).unwrap();
    std::fs::write(&new_path, serde_json::to_string_pretty(&new).unwrap()).unwrap();

    let out = Command::new(totem_bin())
        .arg("dev")
        .arg("adapter")
        .arg("diff")
        .arg(&old_path)
        .arg(&new_path)
        .output()
        .expect("totem binary should be spawnable");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    for hostile in ['\u{202E}', '\u{200B}', '\u{2066}', '\u{FEFF}'] {
        assert!(
            !stdout.contains(hostile),
            "stdout kept {hostile:?}: {stdout:?}"
        );
    }
    assert!(
        stdout.contains("community-weatherreversed"),
        "stdout: {stdout}"
    );
}

#[test]
fn bidi_override_in_a_wasm_import_name_never_reaches_the_terminal() {
    let keypair = signing_keypair();
    // The gate refuses an import the host does not link and names it in the error, so the
    // name is free text that reaches the terminal.
    let artifact = core_wasm_with_imports(&[("totem_host", "bus\u{202E}emit")]);
    let mut pkg = sample_package(&artifact, sandbox_default());
    pkg.sign(&keypair).unwrap();
    let revocations = signed_revocation_list(&keypair, vec![]);
    let fixture = Fixture::new(&pkg, &artifact, &keyring_for(&keypair), &revocations);

    let run = run_verify(&fixture.signed_args());
    assert_eq!(run.code, Some(1), "stdout: {} stderr: {}", run.stdout, run.stderr);
    for (stream, text) in [("stdout", &run.stdout), ("stderr", &run.stderr)] {
        assert!(!text.contains('\u{202E}'), "{stream} kept a bidi override: {text:?}");
    }
    assert!(
        run.stderr.contains("totem_host::busemit"),
        "stderr: {}",
        run.stderr
    );
}
