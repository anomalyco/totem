//! Command-level tests for `totem adapter keygen` and `totem adapter sign`.
//!
//! Every test spawns the real `totem` binary against fixtures written into a
//! `tempfile::TempDir`. No server is started and no socket is opened.

use std::fs;
use std::path::{Path as FsPath, PathBuf};
use std::process::{Command, Output};

use chrono::{Duration, Utc};
use semver::Version;
use serde::Serialize;
use tempfile::TempDir;
use totem_core::{
    AdapterManifest, Path as TotemPath, PrincipalId, PrincipalKind, SchemaName, SubscriberClass,
};
use totem_registry::{
    sha256_hex, verify_package_with_floor, AdapterPackageManifest, KeyRole, ProvenanceAttestation,
    RegistryIndex, RevocationList, RuntimeKind, SearchQuery, SigningKeyPair, TrustTier,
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

fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

/// A minimal valid core WebAssembly module header (`\0asm` + version 1).
fn minimal_wasm() -> Vec<u8> {
    vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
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

fn read_json<T: serde::de::DeserializeOwned>(path: &FsPath) -> T {
    let text = fs::read_to_string(path).expect("fixture readable");
    serde_json::from_str(&text).expect("fixture parses")
}

/// Runs `totem adapter keygen` and asserts it succeeded.
fn keygen(dir: &TempDir, key_id: &str, roles: &[&str], tiers: &[&str]) -> (PathBuf, PathBuf) {
    let private = dir.path().join(format!("{key_id}.private.json"));
    let public = dir.path().join(format!("{key_id}.public.json"));
    let mut args: Vec<String> = vec![
        "dev".to_string(),
        "adapter".to_string(),
        "keygen".to_string(),
        "--key-id".to_string(),
        key_id.to_string(),
        "--out-private".to_string(),
        private.display().to_string(),
        "--out-public".to_string(),
        public.display().to_string(),
    ];
    for role in roles {
        args.push("--role".to_string());
        args.push((*role).to_string());
    }
    for tier in tiers {
        args.push("--trust-tier".to_string());
        args.push((*tier).to_string());
    }
    let out = cli(&args);
    assert!(
        out.status.success(),
        "keygen must succeed, stderr: {}",
        stderr_of(&out)
    );
    (private, public)
}

/// Builds `totem adapter sign` arguments.
fn sign_args(
    key: &FsPath,
    input: &FsPath,
    output: Option<&FsPath>,
    kind: &str,
    artifact: Option<&FsPath>,
) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "dev".to_string(),
        "adapter".to_string(),
        "sign".to_string(),
        "--key".to_string(),
        key.display().to_string(),
        "--input".to_string(),
        input.display().to_string(),
        "--kind".to_string(),
        kind.to_string(),
    ];
    if let Some(path) = output {
        args.push("--output".to_string());
        args.push(path.display().to_string());
    }
    if let Some(path) = artifact {
        args.push("--artifact".to_string());
        args.push(path.display().to_string());
    }
    args
}

/// Builds a well-formed unsigned package manifest with a placeholder artifact digest.
fn unsigned_package(id: &str, name: &str, tier: TrustTier) -> AdapterPackageManifest {
    AdapterPackageManifest {
        id: id.to_string(),
        version: Version::new(1, 0, 0),
        artifact_sha256: "0".repeat(64),
        artifact_size_bytes: None,
        runtime: RuntimeKind::WasmComponent,
        manifest: AdapterManifest {
            name: name.to_string(),
            version: "1.0.0".to_string(),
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
        description: "Alpha telemetry feed".to_string(),
        tags: vec!["telemetry".to_string()],
        homepage_url: None,
        license: Some("MIT".to_string()),
        signature: None,
    }
}

/// A signed revocation list to embed in an index fixture.
///
/// `totem adapter search` refuses an index that embeds no revocation list, so `sign --kind
/// index` refuses to produce one either; fixtures that must stay signable embed this.
fn embedded_revocations() -> RevocationList {
    let signer = SigningKeyPair::from_seed("fixture-revocation-2026", [5u8; 32])
        .with_roles(vec![KeyRole::RevocationSigner]);
    let mut list = RevocationList::new(1, vec![]);
    list.sign(&signer).expect("fixture revocation list signs");
    list
}

#[test]
fn keygen_writes_both_files_and_keeps_private_material_private() {
    let dir = TempDir::new().expect("temp dir");
    let private = dir.path().join("nested/registry-ci.private.json");
    let public = dir.path().join("nested/registry-ci.public.json");

    let args = vec![
        "--json".to_string(),
        "dev".to_string(),
        "adapter".to_string(),
        "keygen".to_string(),
        "--key-id".to_string(),
        "registry-ci-2026".to_string(),
        "--out-private".to_string(),
        private.display().to_string(),
        "--out-public".to_string(),
        public.display().to_string(),
        "--description".to_string(),
        "CI signer".to_string(),
        "--role".to_string(),
        "package".to_string(),
        "--role".to_string(),
        "index".to_string(),
        "--trust-tier".to_string(),
        "verified".to_string(),
    ];
    let out = cli(&args);
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert!(private.is_file(), "private keypair file must exist");
    assert!(public.is_file(), "public keyring file must exist");

    // The private file is a complete keypair with exactly the requested authority.
    let keypair: SigningKeyPair = read_json(&private);
    assert_eq!(keypair.key_id, "registry-ci-2026");
    assert!(keypair.roles.contains(&KeyRole::PackageSigner));
    assert!(keypair.roles.contains(&KeyRole::IndexSigner));
    assert!(!keypair.roles.contains(&KeyRole::RevocationSigner));
    assert_eq!(keypair.allowed_tiers, vec![TrustTier::Verified]);
    assert!(!keypair.private_key_base64.is_empty());

    // The public keyring holds the matching public half and no private material.
    let keyring: TrustedKeyRing = read_json(&public);
    assert_eq!(keyring.keys.len(), 1);
    let trusted = &keyring.keys[0];
    assert_eq!(trusted.key_id, "registry-ci-2026");
    assert_eq!(trusted.public_key_base64, keypair.public_key_base64);
    assert_eq!(trusted.description.as_deref(), Some("CI signer"));
    assert!(trusted.allows_role(KeyRole::PackageSigner));
    assert!(trusted.allows_tier(TrustTier::Verified));

    let public_text = fs::read_to_string(&public).expect("keyring readable");
    assert!(
        !public_text.contains(&keypair.private_key_base64),
        "the public keyring must never contain private key material"
    );

    // `--json` reports paths and public metadata only.
    let report: serde_json::Value =
        serde_json::from_str(&stdout_of(&out)).expect("--json must emit one JSON object");
    assert_eq!(report["key_id"], "registry-ci-2026");
    assert_eq!(
        report["private_key_path"],
        private.display().to_string().as_str()
    );
    assert_eq!(
        report["public_keyring_path"],
        public.display().to_string().as_str()
    );
    let roles: Vec<String> = serde_json::from_value(report["roles"].clone()).expect("roles array");
    assert!(roles.contains(&"package_signer".to_string()));
    assert!(roles.contains(&"index_signer".to_string()));
    let tiers: Vec<String> =
        serde_json::from_value(report["trust_tiers"].clone()).expect("tiers array");
    assert_eq!(tiers, vec!["verified".to_string()]);

    let stdout = stdout_of(&out);
    assert!(
        !stdout.contains(&keypair.private_key_base64) && !stdout.contains("private_key_base64"),
        "key material must never be printed: {stdout}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&private)
            .expect("private metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "private keypair must be mode 0600");
    }
}

#[test]
fn keygen_refuses_to_overwrite_an_existing_private_file() {
    let dir = TempDir::new().expect("temp dir");
    let (private, public) = keygen(&dir, "registry-ci-2026", &["package"], &["verified"]);
    let original = fs::read(&private).expect("private readable");

    // Same private path, fresh public path: the refusal must come from the private file.
    let second_public = dir.path().join("second.public.json");
    let args = vec![
        "dev".to_string(),
        "adapter".to_string(),
        "keygen".to_string(),
        "--key-id".to_string(),
        "registry-ci-2026".to_string(),
        "--out-private".to_string(),
        private.display().to_string(),
        "--out-public".to_string(),
        second_public.display().to_string(),
        "--role".to_string(),
        "package".to_string(),
        "--trust-tier".to_string(),
        "verified".to_string(),
    ];
    let out = cli(&args);
    assert!(!out.status.success(), "a rerun must never replace a key");
    assert!(
        stderr_of(&out).contains("refusing to overwrite"),
        "stderr must explain the refusal, got: {}",
        stderr_of(&out)
    );
    assert!(
        !second_public.exists(),
        "a refused rerun must not leave a new public keyring behind"
    );
    assert_eq!(
        fs::read(&private).expect("private readable"),
        original,
        "the original private keypair must be untouched"
    );
    assert!(public.is_file());
}

#[test]
fn keygen_refuses_to_overwrite_an_existing_public_keyring() {
    let dir = TempDir::new().expect("temp dir");
    let (_private, public) = keygen(&dir, "registry-ci-2026", &["index"], &[]);

    let second_private = dir.path().join("second.private.json");
    let args = vec![
        "dev".to_string(),
        "adapter".to_string(),
        "keygen".to_string(),
        "--key-id".to_string(),
        "another-key".to_string(),
        "--out-private".to_string(),
        second_private.display().to_string(),
        "--out-public".to_string(),
        public.display().to_string(),
        "--role".to_string(),
        "index".to_string(),
    ];
    let out = cli(&args);
    assert!(
        !out.status.success(),
        "an existing trust anchor must never be replaced silently"
    );
    assert!(
        stderr_of(&out).contains("refusing to overwrite"),
        "stderr must explain the refusal, got: {}",
        stderr_of(&out)
    );
    assert!(
        !second_private.exists(),
        "a refused rerun must not leave a new private keypair behind"
    );
}

#[test]
fn keygen_refuses_a_package_role_without_trust_tiers() {
    let dir = TempDir::new().expect("temp dir");
    let private = dir.path().join("no-tiers.private.json");
    let public = dir.path().join("no-tiers.public.json");

    let args = vec![
        "dev".to_string(),
        "adapter".to_string(),
        "keygen".to_string(),
        "--key-id".to_string(),
        "package-only".to_string(),
        "--out-private".to_string(),
        private.display().to_string(),
        "--out-public".to_string(),
        public.display().to_string(),
        "--role".to_string(),
        "package".to_string(),
    ];
    let out = cli(&args);
    assert!(
        !out.status.success(),
        "a package-signing key must name the tiers it may sign"
    );
    assert!(
        stderr_of(&out).contains("--trust-tier"),
        "stderr must name the missing flag, got: {}",
        stderr_of(&out)
    );
    assert!(!private.exists(), "no key material may be written");
    assert!(!public.exists(), "no keyring may be written");
}

#[test]
fn keygen_rejects_a_malformed_key_id() {
    let dir = TempDir::new().expect("temp dir");
    for bad in ["   ", "has space", "line\nbreak", "tab\there"] {
        let private = dir.path().join("bad.private.json");
        let public = dir.path().join("bad.public.json");
        let args = vec![
            "dev".to_string(),
        "adapter".to_string(),
            "keygen".to_string(),
            "--key-id".to_string(),
            bad.to_string(),
            "--out-private".to_string(),
            private.display().to_string(),
            "--out-public".to_string(),
            public.display().to_string(),
            "--role".to_string(),
            "index".to_string(),
        ];
        let out = cli(&args);
        assert!(!out.status.success(), "key id {bad:?} must be refused");
        assert!(
            !private.exists() && !public.exists(),
            "a refused key id must write nothing"
        );
    }

    let long = "k".repeat(129);
    let args = vec![
        "dev".to_string(),
        "adapter".to_string(),
        "keygen".to_string(),
        "--key-id".to_string(),
        long,
        "--out-private".to_string(),
        dir.path().join("long.private.json").display().to_string(),
        "--out-public".to_string(),
        dir.path().join("long.public.json").display().to_string(),
        "--role".to_string(),
        "index".to_string(),
    ];
    let out = cli(&args);
    assert!(
        !out.status.success(),
        "a 129-character key id must be refused"
    );
}

#[test]
fn keygen_refuses_equal_private_and_public_paths() {
    let dir = TempDir::new().expect("temp dir");
    let shared = dir.path().join("one-key.json");

    let args = |private: &FsPath, public: &FsPath| -> Vec<String> {
        vec![
            "dev".to_string(),
        "adapter".to_string(),
            "keygen".to_string(),
            "--key-id".to_string(),
            "registry-ci-2026".to_string(),
            "--out-private".to_string(),
            private.display().to_string(),
            "--out-public".to_string(),
            public.display().to_string(),
            "--role".to_string(),
            "index".to_string(),
        ]
    };

    // Identical paths: the keyring would otherwise be written over the private keypair.
    let out = cli(&args(&shared, &shared));
    assert_eq!(
        out.status.code(),
        Some(1),
        "keygen must refuse one path for both outputs, stdout: {}",
        stdout_of(&out)
    );
    let err = stderr_of(&out);
    assert!(
        err.contains("--out-private") && err.contains("--out-public"),
        "stderr must name both flags, got: {err}"
    );
    assert!(
        stdout_of(&out).is_empty(),
        "a refused keygen prints nothing"
    );
    assert!(
        !shared.exists(),
        "a refused keygen must write nothing at all"
    );

    // Two different spellings of the same file must be refused too.
    let dotted = dir.path().join(".").join("one-key.json");
    let out = cli(&args(&shared, &dotted));
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    assert!(!shared.exists());

    // And an existing file at that path must survive untouched.
    fs::write(&shared, b"pre-existing trust anchor").expect("anchor written");
    let out = cli(&args(&shared, &shared));
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        fs::read(&shared).expect("anchor readable"),
        b"pre-existing trust anchor".to_vec(),
        "a refused keygen must never overwrite an existing file"
    );
}

#[test]
#[cfg(unix)]
fn keygen_refuses_a_dangling_symlink_public_path() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().expect("temp dir");
    let private = dir.path().join("dangling.private.json");
    let link = dir.path().join("dangling.public.json");
    let target = dir.path().join("written-through.json");
    symlink(&target, &link).expect("symlink created");
    assert!(
        !link.exists(),
        "a dangling symlink reports exists() == false, which is the trap"
    );

    let args = vec![
        "dev".to_string(),
        "adapter".to_string(),
        "keygen".to_string(),
        "--key-id".to_string(),
        "registry-ci-2026".to_string(),
        "--out-private".to_string(),
        private.display().to_string(),
        "--out-public".to_string(),
        link.display().to_string(),
        "--role".to_string(),
        "index".to_string(),
    ];
    let out = cli(&args);
    assert_eq!(
        out.status.code(),
        Some(1),
        "a dangling symlink must be refused, stdout: {}",
        stdout_of(&out)
    );
    let err = stderr_of(&out);
    assert!(
        err.contains("refusing to overwrite"),
        "stderr must explain the refusal, got: {err}"
    );
    assert!(
        !target.exists(),
        "nothing may be written through the dangling symlink"
    );
    let meta = fs::symlink_metadata(&link).expect("link metadata");
    assert!(
        meta.file_type().is_symlink(),
        "the symlink itself must not be replaced by a keyring"
    );
    assert!(
        !private.exists(),
        "a refused public write must leave no private key behind"
    );
}

#[test]
fn keygen_leaves_no_private_key_when_the_public_write_fails() {
    let dir = TempDir::new().expect("temp dir");
    let private = dir.path().join("orphan.private.json");
    // A regular file where the public keyring's parent directory would have to be: the private
    // write succeeds, the public write cannot.
    let blocker = dir.path().join("blocker");
    fs::write(&blocker, b"not a directory").expect("blocker written");
    let public = blocker.join("orphan.public.json");

    let args = |private: &FsPath, public: &FsPath| -> Vec<String> {
        vec![
            "dev".to_string(),
        "adapter".to_string(),
            "keygen".to_string(),
            "--key-id".to_string(),
            "registry-ci-2026".to_string(),
            "--out-private".to_string(),
            private.display().to_string(),
            "--out-public".to_string(),
            public.display().to_string(),
            "--role".to_string(),
            "index".to_string(),
        ]
    };

    let out = cli(&args(&private, &public));
    assert_eq!(
        out.status.code(),
        Some(1),
        "a public write that cannot succeed must fail the command, stdout: {}",
        stdout_of(&out)
    );
    assert!(
        !private.exists(),
        "the private key this command just created must be removed so the operator is not locked out"
    );
    assert!(!public.exists());

    // The operator can therefore simply rerun keygen with a writable public path.
    let rerun_public = dir.path().join("orphan.public.json");
    let rerun = cli(&args(&private, &rerun_public));
    assert!(
        rerun.status.success(),
        "a rerun must not be blocked by the failed attempt, stderr: {}",
        stderr_of(&rerun)
    );
    assert!(private.is_file() && rerun_public.is_file());
}

#[test]
fn sign_never_echoes_the_contents_of_a_malformed_key_file() {
    let dir = TempDir::new().expect("temp dir");
    let secret = "seed-material-that-must-never-be-printed";
    let key_path = dir.path().join("broken.key.json");
    // A key file holding nothing but a quoted seed: serde's type-mismatch error would quote it.
    fs::write(&key_path, format!("\"{secret}\"")).expect("key file written");

    let artifact_path = dir.path().join("alpha.wasm");
    fs::write(&artifact_path, minimal_wasm()).expect("artifact written");
    let package_path = write_fixture(
        &dir,
        "alpha.unsigned.json",
        &unsigned_package("community/alpha-feed", "alpha-feed", TrustTier::Verified),
    );
    let refused_output = dir.path().join("must-not-exist.json");

    let out = cli(&sign_args(
        &key_path,
        &package_path,
        Some(&refused_output),
        "package",
        Some(&artifact_path),
    ));
    assert_eq!(
        out.status.code(),
        Some(1),
        "a malformed key file must fail, stdout: {}",
        stdout_of(&out)
    );

    let stdout = stdout_of(&out);
    let err = stderr_of(&out);
    assert!(
        !stdout.contains(secret),
        "the key file's contents must never reach stdout: {stdout}"
    );
    assert!(
        !err.contains(secret),
        "the key file's contents must never reach stderr: {err}"
    );
    assert!(
        err.contains(&key_path.display().to_string()),
        "the error must name the key file path, got: {err}"
    );
    assert!(
        err.contains("line") && err.contains("column"),
        "the error must give the position, got: {err}"
    );
    assert!(
        !refused_output.exists(),
        "a refused signature must write nothing"
    );
}

#[test]
fn sign_requires_an_artifact_for_a_package() {
    let dir = TempDir::new().expect("temp dir");
    let (key, _public) = keygen(&dir, "verified-only", &["package"], &["verified"]);

    let package_path = write_fixture(
        &dir,
        "alpha.unsigned.json",
        &unsigned_package("community/alpha-feed", "alpha-feed", TrustTier::Verified),
    );
    let refused_output = dir.path().join("must-not-exist.json");

    let out = cli(&sign_args(
        &key,
        &package_path,
        Some(&refused_output),
        "package",
        None,
    ));
    assert_eq!(
        out.status.code(),
        Some(1),
        "a package signature must bind the artifact digest, stdout: {}",
        stdout_of(&out)
    );
    let err = stderr_of(&out);
    assert!(
        err.contains("--artifact") && err.contains("digest"),
        "stderr must explain the missing artifact digest, got: {err}"
    );
    assert!(
        !refused_output.exists(),
        "a refused signature must write nothing"
    );

    // Without --output the command must not print a signed document either.
    let to_stdout = cli(&sign_args(&key, &package_path, None, "package", None));
    assert_eq!(to_stdout.status.code(), Some(1));
    assert!(
        stdout_of(&to_stdout).is_empty(),
        "a refused signature must print nothing: {}",
        stdout_of(&to_stdout)
    );
}

#[test]
fn sign_refuses_an_output_path_that_names_the_key_file() {
    let dir = TempDir::new().expect("temp dir");
    let (key, _public) = keygen(&dir, "revocation-only", &["revocation"], &[]);
    let original = fs::read(&key).expect("key readable");

    let list_path = write_fixture(
        &dir,
        "revocations.unsigned.json",
        &RevocationList::new(1, vec![]),
    );

    // `--output` equal to `--key` would replace the private key with the signed document and
    // report success.
    let out = cli(&sign_args(
        &key,
        &list_path,
        Some(&key),
        "revocation-list",
        None,
    ));
    assert_eq!(
        out.status.code(),
        Some(1),
        "sign must refuse to write over its own key, stdout: {}",
        stdout_of(&out)
    );
    let err = stderr_of(&out);
    assert!(
        err.contains("--output") && err.contains("--key"),
        "stderr must name both flags, got: {err}"
    );
    assert!(
        stdout_of(&out).is_empty(),
        "a refused signature prints nothing"
    );
    assert_eq!(
        fs::read(&key).expect("key readable"),
        original,
        "the private key must survive untouched"
    );

    // A different spelling of the same file is refused too.
    let dotted = dir
        .path()
        .join(".")
        .join(key.file_name().expect("key file name"));
    let out = cli(&sign_args(
        &key,
        &list_path,
        Some(&dotted),
        "revocation-list",
        None,
    ));
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    assert_eq!(fs::read(&key).expect("key readable"), original);

    // The refusal happens before any read: a missing --input must not change the message.
    let missing_input = dir.path().join("does-not-exist.json");
    let out = cli(&sign_args(
        &key,
        &missing_input,
        Some(&key),
        "revocation-list",
        None,
    ));
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    let err = stderr_of(&out);
    assert!(
        err.contains("--output") && err.contains("--key"),
        "the same-path refusal must come before any read, got: {err}"
    );
    assert_eq!(fs::read(&key).expect("key readable"), original);

    // The key is still usable, and a distinct output path still works.
    let signed_path = dir.path().join("revocations.signed.json");
    let ok = cli(&sign_args(
        &key,
        &list_path,
        Some(&signed_path),
        "revocation-list",
        None,
    ));
    assert_eq!(ok.status.code(), Some(0), "stderr: {}", stderr_of(&ok));
    let list: RevocationList = read_json(&signed_path);
    assert!(list.signature.is_some());
    assert_eq!(fs::read(&key).expect("key readable"), original);
}

#[test]
#[cfg(unix)]
fn keygen_refuses_a_dangling_symlink_private_path() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().expect("temp dir");
    let link = dir.path().join("dangling.private.json");
    let target = dir.path().join("written-through.json");
    let public = dir.path().join("dangling.public.json");
    symlink(&target, &link).expect("symlink created");
    assert!(
        !link.exists(),
        "a dangling symlink reports exists() == false, which is the trap"
    );

    let args = vec![
        "dev".to_string(),
        "adapter".to_string(),
        "keygen".to_string(),
        "--key-id".to_string(),
        "registry-ci-2026".to_string(),
        "--out-private".to_string(),
        link.display().to_string(),
        "--out-public".to_string(),
        public.display().to_string(),
        "--role".to_string(),
        "index".to_string(),
    ];
    let out = cli(&args);
    assert_eq!(
        out.status.code(),
        Some(1),
        "private key material must never be written through a dangling symlink, stdout: {}",
        stdout_of(&out)
    );
    let err = stderr_of(&out);
    assert!(
        err.contains("refusing to overwrite"),
        "stderr must explain the refusal, got: {err}"
    );
    assert!(
        !target.exists(),
        "nothing may be written through the dangling symlink"
    );
    let meta = fs::symlink_metadata(&link).expect("link metadata");
    assert!(
        meta.file_type().is_symlink(),
        "the symlink itself must not be replaced by a keypair"
    );
    assert!(
        !public.exists(),
        "a refused private write must leave no public keyring behind"
    );
}

#[test]
fn sign_refuses_documents_every_verifier_would_reject() {
    let dir = TempDir::new().expect("temp dir");
    let (key, _public) = keygen(&dir, "root-2026", &["revocation", "index"], &[]);

    let mut no_expiry_list = RevocationList::new(1, vec![]);
    no_expiry_list.expires_at = None;
    let mut no_expiry_index = RegistryIndex::new(1, vec![]);
    no_expiry_index.expires_at = None;

    let refusals: Vec<(PathBuf, &str, &str)> = vec![
        (
            write_fixture(&dir, "zero-list.json", &RevocationList::new(0, vec![])),
            "revocation-list",
            "version 0",
        ),
        (
            write_fixture(
                &dir,
                "expired-list.json",
                &RevocationList::new(1, vec![]).with_expires_at(Utc::now() - Duration::hours(1)),
            ),
            "revocation-list",
            "not in the future",
        ),
        (
            write_fixture(&dir, "no-expiry-list.json", &no_expiry_list),
            "revocation-list",
            "expires_at is missing",
        ),
        (
            write_fixture(&dir, "zero-index.json", &RegistryIndex::new(0, vec![])),
            "index",
            "version 0",
        ),
        (
            write_fixture(
                &dir,
                "expired-index.json",
                &RegistryIndex::new(1, vec![]).with_expires_at(Utc::now() - Duration::hours(1)),
            ),
            "index",
            "not in the future",
        ),
        (
            write_fixture(&dir, "no-expiry-index.json", &no_expiry_index),
            "index",
            "expires_at is missing",
        ),
        (
            // Fresh and correctly versioned, but with no embedded revocation list: `search`
            // always refuses such an index, so signing it produces a document no verifier
            // accepts.
            write_fixture(
                &dir,
                "no-revocations-index.json",
                &RegistryIndex::new(1, vec![]),
            ),
            "index",
            "revocations is missing",
        ),
    ];

    for (input, kind, needle) in &refusals {
        let refused_output = dir.path().join("must-not-exist.json");
        let out = cli(&sign_args(&key, input, Some(&refused_output), kind, None));
        assert_eq!(
            out.status.code(),
            Some(1),
            "signing {input:?} as {kind} must be refused, stdout: {}",
            stdout_of(&out)
        );
        let err = stderr_of(&out);
        assert!(
            err.contains(needle),
            "stderr for {input:?} must explain the refusal ({needle}), got: {err}"
        );
        assert!(
            !refused_output.exists(),
            "a refused document must never be written"
        );
        assert!(
            stdout_of(&out).is_empty(),
            "a refused document must never be printed"
        );
    }

    // A fresh list and index are still signable.
    let fresh_list = write_fixture(&dir, "fresh-list.json", &RevocationList::new(1, vec![]));
    let signed_list = dir.path().join("fresh-list.signed.json");
    let ok = cli(&sign_args(
        &key,
        &fresh_list,
        Some(&signed_list),
        "revocation-list",
        None,
    ));
    assert!(ok.status.success(), "stderr: {}", stderr_of(&ok));
    let list: RevocationList = read_json(&signed_list);
    assert!(list.signature.is_some());

    // An index is signable exactly when it embeds a revocation list.
    let fresh_index = write_fixture(
        &dir,
        "fresh-index.json",
        &RegistryIndex::new(1, vec![]).with_revocations(embedded_revocations()),
    );
    let signed_index = dir.path().join("fresh-index.signed.json");
    let ok_index = cli(&sign_args(
        &key,
        &fresh_index,
        Some(&signed_index),
        "index",
        None,
    ));
    assert_eq!(
        ok_index.status.code(),
        Some(0),
        "an index with an embedded revocation list must stay signable, stderr: {}",
        stderr_of(&ok_index)
    );
    let index: RegistryIndex = read_json(&signed_index);
    assert!(index.signature.is_some());
    assert!(index.revocations.is_some());
}

#[test]
fn sign_produces_a_package_manifest_the_registry_gates_accept() {
    let dir = TempDir::new().expect("temp dir");
    let (private, public) = keygen(
        &dir,
        "registry-ci-2026",
        &["package", "revocation"],
        &["sandboxed-community"],
    );

    let artifact_path = dir.path().join("alpha.wasm");
    let artifact = minimal_wasm();
    fs::write(&artifact_path, &artifact).expect("artifact written");

    let package_path = write_fixture(
        &dir,
        "alpha.unsigned.json",
        &unsigned_package(
            "community/alpha-feed",
            "alpha-feed",
            TrustTier::SandboxedCommunity,
        ),
    );
    let list_path = write_fixture(
        &dir,
        "revocations.unsigned.json",
        &RevocationList::new(1, vec![]),
    );

    let signed_list_path = dir.path().join("revocations.signed.json");
    let out = cli(&sign_args(
        &private,
        &list_path,
        Some(&signed_list_path),
        "revocation-list",
        None,
    ));
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));

    let signed_package_path = dir.path().join("alpha.signed.json");
    let out = cli(&sign_args(
        &private,
        &package_path,
        Some(&signed_package_path),
        "package",
        Some(&artifact_path),
    ));
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert!(
        stdout_of(&out).contains("registry-ci-2026"),
        "the human confirmation must name the signing key, got: {}",
        stdout_of(&out)
    );
    assert!(
        !stdout_of(&out).contains("private_key_base64"),
        "signing must never print key material"
    );

    let signed: AdapterPackageManifest = read_json(&signed_package_path);
    assert_eq!(signed.artifact_sha256, sha256_hex(&artifact));
    assert_eq!(signed.artifact_size_bytes, Some(artifact.len() as u64));
    assert!(signed.signature.is_some(), "the manifest must be signed");

    let keyring: TrustedKeyRing = read_json(&public);
    let revocations: RevocationList = read_json(&signed_list_path);
    let report = verify_package_with_floor(&signed, &artifact, &keyring, &revocations, 1)
        .expect("the signed package must pass every registry gate");
    assert_eq!(report.adapter_id, "community/alpha-feed");
    assert_eq!(report.signer_key_id, "registry-ci-2026");
    assert_eq!(report.verified_sha256, sha256_hex(&artifact));
}

#[test]
fn sign_without_output_writes_only_the_signed_document() {
    let dir = TempDir::new().expect("temp dir");
    let (private, _public) = keygen(&dir, "registry-ci-2026", &["package"], &["verified"]);

    let artifact_path = dir.path().join("alpha.wasm");
    fs::write(&artifact_path, minimal_wasm()).expect("artifact written");
    let package_path = write_fixture(
        &dir,
        "alpha.unsigned.json",
        &unsigned_package("community/alpha-feed", "alpha-feed", TrustTier::Verified),
    );

    let out = cli(&sign_args(
        &private,
        &package_path,
        None,
        "package",
        Some(&artifact_path),
    ));
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));

    // The whole stdout must parse as the signed manifest: nothing else may be printed, so the
    // command composes in a shell pipeline.
    let signed: AdapterPackageManifest =
        serde_json::from_slice(&out.stdout).expect("stdout must be the signed document alone");
    assert!(signed.signature.is_some());
    assert_eq!(signed.artifact_sha256, sha256_hex(&minimal_wasm()));
}

#[test]
fn sign_reports_a_json_confirmation_when_asked() {
    let dir = TempDir::new().expect("temp dir");
    let (private, _public) = keygen(&dir, "registry-ci-2026", &["package"], &["verified"]);

    let artifact_path = dir.path().join("alpha.wasm");
    fs::write(&artifact_path, minimal_wasm()).expect("artifact written");
    let package_path = write_fixture(
        &dir,
        "alpha.unsigned.json",
        &unsigned_package("community/alpha-feed", "alpha-feed", TrustTier::Verified),
    );
    let signed_path = dir.path().join("alpha.signed.json");

    let mut args = vec!["--json".to_string()];
    args.extend(sign_args(
        &private,
        &package_path,
        Some(&signed_path),
        "package",
        Some(&artifact_path),
    ));
    let out = cli(&args);
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));

    let report: serde_json::Value =
        serde_json::from_str(&stdout_of(&out)).expect("--json must emit one JSON object");
    assert_eq!(report["kind"], "package");
    assert_eq!(report["key_id"], "registry-ci-2026");
    assert_eq!(
        report["output_path"],
        signed_path.display().to_string().as_str()
    );
    assert_eq!(report["artifact_sha256"], sha256_hex(&minimal_wasm()));
}

#[test]
fn sign_refuses_a_key_that_lacks_the_required_role() {
    let dir = TempDir::new().expect("temp dir");
    let (index_only_key, _public) = keygen(&dir, "index-only", &["index"], &[]);

    let artifact_path = dir.path().join("alpha.wasm");
    fs::write(&artifact_path, minimal_wasm()).expect("artifact written");
    let package_path = write_fixture(
        &dir,
        "alpha.unsigned.json",
        &unsigned_package(
            "community/alpha-feed",
            "alpha-feed",
            TrustTier::SandboxedCommunity,
        ),
    );
    let refused_output = dir.path().join("must-not-exist.json");

    let out = cli(&sign_args(
        &index_only_key,
        &package_path,
        Some(&refused_output),
        "package",
        Some(&artifact_path),
    ));
    assert!(
        !out.status.success(),
        "a key without the package role must never sign a package"
    );
    let err = stderr_of(&out);
    assert!(
        err.contains("index-only") && err.contains("package_signer"),
        "the error must name the key and the missing role, got: {err}"
    );
    assert!(
        !refused_output.exists(),
        "a refused signature must write nothing"
    );

    // The same key may still sign what it is authorized for.
    let index_path = write_fixture(
        &dir,
        "index.unsigned.json",
        &RegistryIndex::new(1, vec![]).with_revocations(embedded_revocations()),
    );
    let signed_index_path = dir.path().join("index.signed.json");
    let ok = cli(&sign_args(
        &index_only_key,
        &index_path,
        Some(&signed_index_path),
        "index",
        None,
    ));
    assert!(ok.status.success(), "stderr: {}", stderr_of(&ok));
    let signed_index: RegistryIndex = read_json(&signed_index_path);
    assert!(signed_index.signature.is_some());
}

#[test]
fn sign_refuses_a_package_tier_the_key_may_not_sign() {
    let dir = TempDir::new().expect("temp dir");
    let (key, _public) = keygen(&dir, "verified-only", &["package"], &["verified"]);

    let artifact_path = dir.path().join("alpha.wasm");
    fs::write(&artifact_path, minimal_wasm()).expect("artifact written");
    let package_path = write_fixture(
        &dir,
        "alpha.unsigned.json",
        &unsigned_package(
            "community/alpha-feed",
            "alpha-feed",
            TrustTier::SandboxedCommunity,
        ),
    );
    let refused_output = dir.path().join("must-not-exist.json");

    let out = cli(&sign_args(
        &key,
        &package_path,
        Some(&refused_output),
        "package",
        Some(&artifact_path),
    ));
    assert!(
        !out.status.success(),
        "a key must not sign outside its allowed trust tiers"
    );
    let err = stderr_of(&out);
    assert!(
        err.contains("verified-only") && err.contains("sandboxed_community"),
        "the error must name the key and the refused tier, got: {err}"
    );
    assert!(!refused_output.exists());
}

#[test]
fn sign_rejects_an_artifact_for_non_package_kinds() {
    let dir = TempDir::new().expect("temp dir");
    let (key, _public) = keygen(&dir, "index-signer", &["index"], &[]);

    let artifact_path = dir.path().join("alpha.wasm");
    fs::write(&artifact_path, minimal_wasm()).expect("artifact written");
    let index_path = write_fixture(&dir, "index.unsigned.json", &RegistryIndex::new(1, vec![]));

    let out = cli(&sign_args(
        &key,
        &index_path,
        None,
        "index",
        Some(&artifact_path),
    ));
    assert!(
        !out.status.success(),
        "--artifact must not be silently ignored for a non-package kind"
    );
    assert!(
        stderr_of(&out).contains("--artifact"),
        "stderr must name the flag, got: {}",
        stderr_of(&out)
    );
}

#[test]
fn keygen_sign_verify_round_trip_using_only_the_cli() {
    let dir = TempDir::new().expect("temp dir");

    // 1. `totem adapter keygen` mints the one key used for everything below.
    let (private, public) = keygen(
        &dir,
        "registry-root-2026",
        &["package", "revocation", "index"],
        &["sandboxed-community", "core"],
    );

    // 2. `totem adapter sign` signs the revocation list, then the package (digesting the
    //    artifact on the way), then the index that embeds both.
    let artifact_path = dir.path().join("alpha.wasm");
    let artifact = minimal_wasm();
    fs::write(&artifact_path, &artifact).expect("artifact written");

    let list_path = write_fixture(
        &dir,
        "revocations.unsigned.json",
        &RevocationList::new(1, vec![]),
    );
    let signed_list_path = dir.path().join("revocations.signed.json");
    let out = cli(&sign_args(
        &private,
        &list_path,
        Some(&signed_list_path),
        "revocation-list",
        None,
    ));
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    let revocations: RevocationList = read_json(&signed_list_path);
    assert!(revocations.signature.is_some());

    let package_path = write_fixture(
        &dir,
        "alpha.unsigned.json",
        &unsigned_package(
            "community/alpha-feed",
            "alpha-feed",
            TrustTier::SandboxedCommunity,
        ),
    );
    let signed_package_path = dir.path().join("alpha.signed.json");
    let out = cli(&sign_args(
        &private,
        &package_path,
        Some(&signed_package_path),
        "package",
        Some(&artifact_path),
    ));
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    let signed_package: AdapterPackageManifest = read_json(&signed_package_path);

    let index_path = write_fixture(
        &dir,
        "index.unsigned.json",
        &RegistryIndex::new(1, vec![signed_package.clone()]).with_revocations(revocations.clone()),
    );
    let signed_index_path = dir.path().join("index.signed.json");
    let out = cli(&sign_args(
        &private,
        &index_path,
        Some(&signed_index_path),
        "index",
        None,
    ));
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));

    // 3. Verify: the index signature, the embedded revocation list and the package all pass
    //    against the public keyring the CLI wrote.
    let keyring: TrustedKeyRing = read_json(&public);
    let signed_index: RegistryIndex = read_json(&signed_index_path);
    signed_index
        .verify(&keyring, 1, 1, Utc::now())
        .expect("the CLI-signed index must verify against the CLI-written keyring");

    let found = signed_index.search(&SearchQuery {
        text: Some("alpha".to_string()),
        include_revoked: true,
        ..SearchQuery::default()
    });
    assert_eq!(found.len(), 1);

    let report = verify_package_with_floor(&signed_package, &artifact, &keyring, &revocations, 1)
        .expect("the CLI-signed package must pass every registry gate");
    assert_eq!(report.signer_key_id, "registry-root-2026");
    assert_eq!(report.revocation_list_version, 1);

    // And the CLI's own search command agrees with the library.
    let args = vec![
        "dev".to_string(),
        "adapter".to_string(),
        "search".to_string(),
        "alpha".to_string(),
        "--index".to_string(),
        signed_index_path.display().to_string(),
        "--trusted-keys".to_string(),
        public.display().to_string(),
    ];
    let out = cli(&args);
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert!(stdout_of(&out).contains("community/alpha-feed@1.0.0"));
}
