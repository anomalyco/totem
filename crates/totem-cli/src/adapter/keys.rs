//! `totem adapter keygen` and `totem adapter sign`: local and CI Ed25519 signing.
//!
//! Both commands are offline and fail closed:
//!
//! - `keygen` never writes a keypair whose roles or trust tiers were left implicit, never
//!   overwrites an existing private key file or an existing public keyring (a rerun must never
//!   silently replace a trust anchor), refuses `--out-private` and `--out-public` that name the
//!   same file, and writes private key material only through [`write_private_json_file`] (mode
//!   `0600` on Unix). The public keyring is created with `create_new`, so an existing path *and*
//!   a dangling symlink are both refused instead of being written through, and a failed public
//!   write removes the private file this command just created so the operator is never locked
//!   out of rerunning it. Key material is never echoed: output names the key id, its roles and
//!   tiers, and the two paths.
//! - `sign` performs the local authorization check the registry does not perform for you: the
//!   keypair must already hold the role required for the target kind, and a package may only be
//!   signed when its trust tier is explicitly in the key's allowed tiers. Signing happens only
//!   after that check passes. A package always needs `--artifact`, so the reported
//!   `artifact_sha256` is a digest this command computed rather than one the manifest claimed,
//!   and a revocation list or index is refused before signing when it is something every
//!   verifier would reject anyway (version `0`, an `expires_at` that is missing or not in the
//!   future, or an index whose `revocations` field is missing, which `search` always refuses).
//!   `--output` may not name the `--key` file: writing a signed document over the private key
//!   would destroy it while reporting success, so that is refused before any read or write.
//!   A malformed `--key` file is reported by path, line and column only: serde
//!   type-mismatch errors quote the offending value, which for a key file can be the seed.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::Serialize;
use totem_registry::{
    sha256_hex, AdapterPackageManifest, KeyRole, RegistryIndex, RevocationList, SigningKeyPair,
    TrustTier, TrustedKeyRing,
};

use crate::adapter::{
    read_bytes, read_json_file, write_json, write_json_file, write_line, write_private_json_file,
    AdapterError, AdapterOutcome,
};
use crate::cli::{AdapterKeygenArgs, AdapterSignArgs, CliKeyRole, CliTrustTier, SignTargetKind};

/// Maximum length of a key identifier, counted in characters after trimming.
const MAX_KEY_ID_CHARS: usize = 128;

/// Maps a CLI signing role onto the registry key role.
fn map_role(role: CliKeyRole) -> KeyRole {
    match role {
        CliKeyRole::Package => KeyRole::PackageSigner,
        CliKeyRole::Revocation => KeyRole::RevocationSigner,
        CliKeyRole::Index => KeyRole::IndexSigner,
    }
}

/// Maps a CLI trust tier onto the registry trust tier.
fn map_tier(tier: CliTrustTier) -> TrustTier {
    match tier {
        CliTrustTier::Core => TrustTier::Core,
        CliTrustTier::Verified => TrustTier::Verified,
        CliTrustTier::SandboxedCommunity => TrustTier::SandboxedCommunity,
        CliTrustTier::LocalUnverified => TrustTier::LocalUnverified,
    }
}

/// Validates a key identifier and returns its trimmed form.
///
/// The identifier ends up in signed metadata and in printed output, so it must be non-empty,
/// bounded, and free of whitespace and control characters.
fn validate_key_id(raw: &str) -> Result<String, AdapterError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AdapterError::InvalidArg(
            "key id must not be empty".to_string(),
        ));
    }
    if trimmed.chars().count() > MAX_KEY_ID_CHARS {
        return Err(AdapterError::InvalidArg(format!(
            "key id must be at most {MAX_KEY_ID_CHARS} characters"
        )));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AdapterError::InvalidArg(
            "key id must not contain whitespace or control characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Deduplicates a mapped list while preserving first-seen order.
fn dedup<T: PartialEq>(values: Vec<T>) -> Vec<T> {
    let mut out: Vec<T> = Vec::with_capacity(values.len());
    for value in values {
        if !out.contains(&value) {
            out.push(value);
        }
    }
    out
}

/// Machine-readable `keygen` report: paths and public metadata only, never key material.
#[derive(Serialize)]
struct KeygenReport<'a> {
    key_id: &'a str,
    roles: Vec<&'static str>,
    trust_tiers: Vec<String>,
    public_keyring_path: String,
    private_key_path: String,
}

/// Resolves `path` far enough to compare two spellings of the same location.
///
/// The parent directory is canonicalized (so `./keys/a.json` and `keys/a.json` compare equal)
/// while the final component is kept verbatim, because the file usually does not exist yet.
fn resolve_for_compare(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let parent = fs::canonicalize(parent).ok()?;
    Some(parent.join(name))
}

/// Returns `true` when `a` and `b` name the same file.
fn same_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (resolve_for_compare(a), resolve_for_compare(b)) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

/// Writes the public keyring to a path that must not exist yet.
///
/// `create_new` is the authoritative refusal: unlike `Path::exists` followed by `fs::write`, it
/// also refuses a dangling symlink (which `exists` reports as absent and `fs::write` would
/// happily write through) and closes the gap between the check and the write.
fn write_new_public_keyring(path: &Path, keyring: &TrustedKeyRing) -> Result<(), AdapterError> {
    let text = serde_json::to_string_pretty(keyring)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| AdapterError::Write {
                path: parent.display().to_string(),
                source,
            })?;
        }
    }

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|source| {
            if source.kind() == std::io::ErrorKind::AlreadyExists {
                AdapterError::InvalidArg(format!(
                    "refusing to overwrite existing public keyring '{}'",
                    path.display()
                ))
            } else {
                AdapterError::Write {
                    path: path.display().to_string(),
                    source,
                }
            }
        })?;

    if let Err(source) = file.write_all(text.as_bytes()) {
        drop(file);
        // This command created the file exclusively, so removing its own partial write cannot
        // touch a pre-existing trust anchor.
        let _ = fs::remove_file(path);
        return Err(AdapterError::Write {
            path: path.display().to_string(),
            source,
        });
    }

    Ok(())
}

/// Generates an Ed25519 keypair.
pub fn run_keygen<W: Write>(
    args: &AdapterKeygenArgs,
    json: bool,
    out: &mut W,
) -> Result<AdapterOutcome, AdapterError> {
    let key_id = validate_key_id(&args.key_id)?;
    let roles = dedup(args.roles.iter().copied().map(map_role).collect());
    let tiers = dedup(args.trust_tiers.iter().copied().map(map_tier).collect());

    // Fail closed: a package-signing key must name the tiers it may sign. An empty tier list
    // means "none" everywhere in the registry, so accepting it here would mint a key that can
    // never sign anything while looking like it can.
    if roles.contains(&KeyRole::PackageSigner) && tiers.is_empty() {
        return Err(AdapterError::InvalidArg(
            "a key with --role package must explicitly name at least one --trust-tier".to_string(),
        ));
    }

    // Refuse before touching the filesystem: the two outputs must be two different files.
    // Writing the public keyring over the private keypair would destroy the only copy of the
    // secret while reporting success.
    if same_path(&args.out_private, &args.out_public) {
        return Err(AdapterError::InvalidArg(format!(
            "--out-private and --out-public must be different paths (both name '{}')",
            args.out_private.display()
        )));
    }

    // Refuse before touching the filesystem: a rerun must never silently replace a trust anchor.
    // `exists` follows symlinks, so a dangling symlink passes this check; `create_new` in
    // `write_new_public_keyring` is what actually refuses it.
    if args.out_public.exists() {
        return Err(AdapterError::InvalidArg(format!(
            "refusing to overwrite existing public keyring '{}'",
            args.out_public.display()
        )));
    }

    let mut keypair = SigningKeyPair::generate(&key_id);
    keypair.allowed_tiers = tiers;
    keypair.roles = roles;

    let mut keyring = TrustedKeyRing::new();
    keyring.add_key(keypair.to_trusted_key(args.description.clone()));

    // Private material first: if the private path already exists this fails before any public
    // keyring is written, so a refused rerun leaves nothing new on disk.
    write_private_json_file(&args.out_private, &keypair)?;
    if let Err(err) = write_new_public_keyring(&args.out_public, &keyring) {
        // The private file was created exclusively by this command, so it can only be replaced
        // by a fresh keygen, which a stray private key would block. Remove it so the operator is
        // not locked out, and report the real failure.
        let _ = fs::remove_file(&args.out_private);
        return Err(err);
    }

    let role_names: Vec<&'static str> = keypair.roles.iter().map(KeyRole::as_str).collect();
    let tier_names: Vec<String> = keypair
        .allowed_tiers
        .iter()
        .map(ToString::to_string)
        .collect();

    if json {
        let report = KeygenReport {
            key_id: &keypair.key_id,
            roles: role_names,
            trust_tiers: tier_names,
            public_keyring_path: args.out_public.display().to_string(),
            private_key_path: args.out_private.display().to_string(),
        };
        write_json(out, &report)?;
        return Ok(AdapterOutcome::Success);
    }

    let roles_rendered = if role_names.is_empty() {
        "none".to_string()
    } else {
        role_names.join(", ")
    };
    let tiers_rendered = if tier_names.is_empty() {
        "none".to_string()
    } else {
        tier_names.join(", ")
    };
    write_line(
        out,
        &format!(
            "generated key '{}' [roles: {}] [trust tiers: {}] -> private: {}, public keyring: {}",
            keypair.key_id,
            roles_rendered,
            tiers_rendered,
            args.out_private.display(),
            args.out_public.display()
        ),
    )?;

    Ok(AdapterOutcome::Success)
}

/// Signing role required for each target kind.
fn required_role(kind: SignTargetKind) -> KeyRole {
    match kind {
        SignTargetKind::Package => KeyRole::PackageSigner,
        SignTargetKind::RevocationList => KeyRole::RevocationSigner,
        SignTargetKind::Index => KeyRole::IndexSigner,
    }
}

/// Local fail-closed authorization: the keypair must already hold the role for `kind`.
fn authorize_role(keypair: &SigningKeyPair, kind: SignTargetKind) -> Result<(), AdapterError> {
    let role = required_role(kind);
    if keypair.roles.contains(&role) {
        return Ok(());
    }
    Err(AdapterError::InvalidArg(format!(
        "key '{}' may not sign a {}: missing role '{}'",
        keypair.key_id,
        kind.as_str(),
        role.as_str()
    )))
}

/// Local fail-closed authorization: a package may only be signed at an allowed trust tier.
fn authorize_tier(keypair: &SigningKeyPair, tier: TrustTier) -> Result<(), AdapterError> {
    if keypair.allowed_tiers.contains(&tier) {
        return Ok(());
    }
    Err(AdapterError::InvalidArg(format!(
        "key '{}' may not sign a package at trust tier '{}'",
        keypair.key_id, tier
    )))
}

/// Machine-readable `sign` confirmation. Contains no key material.
#[derive(Serialize)]
struct SignReport {
    kind: &'static str,
    key_id: String,
    output_path: String,
    artifact_sha256: Option<String>,
}

/// Writes the signed document to `--output` (with a confirmation) or to `out` (nothing else).
fn finish<W: Write, T: Serialize>(
    signed: &T,
    args: &AdapterSignArgs,
    keypair: &SigningKeyPair,
    artifact_sha256: Option<String>,
    json: bool,
    out: &mut W,
) -> Result<AdapterOutcome, AdapterError> {
    let Some(path) = args.output.as_ref() else {
        // No --output: emit the signed document alone so the command composes in a pipeline.
        write_json(out, signed)?;
        return Ok(AdapterOutcome::Success);
    };

    write_json_file(path, signed)?;

    if json {
        let report = SignReport {
            kind: args.kind.as_str(),
            key_id: keypair.key_id.clone(),
            output_path: path.display().to_string(),
            artifact_sha256,
        };
        write_json(out, &report)?;
        return Ok(AdapterOutcome::Success);
    }

    let mut line = format!(
        "signed {} with key '{}' -> {}",
        args.kind.as_str(),
        keypair.key_id,
        path.display()
    );
    if let Some(digest) = artifact_sha256 {
        line.push_str(&format!(" (artifact_sha256: {digest})"));
    }
    write_line(out, &line)?;

    Ok(AdapterOutcome::Success)
}

/// Refuses to sign a revocation list or index that every verifier would reject anyway.
///
/// `verify` and `search` enforce a rollback floor of at least 1 and a mandatory expiration that
/// must still be in the future, so signing such a document only produces something unusable.
/// An index must additionally embed a revocation list: `search` refuses an index without one,
/// because the revocation gate and `--min-list-version` would otherwise be silently skipped.
fn check_signable_document(
    kind: SignTargetKind,
    version: u64,
    issued_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    revocations: Option<&RevocationList>,
    now: DateTime<Utc>,
) -> Result<(), AdapterError> {
    let subject = format!("{} v{version}", kind.as_str());
    if version == 0 {
        return Err(AdapterError::InvalidArg(format!(
            "refusing to sign {subject}: version 0 is below the rollback floor every verifier enforces (minimum 1)"
        )));
    }
    let Some(expires_at) = expires_at else {
        return Err(AdapterError::InvalidArg(format!(
            "refusing to sign {subject}: expires_at is missing, and every verifier rejects a document without an expiration"
        )));
    };
    if expires_at <= now {
        return Err(AdapterError::InvalidArg(format!(
            "refusing to sign {subject}: expires_at {expires_at} is not in the future, so every verifier would reject it as expired"
        )));
    }
    if expires_at <= issued_at {
        return Err(AdapterError::InvalidArg(format!(
            "refusing to sign {subject}: expires_at {expires_at} is not after issued_at {issued_at}"
        )));
    }
    if kind == SignTargetKind::Index && revocations.is_none() {
        return Err(AdapterError::InvalidArg(format!(
            "refusing to sign {subject}: revocations is missing, and a searchable index must embed a signed revocation list, otherwise the revocation gate and --min-list-version are silently skipped and search refuses the index"
        )));
    }
    Ok(())
}

/// Signs a package manifest, revocation list or registry index.
pub fn run_sign<W: Write>(
    args: &AdapterSignArgs,
    json: bool,
    out: &mut W,
) -> Result<AdapterOutcome, AdapterError> {
    // Refuse before any read or write: `--output` naming the key file would replace the only
    // copy of the private key with the signed document and report success.
    if let Some(output) = args.output.as_ref() {
        if same_path(output, &args.key) {
            return Err(AdapterError::InvalidArg(format!(
                "--output and --key must be different paths (both name '{}')",
                output.display()
            )));
        }
    }

    // The key file is the one input whose parse error may quote its own contents: a serde
    // type mismatch echoes the offending value, and in a key file that value can be the seed.
    // Report the position only, never the value.
    let keypair: SigningKeyPair = read_json_file(&args.key).map_err(|err| match err {
        AdapterError::Parse { path, source } => AdapterError::Failed(format!(
            "failed to parse key file '{path}' at line {} column {}: expected a keypair JSON document (the file's contents are never echoed)",
            source.line(),
            source.column()
        )),
        other => other,
    })?;
    let now = Utc::now();

    // Role check first, before any input is read or any signature is produced.
    authorize_role(&keypair, args.kind)?;

    if args.kind == SignTargetKind::Package && args.artifact.is_none() {
        return Err(AdapterError::InvalidArg(
            "--artifact is required for --kind package: a package signature must bind the SHA-256 digest of the artifact it ships, so the digest is never a value the manifest merely claimed".to_string(),
        ));
    }

    if args.kind != SignTargetKind::Package && args.artifact.is_some() {
        return Err(AdapterError::InvalidArg(format!(
            "--artifact only applies to --kind package (got --kind {})",
            args.kind.as_str()
        )));
    }

    match args.kind {
        SignTargetKind::Package => {
            let mut pkg: AdapterPackageManifest = read_json_file(&args.input)?;
            authorize_tier(&keypair, pkg.trust_tier)?;

            // Required above, so the reported digest is always one this command computed.
            let Some(artifact_path) = args.artifact.as_ref() else {
                return Err(AdapterError::InvalidArg(
                    "--artifact is required for --kind package".to_string(),
                ));
            };
            let bytes = read_bytes(artifact_path)?;
            pkg.artifact_sha256 = sha256_hex(&bytes);
            pkg.artifact_size_bytes = Some(bytes.len() as u64);

            pkg.sign(&keypair)?;
            let digest = Some(pkg.artifact_sha256.clone());
            finish(&pkg, args, &keypair, digest, json, out)
        }
        SignTargetKind::RevocationList => {
            let mut list: RevocationList = read_json_file(&args.input)?;
            check_signable_document(
                args.kind,
                list.list_version,
                list.issued_at,
                list.expires_at,
                None,
                now,
            )?;
            list.sign(&keypair)?;
            finish(&list, args, &keypair, None, json, out)
        }
        SignTargetKind::Index => {
            let mut index: RegistryIndex = read_json_file(&args.input)?;
            check_signable_document(
                args.kind,
                index.index_version,
                index.generated_at,
                index.expires_at,
                index.revocations.as_ref(),
                now,
            )?;
            index.sign(&keypair)?;
            finish(&index, args, &keypair, None, json, out)
        }
    }
}
