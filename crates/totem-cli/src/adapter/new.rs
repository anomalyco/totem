//! `totem adapter new`: scaffolds a ready-to-compile pure `A -> B` / `wasm32-wasip2` adapter
//! project.
//!
//! The scaffold is deterministic: no wall-clock timestamps, no random identifiers, no secrets
//! and no machine paths beyond the two path dependencies the generated `Cargo.toml` must point
//! at (and those are written as relative paths whenever the project directory and the crate
//! directory share a prefix). Every file is rendered in memory and both JSON files are
//! re-validated as their real Rust types (`totem_core::AdapterManifest` and
//! `totem_registry::AdapterPackageManifest`) before anything touches the filesystem, so a
//! scaffold can never ship an invalid manifest.
//!
//! The generated project keeps its pure core (`src/lib.rs`) free of I/O and host calls: the
//! guest shell (`src/guest.rs`) only decodes a routed event, calls the pure function and
//! emits the result through the capability-gated host.
//!
//! Safety rules this command enforces itself:
//!
//! 1. The adapter name is validated before it is ever joined onto a path, so a hostile name
//!    can never escape the output directory.
//! 2. Everything is rendered and validated in memory before the target directory is touched,
//!    so a failure never leaves a half-written project behind and `--force` never deletes a
//!    project this command cannot rebuild.
//! 3. An existing target directory is replaced only with `--force`, only when it carries the
//!    marker file a previous run of this command wrote, only when it contains no symlinks and
//!    only when every top-level entry is one this command generates (plus `target` and
//!    `Cargo.lock`). Inside the directories the scaffold generates (`src`, `tests`) every entry
//!    must be one of the files this command generates for the requested kind, so an operator's
//!    own sources are never deleted unseen. A `.git` entry is refused outright: that is a real
//!    project, not a scaffold.
//! 4. Both SDK crates must be located (explicitly or by walking up) and their `[package]`
//!    name verified before any file is written: a scaffold that cannot compile is never
//!    emitted.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Utc};
use semver::Version;
use serde::Serialize;
use serde_json::json;
use totem_core::{
    AdapterManifest, BusAction, EgressRule, Grant, GrantConstraints, GrantEffect, GrantTarget,
    Path as TotemPath, PathGlob, PrincipalId, PrincipalKind, SafetyClass, SandboxCapability,
    Schema, SchemaName, SchemaPattern, SecretMode, SubscriberClass,
};
use totem_registry::{
    sha256_hex, AdapterPackageManifest, ProvenanceAttestation, RuntimeKind, TrustTier,
};
use uuid::Uuid;

use crate::adapter::{write_json, write_line, AdapterError, AdapterOutcome};
use crate::cli::{AdapterKind, AdapterNewArgs};

/// Marker file written into every scaffold; the only proof that a directory was created here.
const MARKER_FILE: &str = ".totem-adapter-scaffold";

/// Repository-relative location of the guest SDK crate.
const GUEST_SDK_CRATE: &str = "crates/totem-wasm-guest-sdk";

/// Repository-relative location of the adapter SDK crate.
const ADAPTER_SDK_CRATE: &str = "crates/totem-adapter-sdk";

/// `[package] name` a guest SDK crate directory must declare.
const GUEST_SDK_PACKAGE: &str = "totem-wasm-guest-sdk";

/// `[package] name` an adapter SDK crate directory must declare.
const ADAPTER_SDK_PACKAGE: &str = "totem-adapter-sdk";

/// Largest crate manifest read while verifying an SDK crate directory.
const MAX_CRATE_MANIFEST_BYTES: u64 = 64 * 1024;

/// How many parent directories are inspected when auto-detecting an SDK crate.
const MAX_WALK_LEVELS: usize = 8;

/// Longest accepted adapter name.
const MAX_NAME_LEN: usize = 64;

/// Names refused because they make a scaffolded project ambiguous: they either repeat an entry
/// of the generated layout and the Cargo build directory, or are reserved by Windows, where a
/// directory with one of these names cannot be created or removed reliably.
const RESERVED_NAMES: [&str; 25] = [
    "src", "tests", "target", "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5",
    "com6", "com7", "com8", "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8",
    "lpt9",
];

/// Deepest directory level inspected when checking a target directory for symlinks.
const MAX_SCAN_DEPTH: usize = 32;

/// Fixed timestamp on every generated grant (keeps the scaffold byte-for-byte reproducible).
const GRANT_CREATED_AT: &str = "2026-01-01T00:00:00Z";

/// Domain separator the deterministic scaffold grant identifiers are derived under.
const GRANT_ID_DOMAIN: &str = "totem-adapter-new/v1";

/// Placeholder digest that `totem adapter sign --artifact` overwrites.
const PLACEHOLDER_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Placeholder commit digest in the provenance attestation.
const PLACEHOLDER_COMMIT: &str = "0000000000000000000000000000000000000000";

/// Fixed build timestamp in the provenance attestation.
const PROVENANCE_BUILT_AT: &str = "2026-01-01T00:00:00Z";

/// Host the generated poll adapter is allowed to reach.
const POLL_HOST: &str = "api.example.com";

/// Scaffolds a new adapter project.
pub fn run<W: Write>(
    args: &AdapterNewArgs,
    json: bool,
    out: &mut W,
) -> Result<AdapterOutcome, AdapterError> {
    let name = validate_name(&args.name)?;
    let kind = args.kind;

    let cwd = std::env::current_dir().map_err(|err| {
        AdapterError::Failed(format!(
            "could not determine the current directory: {err}; pass --out <DIR>"
        ))
    })?;
    let parent = match args.out.clone() {
        Some(dir) => dir,
        None => cwd.clone(),
    };
    let project_dir = parent.join(name);
    let project_abs = absolutize(&project_dir, &cwd);

    // Both SDK crates are resolved and verified before the filesystem is written at all.
    let guest_sdk = resolve_crate_dir(
        args.sdk_path.as_deref(),
        GUEST_SDK_CRATE,
        GUEST_SDK_PACKAGE,
        &project_abs,
        &cwd,
        "--sdk-path",
    )?;
    // Only the reducer scaffold emits `tests/bus.rs`, so only it needs the adapter SDK and
    // tokio as dev-dependencies.
    let adapter_sdk = if kind == AdapterKind::Reducer {
        Some(resolve_crate_dir(
            args.adapter_sdk_path.as_deref(),
            ADAPTER_SDK_CRATE,
            ADAPTER_SDK_PACKAGE,
            &project_abs,
            &cwd,
            "--adapter-sdk-path",
        )?)
    } else {
        None
    };

    // Everything is rendered and validated in memory first: a failure here leaves an existing
    // project exactly as it was, and `--force` never deletes what it cannot rebuild.
    let rendered = build_files(
        name,
        kind,
        &project_dir,
        &guest_sdk,
        adapter_sdk.as_deref(),
        &cwd,
    )?;

    prepare_target(&project_dir, args.force, &rendered.files)?;
    write_generated(&project_dir, &rendered.files)?;

    let next_steps = next_steps(name, kind);
    if json {
        let report = NewReport {
            name,
            kind: kind.as_str(),
            path: project_abs.display().to_string(),
            guest_sdk: guest_sdk.display().to_string(),
            adapter_sdk: adapter_sdk.as_ref().map(|dir| dir.display().to_string()),
            files: rendered
                .files
                .iter()
                .map(|(relative, _)| relative.clone())
                .collect(),
            notes: rendered.notes.clone(),
            next_steps,
        };
        write_json(out, &report)?;
    } else {
        for (relative, _) in &rendered.files {
            write_line(out, &format!("created {relative}"))?;
        }
        write_line(out, &format!("project: {}", project_abs.display()))?;
        write_line(out, &format!("guest sdk: {}", guest_sdk.display()))?;
        match &adapter_sdk {
            Some(dir) => write_line(out, &format!("adapter sdk: {}", dir.display()))?,
            None => write_line(
                out,
                &format!("adapter sdk: not required for the {kind} kind"),
            )?,
        }
        for note in &rendered.notes {
            write_line(out, &format!("note: {note}"))?;
        }
        for step in &next_steps {
            write_line(out, step)?;
        }
    }
    out.flush()?;

    Ok(AdapterOutcome::Success)
}

/// Machine-readable `--json` report.
#[derive(Debug, Serialize)]
struct NewReport<'a> {
    name: &'a str,
    kind: &'a str,
    path: String,
    guest_sdk: String,
    adapter_sdk: Option<String>,
    files: Vec<String>,
    notes: Vec<String>,
    next_steps: Vec<String>,
}

/// Validates the adapter name before it is used as a directory name or written into source.
///
/// This is the only barrier between a hostile name and path traversal, so it accepts exactly
/// one shape: a first character that is an ASCII lowercase letter, followed by ASCII lowercase
/// letters, digits, `-` or `_`, at most [`MAX_NAME_LEN`] bytes long.
fn validate_name(raw: &str) -> Result<&str, AdapterError> {
    if raw.is_empty() {
        return Err(AdapterError::InvalidArg(format!(
            "adapter name {raw:?} must not be empty"
        )));
    }
    if raw.len() > MAX_NAME_LEN {
        return Err(AdapterError::InvalidArg(format!(
            "adapter name {raw:?} must be at most {MAX_NAME_LEN} bytes (got {} bytes)",
            raw.len()
        )));
    }
    if !raw.starts_with(|c: char| c.is_ascii_lowercase()) {
        return Err(AdapterError::InvalidArg(format!(
            "adapter name {raw:?} must start with a lowercase ASCII letter"
        )));
    }
    if let Some(bad) = raw
        .chars()
        .find(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-' || *c == '_'))
    {
        return Err(AdapterError::InvalidArg(format!(
            "adapter name {raw:?} contains the unsupported character {bad:?}; use a-z, 0-9, '-' and '_' only"
        )));
    }
    if RESERVED_NAMES.contains(&raw) {
        return Err(AdapterError::InvalidArg(format!(
            "adapter name {raw:?} is reserved; pick another name"
        )));
    }
    Ok(raw)
}

/// Rust identifier form of the adapter name (used for the crate name and the wasm artifact).
fn crate_ident(name: &str) -> String {
    format!("totem_adapter_{}", name.replace('-', "_"))
}

/// Makes a path absolute and lexically normalised, without touching the filesystem.
fn absolutize(path: &Path, cwd: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    normalize_lexical(&joined)
}

/// Resolves a path to its symlink-free absolute form, tolerating a tail that does not exist
/// yet (the project directory is resolved before it is created).
///
/// A relative path computed from logical paths is wrong whenever it has to climb through a
/// symlinked ancestor, because the operating system pops `..` physically. Both sides of the
/// comparison therefore have to be canonical first.
fn physical_path(path: &Path, cwd: &Path) -> PathBuf {
    let absolute = absolutize(path, cwd);
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut current = absolute.as_path();
    loop {
        if let Ok(real) = fs::canonicalize(current) {
            let mut resolved = real;
            for part in tail.iter().rev() {
                resolved.push(part);
            }
            return resolved;
        }
        let Some(name) = current.file_name() else {
            return absolute;
        };
        tail.push(name.to_os_string());
        match current.parent() {
            Some(parent) => current = parent,
            None => return absolute,
        }
    }
}

/// Removes `.` and resolves `..` lexically, never climbing above the root.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                _ => out.push(".."),
            },
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Returns the relative path from `from` to `to`, or `None` when the two share no prefix.
///
/// A prefix that is nothing but the filesystem root is treated as no prefix at all: a path
/// that only shares `/` with its target is machine-specific and reads better as an absolute
/// path than as a long climb out of an unrelated tree.
fn relative_path(from: &Path, to: &Path) -> Option<PathBuf> {
    let from_comps: Vec<Component<'_>> = from.components().collect();
    let to_comps: Vec<Component<'_>> = to.components().collect();

    let mut common = 0usize;
    while common < from_comps.len()
        && common < to_comps.len()
        && from_comps[common] == to_comps[common]
    {
        common += 1;
    }
    if common == 0 {
        return None;
    }
    if from_comps[..common]
        .iter()
        .all(|component| !matches!(component, Component::Normal(_)))
    {
        return None;
    }

    let mut out = PathBuf::new();
    for component in &from_comps[common..] {
        match component {
            Component::Normal(_) => out.push(".."),
            _ => return None,
        }
    }
    for component in &to_comps[common..] {
        match component {
            Component::Normal(name) => out.push(name),
            _ => return None,
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    Some(out)
}

/// Renders a path for a TOML basic string.
///
/// A path that is not valid UTF-8 or that carries a control character cannot be written as a
/// valid TOML basic string (and lossy conversion would silently corrupt it), so it is refused
/// instead of emitted.
fn to_toml_path(path: &Path) -> Result<String, AdapterError> {
    let Some(raw) = path.to_str() else {
        return Err(AdapterError::InvalidArg(format!(
            "path '{}' is not valid UTF-8 and cannot be written into Cargo.toml",
            path.display()
        )));
    };
    if let Some(bad) = raw.chars().find(|c| c.is_control()) {
        return Err(AdapterError::InvalidArg(format!(
            "path '{}' contains the control character {bad:?} and cannot be written into Cargo.toml",
            path.display()
        )));
    }
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    Ok(out)
}

/// One rendered path dependency and whether it is machine-specific.
struct DependencyPath {
    /// The path as it is written into `Cargo.toml`.
    rendered: String,
    /// `true` when the absolute path had to be emitted.
    absolute: bool,
}

/// Path dependency string: relative when possible, absolute only as a last resort.
fn dependency_path(
    project_dir: &Path,
    crate_dir: &Path,
    cwd: &Path,
) -> Result<DependencyPath, AdapterError> {
    let from = physical_path(project_dir, cwd);
    let to = physical_path(crate_dir, cwd);
    match relative_path(&from, &to) {
        Some(relative) => Ok(DependencyPath {
            rendered: to_toml_path(&relative)?,
            absolute: false,
        }),
        None => Ok(DependencyPath {
            rendered: to_toml_path(&to)?,
            absolute: true,
        }),
    }
}

/// Nearest ancestor of `dir` that holds a `.git` entry, if any.
fn repository_root(dir: &Path) -> Option<PathBuf> {
    let mut current = Some(dir);
    while let Some(candidate) = current {
        if fs::symlink_metadata(candidate.join(".git")).is_ok() {
            return Some(candidate.to_path_buf());
        }
        current = candidate.parent();
    }
    None
}

/// A note for the report when a path dependency cannot be published as it stands.
fn machine_path_note(
    label: &str,
    project_dir: &Path,
    crate_dir: &Path,
    dependency: &DependencyPath,
    cwd: &Path,
) -> Option<String> {
    let escapes_repository = match repository_root(&physical_path(crate_dir, cwd)) {
        Some(root) => !physical_path(project_dir, cwd).starts_with(&root),
        None => true,
    };
    if dependency.absolute || escapes_repository {
        return Some(format!(
            "Cargo.toml contains a machine-specific path for {label} ('{}'); replace it before publishing",
            dependency.rendered
        ));
    }
    None
}

/// Walks up from `start` looking for `<dir>/<crate_rel>/Cargo.toml`.
///
/// The walk never leaves a repository: the first directory that holds a `.git` entry is the
/// outermost directory inspected.
fn detect_crate_dir(crate_rel: &str, start: &Path) -> Option<PathBuf> {
    let mut current = Some(start);
    let mut level = 0usize;
    while let Some(dir) = current {
        if level > MAX_WALK_LEVELS {
            break;
        }
        let candidate = dir.join(crate_rel);
        if candidate.join("Cargo.toml").is_file() {
            return Some(candidate);
        }
        if fs::symlink_metadata(dir.join(".git")).is_ok() {
            break;
        }
        current = dir.parent();
        level += 1;
    }
    None
}

/// Reads the `[package] name` of a crate manifest with a bounded read.
fn read_package_name(manifest: &Path) -> Result<String, AdapterError> {
    let path = manifest.display().to_string();
    let meta = fs::metadata(manifest).map_err(|source| AdapterError::Read {
        path: path.clone(),
        source,
    })?;
    if !meta.is_file() {
        return Err(AdapterError::Read {
            path,
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file"),
        });
    }
    if meta.len() > MAX_CRATE_MANIFEST_BYTES {
        return Err(AdapterError::TooLarge {
            path,
            size: meta.len(),
            limit: MAX_CRATE_MANIFEST_BYTES,
        });
    }
    let text =
        fs::read_to_string(manifest).map_err(|source| AdapterError::Read { path, source })?;

    let mut in_package = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if !in_package {
            continue;
        }
        let Some(rest) = line.strip_prefix("name") else {
            continue;
        };
        let Some(value) = rest.trim_start().strip_prefix('=') else {
            continue;
        };
        let value = value.trim();
        let unquoted = value
            .strip_prefix('"')
            .and_then(|inner| inner.strip_suffix('"'))
            .or_else(|| {
                value
                    .strip_prefix('\'')
                    .and_then(|inner| inner.strip_suffix('\''))
            });
        if let Some(name) = unquoted {
            return Ok(name.to_string());
        }
    }

    Err(AdapterError::InvalidArg(format!(
        "'{}' has no [package] name",
        manifest.display()
    )))
}

/// Refuses a crate directory whose `[package] name` is not the expected one.
fn verify_package_name(dir: &Path, expected: &str, flag: &str) -> Result<(), AdapterError> {
    let found = read_package_name(&dir.join("Cargo.toml"))?;
    if found != expected {
        return Err(AdapterError::InvalidArg(format!(
            "refusing to use '{}' as the '{expected}' crate: its [package] name is '{found}'; pass {flag} <DIR> pointing at the '{expected}' crate directory",
            dir.display()
        )));
    }
    Ok(())
}

/// Resolves one SDK crate directory from an explicit flag or by walking up.
fn resolve_crate_dir(
    explicit: Option<&Path>,
    crate_rel: &str,
    package: &str,
    project_abs: &Path,
    cwd: &Path,
    flag: &str,
) -> Result<PathBuf, AdapterError> {
    if let Some(raw) = explicit {
        let dir = if raw.is_file() && raw.file_name().is_some_and(|name| name == "Cargo.toml") {
            raw.parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        } else {
            raw.to_path_buf()
        };
        let abs = absolutize(&dir, cwd);
        if !abs.join("Cargo.toml").is_file() {
            return Err(AdapterError::InvalidArg(format!(
                "{flag} '{}' does not contain a Cargo.toml",
                abs.display()
            )));
        }
        verify_package_name(&abs, package, flag)?;
        return Ok(abs);
    }

    // The walk starts at the project directory's parent: with `--force` the project directory
    // itself may be about to be deleted, so nothing inside it may be consulted.
    let walk_start = project_abs.parent().unwrap_or(project_abs);
    for start in [walk_start, cwd] {
        if let Some(found) = detect_crate_dir(crate_rel, start) {
            verify_package_name(&found, package, flag)?;
            return Ok(found);
        }
    }

    Err(AdapterError::InvalidArg(format!(
        "could not locate '{crate_rel}' by walking up from '{}' or '{}'; pass {flag} <DIR> pointing at the crate directory",
        walk_start.display(),
        cwd.display()
    )))
}

/// Refuses, or with `--force` safely replaces, an existing target directory.
fn prepare_target(
    project_dir: &Path,
    force: bool,
    generated: &[(String, String)],
) -> Result<(), AdapterError> {
    let meta = match fs::symlink_metadata(project_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(AdapterError::Read {
                path: project_dir.display().to_string(),
                source,
            })
        }
    };

    if meta.file_type().is_symlink() {
        return Err(AdapterError::InvalidArg(format!(
            "refusing to replace '{}': it is a symlink",
            project_dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(AdapterError::InvalidArg(format!(
            "'{}' already exists and is not a directory; refusing to replace it",
            project_dir.display()
        )));
    }
    if !force {
        return Err(AdapterError::InvalidArg(format!(
            "'{}' already exists; pass --force to replace a project this command created",
            project_dir.display()
        )));
    }

    let marker = project_dir.join(MARKER_FILE);
    if !fs::metadata(&marker).is_ok_and(|meta| meta.is_file()) {
        return Err(AdapterError::InvalidArg(format!(
            "refusing to replace '{}': it was not created by `totem adapter new` (no '{MARKER_FILE}' marker)",
            project_dir.display()
        )));
    }
    if contains_symlink(project_dir, 0)? {
        return Err(AdapterError::InvalidArg(format!(
            "refusing to replace '{}': it contains a symlink",
            project_dir.display()
        )));
    }
    check_top_level_entries(project_dir, generated)?;
    check_generated_directories(project_dir, generated)?;

    fs::remove_dir_all(project_dir).map_err(|source| AdapterError::Write {
        path: project_dir.display().to_string(),
        source,
    })
}

/// Refuses a marked directory that holds anything this command did not generate.
///
/// A marker file alone proves nothing: the marker is committed with the project, so a real
/// project could carry one. Only the exact set of top-level entries a scaffold produces (plus
/// the build directory and the lock file) is replaceable, and a `.git` entry is refused
/// outright because that directory is a real project with history. What sits inside the
/// generated directories is checked by [`check_generated_directories`].
fn check_top_level_entries(
    project_dir: &Path,
    generated: &[(String, String)],
) -> Result<(), AdapterError> {
    let mut allowed: BTreeSet<String> = generated
        .iter()
        .filter_map(|(relative, _)| relative.split('/').next().map(str::to_string))
        .collect();
    allowed.insert("target".to_string());
    allowed.insert("Cargo.lock".to_string());

    let entries = fs::read_dir(project_dir).map_err(|source| AdapterError::Read {
        path: project_dir.display().to_string(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| AdapterError::Read {
            path: project_dir.display().to_string(),
            source,
        })?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(AdapterError::InvalidArg(format!(
                "refusing to replace '{}': unexpected entry '{}' is not valid UTF-8",
                project_dir.display(),
                name.to_string_lossy()
            )));
        };
        if name == ".git" {
            return Err(AdapterError::InvalidArg(format!(
                "refusing to replace '{}': it contains '.git', so it is a real project with history",
                project_dir.display()
            )));
        }
        if !allowed.contains(name) {
            return Err(AdapterError::InvalidArg(format!(
                "refusing to replace '{}': unexpected entry '{name}' was not created by `totem adapter new`",
                project_dir.display()
            )));
        }
    }
    Ok(())
}

/// Refuses a marked directory whose generated subdirectories hold anything but generated files.
///
/// A top-level allowlist alone is not enough: `src` and `tests` are allowed names, so an
/// operator's own module under `src/` or an extra test file under `tests/` would be deleted
/// without ever being looked at. Every entry inside a directory this scaffold generates must
/// therefore be exactly one of the files rendered for the requested kind, so `--force` can only
/// replace what it can rebuild. The build directory and the lock file stay permissive: they are
/// build output, not sources.
fn check_generated_directories(
    project_dir: &Path,
    generated: &[(String, String)],
) -> Result<(), AdapterError> {
    let generated_paths: BTreeSet<&str> = generated
        .iter()
        .map(|(relative, _)| relative.as_str())
        .collect();
    let directories: BTreeSet<&str> = generated
        .iter()
        .filter_map(|(relative, _)| relative.split_once('/').map(|(directory, _)| directory))
        .collect();

    for directory in directories {
        let path = project_dir.join(directory);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            // A generated directory the operator removed holds nothing to lose.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(AdapterError::Read {
                    path: path.display().to_string(),
                    source,
                })
            }
        };
        if !meta.is_dir() {
            return Err(AdapterError::InvalidArg(format!(
                "refusing to replace '{}': unexpected entry '{directory}' is not a directory",
                project_dir.display()
            )));
        }

        let entries = fs::read_dir(&path).map_err(|source| AdapterError::Read {
            path: path.display().to_string(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| AdapterError::Read {
                path: path.display().to_string(),
                source,
            })?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return Err(AdapterError::InvalidArg(format!(
                    "refusing to replace '{}': unexpected entry '{directory}/{}' is not valid UTF-8",
                    project_dir.display(),
                    name.to_string_lossy()
                )));
            };
            let relative = format!("{directory}/{name}");
            if !generated_paths.contains(relative.as_str()) {
                return Err(AdapterError::InvalidArg(format!(
                    "refusing to replace '{}': unexpected entry '{relative}' was not created by `totem adapter new`",
                    project_dir.display()
                )));
            }
        }
    }
    Ok(())
}

/// Creates a directory that must not exist yet.
fn create_fresh_dir(path: &Path) -> Result<(), AdapterError> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(AdapterError::InvalidArg(format!(
                "refusing to write '{}': it already exists",
                path.display()
            )))
        }
        Err(source) => Err(AdapterError::Write {
            path: path.display().to_string(),
            source,
        }),
    }
}

/// Writes the rendered files into a project directory created for them.
///
/// The project root and every directory below it are created with `create_dir`, which fails
/// on an existing entry, and every file is created with `create_new`, so nothing this command
/// writes can be redirected through a symlink that appeared after the target was checked.
fn write_generated(project_dir: &Path, files: &[(String, String)]) -> Result<(), AdapterError> {
    if let Some(parent) = project_dir.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| AdapterError::Write {
                path: parent.display().to_string(),
                source,
            })?;
        }
    }
    create_fresh_dir(project_dir)?;

    let mut created: BTreeSet<PathBuf> = BTreeSet::new();
    created.insert(project_dir.to_path_buf());

    for (relative, text) in files {
        let path = project_dir.join(relative);
        let mut missing: Vec<&Path> = Vec::new();
        let mut current = path.parent();
        while let Some(dir) = current {
            if created.contains(dir) {
                break;
            }
            missing.push(dir);
            current = dir.parent();
        }
        for dir in missing.iter().rev() {
            create_fresh_dir(dir)?;
            created.insert(dir.to_path_buf());
        }

        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|source| AdapterError::Write {
                path: path.display().to_string(),
                source,
            })?;
        file.write_all(text.as_bytes())
            .map_err(|source| AdapterError::Write {
                path: path.display().to_string(),
                source,
            })?;
    }
    Ok(())
}

/// Returns `true` when the tree under `dir` contains a symlink at any level.
fn contains_symlink(dir: &Path, depth: usize) -> Result<bool, AdapterError> {
    if depth > MAX_SCAN_DEPTH {
        return Err(AdapterError::InvalidArg(format!(
            "refusing to replace '{}': the directory tree is deeper than {MAX_SCAN_DEPTH} levels",
            dir.display()
        )));
    }
    let entries = fs::read_dir(dir).map_err(|source| AdapterError::Read {
        path: dir.display().to_string(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| AdapterError::Read {
            path: dir.display().to_string(),
            source,
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|source| AdapterError::Read {
            path: path.display().to_string(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Ok(true);
        }
        if meta.is_dir() && contains_symlink(&path, depth + 1)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The emitted and accepted schema of one scaffold.
struct SchemaPair {
    emitted: SchemaName,
    accepted: SchemaName,
}

fn parse_schema(raw: &str) -> Result<SchemaName, AdapterError> {
    SchemaName::parse(raw)
        .map_err(|err| AdapterError::Failed(format!("invalid scaffold schema: {err}")))
}

fn parse_totem_path(raw: &str) -> Result<TotemPath, AdapterError> {
    TotemPath::new(raw).map_err(|err| AdapterError::Failed(format!("invalid scaffold path: {err}")))
}

fn parse_glob(raw: &str) -> Result<PathGlob, AdapterError> {
    PathGlob::new(raw)
        .map_err(|err| AdapterError::Failed(format!("invalid scaffold path glob: {err}")))
}

fn parse_principal(raw: &str) -> Result<PrincipalId, AdapterError> {
    PrincipalId::new(raw)
        .map_err(|err| AdapterError::Failed(format!("invalid scaffold principal: {err}")))
}

fn schema_pair(name: &str, kind: AdapterKind) -> Result<SchemaPair, AdapterError> {
    let (emitted, accepted) = match kind {
        AdapterKind::Reducer => (format!("{name}.output@1"), format!("{name}.input@1")),
        AdapterKind::Poll => (format!("{name}.reading@1"), "clock.tick@1".to_string()),
        AdapterKind::Stream => (format!("{name}.state@1"), format!("{name}.frame@1")),
    };
    Ok(SchemaPair {
        emitted: parse_schema(&emitted)?,
        accepted: parse_schema(&accepted)?,
    })
}

/// Path glob the generated adapter receives its input on.
fn input_glob(name: &str, kind: AdapterKind) -> String {
    match kind {
        AdapterKind::Poll => "/adapters/clock/**".to_string(),
        AdapterKind::Reducer | AdapterKind::Stream => format!("/sources/{name}/**"),
    }
}

/// Derives the deterministic identifier of one generated grant.
///
/// `totem-core` revokes every grant that shares an id, so two scaffolds must never ship the
/// same identifier: revoking one scaffolded adapter's grant would otherwise strip the same
/// grant from every other scaffolded adapter. The first 16 bytes of SHA-256 over
/// `<domain>/<name>/<role>` become the UUID bytes, with the version and variant bits set so
/// the value is a well-formed UUID (RFC 9562 version 8, custom).
fn grant_id(name: &str, role: &str) -> Result<Uuid, AdapterError> {
    let digest = sha256_hex(format!("{GRANT_ID_DOMAIN}/{name}/{role}").as_bytes());
    let mut bytes = [0u8; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let start = index * 2;
        let hex = digest.get(start..start + 2).ok_or_else(|| {
            AdapterError::Failed("scaffold grant digest is shorter than 16 bytes".to_string())
        })?;
        *byte = u8::from_str_radix(hex, 16)
            .map_err(|err| AdapterError::Failed(format!("invalid scaffold grant digest: {err}")))?;
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(Uuid::from_bytes(bytes))
}

/// One fully specified, deterministic grant.
fn build_grant(
    id: Uuid,
    principal: &PrincipalId,
    action: BusAction,
    target: GrantTarget,
    schema: SchemaName,
) -> Result<Grant, AdapterError> {
    let created_at = DateTime::parse_from_rfc3339(GRANT_CREATED_AT)
        .map_err(|err| AdapterError::Failed(format!("invalid scaffold timestamp: {err}")))?
        .with_timezone(&Utc);
    let issued_by = PrincipalId::root();
    let follow_new = Grant::default_follow_new(&target);
    Ok(Grant {
        id,
        principal: principal.clone(),
        action,
        target,
        schema: SchemaPattern::Exact(schema),
        effect: GrantEffect::Allow,
        constraints: GrantConstraints::default(),
        created_at,
        follow_new,
        issued_by,
        parent_grant_id: None,
    })
}

/// Builds the `totem-core` adapter manifest of one scaffold.
fn build_manifest(name: &str, kind: AdapterKind) -> Result<AdapterManifest, AdapterError> {
    let principal = parse_principal(&format!("/adapters/{name}"))?;
    let owned_prefix = parse_totem_path(&format!("/adapters/{name}"))?;
    let pair = schema_pair(name, kind)?;

    let emit_grant = build_grant(
        grant_id(name, "emit")?,
        &principal,
        BusAction::Emit,
        GrantTarget::PathGlob(parse_glob(&format!("/adapters/{name}/**"))?),
        pair.emitted.clone(),
    )?;
    let receive_grant = build_grant(
        grant_id(name, "receive")?,
        &principal,
        BusAction::Receive,
        GrantTarget::PathGlob(parse_glob(&input_glob(name, kind))?),
        pair.accepted.clone(),
    )?;

    let sandbox = match kind {
        AdapterKind::Poll => vec![
            SandboxCapability::Egress(EgressRule::HostPattern {
                hosts: vec![POLL_HOST.to_string()],
            }),
            SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: format!("secret://{name}_api_key"),
            }),
        ],
        AdapterKind::Reducer | AdapterKind::Stream => Vec::new(),
    };

    let manifest = AdapterManifest {
        name: name.to_string(),
        version: "0.1.0".to_string(),
        principal,
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix,
        is_policy_adapter: false,
        schemas_emitted: vec![pair.emitted],
        schemas_accepted: vec![pair.accepted],
        bus_grants: vec![emit_grant, receive_grant],
        sandbox,
    };
    manifest.validate()?;
    Ok(manifest)
}

/// Schema descriptors for the emitted and accepted schema of one scaffold.
fn schema_definitions(name: &str, kind: AdapterKind, pair: &SchemaPair) -> Vec<Schema> {
    let (emitted_json, emitted_doc, accepted_json, accepted_doc) = match kind {
        AdapterKind::Reducer => (
            json!({
                "type": "object",
                "required": ["total", "seen"],
                "properties": { "total": { "type": "integer" }, "seen": { "type": "integer" } }
            }),
            format!("Running total folded by the {name} adapter"),
            json!({
                "type": "object",
                "required": ["amount"],
                "properties": { "amount": { "type": "integer" } }
            }),
            format!("One amount folded by the {name} adapter"),
        ),
        AdapterKind::Poll => (
            json!({
                "type": "object",
                "required": ["value", "unit"],
                "properties": { "value": { "type": "number" }, "unit": { "type": "string" } }
            }),
            format!("One reading published by the {name} adapter"),
            json!({
                "type": "object",
                "required": ["sequence"],
                "properties": { "sequence": { "type": "integer" } }
            }),
            "Host schedule tick".to_string(),
        ),
        AdapterKind::Stream => (
            json!({
                "type": "object",
                "required": ["sequence", "value", "frames"],
                "properties": {
                    "sequence": { "type": "integer" },
                    "value": { "type": "number" },
                    "frames": { "type": "integer" }
                }
            }),
            format!("Latest frame state published by the {name} adapter"),
            json!({
                "type": "object",
                "required": ["sequence", "value"],
                "properties": { "sequence": { "type": "integer" }, "value": { "type": "number" } }
            }),
            format!("One pushed frame consumed by the {name} adapter"),
        ),
    };

    vec![
        Schema::new(pair.emitted.clone(), emitted_json)
            .with_retained(false)
            .with_ephemeral(false)
            .with_safety(SafetyClass::Standard)
            .with_description(emitted_doc),
        Schema::new(pair.accepted.clone(), accepted_json)
            .with_retained(false)
            .with_ephemeral(false)
            .with_safety(SafetyClass::Standard)
            .with_description(accepted_doc),
    ]
}

/// Builds the unsigned registry package manifest of one scaffold.
fn build_package(
    name: &str,
    kind: AdapterKind,
    manifest: AdapterManifest,
) -> Result<AdapterPackageManifest, AdapterError> {
    let pair = schema_pair(name, kind)?;
    let version = Version::parse("0.1.0")
        .map_err(|err| AdapterError::Failed(format!("invalid scaffold version: {err}")))?;
    let built_at = DateTime::parse_from_rfc3339(PROVENANCE_BUILT_AT)
        .map_err(|err| AdapterError::Failed(format!("invalid scaffold timestamp: {err}")))?
        .with_timezone(&Utc);

    let package = AdapterPackageManifest {
        id: format!("local/{name}"),
        version,
        artifact_sha256: PLACEHOLDER_DIGEST.to_string(),
        artifact_size_bytes: None,
        runtime: RuntimeKind::WasmComponent,
        schema_definitions: schema_definitions(name, kind, &pair),
        discovery_fingerprints: Vec::new(),
        trust_tier: TrustTier::LocalUnverified,
        provenance: ProvenanceAttestation {
            repository_url: format!("https://github.com/example/totem-adapter-{name}"),
            commit_sha: PLACEHOLDER_COMMIT.to_string(),
            builder_oidc_issuer: "https://token.actions.githubusercontent.com".to_string(),
            workflow_ref: None,
            built_at,
            transparency_log_id: None,
        },
        description: format!("Totem {kind} adapter scaffold for {name}"),
        tags: vec!["example".to_string(), "starter".to_string()],
        homepage_url: None,
        license: Some("MIT OR Apache-2.0".to_string()),
        manifest,
        signature: None,
    };
    package.validate_metadata()?;
    Ok(package)
}

/// Everything a scaffold renders, before the target directory is touched.
struct Rendered {
    /// Generated files, in the order they are reported.
    files: Vec<(String, String)>,
    /// Operator-facing notes about the generated project.
    notes: Vec<String>,
}

/// Renders every generated file, in the order they are reported.
fn build_files(
    name: &str,
    kind: AdapterKind,
    project_dir: &Path,
    guest_sdk: &Path,
    adapter_sdk: Option<&Path>,
    cwd: &Path,
) -> Result<Rendered, AdapterError> {
    let ident = crate_ident(name);
    let manifest = build_manifest(name, kind)?;
    let package = build_package(name, kind, manifest.clone())?;

    let manifest_text = pretty_json(&manifest)?;
    let package_text = pretty_json(&package)?;

    let mut notes = Vec::new();
    let guest_dependency = dependency_path(project_dir, guest_sdk, cwd)?;
    notes.extend(machine_path_note(
        "the guest SDK",
        project_dir,
        guest_sdk,
        &guest_dependency,
        cwd,
    ));
    // Only the reducer scaffold emits `tests/bus.rs`, so only it needs the adapter SDK and
    // tokio as dev-dependencies.
    let dev_dependencies = match adapter_sdk {
        Some(dir) => {
            let adapter_dependency = dependency_path(project_dir, dir, cwd)?;
            notes.extend(machine_path_note(
                "the adapter SDK",
                project_dir,
                dir,
                &adapter_dependency,
                cwd,
            ));
            render(
                DEV_DEPENDENCIES,
                name,
                &ident,
                kind,
                &[("__ADAPTER_SDK__", adapter_dependency.rendered.as_str())],
            )
        }
        None => String::new(),
    };

    let mut files: Vec<(String, String)> = vec![
        (
            MARKER_FILE.to_string(),
            format!("totem adapter new v1 {}\n", kind.as_str()),
        ),
        (".gitignore".to_string(), GITIGNORE.to_string()),
        (
            "Cargo.toml".to_string(),
            render(
                CARGO_TOML,
                name,
                &ident,
                kind,
                &[
                    ("__GUEST_SDK__", guest_dependency.rendered.as_str()),
                    ("__DEV_DEPENDENCIES__", dev_dependencies.as_str()),
                ],
            ),
        ),
        (
            "README.md".to_string(),
            render(README_MD, name, &ident, kind, &[]),
        ),
        ("manifest.json".to_string(), manifest_text),
        ("package.json".to_string(), package_text),
        (
            "src/lib.rs".to_string(),
            render(pure_lib_template(kind), name, &ident, kind, &[]),
        ),
        (
            "src/guest.rs".to_string(),
            render(guest_template(kind), name, &ident, kind, &[]),
        ),
        (
            "tests/pure.rs".to_string(),
            render(pure_test_template(kind), name, &ident, kind, &[]),
        ),
    ];

    if kind == AdapterKind::Reducer {
        files.push((
            "tests/bus.rs".to_string(),
            render(BUS_TEST_RS, name, &ident, kind, &[]),
        ));
    }

    Ok(Rendered { files, notes })
}

/// Pretty-prints a value as JSON text with a trailing newline.
fn pretty_json<T: Serialize>(value: &T) -> Result<String, AdapterError> {
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    Ok(text)
}

/// Substitutes the scaffold placeholders in one template.
///
/// Substitution is a single left-to-right pass over the template, so a value that happens to
/// contain a placeholder (a path dependency spelled `__ADAPTER_SDK__`, for example) is never
/// rewritten by a later token.
fn render(
    template: &str,
    name: &str,
    ident: &str,
    kind: AdapterKind,
    extra: &[(&str, &str)],
) -> String {
    let mut tokens: Vec<(&str, &str)> = vec![
        ("__NAME__", name),
        ("__IDENT__", ident),
        ("__KIND__", kind.as_str()),
    ];
    tokens.extend(extra.iter().copied());

    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while !rest.is_empty() {
        let matched = tokens
            .iter()
            .find(|(token, _)| rest.starts_with(token))
            .copied();
        match matched {
            Some((token, value)) => {
                out.push_str(value);
                rest = &rest[token.len()..];
            }
            None => match rest.chars().next() {
                Some(ch) => {
                    out.push(ch);
                    rest = &rest[ch.len_utf8()..];
                }
                None => break,
            },
        }
    }
    out
}

/// The next-step lines printed after a successful scaffold.
fn next_steps(name: &str, kind: AdapterKind) -> Vec<String> {
    let artifact = format!("target/wasm32-wasip2/release/{}.wasm", crate_ident(name));
    let test_note = match kind {
        AdapterKind::Reducer => "native tests of the pure core plus the bus test",
        AdapterKind::Poll | AdapterKind::Stream => "native tests of the pure core",
    };
    vec![
        "edit package.json provenance (repository_url, commit_sha, built_at) before signing  # the scaffold ships placeholders".to_string(),
        format!("cargo test  # {test_note}"),
        format!("cargo build --release --target wasm32-wasip2  # artifact: {artifact}"),
        format!(
            "totem adapter sign --kind package --key <keypair.json> --input package.json --artifact {artifact} --output keys/package.signed.json  # overwrites the placeholder artifact_sha256"
        ),
        format!(
            "totem adapter verify keys/package.signed.json {artifact} --trusted-keys <keyring.json> --revocations <revocations.json>"
        ),
        "totem adapter diff <previous-package.json> keys/package.signed.json --fail-on-escalation  # capability-diff gate".to_string(),
    ]
}

fn pure_lib_template(kind: AdapterKind) -> &'static str {
    match kind {
        AdapterKind::Reducer => PURE_LIB_REDUCER,
        AdapterKind::Poll => PURE_LIB_POLL,
        AdapterKind::Stream => PURE_LIB_STREAM,
    }
}

fn guest_template(kind: AdapterKind) -> &'static str {
    match kind {
        AdapterKind::Reducer => GUEST_REDUCER,
        AdapterKind::Poll => GUEST_POLL,
        AdapterKind::Stream => GUEST_STREAM,
    }
}

fn pure_test_template(kind: AdapterKind) -> &'static str {
    match kind {
        AdapterKind::Reducer => PURE_TEST_REDUCER,
        AdapterKind::Poll => PURE_TEST_POLL,
        AdapterKind::Stream => PURE_TEST_STREAM,
    }
}

const GITIGNORE: &str = "/target\n/keys\n";

const CARGO_TOML: &str = r##"# Standalone package: the empty [workspace] table keeps Cargo from adopting any
# surrounding workspace, so this adapter builds on its own.
[workspace]

[package]
name = "totem-adapter-__NAME__"
version = "0.1.0"
edition = "2021"
license = "MIT OR Apache-2.0"
description = "Totem __KIND__ adapter scaffold for __NAME__"

[lib]
# `cdylib` only: adding `rlib` makes the compiled component import
# `wasi:clocks/wall-clock`, which the Totem host never links, so the component would fail to
# instantiate. The native tests therefore include the pure core by path instead of linking
# the crate.
crate-type = ["cdylib"]

[dependencies]
serde = { version = "1", features = ["derive"] }
serde_json = "1"

[target.'cfg(target_arch = "wasm32")'.dependencies]
totem-wasm-guest-sdk = { path = "__GUEST_SDK__" }
__DEV_DEPENDENCIES__
[profile.release]
opt-level = "s"
lto = true
strip = true
"##;

/// Dev-dependencies of the reducer scaffold, which is the only kind with `tests/bus.rs`.
const DEV_DEPENDENCIES: &str = r##"
[dev-dependencies]
totem-adapter-sdk = { path = "__ADAPTER_SDK__" }
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
"##;

const README_MD: &str = r##"# totem-adapter-__NAME__

A Totem __KIND__ adapter scaffold generated by `totem adapter new`.

`src/lib.rs` is the pure core: plain functions over plain values, no I/O and no host calls.
`src/guest.rs` is the thin `wasm32-wasip2` shell: it decodes the routed event, calls the pure
function and emits the result through the capability-gated host. `manifest.json` declares the
schemas, bus grants and sandbox capabilities; `package.json` is the unsigned registry package
manifest.

The crate is a `cdylib` only, so the compiled component imports nothing beyond the allowlisted
`totem:adapter/*` and safe `wasi:cli/*` / `wasi:io/*` interfaces. The native tests under
`tests/` therefore include `src/lib.rs` by path (`#[path = "../src/lib.rs"] mod adapter;`)
instead of linking the crate.

## Build and test

    cargo test
    cargo build --release --target wasm32-wasip2

The artifact is `target/wasm32-wasip2/release/__IDENT__.wasm`.

## Sign and verify

Edit the `provenance` block of `package.json` (`repository_url`, `commit_sha`, `built_at`)
before signing: the scaffold ships placeholders, and signing them would attest to a build that
never happened.

`package.json` also ships with a placeholder `artifact_sha256` of 64 zeros. Signing with
`--artifact` overwrites it with the real digest and adds the signature. The signed manifest is
written to `keys/` (which `.gitignore` keeps out of the repository):

    totem adapter sign --kind package --key <keypair.json> --input package.json \
        --artifact target/wasm32-wasip2/release/__IDENT__.wasm --output keys/package.signed.json
    totem adapter verify keys/package.signed.json target/wasm32-wasip2/release/__IDENT__.wasm \
        --trusted-keys <keyring.json> --revocations <revocations.json>

## Capability-diff gate

    totem adapter diff <previous-package.json> keys/package.signed.json --fail-on-escalation
"##;

const PURE_LIB_REDUCER: &str = r##"//! Pure core of the `__NAME__` adapter.
//!
//! Everything here is a plain function over plain values: no I/O, no host calls, no clock, no
//! randomness and no ambient authority. `src/guest.rs` is the only module that talks to the
//! host, and all it does is decode a routed event, call [`step`] and emit the result.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Schema this adapter reacts to.
pub const INPUT_SCHEMA: &str = "__NAME__.input@1";

/// Schema this adapter emits.
pub const OUTPUT_SCHEMA: &str = "__NAME__.output@1";

/// Path this adapter emits its output on.
pub const OUTPUT_PATH: &str = "/adapters/__NAME__/state";

/// Why a payload could not be decoded or encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecError {
    /// Human-readable cause; never parsed by the host.
    pub message: String,
}

impl CodecError {
    /// Builds a codec error from a message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CodecError {}

/// One `__NAME__.input@1` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Input {
    /// Amount folded into the running total.
    pub amount: i64,
}

/// One `__NAME__.output@1` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Output {
    /// Running total after this input.
    pub total: i64,
    /// Number of inputs folded so far.
    pub seen: u64,
}

/// Everything the reducer remembers between inputs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct State {
    /// Running total.
    pub total: i64,
    /// Number of inputs folded so far.
    pub seen: u64,
}

/// Pure decode: the JSON text of one input event into an [`Input`].
pub fn decode_input(payload_json: &str) -> Result<Input, CodecError> {
    serde_json::from_str(payload_json).map_err(|err| CodecError::new(err.to_string()))
}

/// Pure encode: one [`Output`] into the JSON value the host emits.
pub fn encode_output(output: &Output) -> Result<serde_json::Value, CodecError> {
    serde_json::to_value(output).map_err(|err| CodecError::new(err.to_string()))
}

/// Pure step: fold one [`Input`] into the next [`State`] and the outputs it implies.
pub fn step(state: &State, input: Input) -> (State, Vec<Output>) {
    let next = State {
        total: state.total.saturating_add(input.amount),
        seen: state.seen.saturating_add(1),
    };
    (
        next,
        vec![Output {
            total: next.total,
            seen: next.seen,
        }],
    )
}

/// The thin wasm guest shell: the only module that talks to the host.
#[cfg(target_arch = "wasm32")]
mod guest;
"##;

const GUEST_REDUCER: &str = r##"//! Thin `wasm32-wasip2` shell around the pure core.
//!
//! No logic lives here: decode the routed event, call the pure [`step`](crate::step) function,
//! emit the result. This shell never reads the environment, the filesystem, the network or the
//! clock: the sandbox has no ambient authority.

use totem_wasm_guest_sdk::{
    host, AdapterError, AdapterResult, EventEnvelope, GuestAdapter, LogLevel,
};

use crate::{decode_input, encode_output, step, State, INPUT_SCHEMA, OUTPUT_PATH, OUTPUT_SCHEMA};

/// Guest shell state: the pure [`State`] and nothing else.
#[derive(Debug, Default)]
struct Guest {
    state: State,
}

impl GuestAdapter for Guest {
    fn init(&mut self) -> AdapterResult<()> {
        host::log(LogLevel::Info, "__NAME__ adapter ready");
        Ok(())
    }

    fn on_event(&mut self, event: EventEnvelope) -> AdapterResult<()> {
        if event.schema != INPUT_SCHEMA {
            return Ok(());
        }

        let input = decode_input(&event.payload_json)
            .map_err(|err| AdapterError::new("invalid_payload", err.to_string()))?;
        let (next, outputs) = step(&self.state, input);
        self.state = next;

        for output in &outputs {
            let payload = encode_output(output)
                .map_err(|err| AdapterError::new("invalid_payload", err.to_string()))?;
            host::emit_json(OUTPUT_PATH, OUTPUT_SCHEMA, &payload, Some(&event.id))?;
        }

        host::log_debug("folded one input");
        Ok(())
    }
}

// wit-bindgen's generated Component Model export shims expand `unsafe`, so the lint is
// relaxed for this module only; every other line of this crate is safe Rust.
#[allow(unsafe_code)]
mod exports {
    use super::Guest;
    use totem_wasm_guest_sdk::export_adapter;

    export_adapter!(Guest);
}
"##;

const PURE_TEST_REDUCER: &str = r##"//! Native tests of the pure core: milliseconds, no bus, no host, no network.

// The crate is a `cdylib` only (an `rlib` would make the component import
// `wasi:clocks/wall-clock`, which the host never links), so the pure core is included by path
// instead of being linked.
#[path = "../src/lib.rs"]
#[allow(dead_code)]
mod adapter;

use adapter::{decode_input, encode_output, step, Input, State};

#[test]
fn decode_input_reads_the_documented_shape() {
    let input = decode_input(r#"{"amount":7}"#).expect("valid input payload");
    assert_eq!(input, Input { amount: 7 });
}

#[test]
fn decode_input_rejects_a_payload_that_does_not_match() {
    let error = decode_input(r#"{"amount":"seven"}"#).expect_err("wrong type must fail");
    assert!(error.to_string().contains("invalid type"), "{error}");
}

#[test]
fn step_folds_inputs_into_a_running_total() {
    let (first, outputs) = step(&State::default(), Input { amount: 2 });
    assert_eq!(outputs.len(), 1);
    assert_eq!(outputs[0].total, 2);

    let (second, outputs) = step(&first, Input { amount: -5 });
    assert_eq!(second.total, -3);
    assert_eq!(second.seen, 2);
    assert_eq!(outputs[0].total, -3);
    assert_eq!(outputs[0].seen, 2);
}

#[test]
fn step_is_a_pure_function() {
    let start = State::default();
    let (left, left_outputs) = step(&start, Input { amount: 3 });
    let (right, right_outputs) = step(&start, Input { amount: 3 });
    assert_eq!(left, right);
    assert_eq!(left_outputs, right_outputs);
    assert_eq!(start, State::default(), "the input state is never mutated");
}

#[test]
fn encode_output_produces_the_emitted_payload() {
    let (state, outputs) = step(&State::default(), Input { amount: 1 });
    let payload = encode_output(&outputs[0]).expect("output encodes");
    assert_eq!(payload, serde_json::json!({ "total": 1, "seen": 1 }));
    assert_eq!(state.seen, 1);
}
"##;

const BUS_TEST_RS: &str = r##"//! Real bus test: mounts the pure reducer through `totem_adapter_sdk::ReducerInterpreter`
//! and asserts that a Fact arrives on the bus, causally linked to the input event.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use totem_adapter_sdk::totem_core::{Adapter, GrantTarget, PathGlob, Schema, SchemaName, SchemaPattern};
use totem_adapter_sdk::{PureReducer, ReducerBindings, ReducerInterpreter, TestHarness};

// The crate is a `cdylib` only (an `rlib` would make the component import
// `wasi:clocks/wall-clock`, which the host never links), so the pure core is included by path
// instead of being linked.
#[path = "../src/lib.rs"]
#[allow(dead_code)]
mod adapter;

use adapter::{decode_input, step, Input, Output, State, INPUT_SCHEMA, OUTPUT_SCHEMA};

const OWNED_PREFIX: &str = "/things/__NAME__";
const INPUT_GLOB: &str = "/sources/__NAME__/**";
const INPUT_PATH: &str = "/sources/__NAME__/in";
const OUTPUT_PATH: &str = "/things/__NAME__/state";

/// Mounts the pure core as a real adapter.
struct ScaffoldReducer;

impl PureReducer for ScaffoldReducer {
    type State = State;
    type Input = Input;
    type Output = Output;

    fn step(&self, state: &Self::State, input: Self::Input) -> (Self::State, Vec<Self::Output>) {
        step(state, input)
    }
}

#[tokio::test]
async fn reducer_turns_an_input_event_into_a_causal_fact() {
    let harness = TestHarness::new();

    let input_schema = SchemaName::parse(INPUT_SCHEMA).expect("input schema name");
    let output_schema = SchemaName::parse(OUTPUT_SCHEMA).expect("output schema name");

    // The bus only routes schemas that are registered.
    harness
        .register_schema(Schema::new(input_schema.clone(), json!({ "type": "object" })))
        .expect("register the input schema");

    let bindings: ReducerBindings<Input, Output> = ReducerBindings::new("__NAME__", OWNED_PREFIX)
        .expect("bindings")
        .with_input(
            GrantTarget::PathGlob(PathGlob::new(INPUT_GLOB).expect("input glob")),
            SchemaPattern::Exact(input_schema.clone()),
        )
        .with_output_schema(Schema::new(output_schema.clone(), json!({ "type": "object" })))
        // The bus hands the payload over as a JSON value; re-render it as text so exactly the
        // same pure decode runs here and in the guest shell.
        .with_input_mapper(|event| decode_input(&event.payload.to_string()).ok());

    let interpreter =
        Arc::new(ReducerInterpreter::new(ScaffoldReducer, bindings).expect("interpreter"));
    harness
        .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
        .await
        .expect("mount the reducer");
    interpreter.wait_ready().await.expect("reducer ready");

    harness
        .register_thing(INPUT_PATH, vec![input_schema.clone()], Vec::new())
        .expect("register the source thing");
    let input_id = harness
        .emit(INPUT_PATH, input_schema, json!({ "amount": 2 }))
        .expect("emit the input event");

    let fact = harness
        .next_fact_matching(OUTPUT_PATH, output_schema, Duration::from_secs(5))
        .await
        .expect("an output Fact arrives");
    assert_eq!(fact.payload, json!({ "total": 2, "seen": 1 }));
    assert_eq!(fact.causality.caused_by, Some(input_id));
}
"##;

const PURE_LIB_POLL: &str = r##"//! Pure core of the `__NAME__` adapter.
//!
//! Everything here is a plain function over plain values: no I/O, no host calls, no clock, no
//! randomness and no ambient authority. `src/guest.rs` is the only module that talks to the
//! host, and all it does is perform one request, hand the body to [`decode_reading`] and emit
//! the result.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Schema this adapter reacts to.
pub const TICK_SCHEMA: &str = "clock.tick@1";

/// Schema this adapter emits.
pub const READING_SCHEMA: &str = "__NAME__.reading@1";

/// Path this adapter emits its reading on.
pub const READING_PATH: &str = "/adapters/__NAME__/reading";

/// The single endpoint this adapter polls.
pub const ENDPOINT_URL: &str = "https://api.example.com/v1/reading";

/// Opaque secret handle the host egress broker expands; raw material never enters the sandbox.
pub const API_KEY_SECRET: &str = "secret://__NAME___api_key";

/// Why a payload could not be decoded or encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecError {
    /// Human-readable cause; never parsed by the host.
    pub message: String,
}

impl CodecError {
    /// Builds a codec error from a message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CodecError {}

/// One reading as the upstream JSON API returns it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct UpstreamReading {
    /// Measured value.
    pub value: f64,
    /// Unit the value is expressed in.
    pub unit: String,
}

/// What this adapter emits.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Reading {
    /// Measured value.
    pub value: f64,
    /// Unit the value is expressed in.
    pub unit: String,
}

/// Pure decode: an upstream response body into the [`Reading`] this adapter emits.
pub fn decode_reading(body: &[u8]) -> Result<Reading, CodecError> {
    let upstream: UpstreamReading =
        serde_json::from_slice(body).map_err(|err| CodecError::new(err.to_string()))?;
    if !upstream.value.is_finite() {
        return Err(CodecError::new("upstream value is not a finite number"));
    }
    Ok(Reading {
        value: upstream.value,
        unit: upstream.unit,
    })
}

/// The thin wasm guest shell: the only module that talks to the host.
#[cfg(target_arch = "wasm32")]
mod guest;
"##;

const GUEST_POLL: &str = r##"//! Thin `wasm32-wasip2` shell around the pure core.
//!
//! No logic lives here: on every routed tick perform one request through the capability-gated
//! egress broker, hand the body to the pure [`decode_reading`](crate::decode_reading) function
//! and emit the result. This shell never reads the environment, the filesystem, the network or
//! the clock directly: the sandbox has no ambient authority.

use totem_wasm_guest_sdk::{
    host, AdapterError, AdapterResult, EventEnvelope, GuestAdapter, HttpRequest, LogLevel,
};

use crate::{
    decode_reading, API_KEY_SECRET, ENDPOINT_URL, READING_PATH, READING_SCHEMA, TICK_SCHEMA,
};

/// Guest shell: this adapter keeps nothing between polls.
#[derive(Debug, Default)]
struct Guest;

impl GuestAdapter for Guest {
    fn init(&mut self) -> AdapterResult<()> {
        host::log(LogLevel::Info, "__NAME__ adapter ready");
        Ok(())
    }

    fn on_event(&mut self, event: EventEnvelope) -> AdapterResult<()> {
        if event.schema != TICK_SCHEMA {
            return Ok(());
        }

        let request = HttpRequest::get(ENDPOINT_URL)
            .bearer_secret(API_KEY_SECRET)
            .header("accept", "application/json")
            .timeout_ms(5_000);
        let response = host::http_fetch(&request)?;
        if !response.is_success() {
            return Err(AdapterError::new(
                "upstream_http_error",
                format!("upstream returned status {}", response.status),
            ));
        }

        let reading = decode_reading(&response.body)
            .map_err(|err| AdapterError::new("invalid_response", err.to_string()))?;
        host::emit_json(READING_PATH, READING_SCHEMA, &reading, Some(&event.id))?;
        host::log_debug("published one reading");
        Ok(())
    }
}

// wit-bindgen's generated Component Model export shims expand `unsafe`, so the lint is
// relaxed for this module only; every other line of this crate is safe Rust.
#[allow(unsafe_code)]
mod exports {
    use super::Guest;
    use totem_wasm_guest_sdk::export_adapter;

    export_adapter!(Guest);
}
"##;

const PURE_TEST_POLL: &str = r##"//! Native tests of the pure core: milliseconds, no bus, no host, no network.

// The crate is a `cdylib` only (an `rlib` would make the component import
// `wasi:clocks/wall-clock`, which the host never links), so the pure core is included by path
// instead of being linked.
#[path = "../src/lib.rs"]
#[allow(dead_code)]
mod adapter;

use adapter::{decode_reading, Reading};

#[test]
fn decode_reading_reads_the_upstream_body() {
    let reading = decode_reading(br#"{"value":21.5,"unit":"C"}"#).expect("valid upstream body");
    assert!((reading.value - 21.5).abs() < f64::EPSILON);
    assert_eq!(reading.unit, "C");
    assert_eq!(
        reading,
        Reading {
            value: 21.5,
            unit: "C".to_string()
        }
    );
}

#[test]
fn decode_reading_rejects_a_body_that_does_not_match() {
    let error = decode_reading(br#"{"value":"warm","unit":"C"}"#).expect_err("wrong type must fail");
    assert!(error.to_string().contains("invalid type"), "{error}");
}

#[test]
fn decode_reading_rejects_a_body_with_a_missing_field() {
    let error = decode_reading(br#"{"value":1.0}"#).expect_err("missing unit must fail");
    assert!(error.to_string().contains("unit"), "{error}");
}

#[test]
fn decode_reading_rejects_a_body_that_is_not_json() {
    let error = decode_reading(b"<html>").expect_err("non-JSON body must fail");
    assert!(!error.to_string().is_empty());
}
"##;

const PURE_LIB_STREAM: &str = r##"//! Pure core of the `__NAME__` adapter.
//!
//! Everything here is a plain function over plain values: no I/O, no host calls, no clock, no
//! randomness and no ambient authority. `src/guest.rs` is the only module that talks to the
//! host, and all it does is decode a pushed frame, call [`apply`] and emit the result.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Schema this adapter reacts to.
pub const FRAME_SCHEMA: &str = "__NAME__.frame@1";

/// Schema this adapter emits.
pub const STATE_SCHEMA: &str = "__NAME__.state@1";

/// Path this adapter emits its state on.
pub const STATE_PATH: &str = "/adapters/__NAME__/state";

/// Why a payload could not be decoded or encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecError {
    /// Human-readable cause; never parsed by the host.
    pub message: String,
}

impl CodecError {
    /// Builds a codec error from a message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CodecError {}

/// One pushed frame.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Frame {
    /// Monotonic frame sequence number.
    pub sequence: u64,
    /// Value carried by this frame.
    pub value: f64,
}

/// The state this adapter publishes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct FrameState {
    /// Sequence number of the newest frame folded in.
    pub sequence: u64,
    /// Value of the newest frame folded in.
    pub value: f64,
    /// Number of frames folded in so far.
    pub frames: u64,
}

/// Pure decode: the JSON text of one frame event into a [`Frame`].
pub fn decode_frame(payload_json: &str) -> Result<Frame, CodecError> {
    serde_json::from_str(payload_json).map_err(|err| CodecError::new(err.to_string()))
}

/// Pure fold: the next [`FrameState`], or `None` when the frame is stale or a duplicate.
pub fn apply(state: &FrameState, frame: Frame) -> Option<FrameState> {
    if frame.sequence <= state.sequence {
        return None;
    }
    Some(FrameState {
        sequence: frame.sequence,
        value: frame.value,
        frames: state.frames.saturating_add(1),
    })
}

/// The thin wasm guest shell: the only module that talks to the host.
#[cfg(target_arch = "wasm32")]
mod guest;
"##;

const GUEST_STREAM: &str = r##"//! Thin `wasm32-wasip2` shell around the pure core.
//!
//! No logic lives here: decode the pushed frame, call the pure [`apply`](crate::apply) function,
//! emit the result. This shell never reads the environment, the filesystem, the network or the
//! clock: the sandbox has no ambient authority.

use totem_wasm_guest_sdk::{
    host, AdapterError, AdapterResult, EventEnvelope, GuestAdapter, LogLevel,
};

use crate::{apply, decode_frame, FrameState, FRAME_SCHEMA, STATE_PATH, STATE_SCHEMA};

/// Guest shell state: the pure [`FrameState`] and nothing else.
#[derive(Debug, Default)]
struct Guest {
    state: FrameState,
}

impl GuestAdapter for Guest {
    fn init(&mut self) -> AdapterResult<()> {
        host::log(LogLevel::Info, "__NAME__ adapter ready");
        Ok(())
    }

    fn on_event(&mut self, event: EventEnvelope) -> AdapterResult<()> {
        if event.schema != FRAME_SCHEMA {
            return Ok(());
        }

        let frame = decode_frame(&event.payload_json)
            .map_err(|err| AdapterError::new("invalid_payload", err.to_string()))?;
        let Some(next) = apply(&self.state, frame) else {
            host::log_debug("ignored a stale frame");
            return Ok(());
        };

        self.state = next;
        host::emit_json(STATE_PATH, STATE_SCHEMA, &next, Some(&event.id))?;
        Ok(())
    }
}

// wit-bindgen's generated Component Model export shims expand `unsafe`, so the lint is
// relaxed for this module only; every other line of this crate is safe Rust.
#[allow(unsafe_code)]
mod exports {
    use super::Guest;
    use totem_wasm_guest_sdk::export_adapter;

    export_adapter!(Guest);
}
"##;

const PURE_TEST_STREAM: &str = r##"//! Native tests of the pure core: milliseconds, no bus, no host, no network.

// The crate is a `cdylib` only (an `rlib` would make the component import
// `wasi:clocks/wall-clock`, which the host never links), so the pure core is included by path
// instead of being linked.
#[path = "../src/lib.rs"]
#[allow(dead_code)]
mod adapter;

use adapter::{apply, decode_frame, Frame, FrameState};

#[test]
fn decode_frame_reads_the_documented_shape() {
    let frame = decode_frame(r#"{"sequence":4,"value":1.5}"#).expect("valid frame payload");
    assert_eq!(
        frame,
        Frame {
            sequence: 4,
            value: 1.5
        }
    );
}

#[test]
fn decode_frame_rejects_a_payload_that_does_not_match() {
    let error = decode_frame(r#"{"sequence":"four","value":1.5}"#).expect_err("wrong type must fail");
    assert!(error.to_string().contains("invalid type"), "{error}");
}

#[test]
fn apply_advances_on_a_newer_frame() {
    let next = apply(&FrameState::default(), Frame { sequence: 1, value: 2.5 })
        .expect("a newer frame advances the state");
    assert_eq!(
        next,
        FrameState {
            sequence: 1,
            value: 2.5,
            frames: 1
        }
    );
}

#[test]
fn apply_ignores_stale_and_duplicate_frames() {
    let state = FrameState {
        sequence: 7,
        value: 1.0,
        frames: 3,
    };
    assert_eq!(apply(&state, Frame { sequence: 7, value: 9.0 }), None);
    assert_eq!(apply(&state, Frame { sequence: 6, value: 9.0 }), None);
}

#[test]
fn apply_is_a_pure_function() {
    let start = FrameState::default();
    let left = apply(&start, Frame { sequence: 2, value: 0.5 });
    let right = apply(&start, Frame { sequence: 2, value: 0.5 });
    assert_eq!(left, right);
    assert_eq!(start, FrameState::default(), "the input state is never mutated");
}
"##;
