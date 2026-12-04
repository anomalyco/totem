//! Boundary audits for the Bambu Lab adapter.
//!
//! What every integration shares is checked for all of them by
//! `crates/totem-daemon/tests/integration_boundaries.rs`; the tests here pin what is particular
//! to this crate.

use std::fs;
use std::path::{Path, PathBuf};

/// Every module that must stay a pure function of its arguments.
const PURE_MODULES: &[&str] = &["src/codec.rs", "src/discovery.rs"];

/// Tokens forbidden anywhere in `src/**`, whatever the module.
const CRATE_FORBIDDEN: &[&str] = &[
    "SECRET_HANDLE_HEADER",
    "subscribe_clock_ticks",
    "run_clock_poller",
    "#[path",
    "include!",
    "unsafe",
];

/// Crates that must never appear in `[dependencies]`.
///
/// This crate owns a real transport seam, so `tokio`, `async-trait`, `tracing`,
/// `totem-adapter-vault` and the SDK are legitimate dependencies of the `host` feature. What
/// must never appear is an HTTP client, a server or a direct `totem-core` dependency: the SDK is
/// the only door to the core.
const FORBIDDEN_DEPENDENCIES: &[&str] = &["axum", "reqwest", "hyper", "totem-core"];

/// Dependency names this crate is allowed to declare.
const ALLOWED_DEPENDENCIES: &[&str] = &[
    "serde",
    "serde_json",
    "totem-adapter-sdk",
    "async-trait",
    "tokio",
    "totem-adapter-vault",
    "tracing",
];

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    let path = crate_root().join(relative);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

fn scrub(line: &str) -> String {
    line.replace("#![forbid(unsafe_code)]", "")
        .replace("#![deny(unsafe_code)]", "")
}

fn code_lines(source: &str) -> Vec<(usize, String)> {
    source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                return None;
            }
            Some((index + 1, scrub(line)))
        })
        .collect()
}

fn assert_absent(source_name: &str, source: &str, forbidden: &[&str]) {
    for (number, line) in code_lines(source) {
        for needle in forbidden {
            assert!(
                !line.contains(needle),
                "{source_name}:{number} must not contain {needle:?}:\n    {}",
                line.trim()
            );
        }
    }
}

fn walk_rust_sources(dir: &Path, root: &Path, out: &mut Vec<(String, String)>) {
    let entries =
        fs::read_dir(dir).unwrap_or_else(|err| panic!("read_dir {}: {err}", dir.display()));
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            walk_rust_sources(&path, root, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .display()
                .to_string();
            let source = fs::read_to_string(&path)
                .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
            out.push((rel, source));
        }
    }
}

fn rust_sources_in(relative_dir: &str) -> Vec<(String, String)> {
    let root = crate_root();
    let dir = root.join(relative_dir);
    let mut files = Vec::new();
    walk_rust_sources(&dir, &root, &mut files);
    files.sort_by(|left, right| left.0.cmp(&right.0));
    files
}

fn src_files() -> Vec<(String, String)> {
    let files = rust_sources_in("src");
    assert!(!files.is_empty(), "src/ must contain at least one module");
    files
}

fn dependencies_block(manifest: &str) -> String {
    let start = manifest
        .find("[dependencies]")
        .expect("Cargo.toml must declare a [dependencies] section");
    let rest = &manifest[start + "[dependencies]".len()..];
    let end = rest.find("\n[").unwrap_or(rest.len());
    rest[..end].to_string()
}

#[test]
fn no_source_file_performs_io_of_its_own() {
    let files = src_files();
    for module in PURE_MODULES {
        assert!(
            files.iter().any(|(name, _)| name == module),
            "expected {module}"
        );
    }
    for (label, source) in files {
        assert_absent(&label, &source, CRATE_FORBIDDEN);
    }
}

#[test]
fn dependencies_hold_only_workspace_crates_and_the_sdk_by_path() {
    let manifest = read("Cargo.toml");
    assert!(
        !manifest.contains("[target.") && !manifest.contains("[dependencies."),
        "Cargo.toml must not hide dependencies in [target.*] or [dependencies.*] tables"
    );

    let block = dependencies_block(&manifest);
    let mut seen = 0usize;
    for line in block.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(raw_name) = trimmed.split('=').next().map(str::trim) else {
            continue;
        };
        let name = raw_name.split('.').next().unwrap_or(raw_name).trim();
        if name.is_empty() {
            continue;
        }
        seen += 1;
        assert!(
            ALLOWED_DEPENDENCIES.contains(&name),
            "Cargo.toml [dependencies] must not declare {name:?}:\n{block}"
        );
        assert!(
            !FORBIDDEN_DEPENDENCIES.contains(&name),
            "Cargo.toml [dependencies] must not declare {name:?}:\n{block}"
        );
        if name == "totem-adapter-sdk" {
            assert!(
                trimmed.contains("path = \"../totem-adapter-sdk\""),
                "the SDK must be reached by path: {trimmed}"
            );
            assert!(
                trimmed.contains("default-features = false"),
                "the SDK must stay no-default outside the host feature: {trimmed}"
            );
        } else if name == "totem-adapter-vault" {
            assert!(
                trimmed.contains("path = \"../totem-adapter-vault\""),
                "the vault must be reached by path: {trimmed}"
            );
        } else {
            assert!(
                trimmed.contains("workspace = true"),
                "{name} must inherit the workspace dependency: {trimmed}"
            );
        }
    }
    assert!(seen >= 4, "the manifest audit must see real dependencies");
}

#[test]
fn the_shell_never_names_a_printer_address_of_its_own() {
    // The transport is host-owned: this crate must not carry a printer host or broker URL.
    for (label, source) in src_files() {
        for (number, line) in code_lines(&source) {
            assert!(
                !line.contains("mqtt://") && !line.contains("mqtts://") && !line.contains("tcp://"),
                "{label}:{number} dials a printer itself; the transport is host-owned:\n    {}",
                line.trim()
            );
        }
    }
}
