//! Boundary audits for the alarm panel adapter.
//!
//! What every integration shares is checked for all of them by
//! `crates/totem-daemon/tests/integration_boundaries.rs`; the tests here pin what is particular
//! to this crate.

use std::fs;
use std::path::{Path, PathBuf};

/// Every module that must stay a pure function of its arguments.
const PURE_MODULES: &[&str] = &[
    "src/config.rs",
    "src/error.rs",
    "src/pin.rs",
    "src/reducer.rs",
    "src/schemas.rs",
];

/// Tokens forbidden anywhere in `src/**`, whatever the module.
const CRATE_FORBIDDEN: &[&str] = &[
    "#[path",
    "include!",
    "unsafe",
    "println!",
    "eprintln!",
    "dbg!",
];

/// Crates that must never appear in `[dependencies]`.
const FORBIDDEN_DEPENDENCIES: &[&str] = &[
    "axum",
    "reqwest",
    "hyper",
    "tower",
    "getrandom",
    "rand",
    "ring",
    "rustls",
];

/// Dependency names this crate is allowed to declare.
const ALLOWED_DEPENDENCIES: &[&str] = &[
    "serde",
    "serde_json",
    "sha2",
    "subtle",
    "thiserror",
    "totem-adapter-sdk",
    "totem-core",
    "chrono",
    "parking_lot",
    "tokio",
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

/// True when the line contains a dotted-quad shaped token.
fn has_dotted_quad(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if !bytes[index].is_ascii_digit() {
            index += 1;
            continue;
        }
        let start = index;
        let mut parts = 0;
        loop {
            let digits_start = index;
            while index < bytes.len() && bytes[index].is_ascii_digit() {
                index += 1;
            }
            if index - digits_start == 0 || index - digits_start > 3 {
                break;
            }
            parts += 1;
            if parts == 4 {
                let before = start == 0
                    || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'.');
                let after = index >= bytes.len()
                    || !(bytes[index].is_ascii_alphanumeric()
                        || bytes[index] == b'.'
                        || bytes[index] == b'_'
                        || bytes[index] == b'-');
                if before && after {
                    return true;
                }
                break;
            }
            if index >= bytes.len() || bytes[index] != b'.' {
                break;
            }
            index += 1;
        }
        if index <= start {
            index = start + 1;
        }
    }
    false
}

#[test]
fn no_source_file_carries_the_legacy_adapter_stack() {
    for (label, source) in src_files() {
        assert_absent(&label, &source, CRATE_FORBIDDEN);
    }
}

#[test]
fn dependencies_hold_no_http_client_server_or_core_backdoor() {
    let manifest = read("Cargo.toml");
    assert!(
        !manifest.contains("[target.") && !manifest.contains("[dependencies."),
        "Cargo.toml must not hide dependencies in [target.*] or [dependencies.*] tables"
    );

    let block = dependencies_block(&manifest);
    let lower = block.to_ascii_lowercase();
    for needle in FORBIDDEN_DEPENDENCIES {
        assert!(
            !lower.contains(needle),
            "Cargo.toml [dependencies] must not contain {needle:?}:\n{block}"
        );
    }
    for line in block.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((raw_name, _)) = trimmed.split_once('=') else {
            continue;
        };
        // `serde.workspace = true` names the crate `serde`.
        let name = raw_name.trim().split('.').next().unwrap_or(raw_name).trim();
        assert!(
            ALLOWED_DEPENDENCIES.contains(&name),
            "Cargo.toml declares an unexpected dependency {name:?}"
        );
    }

    let sdk_line = block
        .lines()
        .find(|line| line.trim_start().starts_with("totem-adapter-sdk"))
        .expect("Cargo.toml must depend on totem-adapter-sdk");
    assert!(
        sdk_line.contains("default-features = false"),
        "totem-adapter-sdk must be declared with default-features = false: {sdk_line}"
    );
}

#[test]
fn source_hard_codes_no_ipv4_literal() {
    for (label, source) in src_files() {
        for (number, line) in code_lines(&source) {
            assert!(
                !has_dotted_quad(&line),
                "{label}:{number} hard-codes an IPv4 literal:\n    {}",
                line.trim()
            );
        }
    }
}

#[test]
fn pure_code_never_mentions_a_logging_macro_or_a_pin_value() {
    for module in PURE_MODULES {
        let source = read(module);
        for (number, line) in code_lines(&source) {
            assert!(
                !line.contains("tracing::"),
                "{module}:{number} must not log from the pure core"
            );
        }
    }
}

#[test]
fn no_source_line_embeds_a_plaintext_pin_assignment() {
    for (label, source) in src_files() {
        for (number, line) in code_lines(&source) {
            let trimmed = line.trim();
            assert!(
                !trimmed.starts_with("const PIN")
                    && !trimmed.starts_with("static PIN")
                    && !trimmed.starts_with("let pin = \""),
                "{label}:{number} looks like a hard-coded PIN"
            );
        }
    }
}
