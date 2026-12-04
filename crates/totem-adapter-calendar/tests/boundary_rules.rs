//! Boundary audits for the calendar adapter.
//!
//! What every integration shares is checked for all of them by
//! `crates/totem-daemon/tests/integration_boundaries.rs`; the tests here pin what is particular
//! to this crate.

use std::fs;
use std::path::{Path, PathBuf};

/// Tokens forbidden anywhere in `src/**`, whatever the module.
const CRATE_FORBIDDEN: &[&str] = &[
    "SECRET_HANDLE_HEADER",
    "HttpClient",
    "EgressPolicy",
    "AdapterApp",
    "subscribe_clock_ticks",
    "run_clock_poller",
    "mount_thing",
    "register_thing",
    "tokio::spawn",
    "tokio::select",
    "tokio::time",
    "parking_lot",
    "Mutex<",
    "RwLock<",
    "RefCell",
    "static mut",
    "thread_local!",
    "Event::response_to",
    "Event::derived_from",
    "std::net",
    "std::fs",
    "#[path",
    "include!",
    "unsafe",
];

/// Crates that must never appear in `[dependencies]`.
const FORBIDDEN_DEPENDENCIES: &[&str] = &[
    "tokio",
    "parking_lot",
    "tracing",
    "reqwest",
    "axum",
    "totem-core",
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

fn src_files() -> Vec<(String, String)> {
    let root = crate_root();
    let mut files = Vec::new();
    walk_rust_sources(&root.join("src"), &root, &mut files);
    files.sort_by(|left, right| left.0.cmp(&right.0));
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
fn no_source_file_carries_an_effectful_or_legacy_adapter_stack() {
    let files = src_files();
    for expected in ["src/codec.rs", "src/ics.rs", "src/host.rs", "src/lib.rs"] {
        assert!(
            files.iter().any(|(name, _)| name == expected),
            "expected {expected}"
        );
    }
    for (label, source) in files {
        assert_absent(&label, &source, CRATE_FORBIDDEN);
    }
}

#[test]
fn crate_forbids_unsafe_code_and_documents_its_public_surface() {
    let lib = read("src/lib.rs");
    assert!(
        lib.contains("#![forbid(unsafe_code)]"),
        "src/lib.rs must retain #![forbid(unsafe_code)]"
    );
    assert!(
        lib.contains("#![deny(missing_docs)]"),
        "src/lib.rs must deny missing docs so the public surface stays documented"
    );
}

#[test]
fn dependencies_hold_no_runtime_client_server_or_core() {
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
fn the_adapter_declares_no_command_surface() {
    let source = read("src/host.rs");
    assert!(
        source.contains("must not declare a command schema"),
        "the host builder must refuse a command schema for a read-only adapter"
    );
    assert!(
        source.contains("Origin::ExternalUntrusted"),
        "the host builder must pin the untrusted origin"
    );
}
