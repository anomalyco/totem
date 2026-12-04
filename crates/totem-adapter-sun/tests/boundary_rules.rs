//! Boundary rules for the pure Sun crate.
//!
//! What every integration shares is checked for all of them by
//! `crates/totem-daemon/tests/integration_boundaries.rs`; the tests here pin what is particular
//! to this crate.

use std::fs;
use std::path::{Path, PathBuf};

/// Constructs that may never appear anywhere under `src/**`.
const FORBIDDEN_IN_ANY_SRC: &[&str] = &[
    "tokio",
    "AdapterApp",
    "run_clock_poller",
    "subscribe_clock_ticks",
    "mount_thing",
    "register_thing",
    "Utc::now",
    "HttpClient",
    "EgressPolicy",
    "secret://",
    "SECRET_HANDLE_HEADER",
    "std::net",
    "std::fs",
    "parking_lot",
    "Mutex<",
    "RwLock<",
    "RefCell",
    "static mut",
    "thread_local!",
    "#[path",
    "include!",
    "unsafe",
];

/// Crates that must never be a direct dependency of the pure Sun crate.
const FORBIDDEN_DEPENDENCIES: &[&str] = &[
    "tokio",
    "tracing",
    "parking_lot",
    "reqwest",
    "axum",
    "totem-core",
];

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn code_lines(source: &str) -> Vec<(usize, String)> {
    source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            if line.trim_start().starts_with("//") {
                return None;
            }
            let scrubbed = line
                .replace("#![forbid(unsafe_code)]", "")
                .replace("#![deny(unsafe_code)]", "");
            Some((index + 1, scrubbed))
        })
        .collect()
}

fn assert_absent(file: &str, source: &str, forbidden: &[&str]) {
    for (line_number, line) in code_lines(source) {
        for needle in forbidden {
            assert!(
                !line.contains(needle),
                "{file}:{line_number} contains forbidden token {needle:?}: {}",
                line.trim()
            );
        }
    }
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

fn walk_rust_sources(dir: &Path, root: &Path, out: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(dir).expect("read src directory") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            walk_rust_sources(&path, root, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .display()
                .to_string();
            out.push((rel, read(&path)));
        }
    }
}

#[test]
fn no_src_file_embeds_a_runtime_or_the_bus() {
    let root = manifest_dir();
    let mut files = Vec::new();
    walk_rust_sources(&root.join("src"), &root, &mut files);
    assert!(
        files.len() >= 4,
        "expected to audit every src/**/*.rs file, saw {}",
        files.len()
    );
    for (rel, source) in files {
        assert_absent(&rel, &source, FORBIDDEN_IN_ANY_SRC);
    }
}

#[test]
fn dependencies_stay_pure() {
    let cargo = read(&manifest_dir().join("Cargo.toml"));
    assert!(
        !cargo.contains("[target.") && !cargo.contains("[dependencies."),
        "Cargo.toml must not hide dependencies in [target.*] or [dependencies.*] tables"
    );

    let start = cargo
        .find("[dependencies]")
        .expect("Cargo.toml declares [dependencies]");
    let end = cargo[start..]
        .find("[dev-dependencies]")
        .map(|offset| start + offset)
        .expect("Cargo.toml declares [dev-dependencies] after [dependencies]");
    let dependencies = &cargo[start..end];

    for forbidden in FORBIDDEN_DEPENDENCIES {
        assert!(
            !dependencies.contains(forbidden),
            "[dependencies] must not contain {forbidden:?}; host-only crates belong in [dev-dependencies]"
        );
    }

    let sdk_line = dependencies
        .lines()
        .find(|line| line.trim_start().starts_with("totem-adapter-sdk"))
        .expect("Cargo.toml must depend on totem-adapter-sdk");
    assert!(
        sdk_line.contains("default-features = false"),
        "totem-adapter-sdk must be pulled in with default-features = false: {sdk_line}"
    );
}
