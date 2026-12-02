//! Boundary rules for the pure Sun crate.
//!
//! Walks `src/` recursively and enforces both an **allowlist** over `use` imports in the pure
//! modules (`src/reducer.rs`, `src/noaa.rs`) and a **denylist** over runtime/bus/network
//! constructs across the entire crate, plus a manifest audit over `Cargo.toml`.

use std::fs;
use std::path::{Path, PathBuf};

/// The complete set of `use` roots permitted in `src/reducer.rs` and `src/noaa.rs` production code.
const PURE_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "crate::noaa",
    "chrono",
    "serde",
    "serde_json",
    "totem_adapter_sdk::pure",
    "totem_adapter_sdk::{ClockTick, SunPosition}",
    "totem_adapter_sdk::SunPosition",
    "totem_adapter_sdk::ClockTick",
];

/// Constructs that may never appear in the pure module pair (`src/reducer.rs`, `src/noaa.rs`).
const FORBIDDEN_IN_PURE_SRC: &[&str] = &[
    "tokio",
    "clock_glob",
    "run_clock_poller",
    "subscribe_clock_ticks",
    "Utc::now",
    "SystemTime",
    "Instant",
    "Arc<",
    "Arc::",
    "Mutex<",
    "RwLock<",
    "RefCell",
    "Cell<",
    "OnceLock",
    "static mut",
    "thread_local!",
    "totem_core",
    "totem_adapter_vault",
    "totem_adapter_sdk::interpreter",
    "totem_adapter_sdk::app",
    "totem_adapter_sdk::http",
    "totem_adapter_sdk::tcp_json",
    "totem_adapter_sdk::serial",
    "AdapterApp",
    "mount_thing",
    "register_thing",
    "EgressRule",
    "EgressPolicy",
    "HttpClient",
    "secret://",
    "SECRET_HANDLE_HEADER",
    "Event::response_to",
    "Event::derived_from",
    "std::net",
    "std::fs",
    "std::io",
    "std::env",
    "std::process",
    "std::thread",
    "std::time",
    "std::sync",
    "#[path",
    "include!",
    "async fn",
    "unsafe",
];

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

fn use_statements(source: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut current: Option<(usize, String)> = None;
    for (index, raw) in source.lines().enumerate() {
        let line_no = index + 1;
        let trimmed = raw.trim();
        if trimmed == "#[cfg(test)]" {
            break;
        }
        if trimmed.starts_with("//") {
            continue;
        }
        if let Some((start_line, ref mut buf)) = current {
            buf.push(' ');
            buf.push_str(trimmed);
            if trimmed.contains(';') {
                out.push((start_line, buf.clone()));
                current = None;
            }
        } else if let Some(rest) = trimmed
            .strip_prefix("pub use ")
            .or_else(|| trimmed.strip_prefix("use "))
        {
            if rest.contains(';') {
                out.push((line_no, rest.to_string()));
            } else {
                current = Some((line_no, rest.to_string()));
            }
        }
    }
    out
}

fn root_allowed(path: &str, allowed: &[&str]) -> bool {
    let path = path.trim().trim_end_matches(';').trim();
    allowed.iter().any(|root| {
        path == *root
            || path.starts_with(&format!("{root}::"))
            || path.starts_with(&format!("{root} "))
    })
}

#[test]
fn reducer_and_noaa_are_pure_and_import_only_from_allowlist() {
    for relative in ["src/reducer.rs", "src/noaa.rs"] {
        let path = manifest_dir().join(relative);
        let source = read(&path);
        assert_absent(relative, &source, FORBIDDEN_IN_PURE_SRC);

        let imports = use_statements(&source);
        assert!(!imports.is_empty(), "{relative} must have explicit imports");
        for (line, stmt) in imports {
            assert!(
                root_allowed(&stmt, PURE_ALLOWED_USE_ROOTS),
                "{relative}:{line} imports `{stmt}`, which is outside the pure allowlist {PURE_ALLOWED_USE_ROOTS:?}"
            );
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
fn crate_forbids_unsafe_code() {
    let lib = read(&manifest_dir().join("src/lib.rs"));
    assert!(
        lib.contains("#![forbid(unsafe_code)]"),
        "src/lib.rs must retain #![forbid(unsafe_code)]"
    );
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
