//! Boundary rules for the pure health-auditor core.
//!
//! The audit enforces two independent properties:
//!
//! 1. **Pure core.** `src/core.rs` may import only `super`, `self`, crate data modules,
//!    `chrono`, `serde_json` and `std::collections`, and may contain no runtime, clock, lock,
//!    async or bus construct.
//! 2. **Clean public source.** No source file carries an absolute personal path, a secret
//!    handle, a private network literal, filesystem/network/process I/O, or unsafe code.

use std::fs;
use std::path::{Path, PathBuf};

/// The complete set of `use` roots permitted in `src/core.rs`.
const PURE_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "crate::config",
    "crate::error",
    "crate::schemas",
    "chrono",
    "serde_json",
    "std::collections",
];

/// Constructs that may never appear in the pure core.
const FORBIDDEN_IN_PURE_SRC: &[&str] = &[
    "tokio",
    "tracing",
    "parking_lot",
    "Utc::now",
    "Local::now",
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
    "totem_adapter_sdk",
    "AdapterApp",
    "AdapterRuntime",
    "ThingHandle",
    "mount_thing",
    "register_thing",
    "EgressRule",
    "EgressPolicy",
    "HttpClient",
    "secret://",
    "std::net",
    "std::fs",
    "std::io",
    "std::env",
    "std::process",
    "std::thread",
    "std::time",
    "std::sync",
    "async fn",
    "unsafe",
];

/// Constructs that may never appear anywhere under `src/**`.
const FORBIDDEN_IN_ANY_SRC: &[&str] = &[
    "std::fs",
    "std::net",
    "std::process",
    "secret://",
    "SECRET_HANDLE_HEADER",
    "/Users/",
    "192.168.",
    "10.0.0.",
    "std::thread",
    "static mut",
    "thread_local!",
    "#[path",
    "include!",
    "unsafe",
];

/// Direct dependencies permitted by this crate's clean-room, bus-native design.
const ALLOWED_DEPENDENCIES: &[&str] = &[
    "chrono",
    "parking_lot",
    "serde",
    "serde_json",
    "thiserror",
    "tokio",
    "totem-adapter-sdk",
    "totem-core",
    "tracing",
];

/// Dependencies that would turn a bus-native auditor into a networked adapter.
const FORBIDDEN_DEPENDENCIES: &[&str] = &[
    "reqwest",
    "axum",
    "hyper",
    "rustls",
    "tokio-rustls",
    "tokio-tungstenite",
    "socket2",
    "mdns",
    "ssdp",
];

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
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
        if let Some((start_line, ref mut buffer)) = current {
            buffer.push(' ');
            buffer.push_str(trimmed);
            if trimmed.contains(';') {
                out.push((start_line, buffer.clone()));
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
fn core_is_pure_and_imports_only_from_the_allowlist() {
    let relative = "src/core.rs";
    let path = manifest_dir().join(relative);
    let source = read(&path);
    assert_absent(relative, &source, FORBIDDEN_IN_PURE_SRC);

    let imports = use_statements(&source);
    assert!(!imports.is_empty(), "{relative} must have explicit imports");
    for (line, statement) in imports {
        assert!(
            root_allowed(&statement, PURE_ALLOWED_USE_ROOTS),
            "{relative}:{line} imports `{statement}`, outside the pure allowlist {PURE_ALLOWED_USE_ROOTS:?}"
        );
    }
}

#[test]
fn no_src_file_embeds_a_runtime_path_or_network_literal() {
    let root = manifest_dir();
    let mut files = Vec::new();
    walk_rust_sources(&root.join("src"), &root, &mut files);
    assert!(
        files.len() >= 6,
        "expected to audit every src/**/*.rs file, saw {}",
        files.len()
    );
    for (relative, source) in files {
        assert_absent(&relative, &source, FORBIDDEN_IN_ANY_SRC);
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
fn dependencies_stay_bus_native_and_clean() {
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
            "[dependencies] must not contain the network crate {forbidden:?}"
        );
    }

    for line in dependencies.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        let name = line
            .split_once('=')
            .map(|(name, _)| name.trim())
            .unwrap_or_else(|| panic!("unparseable dependency line: {line}"));
        let name = name.split('.').next().unwrap_or(name);
        assert!(
            ALLOWED_DEPENDENCIES.contains(&name),
            "unexpected dependency {name:?}; review the clean-room dependency budget"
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

#[test]
fn the_adapter_declares_no_network_egress() {
    let adapter = read(&manifest_dir().join("src/adapter.rs"));
    assert!(
        adapter.contains(".egress_none()"),
        "the health adapter must declare EgressRule::None"
    );
    assert!(
        !adapter.contains("egress_hosts") && !adapter.contains("egress_local_only"),
        "the health adapter must not open any egress"
    );
}
