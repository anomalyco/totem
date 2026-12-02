//! Boundary audits for the weather adapter.
//!
//! These tests walk `src/` recursively and verify both an **allowlist** over `use` imports in the
//! pure modules and a **denylist** over effectful tokens across the crate, plus a manifest audit
//! over `Cargo.toml`.
//!
//! The pure surface of this crate is four files: `src/schema.rs` (the normalized payload),
//! `src/metno.rs` and `src/nws.rs` (the two provider decoders) and `src/codec.rs` (the
//! [`PollAdapter`](totem_adapter_sdk::pure::PollAdapter)). None of them may reach for a clock, a
//! socket, a file, a lock, a task or the core: they are functions from values to values, and the
//! audit is what keeps that true when someone is in a hurry.

use std::fs;
use std::path::{Path, PathBuf};

/// The modules that must stay pure.
const PURE_FILES: &[&str] = &[
    "src/schema.rs",
    "src/metno.rs",
    "src/nws.rs",
    "src/codec.rs",
];

/// The complete set of `use` roots permitted in the pure modules' production code.
const PURE_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "serde",
    "serde_json",
    "totem_adapter_sdk::pure",
];

/// Tokens forbidden anywhere in the pure modules, production code and tests alike.
const PURE_FORBIDDEN: &[&str] = &[
    // Credentials and host policy.
    "secret://",
    "SECRET_HANDLE_HEADER",
    "SecretMode",
    "EgressRule",
    "EgressPolicy",
    "HttpClient",
    // Time: the codec must project the response, never read a clock.
    "clock",
    "clock_glob",
    "subscribe_clock_ticks",
    "run_clock_poller",
    "SystemTime",
    "Instant",
    "chrono",
    "std::time",
    // Concurrency and runtime.
    "tokio",
    "async fn",
    "parking_lot",
    "Arc<",
    "Arc::",
    "Mutex<",
    "RwLock<",
    "RefCell",
    "Cell<",
    "OnceLock",
    "static mut",
    "thread_local!",
    "std::sync",
    "std::thread",
    // Network, filesystem and process.
    "reqwest",
    "std::net",
    "std::fs",
    "std::io",
    "std::env",
    "std::process",
    // The host side of the SDK and the core.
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
    "Event::response_to",
    "Event::derived_from",
    // Escape hatches.
    "#[path",
    "include!",
    "unsafe",
];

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
fn the_pure_modules_import_only_from_the_allowlist() {
    for relative in PURE_FILES {
        let source = read(relative);
        let imports = use_statements(&source);
        assert!(!imports.is_empty(), "{relative} must have explicit imports");
        for (line, stmt) in imports {
            assert!(
                root_allowed(&stmt, PURE_ALLOWED_USE_ROOTS),
                "{relative}:{line} imports `{stmt}`, which is outside the pure allowlist \
                 {PURE_ALLOWED_USE_ROOTS:?}"
            );
        }
    }
}

#[test]
fn the_pure_modules_hold_no_clock_network_filesystem_or_lock() {
    for relative in PURE_FILES {
        let source = read(relative);
        assert_absent(relative, &source, PURE_FORBIDDEN);
    }
}

#[test]
fn the_pure_modules_carry_their_own_tests() {
    for relative in PURE_FILES {
        let source = read(relative);
        assert!(
            source.contains("#[cfg(test)]"),
            "{relative} must keep its unit tests beside the code they audit"
        );
        assert!(
            code_lines(&source).len() > 50,
            "the audit of {relative} must see real code, not only comments"
        );
    }
}

#[test]
fn every_source_file_is_present_and_carries_no_legacy_adapter_stack() {
    let files = src_files();
    for expected in [
        "src/lib.rs",
        "src/schema.rs",
        "src/metno.rs",
        "src/nws.rs",
        "src/codec.rs",
        "src/host.rs",
    ] {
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
        "src/lib.rs must deny undocumented public items"
    );
}

#[test]
fn host_module_is_the_only_feature_gated_surface() {
    let lib = read("src/lib.rs");
    assert!(
        lib.contains("#[cfg(feature = \"host\")]"),
        "host must be optional"
    );
    for always in [
        "pub mod codec;",
        "pub mod metno;",
        "pub mod nws;",
        "pub mod schema;",
    ] {
        assert!(
            lib.contains(always),
            "the pure surface is always available: {always}"
        );
    }

    let manifest = read("Cargo.toml");
    assert!(
        manifest.contains("default = [\"host\"]"),
        "the daemon expects the host surface by default"
    );
    assert!(
        manifest
            .contains("host = [\"totem-adapter-sdk/interpreter\", \"dep:totem-adapter-vault\"]"),
        "the host feature brings exactly the interpreter and the vault"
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
fn the_crate_declares_no_credential_dependency_or_handle() {
    // Both providers are public and unauthenticated, so nothing in this crate may name a secret.
    for (label, source) in src_files() {
        for (number, line) in code_lines(&source) {
            assert!(
                !line.contains("secret://"),
                "{label}:{number} must not name a vault handle: {}",
                line.trim()
            );
        }
    }
}
