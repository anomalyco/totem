//! Boundary audits for the calendar adapter.
//!
//! These tests walk `src/` and verify both an **allowlist** over `use` imports in the pure
//! modules (`src/ics.rs` and `src/codec.rs`) and a **denylist** over effectful tokens across the
//! crate, plus a manifest audit over `Cargo.toml`.
//!
//! The point is that the pure half of this adapter cannot quietly grow a clock, a socket or a
//! lock. A reviewer can change the codec freely; the audit fails the moment it stops being a
//! function from values to values.

use std::fs;
use std::path::{Path, PathBuf};

/// The complete set of `use` roots permitted in the pure modules' production code.
///
/// `std::collections::BTreeSet` is deliberately *not* imported in `src/codec.rs`; it is spelled
/// out inline so the only imports in a pure module are the ones below.
const PURE_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "serde",
    "serde_json",
    "totem_adapter_sdk::pure",
];

/// Tokens forbidden anywhere in `src/ics.rs` or `src/codec.rs`.
const PURE_FORBIDDEN: &[&str] = &[
    "secret://",
    "SecretMode",
    "EgressRule",
    "EgressPolicy",
    "HttpClient",
    "clock_glob",
    "subscribe_clock_ticks",
    "run_clock_poller",
    "tokio",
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
    "SystemTime",
    "Instant",
    "chrono",
    "reqwest",
    "axum",
    "tracing",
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
    "await",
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

/// The pure modules, audited against [`PURE_ALLOWED_USE_ROOTS`] and [`PURE_FORBIDDEN`].
const PURE_MODULES: &[&str] = &["src/ics.rs", "src/codec.rs"];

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

/// Collects `use` statements, stopping at the `#[cfg(test)]` module so test-only imports are
/// not audited as production surface.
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
fn pure_modules_are_functions_and_import_only_from_the_allowlist() {
    for module in PURE_MODULES {
        let source = read(module);
        assert_absent(module, &source, PURE_FORBIDDEN);

        for (line, stmt) in use_statements(&source) {
            assert!(
                root_allowed(&stmt, PURE_ALLOWED_USE_ROOTS),
                "{module}:{line} imports `{stmt}`, which is outside the pure allowlist \
                 {PURE_ALLOWED_USE_ROOTS:?}"
            );
        }
    }
}

#[test]
fn the_codec_declares_its_imports_explicitly() {
    let imports = use_statements(&read("src/codec.rs"));
    assert!(
        !imports.is_empty(),
        "the codec must declare its imports so the audit can see them"
    );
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
fn host_module_is_the_only_feature_gated_surface() {
    let lib = read("src/lib.rs");
    assert!(
        lib.contains("#[cfg(feature = \"host\")]"),
        "host must be optional"
    );
    assert!(
        lib.contains("pub mod codec;"),
        "the codec is always available"
    );
    assert!(
        lib.contains("pub mod ics;"),
        "the reader is always available"
    );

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

#[test]
fn audit_actually_sees_source_lines() {
    for module in PURE_MODULES {
        let source = read(module);
        assert!(
            code_lines(&source).len() > 50,
            "the audit of {module} must see real code, not only comments"
        );
    }
}
