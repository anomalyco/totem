//! Boundary audits for the Zigbee adapter.
//!
//! These tests walk `src/` recursively and verify:
//!
//! - an **allowlist** over `use` imports in the two pure modules (`src/codec.rs` and
//!   `src/zcl.rs`);
//! - a **denylist** over effectful tokens in those pure modules, and a narrower denylist
//!   across the whole crate;
//! - a **manifest audit** over `Cargo.toml`: no hidden dependency tables, only workspace
//!   dependencies, and the SDK reached by path;
//!
//! The codec and the ZCL decoder are the security boundary: they turn an untrusted bridge
//! document and untrusted coordinator bytes into validated keys, so they must be functions
//! from values to values and nothing else.

use std::fs;
use std::path::{Path, PathBuf};

/// The pure modules, which may import nothing outside the allowlist.
const PURE_MODULES: &[&str] = &["src/codec.rs", "src/zcl.rs", "src/native/project.rs"];

/// The complete set of `use` roots permitted in the pure modules' production code.
///
/// `std::collections` and `std::fmt` are allowed because grouping values and rendering an
/// error message are pure; `totem_zigbee` is itself verified sans-IO by its own boundary rules.
/// Everything that could reach a clock, a socket, a lock, a task or the host runtime is not.
const PURE_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "crate::codec",
    "serde",
    "serde_json",
    "std::collections",
    "std::fmt",
    "totem_adapter_sdk::pure",
    "totem_adapter_sdk::schemas",
    "totem_zigbee",
];

/// Tokens forbidden anywhere in the pure modules.
///
/// The second half of the list closes the gap the `use` allowlist leaves open: a fully
/// qualified inline path never appears in a `use` statement, so the allowlist cannot see it.
/// These tokens are therefore denied outright, together with the printing macros and the
/// crates that would give a pure module a clock or a source of randomness.
const PURE_FORBIDDEN: &[&str] = &[
    "secret://",
    "SECRET_HANDLE_HEADER",
    "SecretMode",
    "EgressRule",
    "EgressPolicy",
    "HttpClient",
    "clock_glob",
    "subscribe_clock_ticks",
    "run_clock_poller",
    "tokio",
    "parking_lot",
    "reqwest",
    "hyper",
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
    "unsafe",
    // Fully qualified inline paths that would smuggle an effect past the `use` allowlist.
    "core::",
    "Atomic",
    "OnceCell",
    "LazyLock",
    "Cell::",
    "std::cell",
    "println!",
    "eprintln!",
    "dbg!",
    "chrono",
    "rand",
];

/// Tokens forbidden anywhere in `src/**`, whatever the module.
///
/// This crate never opens a socket or touches the filesystem itself: the transport is
/// host-owned, which is why `std::net` and `std::fs` are denied even in the shell.
const CRATE_FORBIDDEN: &[&str] = &[
    "std::net",
    "std::fs",
    "std::process",
    "tokio::spawn",
    "tokio::net",
    "parking_lot",
    "reqwest",
    "hyper",
    "static mut",
    "thread_local!",
    "#[path",
    "include!",
    "unsafe",
];

/// Every dependency this crate may declare.
///
/// Everything else would be a new external crate in the workspace graph.
const ALLOWED_DEPENDENCIES: &[&str] = &[
    "totem-adapter-sdk",
    "totem-adapter-vault",
    "totem-zigbee",
    "async-trait",
    "serde",
    "serde_json",
    "tokio",
    "tracing",
];

/// Workspace path dependencies allowed in Cargo.toml.
const ALLOWED_PATH_DEPENDENCIES: &[&str] = &[
    "totem-adapter-sdk",
    "totem-adapter-vault",
    "totem-zigbee",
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

/// The nearest preceding line that is neither blank nor a comment.
fn attribute_before<'a>(lines: &[&'a str], index: usize) -> Option<&'a str> {
    let mut cursor = index;
    while cursor > 0 {
        cursor -= 1;
        let line = lines[cursor];
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        return Some(line);
    }
    None
}

#[test]
fn pure_modules_are_a_to_b_and_import_only_from_the_allowlist() {
    for module in PURE_MODULES {
        let source = read(module);
        assert_absent(module, &source, PURE_FORBIDDEN);

        let imports = use_statements(&source);
        assert!(!imports.is_empty(), "{module} must have explicit imports");
        for (line, stmt) in imports {
            assert!(
                root_allowed(&stmt, PURE_ALLOWED_USE_ROOTS),
                "{module}:{line} imports `{stmt}`, which is outside the pure allowlist \
                 {PURE_ALLOWED_USE_ROOTS:?}"
            );
        }
    }
}

#[test]
fn bridge_state_belongs_to_the_message_pump() {
    let module = "src/adapter.rs";
    assert_absent(module, &read(module), &["Mutex", "RwLock", "RefCell"]);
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
fn pure_modules_are_always_compiled() {
    let lib = read("src/lib.rs");
    let lines: Vec<&str> = lib.lines().map(str::trim).collect();
    for module in ["pub mod codec;", "pub mod zcl;"] {
        let index = lines
            .iter()
            .position(|line| *line == module)
            .unwrap_or_else(|| panic!("{module} must be declared"));
        let attribute = attribute_before(&lines, index);
        assert!(
            attribute.is_none_or(|attr| !attr.starts_with("#[cfg")),
            "{module} must be unconditional, found attribute {attribute:?}"
        );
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
        // `serde.workspace = true` names the crate `serde`.
        let name = raw_name.split('.').next().unwrap_or(raw_name).trim();
        if name.is_empty() {
            continue;
        }
        seen += 1;
        assert!(
            ALLOWED_DEPENDENCIES.contains(&name),
            "Cargo.toml [dependencies] must not declare {name:?}:\n{block}"
        );
        if ALLOWED_PATH_DEPENDENCIES.contains(&name) {
            let expected_path = format!("path = \"../{name}\"");
            assert!(
                trimmed.contains(&expected_path),
                "{name} must be reached by local path: {trimmed}"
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
fn audit_actually_sees_source_lines() {
    for module in PURE_MODULES {
        let source = read(module);
        assert!(
            code_lines(&source).len() > 50,
            "the {module} audit must see real code, not only comments"
        );
    }
}

#[test]
fn the_shell_never_names_a_broker_address_of_its_own() {
    // The transport is host-owned: this crate must not carry a broker host or port anywhere.
    for (label, source) in src_files() {
        for (number, line) in code_lines(&source) {
            assert!(
                !line.contains("mqtt://") && !line.contains("tcp://"),
                "{label}:{number} dials a broker itself; the transport is host-owned:\n    {}",
                line.trim()
            );
        }
    }
}
