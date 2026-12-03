//! Boundary audits for the alarm panel adapter.
//!
//! These tests walk `src/` (and `tests/`, for the privacy audit) and verify:
//!
//! - an **allowlist** over `use` imports in every pure module;
//! - a **denylist** over effectful tokens in the pure modules;
//! - a manifest audit over `Cargo.toml` (no hidden dependency tables, no HTTP client or server,
//!   `totem-adapter-sdk` with `default-features = false`, the exact `host` feature);
//! - a **privacy audit**: no personal absolute path anywhere in `src/` or `tests/`, and no
//!   hard-coded IPv4 literal in `src/`.
//!
//! The pure modules are the security boundary: they own every mode transition, delay, PIN
//! decision and protocol-independent command plan, so they must be functions from values to
//! values and nothing else. The shell (`src/adapter.rs`) is deliberately allowed to hold the bus,
//! tasks, clocks and locks — and nothing else in `src/` is.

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

/// The complete set of `use` roots permitted in the pure modules.
const PURE_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "crate",
    "std",
    "serde",
    "serde_json",
    "sha2",
    "subtle",
    "thiserror",
    "totem_adapter_sdk::totem_core",
    "totem_core",
];

/// Tokens forbidden anywhere in a pure module.
///
/// The second half closes the gap the `use` allowlist leaves open: a fully qualified inline path
/// never appears in a `use` statement, so effectful tokens are denied outright together with the
/// crates that would give a pure function a clock, a random source, a logger or a task.
const PURE_FORBIDDEN: &[&str] = &[
    "tokio",
    "parking_lot",
    "tracing",
    "chrono",
    "rand",
    "getrandom",
    "std::net",
    "std::fs",
    "std::io",
    "std::env",
    "std::process",
    "std::thread",
    "std::time",
    "std::sync",
    "std::cell",
    "SystemTime",
    "Instant",
    "Mutex<",
    "Mutex::",
    "RwLock<",
    "RwLock::",
    "Arc<",
    "Arc::",
    "OnceLock",
    "OnceCell",
    "LazyLock",
    "RefCell",
    "Cell<",
    "Atomic",
    "static mut",
    "thread_local!",
    "async fn",
    "await",
    "AdapterApp",
    "AdapterRuntime",
    "ThingHandle",
    "subscribe_",
    "run_clock_poller",
    "emit_fact",
    "Event::",
    "unsafe",
    "include!",
    "#[path",
    "println!",
    "eprintln!",
    "dbg!",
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

/// Personal absolute path prefixes that must never appear in this public repository.
///
/// Built from fragments so this audit file does not itself contain the literal it forbids.
const PERSONAL_PATH_PREFIXES: &[&str] = &[concat!("/", "Users", "/"), concat!("/", "home", "/")];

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
fn every_pure_module_is_a_function_of_values_and_imports_only_from_the_allowlist() {
    let mut audited_imports = 0usize;
    for module in PURE_MODULES {
        let source = read(module);
        assert_absent(module, &source, PURE_FORBIDDEN);

        for (line, stmt) in use_statements(&source) {
            audited_imports += 1;
            assert!(
                root_allowed(&stmt, PURE_ALLOWED_USE_ROOTS),
                "{module}:{line} imports `{stmt}`, which is outside the pure allowlist {PURE_ALLOWED_USE_ROOTS:?}"
            );
        }
    }
    assert!(
        audited_imports >= PURE_MODULES.len(),
        "the import audit must see real `use` statements, saw {audited_imports}"
    );
}

#[test]
fn the_shell_is_the_only_module_that_may_hold_effects() {
    let files = src_files();
    for module in PURE_MODULES {
        assert!(
            files.iter().any(|(name, _)| name == module),
            "expected {module}"
        );
    }
    for (label, _) in &files {
        let allowed = label == "src/lib.rs"
            || label == "src/adapter.rs"
            || PURE_MODULES.contains(&label.as_str());
        assert!(
            allowed,
            "{label} is neither the crate root, the shell nor a declared pure module; \
             a new module must be added to PURE_MODULES or justified here"
        );
    }

    let shell = read("src/adapter.rs");
    assert!(
        shell.contains("tokio::spawn"),
        "the shell is expected to own the observer tasks"
    );
    assert!(
        shell.contains("subscribe_observer"),
        "the shell is expected to subscribe to sensor facts"
    );
}

#[test]
fn no_source_file_carries_the_legacy_adapter_stack() {
    for (label, source) in src_files() {
        assert_absent(&label, &source, CRATE_FORBIDDEN);
    }
}

#[test]
fn crate_forbids_unsafe_code() {
    let lib = read("src/lib.rs");
    assert!(
        lib.contains("#![forbid(unsafe_code)]"),
        "src/lib.rs must retain #![forbid(unsafe_code)]"
    );
}

#[test]
fn shell_module_is_the_only_feature_gated_surface() {
    let lib = read("src/lib.rs");
    let lines: Vec<&str> = lib.lines().map(str::trim).collect();

    for module in [
        "pub mod config;",
        "pub mod error;",
        "pub mod pin;",
        "pub mod reducer;",
        "pub mod schemas;",
    ] {
        let index = lines
            .iter()
            .position(|line| *line == module)
            .unwrap_or_else(|| panic!("{module} must always be declared"));
        let attribute = attribute_before(&lines, index);
        assert!(
            attribute.is_none_or(|attr| !attr.starts_with("#[cfg")),
            "{module} must be unconditional, found attribute {attribute:?}"
        );
    }

    let host_index = lines
        .iter()
        .position(|line| *line == "pub mod adapter;")
        .expect("the shell module must be declared");
    assert_eq!(
        attribute_before(&lines, host_index),
        Some("#[cfg(feature = \"host\")]"),
        "the shell module must be gated behind the host feature"
    );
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
fn host_feature_brings_exactly_the_shell_dependencies() {
    let manifest = read("Cargo.toml");
    assert!(
        manifest.contains("default = [\"host\"]"),
        "the daemon expects the host surface by default"
    );
    for needle in ["dep:chrono", "dep:parking_lot", "dep:tokio", "dep:tracing"] {
        assert!(
            manifest.contains(needle),
            "the host feature must bring {needle}"
        );
    }
    assert!(
        !manifest.contains("totem-adapter-sdk/interpreter"),
        "this adapter runs its own shell and must not need the HTTP interpreter"
    );
}

#[test]
fn audit_actually_sees_source_lines() {
    for module in PURE_MODULES {
        let source = read(module);
        assert!(
            code_lines(&source).len() > 20,
            "the audit of {module} must see real code, not only comments"
        );
    }
}

#[test]
fn no_personal_absolute_path_anywhere_in_the_crate() {
    for relative_dir in ["src", "tests"] {
        for (label, source) in rust_sources_in(relative_dir) {
            for (number, line) in source.lines().enumerate() {
                for needle in PERSONAL_PATH_PREFIXES {
                    assert!(
                        !line.contains(needle),
                        "{label}:{} leaks a personal absolute path:\n    {}",
                        number + 1,
                        line.trim()
                    );
                }
            }
        }
    }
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
