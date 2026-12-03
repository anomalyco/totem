//! Boundary audits for the Circadian Adaptive Lighting adapter.
//!
//! The audit walks `src/` and enforces an allowlist over `use` imports in the pure modules,
//! a denylist over runtime, network, clock and interior-mutability constructs across the crate,
//! and a manifest audit over `Cargo.toml`. The host module is the only place allowed to own a
//! runtime, a lock or the bus.

use std::fs;
use std::path::{Path, PathBuf};

/// The modules that must stay pure.
const PURE_FILES: &[&str] = &["src/config.rs", "src/curve.rs", "src/reducer.rs"];

/// The complete set of `use` roots permitted in the pure modules' production code.
const PURE_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "std",
    "serde",
    "serde_json",
    "crate::config",
    "crate::curve",
    "totem_adapter_sdk::pure",
];

/// Tokens forbidden anywhere in the pure modules, production code and tests alike.
const PURE_FORBIDDEN: &[&str] = &[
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
    "std::sync",
    "std::thread",
    "std::time",
    "std::fs",
    "std::net",
    "std::io",
    "std::env",
    "std::process",
    "async fn",
    "totem_core",
    "totem_adapter_sdk::interpreter",
    "totem_adapter_sdk::app",
    "totem_adapter_sdk::http",
    "totem_adapter_sdk::testing",
    "AdapterApp",
    "mount_thing",
    "register_thing",
    "Event::response_to",
    "Event::derived_from",
    "EgressRule",
    "HttpClient",
    "secret://",
    "chrono",
    "Utc::now",
    "SystemTime",
    "Instant",
    "tracing",
    "unsafe",
    "#[path",
    "include!",
];

/// Tokens forbidden anywhere in `src/**`, whatever the module.
const CRATE_FORBIDDEN: &[&str] = &[
    "std::net",
    "std::fs",
    "std::env",
    "std::process",
    "reqwest",
    "secret://",
    "static mut",
    "thread_local!",
    "#[path",
    "include!",
];

/// Crates that must never be a direct dependency.
const FORBIDDEN_DEPENDENCIES: &[&str] = &["reqwest", "hyper", "ureq", "totem-core", "axum"];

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
fn the_pure_modules_hold_no_clock_network_filesystem_lock_or_runtime() {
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
fn every_source_file_is_present_and_carries_no_network_or_escape_hatch() {
    let files = src_files();
    for expected in [
        "src/lib.rs",
        "src/config.rs",
        "src/curve.rs",
        "src/reducer.rs",
        "src/schemas.rs",
        "src/adapter.rs",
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
fn the_only_effectful_module_is_the_host_adapter() {
    let mut offenders = Vec::new();
    for (label, source) in src_files() {
        for (number, line) in code_lines(&source) {
            if (line.contains("tokio::") || line.contains("parking_lot"))
                && label != "src/adapter.rs"
            {
                offenders.push(format!("{label}:{number}: {}", line.trim()));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "only src/adapter.rs may own a runtime or a lock: {offenders:#?}"
    );
    assert!(
        read("src/adapter.rs").contains("tokio::spawn"),
        "the shell is expected to own the observer tasks"
    );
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
fn host_is_the_only_feature_gated_module() {
    let lib = read("src/lib.rs");
    assert!(
        lib.contains("#[cfg(feature = \"host\")]"),
        "host must be optional"
    );
    for always in [
        "pub mod config;",
        "pub mod curve;",
        "pub mod reducer;",
        "pub mod schemas;",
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
}

#[test]
fn dependencies_hold_no_http_client_or_core_crate() {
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
fn no_source_file_names_a_local_absolute_path() {
    for (label, source) in src_files() {
        for (number, line) in code_lines(&source) {
            for needle in ["/Users/", "/home/", "/private/", "C:\\"] {
                assert!(
                    !line.contains(needle),
                    "{label}:{number} must not name a local path ({needle:?}): {}",
                    line.trim()
                );
            }
        }
    }
}

/// The words RULES.md rule 10 forbids, built from fragments so this audit file does not itself
/// contain them.
const FORBIDDEN_VOCABULARY: &[&str] = &[
    concat!("plug", "in"),
    concat!("integr", "ation"),
    concat!("entit", "y"),
    concat!("entit", "ies"),
    concat!("devi", "ce"),
    concat!("devi", "ces"),
];

fn mentions_word(line: &str, word: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let mut offset = 0usize;
    while let Some(found) = lower[offset..].find(word) {
        let start = offset + found;
        let end = start + word.len();
        let before = lower[..start].chars().next_back();
        let after = lower[end..].chars().next();
        let boundary = |ch: Option<char>| !ch.is_some_and(|c| c.is_alphanumeric());
        if boundary(before) && boundary(after) {
            return true;
        }
        offset = end;
    }
    false
}

#[test]
fn the_vocabulary_stays_the_one_the_rules_name() {
    let mut sources = src_files();
    for test_file in ["tests/boundary_rules.rs", "tests/adaptive_lighting_e2e.rs"] {
        let path = crate_root().join(test_file);
        if path.exists() {
            sources.push((test_file.to_string(), read(test_file)));
        }
    }

    for (label, source) in sources {
        for (number, raw_line) in source.lines().enumerate() {
            let line = raw_line.to_ascii_lowercase();
            for word in FORBIDDEN_VOCABULARY {
                if !mentions_word(&line, word) {
                    continue;
                }
                if *word == concat!("integr", "ation") && line.contains("integration test") {
                    continue;
                }
                panic!(
                    "{label}:{} must not use a word RULES.md rule 10 forbids ({word:?}):\n    {}",
                    number + 1,
                    raw_line.trim()
                );
            }
        }
    }
}
