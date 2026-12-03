//! Boundary audits for the EV charger adapter.
//!
//! These tests walk `src/` (and `tests/`, for the privacy audit) recursively and verify:
//!
//! - an **allowlist** over `use` imports in every pure module;
//! - a **denylist** over effectful tokens in the pure modules and a smaller one across the whole
//!   crate;
//! - a manifest audit over `Cargo.toml` (no hidden dependency tables, no HTTP client, server or
//!   WebSocket library, `totem-adapter-sdk` with `default-features = false`, the exact `host`
//!   feature);
//! - a **privacy audit**: no personal absolute path anywhere in `src/` or `tests/`, and no
//!   hard-coded non-documentation IPv4 literal in `src/`.
//!
//! The pure modules are the security boundary: they turn an untrusted charger message into
//! validated keys, request documents and effects, so they must be functions from values to values
//! and nothing else. The shell (`src/adapter.rs`) is deliberately allowed to hold sockets, tasks,
//! clocks and locks — and nothing else in `src/` is.

use std::fs;
use std::path::{Path, PathBuf};

/// Every module that must stay a pure function of its arguments.
const PURE_MODULES: &[&str] = &[
    "src/base64.rs",
    "src/codec.rs",
    "src/discovery.rs",
    "src/http.rs",
    "src/net_policy.rs",
    "src/ocpp.rs",
    "src/openevse.rs",
    "src/sha1.rs",
    "src/ws.rs",
];

/// The complete set of `use` roots permitted in the pure modules.
///
/// `std` is allowed as a root because a pure function may still use `std::collections`,
/// `std::fmt`, `std::str` and `std::error`; the denylist below removes every `std` module that
/// could reach a clock, a socket, a lock, a task or the environment.
const PURE_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "crate",
    "std",
    "serde_json",
    "totem_adapter_sdk::pure",
];

/// Tokens forbidden anywhere in a pure module.
///
/// The second half closes the gap the `use` allowlist leaves open: a fully qualified inline path
/// (`std::cell::Cell::new(..)`, `core::sync::atomic::AtomicUsize::new(0)`) never appears in a
/// `use` statement, so the allowlist cannot see it. These tokens are therefore denied outright,
/// together with the printing macros and the crates that would give a pure function a clock, a
/// random source or a logger.
const PURE_FORBIDDEN: &[&str] = &[
    "secret://",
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
    "tracing",
    "chrono",
    "getrandom",
    "Arc<",
    "Arc::",
    "Mutex<",
    "RwLock<",
    "RefCell",
    "Cell<",
    "Cell::",
    "OnceLock",
    "OnceCell",
    "LazyLock",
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
    "std::cell",
    "#[path",
    "include!",
    "async fn",
    "await",
    "unsafe",
    "core::",
    "Atomic",
    "println!",
    "eprintln!",
    "dbg!",
    // `rand::` and `random` rather than a bare `rand`: OCPP's own vocabulary contains the word
    // "measurand", and the `use` allowlist already keeps the crate itself out of a pure module.
    "rand::",
    "random",
];

/// Tokens forbidden anywhere in `src/**`, whatever the module.
const CRATE_FORBIDDEN: &[&str] = &[
    "SECRET_HANDLE_HEADER",
    "subscribe_clock_ticks",
    "run_clock_poller",
    "#[path",
    "include!",
    "unsafe",
];

/// Crates that must never appear in `[dependencies]`.
///
/// This crate owns a real transport, so `tokio`, `chrono`, `parking_lot`, `tracing` and
/// `totem-adapter-vault` are legitimate dependencies of the `host` feature. What must never appear
/// is an HTTP client, an HTTP server, a WebSocket library or a direct `totem-core` dependency: the
/// SDK is the only door to the core, and the wire protocols are implemented in the pure modules
/// rather than delegated.
const FORBIDDEN_DEPENDENCIES: &[&str] = &[
    "axum",
    "reqwest",
    "hyper",
    "tokio-tungstenite",
    "totem-core",
];

/// Dependency names this crate is allowed to declare.
const ALLOWED_DEPENDENCIES: &[&str] = &[
    "serde_json",
    "totem-adapter-sdk",
    "chrono",
    "parking_lot",
    "tokio",
    "totem-adapter-vault",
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

/// Bytes that make a dotted-quad candidate part of a longer token (so `1.2.3.4.5` and
/// `v1.2.3.4` are not mistaken for an address).
fn is_context_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

/// Parses a dotted-quad IPv4 literal starting at `start`, returning it with its length.
fn parse_quad_at(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    if start > 0 && is_context_byte(bytes[start - 1]) {
        return None;
    }

    let mut cursor = start;
    for position in 0..4 {
        let group_start = cursor;
        while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
            cursor += 1;
        }
        let digits = cursor - group_start;
        if digits == 0 || digits > 3 {
            return None;
        }
        let group = std::str::from_utf8(&bytes[group_start..cursor]).ok()?;
        if group.parse::<u16>().ok()? > 255 {
            return None;
        }
        if position < 3 {
            if cursor >= bytes.len() || bytes[cursor] != b'.' {
                return None;
            }
            cursor += 1;
        }
    }

    if cursor < bytes.len() && is_context_byte(bytes[cursor]) {
        return None;
    }
    let text = std::str::from_utf8(&bytes[start..cursor]).ok()?.to_string();
    Some((text, cursor - start))
}

/// Every dotted-quad IPv4 literal on one line.
fn dotted_quads(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut found = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        match parse_quad_at(bytes, index) {
            Some((text, len)) => {
                found.push(text);
                index += len;
            }
            None => index += 1,
        }
    }
    found
}

/// Returns `true` for an address that cannot identify a person or a real public host.
///
/// Accepted: loopback (`127.0.0.0/8`), RFC 1918 private ranges, RFC 3927 link-local (this adapter
/// legitimately reasons about a link-local charger), the unspecified address (a listener may bind
/// it) and the RFC 5737 documentation ranges. Everything else — in particular any globally
/// routable address — is rejected.
fn is_safe_ipv4(literal: &str) -> bool {
    let octets: Vec<u16> = literal
        .split('.')
        .filter_map(|part| part.parse::<u16>().ok())
        .collect();
    let [a, b, c, _] = octets.as_slice() else {
        return false;
    };

    let loopback = *a == 127;
    let rfc1918 = *a == 10 || (*a == 172 && (16..=31).contains(b)) || (*a == 192 && *b == 168);
    let link_local = *a == 169 && *b == 254;
    let unspecified = *a == 0 && *b == 0 && *c == 0;
    let documentation = (*a == 192 && *b == 0 && *c == 2)
        || (*a == 198 && *b == 51 && *c == 100)
        || (*a == 203 && *b == 0 && *c == 113);

    loopback || rfc1918 || link_local || unspecified || documentation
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

    // The crate root may name the runtime in its documentation and re-exports; every other
    // non-pure file is the shell.
    let shell = read("src/adapter.rs");
    assert!(
        shell.contains("tokio::net"),
        "the shell is expected to own the sockets"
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
        "pub mod codec;",
        "pub mod ocpp;",
        "pub mod openevse;",
        "pub mod ws;",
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
fn dependencies_hold_no_http_client_server_or_core() {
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
        // `serde_json.workspace = true` names the crate `serde_json`.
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
    for needle in [
        "dep:chrono",
        "dep:parking_lot",
        "dep:tokio",
        "dep:totem-adapter-vault",
        "dep:tracing",
    ] {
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
fn source_hard_codes_no_non_documentation_ipv4_literal() {
    for (label, source) in src_files() {
        for (number, line) in code_lines(&source) {
            for literal in dotted_quads(&line) {
                assert!(
                    is_safe_ipv4(&literal),
                    "{label}:{number} hard-codes the IPv4 literal {literal:?}, which is neither \
                     loopback, RFC 1918 private, link-local, unspecified nor an RFC 5737 \
                     documentation address:\n    {}",
                    line.trim()
                );
            }
        }
    }
}
