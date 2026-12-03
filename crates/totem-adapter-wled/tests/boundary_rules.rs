//! Boundary audits for the WLED adapter.
//!
//! These tests walk `src/` (and `tests/`, for the privacy audit) recursively and verify:
//!
//! - an **allowlist** over `use` imports in the pure codec (`src/codec.rs`);
//! - a **denylist** over effectful tokens in the codec, and a narrower one over the whole
//!   crate for what must never appear anywhere;
//! - a manifest audit over `Cargo.toml` (no hidden dependency tables, no direct `totem-core`
//!   dependency, `totem-adapter-sdk` with `default-features = false`, the exact `host`
//!   feature);
//! - a **privacy audit**: no personal absolute path anywhere in `src/` or `tests/`, and no
//!   hard-coded non-documentation IPv4 literal in `src/`.
//!
//! The codec is the security boundary: it turns an untrusted device document into validated
//! keys, so it must be a function from values to values and nothing else.

use std::fs;
use std::path::{Path, PathBuf};

/// The complete set of `use` roots permitted in `src/codec.rs` production code.
const CODEC_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "serde",
    "serde_json",
    "totem_adapter_sdk::pure",
];

/// Tokens forbidden anywhere in `src/codec.rs`.
///
/// `std::collections` is deliberately absent: a pure codec may use `BTreeMap`/`BTreeSet` to
/// group a device document. Everything that could reach a clock, a socket, a lock, a task or
/// the host runtime is forbidden.
///
/// The second half of the list closes the gap the `use` allowlist leaves open: a fully
/// qualified inline path (`std::cell::Cell::new(..)`, `core::sync::atomic::AtomicUsize::new(0)`)
/// never appears in a `use` statement, so the allowlist cannot see it. These tokens are
/// therefore denied outright, together with the printing macros and the two crates that would
/// give a pure codec a clock or a random source.
const CODEC_FORBIDDEN: &[&str] = &[
    "secret://",
    "Authorization",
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
    "tungstenite",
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
/// Unlike the codec list this one is short: the host shell legitimately uses `tokio`,
/// `reqwest`, `tungstenite` and `AdapterApp`. What must never appear anywhere is unsafe code,
/// a hidden module include, a raw secret handle, or a hand-rolled bus event constructor that
/// would bypass the SDK's correlated-response handling.
const CRATE_FORBIDDEN: &[&str] = &[
    "secret://",
    "#[path",
    "include!",
    "unsafe",
    "static mut",
    "thread_local!",
    "tokio::spawn",
    "Event::fact",
    "Event::response_to",
    "Event::derived_from",
];

/// Crates that must never appear in `[dependencies]`.
const FORBIDDEN_DEPENDENCIES: &[&str] = &["totem-core", "totem-adapter-vault"];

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

/// The same, but stopping at the `#[cfg(test)]` module: a test may legitimately spawn a mock
/// server, the adapter itself may not.
fn assert_absent_in_production(source_name: &str, source: &str, forbidden: &[&str]) {
    for (index, raw) in source.lines().enumerate() {
        if raw.trim() == "#[cfg(test)]" {
            break;
        }
        let trimmed = raw.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        let line = scrub(raw);
        for needle in forbidden {
            assert!(
                !line.contains(needle),
                "{source_name}:{} must not contain {needle:?}:\n    {}",
                index + 1,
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
/// Accepted: loopback (`127.0.0.0/8`), RFC 1918 private ranges (a local-device adapter must be
/// able to name a LAN default), RFC 5737 documentation ranges, and the link-local block
/// `169.254.0.0/16` - an SSRF guard's own tests must be able to name a cloud metadata
/// address in order to prove it is refused. Everything else - in particular any globally
/// routable address - is rejected.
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
    let documentation = (*a == 192 && *b == 0 && *c == 2)
        || (*a == 198 && *b == 51 && *c == 100)
        || (*a == 203 && *b == 0 && *c == 113);

    loopback || rfc1918 || link_local || documentation
}

#[test]
fn codec_is_pure_a_to_b_and_imports_only_from_allowlist() {
    let source = read("src/codec.rs");
    assert_absent("src/codec.rs", &source, CODEC_FORBIDDEN);

    let imports = use_statements(&source);
    assert!(!imports.is_empty(), "codec must have explicit imports");
    for (line, stmt) in imports {
        assert!(
            root_allowed(&stmt, CODEC_ALLOWED_USE_ROOTS),
            "src/codec.rs:{line} imports `{stmt}`, which is outside the pure allowlist {CODEC_ALLOWED_USE_ROOTS:?}"
        );
    }
}

#[test]
fn no_source_file_carries_a_forbidden_token() {
    let files = src_files();
    assert!(
        files.iter().any(|(name, _)| name == "src/codec.rs"),
        "expected src/codec.rs"
    );
    for (label, source) in files {
        assert_absent_in_production(&label, &source, CRATE_FORBIDDEN);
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
fn host_modules_are_the_only_feature_gated_surface() {
    let lib = read("src/lib.rs");
    let lines: Vec<&str> = lib.lines().map(str::trim).collect();

    for module in ["pub mod codec;", "pub mod schemas;"] {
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

    for module in ["pub mod host;", "pub mod transport;"] {
        let index = lines
            .iter()
            .position(|line| *line == module)
            .unwrap_or_else(|| panic!("{module} must be declared"));
        assert_eq!(
            attribute_before(&lines, index),
            Some("#[cfg(feature = \"host\")]"),
            "{module} must be gated behind the host feature"
        );
    }
}

#[test]
fn dependencies_hold_no_hidden_table_and_no_direct_core() {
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
fn host_feature_brings_exactly_the_runtime_the_shell_needs() {
    let manifest = read("Cargo.toml");
    assert!(
        manifest.contains("default = [\"host\"]"),
        "the daemon expects the host surface by default"
    );
    assert!(
        manifest.contains("\"totem-adapter-sdk/interpreter\""),
        "the host feature must bring the SDK interpreter (it owns `adapter.ack@1`)"
    );

    let block = dependencies_block(&manifest);
    for dependency in [
        "async-trait",
        "futures-util",
        "parking_lot",
        "reqwest",
        "rustls",
        "tokio",
        "tokio-tungstenite",
        "tracing",
        "url",
        "webpki-roots",
    ] {
        let line = block
            .lines()
            .find(|line| line.trim_start().starts_with(dependency))
            .unwrap_or_else(|| panic!("{dependency} must be declared"));
        assert!(
            line.contains("optional = true"),
            "{dependency} is host-only and must be optional: {line}"
        );
        assert!(
            manifest.contains(&format!("\"dep:{dependency}\"")),
            "the host feature must enable {dependency}"
        );
    }

    for always in ["serde", "serde_json", "totem-adapter-sdk"] {
        let line = block
            .lines()
            .find(|line| line.trim_start().starts_with(always))
            .unwrap_or_else(|| panic!("{always} must be declared"));
        assert!(
            !line.contains("optional = true"),
            "{always} is needed by the pure codec and must not be optional: {line}"
        );
    }
}

#[test]
fn audit_actually_sees_source_lines() {
    let source = read("src/codec.rs");
    assert!(
        code_lines(&source).len() > 50,
        "the codec audit must see real code, not only comments"
    );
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
                     loopback, RFC 1918 private, link-local nor an RFC 5737 documentation \
                     address:\n    {}",
                    line.trim()
                );
            }
        }
    }
}
