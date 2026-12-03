//! Boundary audits for the television adapter.
//!
//! These tests walk `src/` (and `tests/`, for the privacy audit) and verify:
//!
//! - an **allowlist** over `use` imports in every pure module, and a **denylist** over
//!   effectful tokens in them — the pure core is the security boundary, so it must be a function
//!   from values to values and nothing else;
//! - that no module other than `src/host.rs` reaches a runtime client, a server, a clock or a
//!   task;
//! - a **manifest audit** over `Cargo.toml`: no hidden dependency tables, no new external crate,
//!   `totem-adapter-sdk` and `totem-adapter-media` with `default-features = false`, and every
//!   runtime dependency declared optional behind the `host` feature;
//! - that this crate's `media_player@1` descriptor is identical to the one
//!   `totem-adapter-media` registers, because the core refuses a conflicting second registration;
//! - that this crate's `tv@1` descriptor is the one `totem-adapter-homekit-controller` registers,
//!   for the same reason, and that no pure value can carry a credential;
//! - a **privacy audit**: no personal absolute path anywhere, and no hard-coded non-documentation
//!   IPv4 literal in production code.

use std::fs;
use std::path::{Path, PathBuf};

#[cfg(feature = "host")]
use totem_adapter_sdk::totem_core::Schema;
#[cfg(feature = "host")]
use totem_adapter_tv::host;

/// Every pure module: the whole protocol and mapping surface, with zero I/O.
const PURE_MODULES: &[&str] = &[
    "src/endpoint.rs",
    "src/wol.rs",
    "src/xml.rs",
    "src/webos.rs",
    "src/tizen.rs",
    "src/bravia.rs",
    "src/roku.rs",
    "src/dialect.rs",
    "src/discovery.rs",
    "src/schema.rs",
    "src/codec.rs",
];

/// The complete set of `use` roots permitted in a pure module.
///
/// `std::collections` is allowed because a pure reducer may group values in a `BTreeMap` or a
/// `BTreeSet`; every other `std` root that could reach a clock, a socket, a lock or a task is
/// denied outright below.
const PURE_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "crate",
    "serde",
    "serde_json",
    "std::collections",
    "totem_adapter_sdk::pure",
    "totem_adapter_media",
];

/// Tokens forbidden anywhere in a pure module.
///
/// The second half closes the gap the `use` allowlist leaves open: a fully qualified inline path
/// (`std::cell::Cell::new(..)`) never appears in a `use` statement, so those tokens are denied
/// outright, together with the printing macros and the crates that would give a pure module a
/// clock or a random source.
const PURE_FORBIDDEN: &[&str] = &[
    "secret://",
    "HttpClient",
    "EgressRule",
    "EgressPolicy",
    "reqwest",
    "axum",
    "hyper",
    "tokio",
    "async-trait",
    "async fn",
    "parking_lot",
    "tracing",
    "totem_core",
    "totem_adapter_vault",
    "totem_adapter_sdk::interpreter",
    "totem_adapter_sdk::app",
    "totem_adapter_sdk::http",
    "totem_adapter_sdk::testing",
    "crate::host",
    "super::host",
    "Arc<",
    "Arc::",
    "Mutex<",
    "RwLock<",
    "RefCell",
    "Cell<",
    "OnceLock",
    "OnceCell",
    "LazyLock",
    "Atomic",
    "static mut",
    "thread_local!",
    "SystemTime",
    "std::time::Instant",
    "std::net",
    "std::fs",
    "std::io",
    "std::env",
    "std::process",
    "std::thread",
    "std::time",
    "std::sync",
    "std::cell",
    "core::",
    "#[path",
    "include!",
    "unsafe",
    "println!",
    "eprintln!",
    "dbg!",
    "chrono",
    "rand",
];

/// Tokens forbidden in every `src/` file except the shell.
const NON_SHELL_FORBIDDEN: &[&str] = &["reqwest", "axum", "tokio", "async fn", "unsafe"];

/// Dependency names this crate is allowed to declare.
const ALLOWED_DEPENDENCIES: &[&str] = &[
    "serde",
    "serde_json",
    "totem-adapter-sdk",
    "totem-adapter-media",
    "totem-adapter-vault",
    "async-trait",
    "axum",
    "futures-util",
    "reqwest",
    "tokio",
    "tokio-tungstenite",
];

/// Dependencies that perform I/O and must therefore be optional, behind the `host` feature.
const RUNTIME_DEPENDENCIES: &[&str] = &[
    "async-trait",
    "futures-util",
    "reqwest",
    "tokio",
    "tokio-tungstenite",
    "totem-adapter-vault",
];

/// Personal absolute path prefixes that must never appear in this public repository.
///
/// Built from fragments so this audit file does not itself contain the literal it forbids.
const PERSONAL_PATH_PREFIXES: &[&str] = &[concat!("/", "Users", "/"), concat!("/", "home", "/")];

/// IPv4 literals that are protocol constants rather than host addresses.
///
/// The SSDP multicast group and the limited broadcast address are fixed protocol addresses, not
/// machines, and a local-device adapter has to be able to name them.
const PROTOCOL_IPV4_LITERALS: &[&str] = &["239.255.255.250", "255.255.255.255"];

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

/// Every non-comment line of a source file, with its 1-based number.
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

/// Every non-comment line before the file's `#[cfg(test)]` module.
fn production_code_lines(source: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (index, line) in source.lines().enumerate() {
        if line.trim() == "#[cfg(test)]" {
            break;
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        out.push((index + 1, scrub(line)));
    }
    out
}

fn assert_absent(source_name: &str, lines: &[(usize, String)], forbidden: &[&str]) {
    for (number, line) in lines {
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

fn dev_dependencies_block(manifest: &str) -> String {
    let start = manifest
        .find("[dev-dependencies]")
        .expect("Cargo.toml must declare a [dev-dependencies] section");
    let rest = &manifest[start + "[dev-dependencies]".len()..];
    let end = rest.find("\n[").unwrap_or(rest.len());
    rest[..end].to_string()
}

/// Every dependency line of a manifest block, as `(name, whole line)`.
fn dependency_lines(block: &str) -> Vec<(String, String)> {
    block
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let name = line
                .split('=')
                .next()
                .unwrap_or_default()
                .trim()
                .split('.')
                .next()
                .unwrap_or_default()
                .trim()
                .to_owned();
            (name, line.to_owned())
        })
        .collect()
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
            || path.starts_with(&format!("{root}{{"))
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
/// Accepted: loopback, the RFC 1918 private ranges (a local-device adapter must be able to name
/// a LAN default), the RFC 5737 documentation ranges, and the protocol constants named in
/// [`PROTOCOL_IPV4_LITERALS`].
fn is_safe_ipv4(literal: &str) -> bool {
    if PROTOCOL_IPV4_LITERALS.contains(&literal) {
        return true;
    }
    let octets: Vec<u16> = literal
        .split('.')
        .filter_map(|part| part.parse::<u16>().ok())
        .collect();
    let [a, b, c, _] = octets.as_slice() else {
        return false;
    };

    let loopback = *a == 127;
    let rfc1918 = *a == 10 || (*a == 172 && (16..=31).contains(b)) || (*a == 192 && *b == 168);
    let documentation = (*a == 192 && *b == 0 && *c == 2)
        || (*a == 198 && *b == 51 && *c == 100)
        || (*a == 203 && *b == 0 && *c == 113);

    loopback || rfc1918 || documentation
}

#[test]
fn every_pure_module_is_a_function_from_values_to_values() {
    for module in PURE_MODULES {
        let source = read(module);
        let lines = production_code_lines(&source);
        assert!(
            lines.len() > 30,
            "{module}: the purity audit must see real code, not only comments"
        );
        assert_absent(module, &lines, PURE_FORBIDDEN);

        let imports = use_statements(&source);
        assert!(!imports.is_empty(), "{module} must have explicit imports");
        for (line, statement) in imports {
            assert!(
                root_allowed(&statement, PURE_ALLOWED_USE_ROOTS),
                "{module}:{line} imports `{statement}`, which is outside the pure allowlist {PURE_ALLOWED_USE_ROOTS:?}"
            );
        }
    }
}

#[test]
fn only_the_shell_reaches_a_runtime() {
    let files = src_files();
    assert!(
        files.iter().any(|(name, _)| name == "src/host.rs"),
        "expected src/host.rs"
    );
    for (label, source) in files {
        if label == "src/host.rs" {
            continue;
        }
        assert_absent(&label, &code_lines(&source), NON_SHELL_FORBIDDEN);
    }

    // The shell really is the shell: it must be the module that owns every client and socket.
    let host_source = read("src/host.rs");
    for expected in [
        "reqwest::Client",
        "tokio_tungstenite::connect_async",
        "UdpSocket",
        "VaultStore",
    ] {
        assert!(
            host_source.contains(expected),
            "src/host.rs must own {expected}"
        );
    }
}

#[test]
fn the_crate_forbids_unsafe_code() {
    let lib = read("src/lib.rs");
    assert!(
        lib.contains("#![forbid(unsafe_code)]"),
        "src/lib.rs must retain #![forbid(unsafe_code)]"
    );
}

#[test]
fn the_pure_modules_are_always_compiled_and_the_shell_is_feature_gated() {
    let lib = read("src/lib.rs");
    let lines: Vec<&str> = lib.lines().map(str::trim).collect();

    for module in [
        "pub mod bravia;",
        "pub mod codec;",
        "pub mod dialect;",
        "pub mod discovery;",
        "pub mod endpoint;",
        "pub mod roku;",
        "pub mod schema;",
        "pub mod tizen;",
        "pub mod webos;",
        "pub mod wol;",
        "pub mod xml;",
    ] {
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

    let host_index = lines
        .iter()
        .position(|line| *line == "pub mod host;")
        .expect("the host module must be declared");
    assert_eq!(
        attribute_before(&lines, host_index),
        Some("#[cfg(feature = \"host\")]"),
        "the host module must be gated behind the host feature"
    );
}

#[test]
fn the_manifest_declares_no_new_external_crate() {
    let manifest = read("Cargo.toml");
    assert!(
        !manifest.contains("[target.") && !manifest.contains("[dependencies."),
        "Cargo.toml must not hide dependencies in [target.*] or [dependencies.*] tables"
    );

    for (name, line) in dependency_lines(&dependencies_block(&manifest)) {
        assert!(
            ALLOWED_DEPENDENCIES.contains(&name.as_str()),
            "[dependencies] declares {name:?}, which is not on the allowlist:\n{line}"
        );
        assert!(
            line.contains("workspace = true") || line.contains("path = \"../totem-"),
            "dependency {name} must come from the workspace or a sibling crate:\n{line}"
        );
    }

    for (name, line) in dependency_lines(&dev_dependencies_block(&manifest)) {
        assert!(
            ALLOWED_DEPENDENCIES.contains(&name.as_str()),
            "[dev-dependencies] declares {name:?}, which is not on the allowlist:\n{line}"
        );
        assert!(
            line.contains("workspace = true") || line.contains("path = \"../totem-"),
            "dev-dependency {name} must come from the workspace or a sibling crate:\n{line}"
        );
    }
}

#[test]
fn the_pure_core_depends_on_neither_a_client_nor_the_core_crate() {
    let manifest = read("Cargo.toml");
    let block = dependencies_block(&manifest);
    let lower = block.to_ascii_lowercase();
    assert!(
        !lower.contains("totem-core"),
        "[dependencies] must reach totem-core only through totem-adapter-sdk:\n{block}"
    );

    let sdk_line = block
        .lines()
        .find(|line| line.trim_start().starts_with("totem-adapter-sdk"))
        .expect("Cargo.toml must depend on totem-adapter-sdk");
    assert!(
        sdk_line.contains("default-features = false"),
        "totem-adapter-sdk must be declared with default-features = false: {sdk_line}"
    );

    let media_line = block
        .lines()
        .find(|line| line.trim_start().starts_with("totem-adapter-media"))
        .expect("Cargo.toml must depend on totem-adapter-media");
    assert!(
        media_line.contains("default-features = false"),
        "totem-adapter-media must be declared with default-features = false: {media_line}"
    );
}

#[test]
fn every_runtime_dependency_is_optional_behind_the_host_feature() {
    let manifest = read("Cargo.toml");
    let block = dependencies_block(&manifest);

    for (name, line) in dependency_lines(&block) {
        if RUNTIME_DEPENDENCIES.contains(&name.as_str()) {
            assert!(
                line.contains("optional = true"),
                "{name} performs I/O and must be optional: {line}"
            );
        }
    }

    assert!(
        manifest.contains("default = [\"host\"]"),
        "the daemon expects the host surface by default"
    );
    for dependency in RUNTIME_DEPENDENCIES {
        assert!(
            manifest.contains(&format!("dep:{dependency}")),
            "the host feature must bring {dependency}"
        );
    }
}

#[cfg(feature = "host")]
#[test]
fn the_player_descriptor_matches_the_one_the_media_adapter_registers() {
    let ours: Schema = host::media_player_schema().expect("our descriptor builds");
    let theirs: Schema =
        totem_adapter_media::host::media_player_schema().expect("the media descriptor builds");
    assert_eq!(
        ours, theirs,
        "media_player@1 must be registered identically by both adapters, or the second \
         registration fails in the core"
    );
}

#[cfg(feature = "host")]
#[test]
fn the_tv_descriptor_is_the_one_the_homekit_controller_registers() {
    // The controller's `tv@1` descriptor is reproduced here as a literal rather than depended on:
    // this crate must not depend on the controller, and a drift must still be a failing test
    // rather than a mount-time registration conflict.
    let expected = serde_json::json!({
        "type": "object",
        "properties": {
            "on": { "type": "boolean" },
            "active_identifier": { "type": "integer", "minimum": 0 },
            "configured_name": { "type": "string" },
            "sleep_discovery_mode": { "type": "string" },
            "level": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
            "closed_captions": { "type": "boolean" },
            "picture_mode": { "type": "string" },
            "power_mode_selection": { "type": "string" },
            "remote_key": { "type": "string" }
        }
    });
    let ours: Schema = host::tv_schema().expect("our descriptor builds");
    assert_eq!(ours.json_schema, expected);
    assert!(ours.retained);
    assert_eq!(
        ours.description,
        "Normalized television power, input and remote-key state and control"
    );
}

#[test]
fn no_pure_value_can_carry_a_credential() {
    // The planner emits a Tizen query without a token and Bravia headers without the pre-shared
    // key; the shell adds both from the vault at the moment a socket is opened.
    let codec_source = read("src/codec.rs");
    let codec_lines = production_code_lines(&codec_source);
    for needle in [
        "client-key",
        "client_key",
        "X-Auth-PSK",
        "PSK_HEADER",
        "token=",
    ] {
        for (number, line) in &codec_lines {
            assert!(
                !line.contains(needle),
                "src/codec.rs:{number} must not build a credential into a value: found {needle:?}:\n    {}",
                line.trim()
            );
        }
    }

    let host_source = read("src/host.rs");
    assert!(
        host_source.contains("bravia::PSK_HEADER"),
        "the shell must be the module that adds the pre-shared key"
    );
    assert!(
        host_source.contains("endpoint::query_pair(\"token\""),
        "the shell must be the module that adds the pairing token"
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
fn production_code_hard_codes_no_non_documentation_ipv4_literal() {
    for (label, source) in src_files() {
        for (number, line) in production_code_lines(&source) {
            for literal in dotted_quads(&line) {
                assert!(
                    is_safe_ipv4(&literal),
                    "{label}:{number} hard-codes the IPv4 literal {literal:?}, which is neither \
                     loopback, RFC 1918 private, an RFC 5737 documentation address nor a named \
                     protocol constant:\n    {}",
                    line.trim()
                );
            }
        }
    }
}

#[test]
fn no_source_file_carries_a_credential() {
    for (label, source) in src_files() {
        for (number, line) in code_lines(&source) {
            for needle in ["api_key", "password", "Authorization:", "Bearer "] {
                assert!(
                    !line.contains(needle),
                    "{label}:{number} must not carry {needle:?}:\n    {}",
                    line.trim()
                );
            }
        }
    }
}

#[test]
fn the_audit_sees_every_module_it_claims_to_audit() {
    let files = src_files();
    for module in PURE_MODULES {
        assert!(
            files.iter().any(|(name, _)| name == module),
            "{module} must exist for the purity audit to mean anything"
        );
    }
    assert_eq!(
        files.len(),
        PURE_MODULES.len() + 2,
        "src/ must hold the pure modules, the shell and lib.rs — an unaudited module would \
         slip past every check above"
    );
}
