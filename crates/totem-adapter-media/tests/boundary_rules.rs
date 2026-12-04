//! Boundary audits for the media adapter.
//!
//! What every adapter in `crates/` shares is checked for all of them by the daemon's boundary
//! tests; the tests here pin what is particular to this crate.

use std::fs;
use std::path::{Path, PathBuf};

/// The modules that must stay pure.
const PURE_FILES: &[&str] = &["src/schema.rs", "src/codec.rs"];

/// Tokens forbidden anywhere in `src/**`, whatever the module.
///
/// The host modules own a `tokio` runtime, a mutex and an `Arc`, so those primitives are not
/// listed here; what must never appear is the legacy adapter stack, a raw HTTP client, a
/// logging facade this crate does not depend on, a filesystem or environment read, or an
/// escape hatch around the module system.
///
/// `tokio::spawn` is deliberately **not** listed. `MediaFrameTransport::recv` must be
/// cancellation-safe — the interpreter's `select!` drops the `recv` future whenever a command
/// arrives — so the snapshot fetch runs in its own task and publishes into a one-slot channel.
/// `the_snapshot_task_token_stays_inside_the_host_module` pins that token to `src/host.rs`,
/// which is the effectful module this audit already treats as the host boundary.
const CRATE_FORBIDDEN: &[&str] = &[
    "SECRET_HANDLE_HEADER",
    "HttpClient",
    "EgressPolicy",
    "AdapterApp",
    "subscribe_clock_ticks",
    "run_clock_poller",
    "mount_thing",
    "register_thing",
    "parking_lot",
    "RwLock<",
    "RefCell",
    "static mut",
    "thread_local!",
    "Event::response_to",
    "Event::derived_from",
    "std::net",
    "std::fs",
    "std::env",
    "std::process",
    "reqwest",
    "tracing",
    "#[path",
    "include!",
];

/// Crates that must never appear in `[dependencies]`.
///
/// `tokio` *is* a declared dependency here (the host feature owns an interval and a
/// notification), and `axum` is a dev-dependency for the local test server; neither is listed.
const FORBIDDEN_DEPENDENCIES: &[&str] = &[
    "reqwest",
    "tracing",
    "totem-core",
    "parking_lot",
    "hyper",
    "ureq",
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
        "src/codec.rs",
        "src/transport.rs",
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

/// Words Totem does not use for its own concepts (it says adapter, flow, thing, event, path,
/// schema, route and grant), built from fragments so this audit file does not itself
/// contain them (the rule applies to `tests/` too).
///
/// The vocabulary is adapter, flow, thing, event, path, schema, route and grant. The one
/// permitted exception is the phrase "integration test", which this audit allows.
const FORBIDDEN_VOCABULARY: &[&str] = &[
    concat!("plug", "in"),
    concat!("integr", "ation"),
    concat!("entit", "y"),
    concat!("entit", "ies"),
    concat!("devi", "ce"),
];

/// Returns `true` when `word` occurs in `line` as a whole word.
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
    for test_file in [
        "tests/boundary_rules.rs",
        "tests/media_e2e.rs",
        "tests/http_media_e2e.rs",
    ] {
        sources.push((test_file.to_string(), read(test_file)));
    }

    for (label, source) in sources {
        for (number, raw_line) in source.lines().enumerate() {
            let line = raw_line.to_ascii_lowercase();
            for word in FORBIDDEN_VOCABULARY {
                if !mentions_word(&line, word) {
                    continue;
                }
                // The one allowed spelling: the phrase "integration test".
                if *word == concat!("integr", "ation") && line.contains("integration test") {
                    continue;
                }
                panic!(
                    "{label}:{} must not use a word outside Totem's vocabulary ({word:?}):\n    {}",
                    number + 1,
                    raw_line.trim()
                );
            }
        }
    }
}

#[test]
fn the_snapshot_task_token_stays_inside_the_host_module() {
    // `MediaFrameTransport::recv` needs a task so a cancelled `recv` cannot lose the snapshot
    // it started. That is the only reason this crate may spawn, and it belongs to the host
    // module alone: the pure modules and the transport seam must stay free of it.
    for (label, source) in src_files() {
        for (number, line) in code_lines(&source) {
            if line.contains("tokio::spawn") {
                assert_eq!(
                    label,
                    "src/host.rs",
                    "{label}:{number} may not spawn a task:\n    {}",
                    line.trim()
                );
            }
        }
    }
    assert!(
        read("src/host.rs").contains("tokio::spawn"),
        "the cancellation-safe snapshot fetch belongs in src/host.rs"
    );
}

#[test]
fn the_codec_validates_every_identifier_it_turns_into_a_key() {
    // A hostile id must be gated by one named function, and that function must reject `..`,
    // an empty id and a separator. The audit asserts the gate exists rather than trusting a
    // future refactor to keep it.
    let source = read("src/codec.rs");
    assert!(
        source.contains("pub fn validate_player_id("),
        "the codec must expose one identifier gate"
    );
    assert!(
        source.contains("pub fn player_key("),
        "keys must be built through one helper"
    );
    for needle in ["\"..\"", "must not be empty"] {
        assert!(
            source.contains(needle),
            "validate_player_id must keep rejecting {needle}"
        );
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
fn dependencies_hold_no_http_client_logger_or_core() {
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

/// Secret names a source file may mention: the neutral placeholder this crate's own tests and
/// docs use, plus the shapes that appear inside a format string or a rejection fixture.
const ALLOWED_SECRET_NAMES: &[&str] = &["", "media_token", "bad", "x", "<name>"];

/// Returns every `secret://<name>` reference in one line of code.
fn secret_names_in(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(index) = rest.find("secret://") {
        let after = &rest[index + "secret://".len()..];
        let end = after
            .find(|ch: char| {
                !(ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '<' | '>' | '{' | '}'))
            })
            .unwrap_or(after.len());
        out.push(after[..end].to_string());
        rest = &after[end..];
    }
    out
}

#[test]
fn no_source_file_hard_codes_a_real_credential() {
    // Only an opaque `secret://` handle may ever be named, and only a neutral placeholder name:
    // a real credential name (or a raw token pasted into a header) would fail here.
    for (label, source) in src_files() {
        for (number, line) in code_lines(&source) {
            for name in secret_names_in(&line) {
                assert!(
                    ALLOWED_SECRET_NAMES.contains(&name.as_str()),
                    "{label}:{number} names the vault secret {name:?}, which is not a neutral \
                     placeholder: {}",
                    line.trim()
                );
            }
        }
    }
}
