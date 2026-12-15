//! Boundary audits for the Circadian Adaptive Lighting adapter.
//!
//! What every adapter in `crates/` shares is checked for all of them by the daemon's boundary
//! tests; the tests here pin what is particular to this crate.

use std::fs;
use std::path::{Path, PathBuf};

/// The modules that must stay pure.
const PURE_FILES: &[&str] = &["src/config.rs", "src/curve.rs", "src/reducer.rs", "src/selection.rs"];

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
const FORBIDDEN_DEPENDENCIES: &[&str] = &["reqwest", "hyper", "ureq", "wrath-core", "axum"];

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
        .find(|line| line.trim_start().starts_with("wrath-adapter-sdk"))
        .expect("Cargo.toml must depend on wrath-adapter-sdk");
    assert!(
        sdk_line.contains("default-features = false"),
        "wrath-adapter-sdk must be declared with default-features = false: {sdk_line}"
    );
}

/// Words Wrath does not use for its own concepts (it says adapter, flow, thing, event, path,
/// schema, route and grant), built from fragments so this audit file does not itself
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
                    "{label}:{} must not use a word outside Wrath's vocabulary ({word:?}):\n    {}",
                    number + 1,
                    raw_line.trim()
                );
            }
        }
    }
}
