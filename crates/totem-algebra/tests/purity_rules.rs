//! Enforces the purity boundary of `totem-algebra`.
//!
//! The algebra is only useful if it stays a pure library: if it can reach the network, the
//! filesystem, a runtime or a privileged core crate, then "replay the same function" stops
//! being true and the adapter boundary quietly moves back into the core.
//!
//! These tests read the crate's own `Cargo.toml` and walk `src/`. They are intentionally
//! textual: they fail with a file name and a line, and they do not need a compiler to explain
//! what went wrong.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// The only dependencies this crate may have.
const ALLOWED_DEPENDENCIES: &[&str] = &["serde", "serde_json", "thiserror"];

/// Crates that must never appear in this manifest, whatever the reason.
const FORBIDDEN_MANIFEST_ENTRIES: &[&str] = &[
    "tokio",
    "reqwest",
    "hyper",
    "axum",
    "rustls",
    "url",
    "totem-core",
    "totem-adapter-vault",
    "totem-adapter-sdk",
    "async-trait",
];

/// Symbols that must not appear in `src/`, matched exactly (case matters).
const FORBIDDEN_SOURCE_SYMBOLS: &[&str] = &[
    "std::net",
    "std::fs",
    "std::process",
    "std::env",
    "std::io",
    "std::time",
    "std::thread",
    "std::sync",
    "RefCell",
    "static mut",
    "thread_local!",
    "async fn",
    "Arc<",
    "Mutex<",
    "CARGO_MANIFEST_DIR",
];

/// Crate names that must not appear in `src/`, matched case-insensitively.
const FORBIDDEN_SOURCE_CRATES: &[&str] = &["tokio", "reqwest", "totem_core", "totem_adapter_vault"];

/// Device words banned by `RULES.md` rule 9 (kept aligned with `totem-core/tests/rules_gate.rs`).
const FORBIDDEN_DEVICE_WORDS: &[&str] = &[
    "light",
    "bulb",
    "thermostat",
    "car",
    "garage",
    "hvac",
    "lock",
    "camera",
    "hue",
    "zigbee",
    "tesla",
    "bank",
    "sensor",
    "switch",
    "door",
    "relay",
    "meter",
    "speaker",
    "plug",
    "alarm",
];

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_manifest() -> String {
    let path = manifest_dir().join("Cargo.toml");
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()))
}

/// Collects the keys declared in the table named `table` (`"[dependencies]"`, ...).
///
/// This is a deliberately small TOML reader: it understands table headers, comment lines and
/// `key = value` / `key.sub = value` entries, which is all a Cargo manifest needs here. It
/// takes the first dotted component of each key, so `serde.workspace = true` yields `serde`.
fn table_keys(manifest: &str, table: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut current_table: Option<String> = None;

    for line in manifest.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if let Some(header) = line.strip_prefix('[') {
            let header = header
                .split(']')
                .next()
                .unwrap_or_default()
                .trim()
                .to_owned();
            current_table = Some(header);
            continue;
        }

        if current_table.as_deref() != Some(table) {
            continue;
        }

        if let Some((key, _)) = line.split_once('=') {
            let key = key.trim().trim_matches('"').trim();
            let key = key.split('.').next().unwrap_or_default().trim().to_owned();
            if !key.is_empty() {
                keys.push(key);
            }
        }
    }

    keys
}

fn declared_dependencies(manifest: &str) -> BTreeSet<String> {
    table_keys(manifest, "dependencies").into_iter().collect()
}

#[test]
fn dependencies_are_exactly_the_pure_ones() {
    let manifest = read_manifest();
    let declared = declared_dependencies(&manifest);
    let expected: BTreeSet<String> = ALLOWED_DEPENDENCIES
        .iter()
        .map(|name| (*name).to_owned())
        .collect();

    assert_eq!(
        declared, expected,
        "totem-algebra must depend only on {expected:?}, found {declared:?}"
    );
}

#[test]
fn every_dependency_is_inherited_from_the_workspace() {
    let manifest = read_manifest();
    let mut in_dependencies = false;

    for (index, line) in manifest.lines().enumerate() {
        let trimmed = line.trim();

        if let Some(header) = trimmed.strip_prefix('[') {
            in_dependencies = header.starts_with("dependencies]");
            continue;
        }
        if !in_dependencies || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        assert!(
            trimmed.contains("workspace = true"),
            "line {} of Cargo.toml must use `<name>.workspace = true`, found {trimmed:?}",
            index + 1
        );
    }
}

#[test]
fn no_dev_dependencies() {
    let manifest = read_manifest();
    let dev = table_keys(&manifest, "dev-dependencies");

    assert!(
        dev.is_empty(),
        "totem-algebra must have no dev-dependencies, found {dev:?}"
    );
    assert!(
        !manifest.contains("[dev-dependencies]"),
        "Cargo.toml must not declare a [dev-dependencies] table"
    );
}

#[test]
fn manifest_mentions_no_forbidden_crate() {
    let manifest = read_manifest().to_ascii_lowercase();

    for forbidden in FORBIDDEN_MANIFEST_ENTRIES {
        assert!(
            !manifest.contains(forbidden),
            "Cargo.toml must not mention {forbidden:?}"
        );
    }
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("cannot read directory {}: {err}", dir.display()));

    let mut paths: Vec<PathBuf> = entries
        .map(|entry| {
            entry
                .unwrap_or_else(|err| panic!("cannot read an entry: {err}"))
                .path()
        })
        .collect();
    paths.sort();

    for path in paths {
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn source_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    rust_sources(&manifest_dir().join("src"), &mut files);

    assert!(
        !files.is_empty(),
        "src/ must contain at least one Rust file"
    );
    assert!(
        files.iter().any(|path| path.ends_with("lib.rs")),
        "src/lib.rs must exist"
    );

    files
}

fn line_of(text: &str, needle: &str) -> Option<usize> {
    text.lines()
        .position(|line| line.contains(needle))
        .map(|index| index + 1)
}

#[test]
fn source_has_no_io_runtime_or_core_references() {
    for file in source_files() {
        let source = fs::read_to_string(&file)
            .unwrap_or_else(|err| panic!("cannot read {}: {err}", file.display()));
        let relative = file
            .strip_prefix(manifest_dir())
            .unwrap_or(&file)
            .display()
            .to_string();

        for symbol in FORBIDDEN_SOURCE_SYMBOLS {
            if let Some(line) = line_of(&source, symbol) {
                panic!("{relative}:{line} references {symbol:?}; the algebra must stay pure");
            }
        }

        let folded = source.to_ascii_lowercase();
        for crate_name in FORBIDDEN_SOURCE_CRATES {
            if let Some(line) = line_of(&folded, crate_name) {
                panic!(
                    "{relative}:{line} references {crate_name:?}; the algebra must not depend on it"
                );
            }
        }
    }
}

#[test]
fn source_declares_no_modules_outside_the_algebra() {
    let expected = vec![
        "src/error.rs",
        "src/http.rs",
        "src/lib.rs",
        "src/traits.rs",
        "src/types.rs",
    ];

    let mut actual: Vec<String> = source_files()
        .iter()
        .map(|path| {
            path.strip_prefix(manifest_dir())
                .unwrap_or(path)
                .display()
                .to_string()
        })
        .collect();
    actual.sort();

    assert_eq!(
        actual, expected,
        "unexpected src/ layout; the algebra is four modules plus the crate root"
    );
}

#[test]
fn the_manifest_reader_actually_reads() {
    // Guards the tests above: a parser that silently returned nothing would make them pass
    // for the wrong reason.
    let manifest = read_manifest();
    let declared = declared_dependencies(&manifest);

    assert_eq!(declared.len(), ALLOWED_DEPENDENCIES.len());
    for name in ALLOWED_DEPENDENCIES {
        assert!(declared.contains(*name), "expected {name:?} to be declared");
    }

    let sample = "[package]\nname = \"x\"\n\n[dependencies]\nfoo.workspace = true\nbar = \"1\"\n\n[dev-dependencies]\nbaz = \"1\"\n";
    let expected_dependencies: BTreeSet<String> = ["bar", "foo"]
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(declared_dependencies(sample), expected_dependencies);
    assert_eq!(table_keys(sample, "dev-dependencies"), vec!["baz"]);
}

#[test]
fn source_has_no_device_words() {
    let mut violations = Vec::new();
    for file in source_files() {
        let source = fs::read_to_string(&file)
            .unwrap_or_else(|err| panic!("cannot read {}: {err}", file.display()));
        let relative = file
            .strip_prefix(manifest_dir())
            .unwrap_or(&file)
            .display()
            .to_string();

        for (line_idx, line) in source.lines().enumerate() {
            for word in line
                .split(|ch: char| !ch.is_ascii_alphanumeric())
                .filter(|token| !token.is_empty())
            {
                let lower = word.to_ascii_lowercase();
                if FORBIDDEN_DEVICE_WORDS.contains(&lower.as_str()) {
                    violations.push(format!(
                        "{}:{}: forbidden device word {:?} in `{}`",
                        relative,
                        line_idx + 1,
                        word,
                        line.trim()
                    ));
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "RULES.md rule 9 violation — device words found in crates/totem-algebra/src/** (note: use neutral names like 'zones/unit-1'):\n{}",
        violations.join("\n")
    );
}
