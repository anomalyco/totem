//! Enforces the purity boundary of `totem_adapter_sdk::pure`.
//!
//! The pure algebra is only useful if it stays a pure library: if it can reach the network,
//! the filesystem, a runtime or a privileged core crate, then "replay the same function" stops
//! being true and the adapter boundary quietly moves back into the core.
//!
//! These tests walk `crates/totem-adapter-sdk/src/pure/`. They are intentionally textual: they
//! fail with a file name and a line, and they do not need a compiler to explain what went wrong.
//!
//! Two layers of enforcement are applied to every non-comment line of `src/pure/**`:
//!
//! 1. a **denylist** of I/O, runtime, core and device vocabulary ([`FORBIDDEN_SOURCE_SYMBOLS`],
//!    [`FORBIDDEN_SOURCE_CRATES`], [`FORBIDDEN_DEVICE_WORDS`]); and
//! 2. an **allowlist** over `use` imports and qualified path roots ([`ALLOWED_USE_ROOTS`],
//!    [`FORBIDDEN_STD_MODULES`], [`FORBIDDEN_PURE_PATH_CRATES`]), so a module that is not on the
//!    denylist yet — a new HTTP client, a clock, a runtime — still fails until it is added here
//!    deliberately. Production code may not reach `crate::` at all: `crate::http`,
//!    `crate::tcp_json`, `crate::interpreter` and `crate::app` all live outside the algebra.

use std::fs;
use std::path::{Path, PathBuf};

/// The exact source layout of the pure algebra: four modules plus the module root.
const EXPECTED_FILES: &[&str] = &[
    "src/pure/error.rs",
    "src/pure/http.rs",
    "src/pure/mod.rs",
    "src/pure/traits.rs",
    "src/pure/types.rs",
];

/// Symbols that must not appear anywhere in `src/pure/`, matched exactly (case matters).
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

/// Crate names that must not appear in `src/pure/`, matched case-insensitively.
const FORBIDDEN_SOURCE_CRATES: &[&str] = &["tokio", "reqwest", "totem_core", "totem_adapter_vault"];

/// The complete set of `use` roots the algebra is allowed to name.
///
/// `super` and `self` keep sibling modules reachable, `serde` / `serde_json` / `thiserror` are the
/// three declared dependencies, and the `std` / `core` entries are the pieces of the standard
/// library that cannot open a socket, read a clock, spawn a task or take a lock. Anything not
/// listed — `std::io`, `std::time`, `std::sync`, `chrono`, `uuid`, `url`, ... — is a violation.
const ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "serde",
    "serde_json",
    "thiserror",
    "std::fmt",
    "std::collections",
    "std::str",
    "std::string",
    "std::vec",
    "std::result",
    "std::option",
    "std::cmp",
    "std::hash",
    "std::marker",
    "std::ops",
    "std::convert",
    "core::fmt",
    "core::str",
    "core::cmp",
    "core::ops",
    "core::convert",
];

/// Modules that are never pure, even when reached through an otherwise allowed root.
///
/// Grouped imports (`use std::{fmt, io};`) are expanded before this list is applied, so a
/// forbidden module cannot ride along inside a brace group.
const FORBIDDEN_STD_MODULES: &[&str] = &[
    "fs", "net", "io", "env", "process", "time", "thread", "sync", "cell", "os", "ffi",
];

/// Crates the algebra must never reach, even by a fully qualified path (`chrono::Utc::now()`).
///
/// The allowlist already rejects them as `use` roots; this catches inline paths and gives a
/// dedicated error message for the dependencies an adapter is most tempted to add.
const FORBIDDEN_PURE_PATH_CRATES: &[&str] = &[
    "chrono",
    "uuid",
    "parking_lot",
    "rustls",
    "url",
    "hyper",
    "axum",
    "bytes",
    "futures",
    "tracing",
];

/// Device words, which belong in schemas and adapters, never in the pure algebra (kept aligned
/// with `totem-core/tests/rules_gate.rs`).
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

fn pure_dir() -> PathBuf {
    manifest_dir().join("src").join("pure")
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
    rust_sources(&pure_dir(), &mut files);

    assert!(
        !files.is_empty(),
        "src/pure/ must contain at least one Rust file"
    );
    assert!(
        files.iter().any(|path| path.ends_with("mod.rs")),
        "src/pure/mod.rs must exist"
    );

    files
}

fn relative(path: &Path) -> String {
    path.strip_prefix(manifest_dir())
        .unwrap_or(path)
        .display()
        .to_string()
}

fn line_of(text: &str, needle: &str) -> Option<usize> {
    text.lines()
        .position(|line| line.contains(needle))
        .map(|index| index + 1)
}

/// Splits a line into identifier-ish tokens (ASCII alphanumerics and `_`).
fn tokens(line: &str) -> impl Iterator<Item = &str> {
    line.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
        .filter(|token| !token.is_empty())
}

/// True for a line that carries no code at all (module/line/trailing doc comments).
///
/// Documentation is documentation: a doc example may say `use totem_adapter_sdk::{...}` and a
/// doc link may name `crate::HttpSpec` without those becoming imports of the module.
fn is_comment(line: &str) -> bool {
    line.trim_start().starts_with("//")
}

/// Returns the part after `use ` / `pub use ` for a single-line import statement.
fn use_statement(trimmed: &str) -> Option<&str> {
    if let Some(rest) = trimmed.strip_prefix("pub use ") {
        return Some(rest.trim());
    }
    trimmed.strip_prefix("use ").map(str::trim)
}

/// Splits a brace group body on the commas that separate its members (not nested ones).
fn split_top_level(list: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;

    for (index, ch) in list.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&list[start..index]);
                start = index + ch.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&list[start..]);
    parts
}

/// Expands one `use` path into the concrete paths it names, one brace level at a time.
///
/// `std::{fmt, collections::{HashMap}}` expands to `std::fmt` and `std::collections::HashMap`, so
/// every member of a group is checked as if it had been imported on its own.
fn expand_use_path(path: &str, out: &mut Vec<String>) {
    let path = path.trim().trim_end_matches(';').trim();
    let path = path.split(" as ").next().unwrap_or(path).trim();

    if path.is_empty() || path == "*" {
        return;
    }

    let Some(open) = path.find('{') else {
        out.push(path.to_owned());
        return;
    };

    let prefix = path[..open].trim();
    let Some(close) = path.rfind('}') else {
        out.push(path.to_owned());
        return;
    };

    for member in split_top_level(&path[open + 1..close]) {
        let member = member.trim();
        if member.is_empty() {
            continue;
        }
        // `use std::{self, fmt};` imports `std` itself, not `std::self`.
        if member.split(" as ").next().unwrap_or(member).trim() == "self" {
            out.push(prefix.trim_end_matches("::").to_owned());
            continue;
        }
        expand_use_path(&format!("{prefix}{member}"), out);
    }
}

/// True when `path` starts with one of [`ALLOWED_USE_ROOTS`] on a path boundary.
fn root_is_allowed(path: &str) -> bool {
    ALLOWED_USE_ROOTS
        .iter()
        .any(|allowed| path == *allowed || path.starts_with(&format!("{allowed}::")))
}

/// Every `head::tail` pair on a line, so inline qualified paths can be checked by root.
///
/// `let x: std::io::Result<()> = ...` yields `std::io` (and `io::Result`), which is enough to
/// catch a module that bypasses the `use` allowlist with a fully qualified path.
fn path_prefixes(line: &str) -> Vec<String> {
    let mut prefixes = Vec::new();
    let mut rest = line;

    while let Some(index) = rest.find("::") {
        let before = &rest[..index];
        let head_start = before
            .char_indices()
            .rev()
            .find(|(_, ch)| !(ch.is_ascii_alphanumeric() || *ch == '_'))
            .map(|(position, ch)| position + ch.len_utf8())
            .unwrap_or(0);
        let head = &before[head_start..];

        let after = &rest[index + 2..];
        let tail_len = after
            .char_indices()
            .find(|(_, ch)| !(ch.is_ascii_alphanumeric() || *ch == '_'))
            .map(|(position, _)| position)
            .unwrap_or(after.len());
        let tail = &after[..tail_len];

        if !head.is_empty() && !tail.is_empty() {
            prefixes.push(format!("{head}::{tail}"));
        }

        rest = &rest[index + 2..];
    }

    prefixes
}

/// The `std`/`core` module named by `path`, when that module is on the forbidden list.
///
/// Applied to every expanded group member, so `use std::{fmt, io};` fails on `io` alone.
fn forbidden_std_module(path: &str) -> Option<&str> {
    let mut segments = path.split("::");
    let head = segments.next()?;
    if !matches!(head, "std" | "core") {
        return None;
    }
    let module = segments.next()?;
    FORBIDDEN_STD_MODULES.contains(&module).then_some(module)
}

/// Classifies one qualified path by its root, returning a human-readable violation.
fn path_violation(path: &str, in_production: bool) -> Option<String> {
    let head = path.split("::").next().unwrap_or(path);

    if head == "crate" && in_production {
        return Some(format!(
            "`{path}` reaches the crate root; use `super`/`self` instead"
        ));
    }

    if let Some(module) = forbidden_std_module(path) {
        return Some(format!(
            "`{path}` reaches the forbidden `{module}` module, which is never pure"
        ));
    }

    if FORBIDDEN_PURE_PATH_CRATES.contains(&head) {
        return Some(format!(
            "`{path}` reaches the `{head}` crate, which the pure algebra must not depend on"
        ));
    }

    None
}

#[test]
fn pure_module_has_the_exact_layout() {
    let mut actual: Vec<String> = source_files().iter().map(|path| relative(path)).collect();
    actual.sort();

    let expected: Vec<String> = EXPECTED_FILES
        .iter()
        .map(|path| (*path).to_owned())
        .collect();
    assert_eq!(
        actual, expected,
        "unexpected src/pure/ layout; the algebra is four modules plus the module root"
    );
}

#[test]
fn pure_source_has_no_io_runtime_or_core_references() {
    for file in source_files() {
        let source = fs::read_to_string(&file)
            .unwrap_or_else(|err| panic!("cannot read {}: {err}", file.display()));
        let relative = relative(&file);

        for symbol in FORBIDDEN_SOURCE_SYMBOLS {
            if let Some(line) = line_of(&source, symbol) {
                panic!("{relative}:{line} references {symbol:?}; the pure algebra must stay pure");
            }
        }

        let folded = source.to_ascii_lowercase();
        for crate_name in FORBIDDEN_SOURCE_CRATES {
            if let Some(line) = line_of(&folded, crate_name) {
                panic!(
                    "{relative}:{line} references {crate_name:?}; the pure algebra must not depend on it"
                );
            }
        }
    }
}

#[test]
fn pure_source_imports_only_from_the_allowlist() {
    let mut violations = Vec::new();

    for file in source_files() {
        let source = fs::read_to_string(&file)
            .unwrap_or_else(|err| panic!("cannot read {}: {err}", file.display()));
        let relative = relative(&file);

        // Everything from the first `#[cfg(test)]` onwards is test code: it may exercise the
        // algebra, but production code above it is held to the stricter rule.
        let test_start = source
            .lines()
            .position(|line| line.trim() == "#[cfg(test)]")
            .map(|index| index + 1);

        for (line_idx, line) in source.lines().enumerate() {
            let line_no = line_idx + 1;
            if is_comment(line) {
                continue;
            }
            let trimmed = line.trim();
            let in_production = test_start.is_none_or(|start| line_no < start);

            if let Some(rest) = use_statement(trimmed) {
                if rest.matches('{').count() != rest.matches('}').count() {
                    violations.push(format!(
                        "{relative}:{line_no}: multi-line `use` ({trimmed:?}); keep imports on one \
                         line so the boundary rules can read them"
                    ));
                    continue;
                }

                let mut paths = Vec::new();
                expand_use_path(rest, &mut paths);
                for path in paths {
                    if let Some(violation) = path_violation(&path, in_production) {
                        violations
                            .push(format!("{relative}:{line_no}: `use {path}` — {violation}"));
                    } else if !root_is_allowed(&path) {
                        violations.push(format!(
                            "{relative}:{line_no}: `use {path}` is not on the pure allowlist"
                        ));
                    }
                }
                continue;
            }

            if in_production && trimmed.contains("crate::") {
                violations.push(format!(
                    "{relative}:{line_no}: production code reaches `crate::` in `{trimmed}`; \
                     use `super`/`self` so the algebra cannot reach `crate::http`, \
                     `crate::tcp_json`, `crate::interpreter` or `crate::app`"
                ));
            }

            for path in path_prefixes(trimmed) {
                if let Some(violation) = path_violation(&path, in_production) {
                    violations.push(format!("{relative}:{line_no}: {violation}"));
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "the pure algebra must import only from the allowlist \
         ({ALLOWED_USE_ROOTS:?}), must never reach `crate::` in production code, and must never \
         name a forbidden module or crate:\n{}",
        violations.join("\n")
    );
}

#[test]
fn pure_source_has_no_device_words() {
    let mut violations = Vec::new();
    for file in source_files() {
        let source = fs::read_to_string(&file)
            .unwrap_or_else(|err| panic!("cannot read {}: {err}", file.display()));
        let relative = relative(&file);

        for (line_idx, line) in source.lines().enumerate() {
            for word in tokens(line) {
                let lower = word.to_ascii_lowercase();
                if FORBIDDEN_DEVICE_WORDS.contains(&lower.as_str()) {
                    violations.push(format!(
                        "{relative}:{}: forbidden device word {word:?} in `{}`",
                        line_idx + 1,
                        line.trim()
                    ));
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "device words found in crates/totem-adapter-sdk/src/pure/** \
         (note: use neutral names like 'zones/unit-1'):\n{}",
        violations.join("\n")
    );
}

#[test]
fn pure_source_has_no_unsafe_code() {
    let mut violations = Vec::new();
    for file in source_files() {
        let source = fs::read_to_string(&file)
            .unwrap_or_else(|err| panic!("cannot read {}: {err}", file.display()));
        let relative = relative(&file);

        for (line_idx, line) in source.lines().enumerate() {
            if tokens(line).any(|token| token == "unsafe") {
                violations.push(format!(
                    "{relative}:{}: `unsafe` in `{}`",
                    line_idx + 1,
                    line.trim()
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "the pure algebra must contain zero unsafe code:\n{}",
        violations.join("\n")
    );
}

#[test]
fn the_rules_actually_inspect_the_algebra() {
    // Guards the tests above: helpers that silently accepted everything, or an expansion that
    // returned nothing, would make the allowlist pass for the wrong reason.
    let files = source_files();
    assert_eq!(files.len(), EXPECTED_FILES.len());

    for expected in EXPECTED_FILES {
        assert!(
            files.iter().any(|path| relative(path) == *expected),
            "expected {expected} to be present"
        );
    }

    // Grouped imports are expanded member by member, so a forbidden module cannot hide in a group.
    let mut expanded = Vec::new();
    expand_use_path("std::{fmt, collections::{HashMap, HashSet}}", &mut expanded);
    assert_eq!(
        expanded,
        vec![
            "std::fmt".to_owned(),
            "std::collections::HashMap".to_owned(),
            "std::collections::HashSet".to_owned(),
        ]
    );
    assert!(root_is_allowed("std::fmt"));
    assert!(root_is_allowed("std::collections::HashMap"));
    assert!(!root_is_allowed("std::io"));
    assert!(!root_is_allowed("chrono"));
    assert!(path_violation("std::io", false).is_some());
    assert!(path_violation("crate::http", true).is_some());
    assert!(path_violation("crate::http", false).is_none());
    assert!(path_violation("chrono::Utc", true).is_some());

    // Inline qualified paths are seen without a `use` statement.
    assert!(path_prefixes("let f: core::fmt::Formatter<'_>;")
        .iter()
        .any(|prefix| prefix.as_str() == "core::fmt"));
}
