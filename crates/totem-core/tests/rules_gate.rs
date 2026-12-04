//! Automated `RULES.md` enforcement gate for `crates/totem-core`:
//! 1. ZERO device words in `crates/totem-core/src/**`.
//! 2. ZERO Rule 10 banned vocabulary (`plugin`, `integration`, `entity`, `device`) in `crates/totem-core/src/**`.
//! 3. ZERO disk I/O (`std::fs`, `tokio::fs`) in `crates/totem-core/src/**`.
//! 4. ZERO dependencies on any adapter crate in `crates/totem-core/Cargo.toml`.
//! 5. ZERO storage, HTTP server or UI crate anywhere in the core's normal dependency tree, and
//!    no other Totem crate in it.

use std::path::{Path, PathBuf};

use regex::Regex;

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read_dir failed") {
        let entry = entry.expect("dir entry failed");
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn rules_gate_zero_device_words_in_totem_core_src() {
    let src_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    assert!(!files.is_empty(), "expected Rust source files in totem-core/src");

    // Word-boundary case-insensitive check for all forbidden device words.
    let device_re = Regex::new(
        r"(?i)\b(light|bulb|thermostat|car|garage|hvac|lock|camera|hue|zigbee|tesla|bank|sensor|switch|door|relay|meter|speaker|plug|alarm)\b",
    )
    .unwrap();

    let mut violations = Vec::new();
    for file in &files {
        let content = std::fs::read_to_string(file).expect("read file failed");
        for (line_idx, line) in content.lines().enumerate() {
            if let Some(m) = device_re.find(line) {
                violations.push(format!(
                    "{}:{}: forbidden device word '{}' in `{}`",
                    file.display(),
                    line_idx + 1,
                    m.as_str(),
                    line.trim()
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "RULES.md Rule 9 violation — device words found in crates/totem-core/src/**:\n{}",
        violations.join("\n")
    );
}

#[test]
fn rules_gate_rule_10_vocabulary_in_totem_core_src() {
    let src_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);

    let banned_vocab_re = Regex::new(r"(?i)\b(plugin|integration|entity|device)\b").unwrap();

    let mut violations = Vec::new();
    for file in &files {
        let content = std::fs::read_to_string(file).expect("read file failed");
        for (line_idx, line) in content.lines().enumerate() {
            if let Some(m) = banned_vocab_re.find(line) {
                violations.push(format!(
                    "{}:{}: banned vocabulary word '{}' in `{}`",
                    file.display(),
                    line_idx + 1,
                    m.as_str(),
                    line.trim()
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "RULES.md Rule 10 violation — banned vocabulary in crates/totem-core/src/**:\n{}",
        violations.join("\n")
    );
}

#[test]
fn rules_gate_core_stores_nothing_on_disk_and_has_no_adapter_deps() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src_dir = manifest_dir.join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);

    let fs_re = Regex::new(r"\b(std::fs|tokio::fs|File::open|File::create)\b").unwrap();
    for file in &files {
        let content = std::fs::read_to_string(file).expect("read file failed");
        for (line_idx, line) in content.lines().enumerate() {
            assert!(
                !fs_re.is_match(line),
                "RULES.md Rule 6 violation — disk I/O in {}:{}: {}",
                file.display(),
                line_idx + 1,
                line.trim()
            );
        }
    }

    let cargo_toml = std::fs::read_to_string(manifest_dir.join("Cargo.toml")).unwrap();
    let mut in_deps_section = false;
    for (line_idx, raw_line) in cargo_toml.lines().enumerate() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_deps_section = line == "[dependencies]"
                || line == "[dev-dependencies]"
                || line == "[build-dependencies]";
            continue;
        }
        if !in_deps_section || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((dep_name, dep_val)) = line.split_once('=') {
            let dep = dep_name.trim();
            assert!(
                !dep.starts_with("totem-adapter-")
                    && dep != "totem-adapter"
                    && dep != "totem-server"
                    && dep != "totem-protocol",
                "RULES.md Enforcement violation — totem-core Cargo.toml:{} must not depend on '{dep}'",
                line_idx + 1
            );
            if dep == "tokio" {
                assert!(
                    !dep_val.contains("\"full\"") && !dep_val.contains("\"fs\""),
                    "RULES.md Rule 6 violation — totem-core Cargo.toml:{} must not enable tokio 'full' or 'fs' features: {raw_line}",
                    line_idx + 1
                );
            }
        }
    }
}

/// Crates that store data, serve HTTP or draw a UI. The core stores nothing and has no UI
/// (RULES.md 6 and 9); persistence, the API server and the apps are adapters around it.
const FORBIDDEN_IN_CORE_TREE: &[&str] = &[
    // storage
    "rusqlite", "libsqlite3-sys", "sqlx", "sled", "redb", "diesel", "rocksdb", "heed", "lmdb",
    "sea-orm", "postgres", "tokio-postgres", "mysql", "mongodb", "redis", "fjall",
    // HTTP servers and clients
    "axum", "hyper", "warp", "actix-web", "rocket", "tide", "tower-http", "poem", "salvo",
    "tiny_http", "reqwest", "ureq",
    // UI
    "rune", "rune-kit", "egui", "eframe", "iced", "slint", "gtk", "tauri", "wry", "winit",
    "ratatui", "crossterm", "dioxus", "leptos", "yew", "wasm-bindgen",
];

#[test]
fn rules_gate_core_pulls_in_no_storage_http_server_or_ui_crate() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let output = std::process::Command::new(cargo)
        .args(["tree", "--locked", "--offline", "-p", "totem-core", "-e", "normal,build"])
        .args(["--prefix", "none", "--format", "{p}"])
        .current_dir(&manifest_dir)
        .output()
        .expect("cargo tree runs");
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tree = String::from_utf8(output.stdout).expect("utf-8");
    let crates: std::collections::BTreeSet<&str> =
        tree.lines().filter_map(|line| line.split_whitespace().next()).collect();
    assert!(crates.contains("serde"), "the gate does not see the dependency tree: {crates:?}");

    let forbidden: Vec<&str> = crates
        .iter()
        .copied()
        .filter(|name| {
            FORBIDDEN_IN_CORE_TREE.contains(name) || (name.starts_with("totem-") && *name != "totem-core")
        })
        .collect();
    assert!(
        forbidden.is_empty(),
        "RULES.md 6 and 9: totem-core must not depend, even transitively, on {forbidden:?}"
    );
}

/// The core's decision structures exist once, in the core: no other crate (apps and examples
/// included) defines its own grant evaluator, grant table, path tree or event bus, so there is
/// never a second model of who may do what to drift from the kernel.
#[test]
fn rules_gate_no_crate_outside_the_core_reimplements_its_decision_structures() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root");
    let mirror = Regex::new(
        r"\b(impl(<[^>]*>)?\s+GrantEvaluator\s+for|(struct|enum|trait)\s+(GrantTable|GrantEvaluator|PathTree|EventBus)\b)",
    )
    .unwrap();
    let mut files = Vec::new();
    for group in ["crates", "apps", "examples"] {
        for entry in std::fs::read_dir(root.join(group)).expect("read_dir failed").flatten() {
            let crate_dir = entry.path();
            if crate_dir.ends_with("totem-core") {
                continue;
            }
            for sub in ["src", "tests"] {
                let dir = crate_dir.join(sub);
                if dir.is_dir() {
                    collect_rs_files(&dir, &mut files);
                }
            }
        }
    }
    assert!(files.len() > 500, "the gate sees only {} files", files.len());
    let mut mirrors = Vec::new();
    for file in &files {
        let content = std::fs::read_to_string(file).expect("read file failed");
        for (line_idx, line) in content.lines().enumerate() {
            if !line.trim_start().starts_with("//") && mirror.is_match(line) {
                let shown = file.strip_prefix(&root).unwrap_or(file).display().to_string();
                mirrors.push(format!("{shown}:{}: {}", line_idx + 1, line.trim()));
            }
        }
    }
    assert!(
        mirrors.is_empty(),
        "a second model of the core's decisions outside crates/totem-core:\n{}",
        mirrors.join("\n")
    );
}
