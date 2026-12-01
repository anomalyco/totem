//! Automated `RULES.md` enforcement gate for `crates/totem-core`:
//! 1. ZERO device words in `crates/totem-core/src/**`.
//! 2. ZERO Rule 10 banned vocabulary (`plugin`, `integration`, `entity`, `device`) in `crates/totem-core/src/**`.
//! 3. ZERO disk I/O (`std::fs`, `tokio::fs`) in `crates/totem-core/src/**`.
//! 4. ZERO dependencies on any adapter crate in `crates/totem-core/Cargo.toml`.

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
        r"(?i)\b(light|bulb|thermostat|car|garage|hvac|lock|camera|hue|zigbee|tesla|bank)\b",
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
    for forbidden_dep in ["totem-server", "totem-protocol", "totem-adapter"] {
        assert!(
            !cargo_toml.contains(forbidden_dep),
            "RULES.md Enforcement violation — totem-core must not depend on '{forbidden_dep}'"
        );
    }
}
