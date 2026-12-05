//! Every line an integration writes to the hub's log at the levels people read (info, warn
//! and error) is in plain words: none of the hub's internal vocabulary.
//!
//! Status reasons are reworded by the hub before people see them; log lines are not, so the
//! words are checked where they are written.

use std::path::{Path, PathBuf};

/// Words that belong to the hub's internals, never to a line people read.
const INTERNAL_WORDS: &[&str] = &[
    "adapter", "adapters", "manifest", "egress", "principal", "principals", "grant", "grants",
    "schema", "schemas", "bus", "owned_prefix", "sandbox", "capability", "capabilities",
    "thing", "things", "flow", "flows", "diagnostic", "handle", "codec",
    "reducer", "fact", "facts", "cidr", "cidrs", "transport", "payload", "payloads", "emit",
    "emits", "emitted", "emission", "mount", "mounted", "mounting", "interpreter", "httpspec",
    "serde", "kernel", "supervisor",
];

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// The text inside the macro's parentheses, from just after `(`.
fn macro_body(text: &str) -> &str {
    let bytes = text.as_bytes();
    let (mut depth, mut in_string, mut at) = (1usize, false, 0usize);
    while at < bytes.len() {
        let c = bytes[at];
        if in_string {
            if c == b'\\' {
                at += 2;
                continue;
            }
            if c == b'"' {
                in_string = false;
            }
        } else if c == b'"' {
            in_string = true;
        } else if c == b'(' {
            depth += 1;
        } else if c == b')' {
            depth -= 1;
            if depth == 0 {
                return &text[..at];
            }
        }
        at += 1;
    }
    text
}

/// The last string literal in a macro body: the message, after any fields.
fn message(body: &str) -> Option<String> {
    let mut last = None;
    let mut rest = body;
    while let Some(open) = rest.find('"') {
        let after = &rest[open + 1..];
        let bytes = after.as_bytes();
        let mut end = 0;
        while end < bytes.len() && bytes[end] != b'"' {
            end += if bytes[end] == b'\\' { 2 } else { 1 };
        }
        last = Some(after[..end.min(after.len())].to_string());
        rest = &after[(end + 1).min(after.len())..];
    }
    last
}

fn reads_internal(message: &str) -> Option<String> {
    let lower = message.to_ascii_lowercase();
    if lower.contains("@1") {
        return Some("@1".to_string());
    }
    lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .find(|word| INTERNAL_WORDS.contains(word))
        .map(str::to_string)
}

#[test]
fn every_log_line_an_integration_writes_reads_plainly() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut sources = Vec::new();
    for entry in std::fs::read_dir(&crates).expect("crates folder").flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        // The state store's lines are another part's to word.
        if name.starts_with("totem-adapter-") && name != "totem-adapter-state" {
            collect_rs(&entry.path().join("src"), &mut sources);
        }
    }
    let mut checked = 0;
    let mut internal = Vec::new();
    for file in &sources {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        let text = text.split("#[cfg(test)]").next().unwrap_or_default();
        for level in ["info!(", "warn!(", "error!("] {
            let mut rest = text;
            while let Some(at) = rest.find(level) {
                let preceded = rest[..at].chars().next_back();
                rest = &rest[at + level.len()..];
                if preceded.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                    continue;
                }
                let Some(message) = message(macro_body(rest)) else { continue };
                checked += 1;
                if let Some(word) = reads_internal(&message) {
                    let file = file.strip_prefix(&crates).unwrap_or(file);
                    internal.push(format!("{}: {message:?} ({word})", file.display()));
                }
            }
        }
    }
    assert!(checked > 300, "found only {checked} log lines");
    assert!(
        internal.is_empty(),
        "{} log lines use the hub's internal words:\n{}",
        internal.len(),
        internal.join("\n")
    );
}
