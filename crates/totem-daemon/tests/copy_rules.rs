//! The owner's copy rule: no em dash (U+2014) and no middle dot (U+00B7) in any string a
//! person can see. This scans every Rust source file under `crates/*/src` and
//! `examples/*/src` and fails on either character in any line that is not a comment, so
//! the glyphs cannot creep back into banners, CLI output, log lines, HTTP messages,
//! device summaries or error text. Comments (`//`, `///`, `//!` and `/* ... */` blocks)
//! are contributor prose and are not checked.

use std::path::{Path, PathBuf};

const EM_DASH: char = '\u{2014}';
const MIDDLE_DOT: char = '\u{00B7}';

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("workspace root")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Source folders to scan: `<group>/<crate>/src` for every crate in the group.
fn source_dirs(root: &Path, group: &str) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root.join(group))
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path().join("src"))
                .filter(|src| src.is_dir())
                .collect()
        })
        .unwrap_or_default();
    dirs.sort();
    dirs
}

/// Line numbers (1-based) of non-comment lines holding a banned character.
fn offending_lines(source: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut in_block_comment = false;
    for (index, line) in source.lines().enumerate() {
        let trimmed = line.trim_start();
        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            continue;
        }
        if trimmed.starts_with("//") {
            continue;
        }
        if trimmed.starts_with("/*") {
            in_block_comment = !trimmed.contains("*/");
            continue;
        }
        if line.contains(EM_DASH) || line.contains(MIDDLE_DOT) {
            found.push((index + 1, line.trim().to_string()));
        }
    }
    found
}

#[test]
fn no_em_dash_or_middle_dot_outside_comments() {
    let root = workspace_root();
    let mut files = Vec::new();
    for group in ["crates", "examples"] {
        for src in source_dirs(&root, group) {
            rust_files(&src, &mut files);
        }
    }
    files.sort();
    assert!(
        files.len() > 100,
        "expected to scan the whole workspace, found {} files under {}",
        files.len(),
        root.display()
    );

    let mut violations = Vec::new();
    for file in &files {
        let source = std::fs::read_to_string(file).expect("readable source file");
        for (line_no, line) in offending_lines(&source) {
            let relative = file.strip_prefix(&root).unwrap_or(file);
            violations.push(format!("{}:{line_no}: {line}", relative.display()));
        }
    }
    assert!(
        violations.is_empty(),
        "Em dashes (U+2014) and middle dots (U+00B7) read as machine-written. Use a comma, a \
         colon, a preposition or separate fields instead:\n{}",
        violations.join("\n")
    );
}

#[test]
fn scanner_skips_comments_and_catches_strings() {
    let source = format!(
        "// a {EM_DASH} comment\n/// doc {MIDDLE_DOT} text\n/*\n block {EM_DASH}\n*/\nlet a = \"On {MIDDLE_DOT} 80%\";\nlet b = \"On, 80%\";\nlet c = \"x {EM_DASH} y\"; // trailing\n"
    );
    let found: Vec<usize> = offending_lines(&source)
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    assert_eq!(found, vec![6, 8]);
}
