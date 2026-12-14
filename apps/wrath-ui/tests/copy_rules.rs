//! The owner's copy rule: no em dash (U+2014) and no middle dot (U+00B7) in anything a person
//! can see. Every string the app shows is written in `src`, so any line of code there that
//! carries one of them (literally or as a `\u{...}` escape) fails this test. Comments are
//! exempt: nobody using the app reads them.

use std::fs;
use std::path::{Path, PathBuf};

#[path = "copy_rules/ui_purity_rules.rs"]
mod ui_purity_rules;

const EM_DASH: char = '\u{2014}';
const MIDDLE_DOT: char = '\u{00B7}';

/// Escapes that produce the same characters inside a Rust string.
const ESCAPES: &[&str] = &["\\u{2014}", "\\u{b7}", "\\u{00b7}", "\\u{B7}", "\\u{00B7}"];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn offending_lines(text: &str) -> Vec<(usize, String)> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim_start().starts_with("//"))
        .filter(|(_, line)| {
            line.contains(EM_DASH)
                || line.contains(MIDDLE_DOT)
                || ESCAPES.iter().any(|escape| line.contains(escape))
        })
        .map(|(idx, line)| (idx + 1, line.trim().to_owned()))
        .collect()
}

#[test]
fn no_em_dash_or_middle_dot_in_any_line_of_code() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    files.sort();
    assert!(!files.is_empty(), "no sources found under {}", src.display());

    let mut found = Vec::new();
    for file in &files {
        let text = fs::read_to_string(file).expect("read source");
        for (line_no, line) in offending_lines(&text) {
            let rel = file.strip_prefix(&src).unwrap_or(file);
            found.push(format!("src/{}:{line_no}: {line}", rel.display()));
        }
    }
    assert!(
        found.is_empty(),
        "Use a comma, a colon, a preposition or two separate text elements instead of an em \
         dash or a middle dot:\n{}",
        found.join("\n")
    );
}

#[test]
fn the_scan_catches_both_characters_and_their_escapes_but_not_comments() {
    let sample = format!(
        "let a = \"On{MIDDLE_DOT}72%\";\n// a comment may say {EM_DASH}\nlet b = \"x\\u{{2014}}y\";\nlet c = \"On, 72%\";\n"
    );
    let lines: Vec<usize> = offending_lines(&sample).into_iter().map(|(n, _)| n).collect();
    assert_eq!(lines, vec![1, 3]);
}
