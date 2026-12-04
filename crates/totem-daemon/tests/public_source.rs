//! The repository is public: no tracked file may hold a path from someone's machine, a
//! private key or a live-looking credential.
//!
//! Walks every file `git ls-files` lists (binary and lock files skipped) and fails on:
//!
//! - a home folder: `/Users/<name>`, `C:\Users\<name>`, or a Linux `/home/<name>/` followed by
//!   a dot folder or a usual personal folder. Totem's own paths, `/home/<room>/<thing>`, are
//!   not home folders and pass;
//! - a private key: a tracked `.pem`, `.key`, `.p12` or `.pfx` file, or a `PRIVATE KEY`
//!   header followed by at least two full base64 lines;
//! - a credential shape: GitHub, Slack, OpenAI and Anthropic keys, AWS access key ids, and
//!   `totem_root_` tokens as long as a real one (`totem_root_` plus 43 characters).
//!
//! A credential-shaped string passes only when it is visibly a fixture: it says so
//! (`EXAMPLE`, `test`, `fake`, ...), repeats a few characters, or counts up like an alphabet.
//! The patterns below are assembled with `concat!` so this file does not match itself.

use std::path::{Path, PathBuf};
use std::process::Command;

use regex::Regex;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("workspace root")
}

fn tracked_files(root: &Path) -> Vec<String> {
    let out = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(root)
        .output()
        .expect("git ls-files runs");
    assert!(out.status.success(), "git ls-files failed");
    out.stdout
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .collect()
}

fn is_lock_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.ends_with(".lock") || name == "package-lock.json"
}

/// Text content, or `None` for a binary file.
fn text_of(root: &Path, path: &str) -> Option<String> {
    let bytes = std::fs::read(root.join(path)).ok()?;
    if bytes.iter().take(8192).any(|byte| *byte == 0) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

struct Rules {
    home: Vec<Regex>,
    key_header: Regex,
    base64_line: Regex,
    credentials: Vec<(&'static str, Regex)>,
}

fn rules() -> Rules {
    let home = vec![
        // macOS: /Users/<name>, where a name starts with a letter, digit or underscore.
        Regex::new(concat!(r"/", "Users", r"/([A-Za-z0-9_][A-Za-z0-9._-]*)")).unwrap(),
        // Windows: C:\Users\<name>, single or doubled backslashes.
        Regex::new(concat!(r"(?i)\b[a-z]:\\{1,2}", "users", r"\\{1,2}[A-Za-z0-9_]")).unwrap(),
        // Linux: /home/<name>/ followed by a dot folder or a usual personal folder.
        Regex::new(concat!(
            r"/",
            "home",
            r"/[A-Za-z0-9_][A-Za-z0-9._-]*/(\.[A-Za-z]|(repos|src|code|projects|work|dev|git|go|bin|snap|Documents|Downloads|Desktop|Library)(/|\b))"
        ))
        .unwrap(),
    ];
    let credentials = vec![
        (
            "GitHub token",
            Regex::new(concat!(
                r"\b(gh[pousr]",
                r"_[A-Za-z0-9]{30,}|github",
                r"_pat_[A-Za-z0-9_]{30,})"
            ))
            .unwrap(),
        ),
        (
            "Slack token",
            Regex::new(concat!(r"\bxox[abposr]", r"-[A-Za-z0-9-]{10,}")).unwrap(),
        ),
        (
            "OpenAI or Anthropic key",
            Regex::new(concat!(
                r"(^|[^A-Za-z0-9])(s",
                r"k-(ant-|proj-)?[A-Za-z0-9_-]{20,})"
            ))
            .unwrap(),
        ),
        (
            "AWS access key id",
            Regex::new(concat!(r"\b(AK", r"IA|AS", r"IA)[0-9A-Z]{16}\b")).unwrap(),
        ),
        (
            "Totem access token",
            Regex::new(concat!(r"\btotem_", r"root_[A-Za-z0-9_-]{40,}")).unwrap(),
        ),
    ];
    Rules {
        home,
        key_header: Regex::new(concat!(r"-----BEGIN [A-Z ]*PRIVATE ", r"KEY-----")).unwrap(),
        base64_line: Regex::new(r"^[A-Za-z0-9+/=]{40,}$").unwrap(),
        credentials,
    }
}

/// Whether a credential-shaped string is visibly a fixture rather than a live secret.
fn is_fixture(candidate: &str) -> bool {
    let lower = candidate.to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        "example",
        "test",
        "fake",
        "dummy",
        "sample",
        "placeholder",
        "redact",
        "xxxx",
        "0000",
    ];
    if MARKERS.iter().any(|marker| lower.contains(marker)) {
        return true;
    }
    let body: Vec<char> = candidate
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    let mut distinct = body.clone();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() < 10 {
        return true;
    }
    let ascending = body
        .windows(2)
        .filter(|pair| pair[1] as u32 == pair[0] as u32 + 1)
        .count();
    ascending * 2 > body.len()
}

/// Every finding in one file, as `line: what`.
fn findings(rules: &Rules, path: &str, text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let extension = path.rsplit('.').next().unwrap_or_default();
    if ["pem", "key", "p12", "pfx"].contains(&extension) {
        found.push("0: a key file is tracked".to_string());
    }

    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        for rule in &rules.home {
            if let Some(hit) = rule.find(line) {
                if !hit.as_str().ends_with("/Shared") {
                    found.push(format!("{number}: home folder `{}`", hit.as_str()));
                }
            }
        }
        for (what, rule) in &rules.credentials {
            for hit in rule.find_iter(line) {
                let token = hit
                    .as_str()
                    .trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
                if !is_fixture(token) {
                    found.push(format!(
                        "{number}: {what} `{}...`",
                        &token[..token.len().min(12)]
                    ));
                }
            }
        }
    }

    // A private key: the header, then two full base64 lines. Escaped `\n` in source strings
    // count as line breaks, so a key pasted into a string literal is caught too.
    let unescaped = text.replace("\\n", "\n");
    let lines: Vec<&str> = unescaped.lines().collect();
    for (index, line) in lines.iter().enumerate() {
        if !rules.key_header.is_match(line) {
            continue;
        }
        let body_lines = lines
            .iter()
            .skip(index + 1)
            .take(3)
            .map(|next| {
                next.trim()
                    .trim_matches(|c| c == '"' || c == '\'' || c == ',')
            })
            .filter(|next| rules.base64_line.is_match(next))
            .count();
        if body_lines >= 2 {
            found.push(format!("{}: private key block", index + 1));
        }
    }
    found
}

#[test]
fn no_tracked_file_holds_a_local_path_a_private_key_or_a_credential() {
    let root = workspace_root();
    let rules = rules();
    let files = tracked_files(&root);
    assert!(
        files.len() > 500,
        "the audit sees only {} tracked files",
        files.len()
    );

    let mut scanned = 0;
    let mut failures = Vec::new();
    for path in files.iter().filter(|path| !is_lock_file(path)) {
        let Some(text) = text_of(&root, path) else {
            continue;
        };
        scanned += 1;
        for finding in findings(&rules, path, &text) {
            failures.push(format!("{path}:{finding}"));
        }
    }
    assert!(scanned > 500, "the audit read only {scanned} text files");
    assert!(
        failures.is_empty(),
        "the public repository must not hold these:\n{}",
        failures.join("\n")
    );
}

#[test]
fn the_scanner_catches_each_kind_and_passes_totem_paths_and_fixtures() {
    let rules = rules();
    let bad = [
        concat!("/", "Users", "/jane/repos/totem"),
        concat!("C:\\", "Users", "\\jane\\totem"),
        concat!("/", "home", "/jane/.config/totem"),
        concat!("gh", "p_", "Zr8Qm2Lx7Vb4Nc1Hd9Kf3Jt6Wy5Pa0Se2Gu8"),
        concat!("xox", "b-1234567890-Zr8Qm2Lx7Vb4"),
        concat!("s", "k-ant-api03-Zr8Qm2Lx7Vb4Nc1Hd9Kf3Jt6Wy5"),
        concat!("AK", "IAZR8QM2LX7VB4NC1H"),
        concat!("totem_", "root_Zr8Qm2Lx7Vb4Nc1Hd9Kf3Jt6Wy5Pa0Se2Gu8Rm4Tq1"),
    ];
    for sample in bad {
        assert!(
            !findings(&rules, "sample.rs", sample).is_empty(),
            "missed {sample}"
        );
    }
    let key = format!(
        "{}\n{}\n{}\n-----END",
        concat!("-----BEGIN RSA PRIVATE ", "KEY-----"),
        "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu",
        "KUpRKfFLfRYC9AIKjbJTWit+CqvjWYzvQwECAwEAAQJAIJLixBy2qpFoS4DSmoEm"
    );
    assert!(
        !findings(&rules, "sample.rs", &key).is_empty(),
        "missed a key block"
    );

    let good = [
        "/home/kitchen/pendants",
        "/home/rooms/kitchen/lamp",
        concat!("AK", "IAIOSFODNN7EXAMPLE"),
        concat!("gh", "p_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"),
        concat!("s", "k-test-EXAMPLE0000000000000000"),
        concat!("totem_", "root_example"),
        concat!(
            "-----BEGIN PRIVATE ",
            "KEY-----\nMIIB\n-----END PRIVATE KEY-----"
        ),
    ];
    for sample in good {
        assert!(
            findings(&rules, "sample.rs", sample).is_empty(),
            "flagged {sample}"
        );
    }
}
