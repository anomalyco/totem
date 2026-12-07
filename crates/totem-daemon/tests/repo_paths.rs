//! Every path into the repository that a tracked file mentions must exist, so a deleted or
//! renamed document cannot leave references behind.
//!
//! Walks every file `git ls-files` lists (binary and lock files skipped) and checks:
//!
//! - every mention of a path under `docs/`, `research/` or `.github/`;
//! - every mention of a markdown file that names a folder (`docs/api.md`,
//!   `../../README.md`) or is an upper-case root document (`SECURITY.md`);
//! - every relative link target in a markdown file (`[text](security.md)`).
//!
//! A path resolves against the mentioning file's folder or, unless it starts with `./` or
//! `../`, against the repository root. URLs, globs (`docs/**`), templates (`{name}`,
//! `<name>`), git refs (`release.yml@refs/...`) and placeholders (`NNNN`) are not paths.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use regex::Regex;

/// Mentions that are not paths in this repository, each with the reason.
const NOT_REPO_PATHS: &[(&str, &str, &str)] = &[
    (
        "crates/totem-adapter-ups/src/nut.rs",
        "docs/net-protocol.txt",
        "a file in the upstream NUT repository, linked on the next line",
    ),
    (
        "crates/totem-cli/tests/adapter_new.rs",
        "demo/README.md",
        "the README `totem dev adapter new` writes into a temporary folder",
    ),
    (
        ".github/scripts/check-decision-record.test.sh",
        "docs/decisions/0002-x.md",
        "a record the script's test writes into a throwaway repository",
    ),
];

/// Folders whose files are not checked as sources, each with the reason.
const UNCHECKED_SOURCES: &[(&str, &str)] = &[(
    "crates/totem-daemon/tests/repo_paths.rs",
    "this file, which quotes the mentions it lets through",
)];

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

/// Tracked files and every folder that holds one.
struct Tree {
    entries: BTreeSet<String>,
}

impl Tree {
    fn new(files: &[String]) -> Self {
        let mut entries = BTreeSet::new();
        for file in files {
            entries.insert(file.clone());
            let mut folder = file.as_str();
            while let Some((parent, _)) = folder.rsplit_once('/') {
                entries.insert(parent.to_string());
                folder = parent;
            }
        }
        Self { entries }
    }

    fn contains(&self, path: &str) -> bool {
        self.entries.contains(path)
    }
}

/// `base/relative` with `.` and `..` folded, or `None` when it climbs out of the repository.
fn join(base: &str, relative: &str) -> Option<String> {
    let mut parts: Vec<&str> = base.split('/').filter(|part| !part.is_empty()).collect();
    for part in relative.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

fn resolves(tree: &Tree, file: &str, path: &str) -> bool {
    let folder = file.rsplit_once('/').map_or("", |(folder, _)| folder);
    let path = path.trim_end_matches('/');
    if join(folder, path).is_some_and(|joined| tree.contains(&joined)) {
        return true;
    }
    // GitHub Actions local action references (`uses: ./.github/...`) resolve from the
    // repository root rather than relative to `.github/workflows/`.
    if file.starts_with(".github/workflows/") {
        if let Some(from_root) = path.strip_prefix("./") {
            if join("", from_root).is_some_and(|joined| tree.contains(&joined)) {
                return true;
            }
        }
    }
    !path.starts_with("./")
        && !path.starts_with("../")
        && join("", path).is_some_and(|joined| tree.contains(&joined))
}

fn is_placeholder(token: &str) -> bool {
    token.contains("NNNN") || token.contains("XXXX")
}

/// Whether a token found in running text names a path this check owns.
fn is_checked_mention(token: &str) -> bool {
    let mut bare = token;
    while let Some(rest) = bare.strip_prefix("../").or_else(|| bare.strip_prefix("./")) {
        bare = rest;
    }
    if ["docs/", "research/", ".github/"]
        .iter()
        .any(|prefix| bare.starts_with(prefix))
    {
        return true;
    }
    let Some(stem) = token.strip_suffix(".md") else {
        return false;
    };
    if token.contains('/') {
        return true;
    }
    !stem.is_empty()
        && stem
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// Paths a file mentions that do not exist, as `file:line: path`.
fn missing_in(tree: &Tree, file: &str, text: &str) -> Vec<String> {
    let token = Regex::new(r"[A-Za-z0-9_./-]+").expect("token pattern");
    let link = Regex::new(r"\]\(([^)\s]+)\)").expect("link pattern");
    let markdown = file.ends_with(".md");
    let mut missing = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let mut report = |path: &str| {
            let exempt = NOT_REPO_PATHS
                .iter()
                .any(|(source, mention, _)| *source == file && *mention == path);
            let entry = format!("{file}:{}: {path}", index + 1);
            if !exempt && !resolves(tree, file, path) && !missing.contains(&entry) {
                missing.push(entry);
            }
        };
        for found in token.find_iter(line) {
            let before = line[..found.start()].chars().next_back();
            let after = line[found.end()..].chars().next();
            if before.is_some_and(|c| ":@~$\\*{}%".contains(c))
                || after.is_some_and(|c| "*{<@$".contains(c))
            {
                continue;
            }
            let path = found.as_str().trim_end_matches('.');
            if path.starts_with('/') || is_placeholder(path) || !is_checked_mention(path) {
                continue;
            }
            report(path);
        }
        if markdown {
            for target in link.captures_iter(line) {
                let target = target[1].split('#').next().unwrap_or_default();
                if target.is_empty()
                    || target.contains("://")
                    || target.starts_with("mailto:")
                    || target.starts_with('/')
                    || is_placeholder(target)
                {
                    continue;
                }
                report(target);
            }
        }
    }
    missing
}

#[test]
fn every_mentioned_repository_path_exists() {
    let root = workspace_root();
    let files = tracked_files(&root);
    let tree = Tree::new(&files);
    let mut missing = Vec::new();
    let mut checked = 0;
    for file in &files {
        if is_lock_file(file)
            || UNCHECKED_SOURCES
                .iter()
                .any(|(folder, _)| file.starts_with(folder))
        {
            continue;
        }
        let Some(text) = text_of(&root, file) else {
            continue;
        };
        checked += 1;
        missing.extend(missing_in(&tree, file, &text));
    }
    assert!(checked > 500, "only {checked} files were read");
    for (source, mention, _) in NOT_REPO_PATHS {
        let text = text_of(&root, source).unwrap_or_default();
        assert!(
            text.contains(mention),
            "{source} no longer mentions {mention}: drop it from NOT_REPO_PATHS"
        );
    }
    assert!(
        missing.is_empty(),
        "paths mentioned but not in the repository:\n{}",
        missing.join("\n")
    );
}

#[test]
fn the_scanner_sees_paths_and_skips_what_is_not_one() {
    let tree = Tree::new(&[
        "README.md".to_string(),
        "docs/api.md".to_string(),
        "crates/a/src/lib.rs".to_string(),
    ]);
    let gone = concat!("docs", "/gone.md");
    let text = [
        format!("See {gone} and docs/api.md and README.md."),
        format!("[guide](../../../{gone}) [api](../../../docs/api.md#auth)"),
        concat!(
            "RULES",
            ".md, https://example.com/docs/x.md, docs/**, docs/{name}.md"
        )
        .to_string(),
        "k.radius.md, value.md, release.yml@refs/tags/v1, docs/decisions/NNNN-title.md".to_string(),
        concat!("[x](../../../docs/api.md) [y](../../../docs/", "old.md)").to_string(),
    ]
    .join("\n");
    let found = missing_in(&tree, "crates/a/src/lib.rs", &text);
    assert_eq!(
        found,
        vec![
            format!("crates/a/src/lib.rs:1: {gone}"),
            format!("crates/a/src/lib.rs:2: ../../../{gone}"),
            concat!("crates/a/src/lib.rs:3: RULES", ".md").to_string(),
            concat!("crates/a/src/lib.rs:5: ../../../docs/", "old.md").to_string(),
        ]
    );
    let markdown = missing_in(&tree, "docs/api.md", "[a](api.md) [b](gone.md) [c](#top)");
    assert_eq!(markdown, vec!["docs/api.md:1: gone.md".to_string()]);
}
