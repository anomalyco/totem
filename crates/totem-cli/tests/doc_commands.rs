//! Every `totem` command shown in a shell block of `README.md` or `docs/` parses with the
//! real command-line definitions, so a renamed or removed command fails the build instead of
//! a person following the docs. Nothing is run: the words go to the same parser `totem` uses.
//! (`totemd` commands are checked the same way in `crates/totem-daemon/tests/example_configs.rs`.)

use std::path::{Path, PathBuf};

use clap::Parser;
use totem_cli::cli::Cli;

#[path = "support/doc_shell.rs"]
mod doc_shell;

use doc_shell::shell_commands;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").canonicalize().expect("workspace root")
}

fn markdown_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            markdown_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "md") {
            out.push(path);
        }
    }
}

/// Parses a documented command with `totem`'s own definitions. Help is a successful parse.
fn totem_parses(words: &[String]) -> Result<(), String> {
    match Cli::try_parse_from(words) {
        Ok(_) => Ok(()),
        Err(err) if !err.use_stderr() => Ok(()),
        Err(err) => Err(err.render().to_string().lines().next().unwrap_or("").to_string()),
    }
}

#[test]
fn every_documented_totem_command_parses() {
    let root = workspace_root();
    let mut files = vec![root.join("README.md")];
    markdown_files(&root.join("docs"), &mut files);
    files.sort();
    let mut checked = 0;
    let mut failures = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).expect("readable doc");
        let shown = file.strip_prefix(&root).unwrap_or(file).display().to_string();
        for command in shell_commands(&text, "totem") {
            checked += 1;
            if let Err(err) = totem_parses(&command.words) {
                failures.push(format!("{shown}:{}: `{}`: {err}", command.line, command.words.join(" ")));
            }
        }
    }
    assert!(checked >= 30, "expected the docs to show totem commands, found {checked}");
    assert!(failures.is_empty(), "documented totem commands that do not parse:\n{}", failures.join("\n"));
}

#[test]
fn a_totem_command_that_does_not_exist_fails_the_check() {
    let words = |line: &str| shell_commands(&format!("```sh\n{line}\n```\n"), "totem").remove(0).words;
    assert!(totem_parses(&words("totem integrations add sun --set latitude=52.37 --set longitude=4.90")).is_ok());
    assert!(totem_parses(&words("totem integrations add <id> --set host=<bridge address>")).is_ok());
    assert!(totem_parses(&words("totem integrations install sun")).is_err());
    assert!(totem_parses(&words("totem integrations remove sun --force")).is_err());
    assert!(totem_parses(&words("totem arm sideways")).is_err());
}
