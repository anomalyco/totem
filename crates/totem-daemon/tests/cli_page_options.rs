//! Every option `totemd` takes has its line in `docs/cli.md`: a line that names the command and
//! the option together, like "`totemd token --raw`". The options are read from `totemd`'s own
//! help, command by command, so an option added without its line fails the build and the page
//! cannot drift from the command. (`totem` is checked the same way in
//! `crates/totem-cli/tests/cli_page_options.rs`.)

use std::path::Path;
use std::process::Command;

/// `totemd <words> --help`, as text.
fn help(words: &[String]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_totemd"))
        .args(words)
        .arg("--help")
        .env_remove("TOTEM_CONFIG")
        .output()
        .expect("totemd runs");
    assert!(output.status.success(), "totemd {} --help", words.join(" "));
    String::from_utf8(output.stdout).expect("text")
}

/// The long option each entry of the `Options:` section starts with. An entry is a line
/// indented a little (`  -o, --output <PATH>`); deeper lines continue a description.
fn section(text: &str, name: &str) -> Vec<String> {
    let mut inside = false;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim_end() == name {
            inside = true;
            continue;
        }
        if inside {
            if !line.starts_with(' ') {
                if line.trim().is_empty() {
                    continue;
                }
                break;
            }
            let indent = line.len() - line.trim_start().len();
            if indent > 8 || !line.trim_start().starts_with('-') {
                continue;
            }
            let entry = line.trim_start().split("  ").next().unwrap_or_default();
            if let Some(long) = entry.split([' ', ',']).find(|w| w.starts_with("--")) {
                out.push(long.to_owned());
            }
        }
    }
    out
}

fn commands(text: &str) -> Vec<String> {
    let mut inside = false;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim_end() == "Commands:" {
            inside = true;
            continue;
        }
        if inside {
            if !line.starts_with("  ") {
                break;
            }
            if let Some(word) = line.split_whitespace().next() {
                if word != "help" {
                    out.push(word.to_owned());
                }
            }
        }
    }
    out
}

fn long_options(text: &str) -> Vec<String> {
    section(text, "Options:")
        .into_iter()
        .filter(|w| w.starts_with("--") && w != "--help" && w != "--version")
        .collect()
}

/// `(command words, --option)` for every command under `words`, without the options every
/// command takes (`global`), which are named once on `totemd` itself.
fn walk(words: &mut Vec<String>, global: &[String], out: &mut Vec<(String, String)>) {
    let text = help(words);
    for option in long_options(&text) {
        if words.is_empty() || !global.contains(&option) {
            out.push((format!("totemd {}", words.join(" ")).trim_end().to_owned(), option));
        }
    }
    for sub in commands(&text) {
        words.push(sub);
        walk(words, global, out);
        words.pop();
    }
}

/// Whether some line of `page` names `command` and `option` together.
fn has_line(page: &str, command: &str, option: &str) -> bool {
    page.lines().any(|line| {
        line.contains(command)
            && line
                .match_indices(option)
                .any(|(at, _)| !line[at + option.len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '-'))
    })
}

#[test]
fn every_totemd_option_has_its_line_in_the_command_line_page() {
    let page = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("docs").join("cli.md"))
        .expect("docs/cli.md");
    let global = long_options(&help(&[]));
    let mut found = Vec::new();
    walk(&mut Vec::new(), &global, &mut found);
    assert!(found.len() > 10, "the command line was read: {found:?}");
    let missing: Vec<String> = found
        .iter()
        .filter(|(command, option)| !has_line(&page, command, option))
        .map(|(command, option)| format!("{command} {option}"))
        .collect();
    assert!(
        missing.is_empty(),
        "docs/cli.md has no line for these options; add one naming the command and the option:\n{}",
        missing.join("\n")
    );
}
