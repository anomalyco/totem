//! Every option `totem` takes has its line in `docs/cli.md`: a line that names the command and
//! the option together, like "`totem watch --limit 20`". The options are read from the real
//! command-line definitions, so an option added without its line fails the build, and the page
//! cannot drift from the command. The developer tools under `totem dev` are listed by
//! `totem dev --help` instead, as the page says. (`totemd` is checked the same way in
//! `crates/totem-daemon/tests/cli_page_options.rs`.)

use std::path::Path;

use clap::CommandFactory;
use totem_cli::cli::Cli;

/// `(command words, --option)` for every long option of every command under `cmd`.
fn options(cmd: &clap::Command, words: &mut Vec<String>, out: &mut Vec<(String, String)>) {
    for arg in cmd.get_arguments() {
        if arg.is_hide_set() {
            continue;
        }
        let Some(long) = arg.get_long() else {
            continue;
        };
        if matches!(long, "help" | "version") {
            continue;
        }
        out.push((words.join(" "), format!("--{long}")));
    }
    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() || sub.get_name() == "help" || (words.len() == 1 && sub.get_name() == "dev") {
            continue;
        }
        words.push(sub.get_name().to_owned());
        options(sub, words, out);
        words.pop();
    }
}

/// Whether some line of `page` names `command` and `option` together. An option every command
/// takes (`totem --json`) is named with `totem` alone.
fn has_line(page: &str, command: &str, option: &str) -> bool {
    page.lines().any(|line| {
        line.contains(command)
            && line
                .match_indices(option)
                .any(|(at, _)| !line[at + option.len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '-'))
    })
}

#[test]
fn every_totem_option_has_its_line_in_the_command_line_page() {
    let page = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("docs").join("cli.md"))
        .expect("docs/cli.md");
    let mut found = Vec::new();
    options(&Cli::command(), &mut vec!["totem".to_owned()], &mut found);
    assert!(found.len() > 20, "the command line was read: {found:?}");
    let missing: Vec<String> = found
        .iter()
        .filter(|(command, option)| {
            // A global option is shown on the bare command; a command's own on its words.
            let global = command == "totem";
            !has_line(&page, command, option) && !(global && has_line(&page, "totem ", option))
        })
        .map(|(command, option)| format!("{command} {option}"))
        .collect();
    assert!(
        missing.is_empty(),
        "docs/cli.md has no line for these options; add one naming the command and the option:\n{}",
        missing.join("\n")
    );
}
