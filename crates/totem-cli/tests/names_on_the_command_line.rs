//! Any name a hub keeps can be given on the command line: a routine called `--yes`, and a scene
//! removed by name like a room or a routine.

use clap::Parser;
use totem_cli::cli::Cli;

fn parsed(words: &[&str]) -> String {
    match Cli::try_parse_from(words) {
        Ok(cli) => format!("{cli:?}"),
        Err(err) => panic!("{words:?}: {}", err.render()),
    }
}

#[test]
fn a_routine_can_be_named_like_an_option() {
    let cli = parsed(&["totem", "routines", "add", "At sunset, turn on Lamp", "--name=--yes", "--yes"]);
    assert!(cli.contains("name: Some(\"--yes\")"), "{cli}");
    assert!(cli.contains("yes: true"), "{cli}");
}

#[test]
fn a_scene_can_be_removed_by_name() {
    let cli = parsed(&["totem", "scenes", "remove", "Film", "night"]);
    assert!(cli.contains("Remove"), "{cli}");
}
