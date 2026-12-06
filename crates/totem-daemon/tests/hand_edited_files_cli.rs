//! `totemd check` reads every file the hub will read, `config/` included, with the code the
//! hub runs at start: each problem names the file, the line where the format gives one and
//! the problem in one sentence, and the exit status is non-zero when the hub cannot use a
//! file. Before, check said "Configuration OK" and exited 0 for a broken `home.toml`, a folder
//! in place of `rooms.toml` or a broken integration file, and left out an integration file it
//! could not read.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Home {
    dir: PathBuf,
}

impl Home {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("totem-hand-{tag}-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(dir.join("data/config/flows")).expect("temp dir");
        std::fs::create_dir_all(dir.join("data/integrations")).expect("integrations dir");
        Self { dir }
    }

    fn data(&self) -> PathBuf {
        self.dir.join("data")
    }

    fn config(&self) -> PathBuf {
        let path = self.dir.join("totem.toml");
        std::fs::write(
            &path,
            format!(
                "[daemon]\nbus_id = \"hand\"\nbind_addr = \"127.0.0.1:18899\"\ndata_dir = \"{}\"\n",
                self.data().display()
            ),
        )
        .expect("write config");
        path
    }

    fn check(&self, config: &Path) -> Output {
        Command::new(env!("CARGO_BIN_EXE_totemd"))
            .arg("--config")
            .arg(config)
            .arg("check")
            .env("HOME", &self.dir)
            .env_remove("TOTEM_CONFIG")
            .current_dir(&self.dir)
            .output()
            .expect("run totemd")
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn a_broken_home_file_is_named_with_its_line_and_check_fails() {
    let home = Home::new("home");
    let config = home.config();
    std::fs::write(home.data().join("config/home.toml"), "name = \"Home\"\nnaem = \"typo\"\n").expect("home");

    let output = home.check(&config);
    let said = text(&output);

    assert_ne!(output.status.code(), Some(0), "{said}");
    assert!(said.contains(&format!("Problem in {}", home.data().join("config/home.toml").display())), "{said}");
    assert!(said.contains("line 2"), "{said}");
    assert!(said.contains("naem"), "{said}");
    assert!(!said.contains("Configuration OK"), "{said}");
}

#[test]
fn a_folder_in_place_of_rooms_is_reported_never_skipped() {
    let home = Home::new("rooms");
    let config = home.config();
    std::fs::create_dir_all(home.data().join("config/rooms.toml")).expect("folder");

    let output = home.check(&config);
    let said = text(&output);

    assert_ne!(output.status.code(), Some(0), "{said}");
    assert!(said.contains("rooms.toml"), "{said}");
    assert!(said.contains("folder"), "{said}");
    assert!(said.contains("No room"), "{said}");
    assert!(home.data().join("config/rooms.toml").is_dir());
}

#[test]
fn a_broken_routine_file_is_named_and_check_fails() {
    let home = Home::new("flow");
    let config = home.config();
    std::fs::write(home.data().join("config/flows/late.toml"), "id = \"late\"\n").expect("flow");

    let output = home.check(&config);
    let said = text(&output);

    assert_ne!(output.status.code(), Some(0), "{said}");
    assert!(said.contains("flows/late.toml"), "{said}");
}

#[test]
fn an_integration_file_the_hub_cannot_use_fails_check_under_its_own_name() {
    let home = Home::new("helpers");
    let config = home.config();
    let file = home.data().join("integrations/helpers.toml");
    std::fs::write(&file, "[helpers]\nenabld = true\n").expect("helpers");

    let output = home.check(&config);
    let said = text(&output);

    assert_ne!(output.status.code(), Some(0), "{said}");
    assert!(said.contains(&format!("Problem in {}", file.display())), "{said}");
    assert!(said.contains("line 2"), "{said}");
}

#[test]
fn an_integration_file_that_is_a_folder_is_reported() {
    let home = Home::new("helpers-folder");
    let config = home.config();
    std::fs::create_dir_all(home.data().join("integrations/helpers.toml")).expect("folder");

    let output = home.check(&config);
    let said = text(&output);

    assert_ne!(output.status.code(), Some(0), "{said}");
    assert!(said.contains("helpers.toml"), "{said}");
    assert!(said.contains("folder"), "{said}");
}

#[test]
fn kept_copies_are_listed_until_they_are_removed() {
    let home = Home::new("kept");
    let config = home.config();
    let copy = home.data().join("config/home.toml.kept-2026-01-02-030405");
    std::fs::write(&copy, "name = \"Mine\"\n").expect("kept");

    let output = home.check(&config);
    let said = text(&output);
    assert_eq!(output.status.code(), Some(0), "{said}");
    assert!(said.contains(&copy.display().to_string()), "{said}");

    std::fs::remove_file(&copy).expect("remove");
    let said = text(&home.check(&config));
    assert!(!said.contains("Copies the hub kept"), "{said}");
}

#[test]
fn an_empty_totem_toml_says_the_defaults_are_in_use_and_where_the_data_is() {
    let home = Home::new("empty");
    let config = home.dir.join("totem.toml");
    std::fs::write(&config, "").expect("empty");

    let output = home.check(&config);
    let said = text(&output);

    assert_eq!(output.status.code(), Some(0), "{said}");
    assert!(said.contains("has no settings"), "{said}");
    assert!(said.contains("defaults"), "{said}");
    assert!(said.contains("8787"), "{said}");
    assert_eq!(std::fs::read(&config).expect("file"), b"", "check never writes the file");
}
