//! `totemd access` with a data folder the hub may not write to says so in plain words, every
//! time, and never the database's own error.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Home(PathBuf);

impl Home {
    fn data(&self) -> PathBuf {
        self.0.join("data")
    }

    fn config(&self) -> PathBuf {
        self.0.join("totem.toml")
    }

    fn totemd(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_totemd"))
            .arg("--config")
            .arg(self.config())
            .args(args)
            .env("HOME", &self.0)
            .env_remove("TOTEM_CONFIG")
            .current_dir(&self.0)
            .output()
            .expect("run totemd")
    }
}

fn set_tree_mode(dir: &Path, dirs: u32, files: u32) {
    for entry in std::fs::read_dir(dir).expect("list").flatten() {
        let path = entry.path();
        if path.is_dir() {
            set_tree_mode(&path, dirs, files);
        } else {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(files)).expect("mode");
        }
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(dirs)).expect("mode");
}

impl Drop for Home {
    fn drop(&mut self) {
        if self.data().exists() {
            set_tree_mode(&self.data(), 0o700, 0o600);
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn said(output: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

#[test]
fn minting_access_into_a_read_only_data_folder_is_refused_in_plain_words_every_time() {
    let home = Home(std::env::temp_dir().join(format!("totem-access-read-only-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&home.0);
    std::fs::create_dir_all(home.data()).expect("data folder");
    std::fs::write(
        home.config(),
        format!(
            "[daemon]\nbus_id = \"ro\"\ndata_dir = \"{}\"\nstate_db = \"{}\"\n\n[vault]\nenabled = false\n",
            home.data().display(),
            home.data().join("state.db").display()
        ),
    )
    .expect("config");
    let first = home.totemd(&["access", "mint", "--id", "/principals/alex", "--role", "family", "--name", "Alex"]);
    assert!(first.status.success(), "{}", said(&first));

    set_tree_mode(&home.data(), 0o500, 0o400);
    for n in 0..3 {
        let id = format!("/principals/ro{n}");
        let refused = home.totemd(&["access", "mint", "--id", &id, "--role", "guest", "--name", "RO"]);
        let words = said(&refused);
        assert_eq!(refused.status.code(), Some(1), "{words}");
        assert!(words.contains("may not write to its data folder"), "{words}");
        assert!(words.contains(&home.data().display().to_string()), "{words}");
        assert!(words.contains("Nothing was changed"), "{words}");
        for internal in ["adapter", "readonly database", "sqlite", "WAL", "Thing"] {
            assert!(!words.contains(internal), "{internal}: {words}");
        }
    }
}
