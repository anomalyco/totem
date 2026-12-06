//! `totemd check` mentions what interrupted restores of the hub's data folder left beside it.
//!
//! A `totemd backup restore --replace` that is stopped part way leaves the half-built new home
//! in a `.restoring` folder beside its target. The next restore of the same folder removes
//! such leftovers; until then `check` says they are there and how much they hold.

use std::path::PathBuf;
use std::process::Command;

struct Home(PathBuf);

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn check_mentions_folders_left_by_interrupted_restores() {
    let home = Home(std::env::temp_dir().join(format!("totem-check-leftovers-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&home.0);
    let data = home.0.join("data");
    std::fs::create_dir_all(&data).expect("data folder");
    let config = home.0.join("totem.toml");
    std::fs::write(
        &config,
        format!("[daemon]\nbus_id = \"check\"\ndata_dir = \"{}\"\n\n[vault]\nenabled = false\n", data.display()),
    )
    .expect("config");
    let leftover = home.0.join(".data.restoring.40306-1796533052263855000-0");
    std::fs::create_dir_all(&leftover).expect("leftover");
    std::fs::write(leftover.join("state.db"), vec![0_u8; 2048]).expect("leftover file");

    let output = Command::new(env!("CARGO_BIN_EXE_totemd"))
        .arg("--config")
        .arg(&config)
        .arg("check")
        .env("HOME", &home.0)
        .env_remove("TOTEM_CONFIG")
        .current_dir(&home.0)
        .output()
        .expect("run totemd");
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{said}{}", String::from_utf8_lossy(&output.stderr));
    let note = said
        .lines()
        .find(|line| line.contains(".data.restoring.40306-1796533052263855000-0"))
        .unwrap_or_else(|| panic!("no mention of the leftover: {said}"));
    assert!(note.contains("interrupted restore"), "{note}");
    assert!(note.contains("2.0 KB"), "{note}");
    assert!(leftover.exists(), "check only says so; it removes nothing");
}
