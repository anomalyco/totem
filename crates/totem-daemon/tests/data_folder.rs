//! Every file the hub writes lives in its data folder, wherever the hub was started from.
//!
//! A path the configuration leaves out follows `[daemon] data_dir`; a relative path written in
//! the file is read from the folder the file is in, never from the folder the hub was started
//! in. A hub that has run before, with its data where an older version kept it, finds it there
//! and moves it into the data folder once, saying so.

use std::path::{Path, PathBuf};

use totem_daemon::config::DaemonConfig;
use totem_daemon::locate;

fn temp(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("totem-data-folder-{tag}-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("folder");
    std::fs::write(path, text).expect("write");
}

#[test]
fn the_state_database_and_the_vault_follow_the_data_folder() {
    let dir = temp("defaults");
    let data = dir.join("data");
    let config_path = dir.join("totem.toml");
    write(
        &config_path,
        &format!(
            "[daemon]\ndata_dir = \"{}\"\n\n[vault]\nenabled = true\n\n[homekit_controller]\nenabled = false\n",
            data.display()
        ),
    );
    let config = DaemonConfig::load_with_env(&config_path, |_| None).expect("valid");
    assert_eq!(config.daemon.state_db, data.join("state.db"));
    assert_eq!(config.vault.as_ref().expect("vault").path, data.join("vault.bin"));
    assert_eq!(
        config.homekit_controller.as_ref().expect("controller").pairing_store_path,
        data.join("homekit-controller-pairings.json")
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn relative_paths_are_read_from_the_folder_the_file_is_in() {
    let dir = temp("relative");
    let config_path = dir.join("conf").join("totem.toml");
    write(
        &config_path,
        "[daemon]\ndata_dir = \"home-data\"\nroot_token_file = \"keys/token\"\n\n\
         [vault]\nenabled = true\npath = \"sealed/vault.bin\"\n\n\
         [recorder]\nenabled = true\ndb_path = \"history.db\"\n",
    );
    let config = DaemonConfig::load_with_env(&config_path, |_| None).expect("valid");
    let base = dir.join("conf");
    assert_eq!(config.daemon.data_dir, base.join("home-data"));
    assert_eq!(config.daemon.state_db, base.join("home-data").join("state.db"));
    assert_eq!(config.daemon.root_token_file, Some(base.join("keys/token")));
    assert_eq!(config.vault.as_ref().expect("vault").path, base.join("sealed/vault.bin"));
    assert_eq!(
        config.recorder.as_ref().expect("recorder").db_path,
        Some(base.join("history.db"))
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn an_empty_configuration_keeps_its_data_next_to_the_file() {
    let dir = temp("empty");
    let config_path = dir.join("totem.toml");
    write(&config_path, "");
    let config = DaemonConfig::load_with_env(&config_path, |_| None).expect("valid");
    assert_eq!(config.daemon.data_dir, dir.join("totem-data"));
    assert_eq!(config.daemon.state_db, dir.join("totem-data").join("state.db"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn data_left_where_an_older_hub_kept_it_is_moved_into_the_data_folder_once() {
    let dir = temp("earlier");
    let started_in = dir.join("started-here");
    let data = dir.join("data");
    let config_path = dir.join("totem.toml");
    write(
        &config_path,
        &format!("[daemon]\ndata_dir = \"{}\"\n\n[vault]\nenabled = true\n", data.display()),
    );
    // Where an older hub started from `started_in` kept its state and vault.
    write(&started_in.join("totem-data/state.db"), "state");
    write(&started_in.join("totem-data/vault.db"), "vault");
    let config = DaemonConfig::load_with_env(&config_path, |_| None).expect("valid");

    let found = locate::earlier_data(&config_path, &config, &started_in);
    assert_eq!(found.len(), 2, "{found:?}");
    let moved = locate::move_earlier_data(&found).expect("moved");
    assert_eq!(moved.len(), 2);
    assert_eq!(std::fs::read_to_string(data.join("state.db")).expect("state"), "state");
    assert_eq!(std::fs::read_to_string(data.join("vault.bin")).expect("vault"), "vault");
    assert!(!started_in.join("totem-data/state.db").exists());
    let notice = locate::moved_notice(&moved);
    assert!(notice.contains(&data.join("state.db").display().to_string()), "{notice}");
    // Nothing left to move the second time.
    assert!(locate::earlier_data(&config_path, &config, &started_in).is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn data_already_in_the_data_folder_is_never_replaced() {
    let dir = temp("both");
    let started_in = dir.join("started-here");
    let data = dir.join("data");
    let config_path = dir.join("totem.toml");
    write(&config_path, &format!("[daemon]\ndata_dir = \"{}\"\n", data.display()));
    write(&started_in.join("totem-data/state.db"), "old");
    write(&data.join("state.db"), "current");
    let config = DaemonConfig::load_with_env(&config_path, |_| None).expect("valid");
    let found = locate::earlier_data(&config_path, &config, &started_in);
    assert_eq!(found.len(), 1);
    assert!(found[0].both_exist(), "{found:?}");
    let moved = locate::move_earlier_data(&found).expect("nothing to move");
    assert!(moved.is_empty());
    assert_eq!(std::fs::read_to_string(data.join("state.db")).expect("state"), "current");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_database_that_may_be_open_elsewhere_is_not_moved() {
    let dir = temp("open");
    let started_in = dir.join("started-here");
    let data = dir.join("data");
    let config_path = dir.join("totem.toml");
    write(&config_path, &format!("[daemon]\ndata_dir = \"{}\"\n", data.display()));
    write(&started_in.join("totem-data/state.db"), "old");
    write(&started_in.join("totem-data/state.db-wal"), "log");
    let config = DaemonConfig::load_with_env(&config_path, |_| None).expect("valid");
    let found = locate::earlier_data(&config_path, &config, &started_in);
    let err = locate::move_earlier_data(&found).expect_err("refused");
    assert!(err.contains("Fix:") && err.contains("state.db"), "{err}");
    assert!(started_in.join("totem-data/state.db").exists());
    assert!(!data.join("state.db").exists());
    let _ = std::fs::remove_dir_all(dir);
}
