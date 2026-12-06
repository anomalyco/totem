//! A backup holds everything the hub needs to come back, wherever its configuration puts it,
//! and says exactly what it holds. When it cannot take something the hub needs, it fails
//! loudly and writes nothing.
//!
//! Before, with `state_db` outside the data folder and no database there yet, `totemd backup
//! create` said "Backup saved" and exited 0 with an archive that held only `totem.toml`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::DaemonRuntime;

const PASSPHRASE: &str = "a backup passphrase of some length";

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(label: &str) -> Scratch {
    let dir = std::env::temp_dir().join(format!("totemd-backup-complete-{label}-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("scratch");
    Scratch(dir)
}

/// A configuration that puts the state database and the vault outside the data folder.
fn write_config(dir: &Path) -> PathBuf {
    let file = dir.join("cfg").join("totem.toml");
    std::fs::create_dir_all(file.parent().expect("parent")).expect("config folder");
    std::fs::create_dir_all(dir.join("state")).expect("state folder");
    std::fs::create_dir_all(dir.join("secrets")).expect("vault folder");
    std::fs::write(
        &file,
        format!(
            "[daemon]\nbus_id = \"backup-complete\"\nbind_addr = \"127.0.0.1:0\"\n\
             data_dir = \"{data}\"\nstate_db = \"{state}\"\nlog_level = \"warn\"\n\n\
             [vault]\nenabled = true\npath = \"{vault}\"\n",
            data = dir.join("data").display(),
            state = dir.join("state").join("state.db").display(),
            vault = dir.join("secrets").join("vault.bin").display(),
        ),
    )
    .expect("write config");
    file
}

fn totemd(dir: &Path, config: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_totemd"))
        .arg("--config")
        .arg(config)
        .args(args)
        .args(["--passphrase-env", "TOTEM_BACKUP_COMPLETE_TEST"])
        .env("TOTEM_BACKUP_COMPLETE_TEST", PASSPHRASE)
        .env("HOME", dir)
        .env_remove("TOTEM_CONFIG")
        .output()
        .expect("run totemd")
}

fn said(output: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

#[test]
fn a_backup_without_the_state_database_the_configuration_names_fails_and_writes_nothing() {
    let dir = scratch("missing");
    let config = write_config(&dir.0);
    let archive = dir.0.join("b.totembak");
    let made = totemd(&dir.0, &config, &["backup", "create", "--output", archive.to_str().unwrap()]);
    let words = said(&made);
    assert!(!made.status.success(), "{words}");
    assert!(!words.contains("Backup saved"), "{words}");
    assert!(words.contains(&dir.0.join("state").join("state.db").display().to_string()), "{words}");
    assert!(!archive.exists(), "no archive is written");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_takes_the_state_and_vault_from_where_the_configuration_puts_them() {
    let dir = scratch("configured");
    let config_file = write_config(&dir.0);
    let config = DaemonConfig::load_with_env(&config_file, |_| None).expect("configuration");
    let daemon = DaemonRuntime::start(config).await.expect("the hub starts");
    daemon.shutdown().await.expect("the hub stops");

    let archive = dir.0.join("b.totembak");
    let made = totemd(&dir.0, &config_file, &["backup", "create", "--output", archive.to_str().unwrap()]);
    let words = said(&made);
    assert!(made.status.success(), "{words}");
    for part in ["devices", "vault", "vault.key"] {
        assert!(words.contains(part), "the backup says it holds {part}: {words}");
    }

    let restored = dir.0.join("restored");
    let back = totemd(
        &dir.0,
        &config_file,
        &["backup", "restore", "--archive", archive.to_str().unwrap(), "--target-dir", restored.to_str().unwrap()],
    );
    assert!(back.status.success(), "{}", said(&back));
    for file in ["totem.toml", "state.db", "vault.bin", "keys/vault.key"] {
        assert!(restored.join(file).is_file(), "{file} is restored: {}", said(&back));
    }
}
