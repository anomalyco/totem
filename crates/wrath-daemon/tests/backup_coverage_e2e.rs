//! A backup covers every file the hub keeps in its data folder.
//!
//! A real hub is started and made to write what it writes in normal use: its own access token
//! and vault key, a sealed secret, an integration added from the app, a helper switch changed,
//! a room. After it stops, every file in the data folder must be either taken by the backup
//! (`hub_backup_sources`) or named in `LEFT_OUT_OF_BACKUPS` with a reason. A new kind of file
//! the hub starts writing fails this test until the backup takes it or says why it does not.
//!
//! The same holds when the configuration puts the state database, the vault, the activity
//! history and the configuration tree somewhere else: every file the hub writes, wherever it is,
//! is taken or left out with a reason, and the backup names nothing missing.

use std::path::{Path as FsPath, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};
use wrath_daemon::backup::{hub_backup_sources, hub_left_out, LEFT_OUT_OF_BACKUPS};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::DaemonRuntime;

/// The hub's configuration file names only the data folder: every file the hub writes must
/// follow it, whatever folder the hub runs in.
fn config(dir: &FsPath) -> DaemonConfig {
    let file = dir.join("config").join("wrath.toml");
    std::fs::create_dir_all(file.parent().expect("parent")).expect("config folder");
    std::fs::write(
        &file,
        format!(
            "[daemon]\nbus_id = \"backup-coverage\"\nbind_addr = \"127.0.0.1:0\"\n\
             data_dir = \"{}\"\nlog_level = \"warn\"\n\n\
             [vault]\nenabled = true\n\n[recorder]\nenabled = true\n\n[flows]\nenabled = true\n",
            dir.join("data").display()
        ),
    )
    .expect("write config");
    DaemonConfig::load_with_env(&file, |_| None).expect("fixture configuration")
}

fn files_under(root: &FsPath) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("read the data folder").flatten() {
            let path = entry.path();
            if entry.file_type().expect("file type").is_dir() {
                pending.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// `state.db-wal` goes with `state.db`.
fn without_sqlite_side_suffix(path: &FsPath) -> PathBuf {
    let text = path.to_string_lossy();
    for suffix in ["-wal", "-shm", "-journal"] {
        if let Some(base) = text.strip_suffix(suffix) {
            return PathBuf::from(base);
        }
    }
    path.to_path_buf()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_file_the_hub_writes_is_backed_up_or_left_out_with_a_reason() {
    let dir = std::env::temp_dir().join(format!("wrath-backup-coverage-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let config = config(&dir);

    // A sealed secret, under the hub's own vault key.
    let config_file = dir.join("config").join("wrath.toml");
    let value_env = format!("WRATH_BACKUP_COVERAGE_{}", uuid::Uuid::now_v7().simple());
    std::env::set_var(&value_env, "a-device-password");
    wrath_daemon::vault_cli::seal_secret(
        &config_file,
        "/adapters/mqtt",
        "mqtt_pass",
        "password",
        &["127.0.0.1".to_string()],
        Some(&value_env),
    )
    .expect("seal a secret");

    let daemon = DaemonRuntime::start(config.clone()).await.expect("the hub starts");
    let base = format!("http://{}", daemon.http_addr());
    let token = daemon.root_token().to_string();
    let client = reqwest::Client::new();
    let call = |method: reqwest::Method, path: &str, body: Value| {
        client
            .request(method, format!("{base}{path}"))
            .bearer_auth(&token)
            .json(&body)
            .send()
    };

    let added = call(
        reqwest::Method::POST,
        "/v1/integrations/helpers",
        json!({ "values": { "switches": [{ "name": "Porch light" }] } }),
    )
    .await
    .expect("add helpers");
    assert!(added.status().is_success(), "{:?}", added.text().await);
    let room = call(reqwest::Method::POST, "/v1/rooms", json!({ "name": "Porch" }))
        .await
        .expect("add a room");
    assert!(room.status().is_success(), "{:?}", room.text().await);

    // Turn the helper switch on once it is mounted.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let answer: Value = call(
            reqwest::Method::POST,
            "/v1/requests",
            json!({ "path": "/helpers/porch-light", "schema": "switch@1",
                    "payload": { "on": true }, "deadline_ms": 5_000 }),
        )
        .await
        .expect("switch request")
        .json()
        .await
        .expect("json");
        if answer.pointer("/outcome/kind/type").and_then(Value::as_str) == Some("response") {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the helper switch never answered: {answer}"
        );
        tokio::task::yield_now().await;
    }
    daemon.shutdown().await.expect("the hub stops");

    let data_dir = &config.daemon.data_dir;
    let covered: Vec<PathBuf> = hub_backup_sources(&config).files();
    // Where each file lives: inside the data folder, never in the folder the hub ran in.
    let mut kept = vec![
        config.daemon.state_db.clone(),
        config.vault.as_ref().expect("vault").path.clone(),
        wrath_daemon::access::vault_key_file(&config),
        wrath_daemon::access::access_token_file(&config).expect("token file"),
        config.homekit_pairing_store(),
    ];
    kept.extend(covered.iter().cloned());
    for file in &kept {
        assert!(
            file.starts_with(data_dir),
            "{} is outside the data folder {}",
            file.display(),
            data_dir.display()
        );
    }
    for file in files_under(&dir) {
        assert!(
            file.starts_with(data_dir) || file.starts_with(dir.join("config")),
            "the hub wrote {} outside its data folder",
            file.display()
        );
    }
    let mut uncovered = Vec::new();
    for file in files_under(data_dir) {
        let base = without_sqlite_side_suffix(&file);
        if covered.contains(&base) {
            continue;
        }
        let relative = base
            .strip_prefix(data_dir)
            .expect("inside the data folder")
            .to_string_lossy()
            .replace('\\', "/");
        let left_out = LEFT_OUT_OF_BACKUPS.iter().any(|(name, reason)| {
            assert!(!reason.trim().is_empty(), "{name} needs a reason");
            match name.strip_suffix('/') {
                Some(folder) => relative.starts_with(&format!("{folder}/")),
                None => relative == *name,
            }
        });
        if !left_out {
            uncovered.push(relative);
        }
    }
    assert!(
        uncovered.is_empty(),
        "the hub wrote files a backup neither takes nor names as left out: {uncovered:?}. \
         Add each to hub_backup_sources, or to LEFT_OUT_OF_BACKUPS with the reason"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A configuration that puts every file it can name outside the data folder.
fn config_elsewhere(dir: &FsPath) -> DaemonConfig {
    let file = dir.join("config").join("wrath.toml");
    std::fs::create_dir_all(file.parent().expect("parent")).expect("config folder");
    for folder in ["state", "secrets", "history", "tree"] {
        std::fs::create_dir_all(dir.join(folder)).expect("folder");
    }
    std::fs::write(
        &file,
        format!(
            "[daemon]\nbus_id = \"backup-coverage-elsewhere\"\nbind_addr = \"127.0.0.1:0\"\n\
             data_dir = \"{data}\"\nstate_db = \"{state}\"\nlog_level = \"warn\"\n\n\
             [vault]\nenabled = true\npath = \"{vault}\"\n\n\
             [recorder]\nenabled = true\ndb_path = \"{recorder}\"\n\n\
             [config]\nroot = \"{tree}\"\n\n[flows]\nenabled = true\n",
            data = dir.join("data").display(),
            state = dir.join("state").join("hub-state.db").display(),
            vault = dir.join("secrets").join("hub-vault.bin").display(),
            recorder = dir.join("history").join("activity.db").display(),
            tree = dir.join("tree").display(),
        ),
    )
    .expect("write config");
    DaemonConfig::load_with_env(&file, |_| None).expect("fixture configuration")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_file_the_hub_writes_where_its_configuration_puts_it_is_backed_up_or_left_out() {
    let dir = std::env::temp_dir().join(format!("wrath-backup-coverage-elsewhere-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let config = config_elsewhere(&dir);

    let daemon = DaemonRuntime::start(config.clone()).await.expect("the hub starts");
    let base = format!("http://{}", daemon.http_addr());
    let token = daemon.root_token().to_string();
    let client = reqwest::Client::new();
    for (path, body) in [
        ("/v1/integrations/helpers", json!({ "values": { "switches": [{ "name": "Porch light" }] } })),
        ("/v1/rooms", json!({ "name": "Porch" })),
    ] {
        let answer = client
            .post(format!("{base}{path}"))
            .bearer_auth(&token)
            .json(&body)
            .send()
            .await
            .expect("request");
        assert!(answer.status().is_success(), "{path}: {:?}", answer.text().await);
    }
    daemon.shutdown().await.expect("the hub stops");

    let sources = hub_backup_sources(&config);
    assert_eq!(sources.require_complete(), Ok(()), "nothing the hub needs is missing");
    let covered = sources.files();
    for wanted in [&config.daemon.state_db, &config.vault.as_ref().expect("vault").path] {
        assert!(covered.contains(wanted), "{} is taken by the backup", wanted.display());
    }
    let left_out = hub_left_out(&config);
    let config_file = dir.join("config").join("wrath.toml");
    let mut uncovered = Vec::new();
    for file in files_under(&dir) {
        let base = without_sqlite_side_suffix(&file);
        if base == config_file || covered.contains(&base) {
            continue;
        }
        let reasoned = left_out.iter().any(|(path, reason)| {
            assert!(!reason.trim().is_empty(), "{} needs a reason", path.display());
            if path.as_os_str().to_string_lossy().ends_with('/') {
                base.starts_with(path)
            } else {
                base == *path
            }
        });
        if !reasoned {
            uncovered.push(file.display().to_string());
        }
    }
    assert!(
        uncovered.is_empty(),
        "the hub wrote files a backup neither takes nor names as left out: {uncovered:?}. \
         Add each to hub_backup_sources, or to hub_left_out with the reason"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn round_trip(dir: &tempfile::TempDir, config: &DaemonConfig) {
    use wrath_daemon::backup::{
        create_encrypted_backup, restore_encrypted_backup_into_folder, BackupCreateRequest, BackupKdfParams,
    };
    let data = &config.daemon.data_dir;
    let sources = hub_backup_sources(config);
    sources.require_complete().unwrap();
    let request = BackupCreateRequest {
        config_path: Some(dir.path().join("config/wrath.toml")),
        rooms_path: sources.rooms_path,
        state_db_path: sources.state_db_path,
        active_flows: Vec::new(),
        vault_path: sources.vault_path,
        homekit_pairing_path: sources.homekit_pairing_path,
        extra_key_files: sources.extra_files,
        kdf_params: BackupKdfParams::new(1024, 1, 1).unwrap(),
    };
    let archive = dir.path().join("home.wrathbak");
    let passphrase = b"fixture archive phrase";
    create_encrypted_backup(&request, passphrase, &archive).unwrap();
    std::fs::rename(data, dir.path().join("original")).unwrap();
    restore_encrypted_backup_into_folder(&archive, passphrase, data, None).unwrap();
}

#[test]
fn encrypted_restore_puts_hub_files_back_at_their_live_paths() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    let data = &config.daemon.data_dir;
    std::fs::create_dir_all(data.join("config/flows")).unwrap();
    rusqlite::Connection::open(&config.daemon.state_db)
        .unwrap()
        .execute_batch("CREATE TABLE fixture (id INTEGER)")
        .unwrap();
    std::fs::write(&config.vault.as_ref().unwrap().path, "vault").unwrap();
    std::fs::write(data.join("vault.key"), "key").unwrap();
    let files = [
        ("helpers.json", "helpers.json"),
        ("energy.json", "energy.json"),
        ("alarm.json", "alarm.json"),
        ("adaptive-lighting.json", "adaptive-lighting.json"),
        ("scheduler.json", "scheduler.json"),
        (
            "homekit-controller-pairings.json",
            "homekit-controller-pairings.json",
        ),
        ("config-home.toml", "config/home.toml"),
        ("config-flow-demo.json", "config/flows/demo.json"),
        ("access-token", "access-token"),
    ];
    for (entry, path) in files {
        std::fs::write(data.join(path), entry).unwrap();
    }

    round_trip(&dir, &config);

    for (entry, path) in files {
        assert_eq!(
            std::fs::read_to_string(data.join(path)).ok().as_deref(),
            Some(entry),
            "{path}"
        );
        assert!(!data.join("keys").join(entry).exists(), "{entry}");
    }
}

#[test]
fn folder_restore_rebases_custom_paths_under_the_data_directory() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let file = dir.path().join("config/wrath.toml");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(
        &file,
        format!(
            "[daemon]\ndata_dir = \"{data}\"\nstate_db = \"{data}/stores/hub.db\"\n\
         [vault]\nenabled = true\npath = \"{data}/stores/secure.bin\"\n\
         [config]\nroot = \"{data}/tree\"\n\
         [[homekit_controllers]]\npairing_store_path = \"{data}/stores/controller.json\"\n",
            data = data.display()
        ),
    )
    .unwrap();
    let config = DaemonConfig::load_with_env(&file, |_| None).unwrap();
    std::fs::create_dir_all(data.join("stores")).unwrap();
    std::fs::create_dir_all(data.join("tree/flows")).unwrap();
    rusqlite::Connection::open(&config.daemon.state_db)
        .unwrap()
        .execute_batch("CREATE TABLE fixture (id INTEGER)")
        .unwrap();
    let files = [
        "stores/secure.bin",
        "stores/controller.json",
        "vault.key",
        "tree/rooms.toml",
        "tree/home.toml",
        "tree/flows/demo.json",
    ];
    for file in files {
        std::fs::write(data.join(file), file).unwrap();
    }
    round_trip(&dir, &config);
    assert!(data.join("stores/hub.db").is_file());
    for file in files {
        assert_eq!(std::fs::read_to_string(data.join(file)).unwrap(), file);
    }
    assert!(!data.join("keys/homekit-controller-pairings-1.json").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bundled_settings_and_vault_survive_an_encrypted_restore() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    let data = &config.daemon.data_dir;
    let hub = DaemonRuntime::start(config.clone()).await.unwrap();
    let response = reqwest::Client::new()
        .post(format!("http://{}/v1/integrations/rachio", hub.http_addr()))
        .bearer_auth(hub.root_token())
        // A newline keeps the test credential from being sent over HTTP.
        .json(&json!({"values": {"api_key": "fixture\nkey"}}))
        .send().await.unwrap();
    assert!(response.status().is_success(), "{:?}", response.text().await);
    hub.shutdown().await.unwrap();

    // An older hub also left an explicit override, private state and JSON settings.
    let source = FsPath::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins/yeelight");
    let local = data.join("plugins/yeelight");
    std::fs::create_dir_all(&local).unwrap();
    let manifest = std::fs::read_to_string(source.join("plugin.toml")).unwrap()
        .replace("name = \"Yeelight\"", "name = \"Local lights\"");
    std::fs::write(local.join("plugin.toml"), &manifest).unwrap();
    std::fs::copy(source.join("codec.js"), local.join("codec.js")).unwrap();
    std::fs::create_dir_all(data.join("plugin-settings")).unwrap();
    std::fs::write(data.join("plugin-settings/yeelight.json"), json!({
        "enabled": false, "values": {"lights": [{"name": "Desk", "host": "192.168.1.22"}]}
    }).to_string()).unwrap();
    std::fs::create_dir_all(data.join("plugin-state")).unwrap();
    std::fs::write(data.join("plugin-state/yeelight.json"), r#"{"key":"01"}"#).unwrap();

    let waiting = data.join("plugins/kasa");
    std::fs::create_dir(&waiting).unwrap();
    for file in ["plugin.toml", "codec.js"] {
        std::fs::copy(source.with_file_name("kasa").join(file), waiting.join(file)).unwrap();
    }
    round_trip(&dir, &config);
    let settings = std::fs::read_to_string(data.join("integrations/rachio.toml")).unwrap();
    assert!(settings.contains("secret://api_key"));
    assert!(!settings.contains("fixture"));
    assert!(!data.join("plugins/rachio").exists());
    assert!(waiting.join("codec.js").is_file());
    assert!(!data.join("integrations/kasa.toml").exists());
    let restored = DaemonConfig::load_with_env(&data.join("wrath.toml"), |_| None).unwrap();
    let hub = DaemonRuntime::start(restored).await.unwrap();
    let principal = wrath_core::PrincipalId::new("/adapters/rachio").unwrap();
    let entry = hub.vault_store().unwrap().get(&principal, "api_key").unwrap().unwrap();
    assert_eq!(entry.value.as_str().unwrap(), "fixture\nkey");
    let settings: Value = reqwest::Client::new()
        .get(format!("http://{}/v1/integrations/rachio/settings", hub.http_addr()))
        .bearer_auth(hub.root_token())
        .send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
    assert_eq!(settings["secrets"]["api_key"]["saved"], true);
    assert_eq!(std::fs::read_to_string(local.join("plugin.toml")).unwrap(), manifest);
    assert!(data.join("integrations/yeelight.toml").is_file());
    assert_eq!(std::fs::read_to_string(data.join("plugin-state/yeelight.json")).unwrap(), r#"{"key":"01"}"#);
    let catalog: Value = reqwest::Client::new()
        .get(format!("http://{}/v1/integrations/catalog", hub.http_addr()))
        .bearer_auth(hub.root_token())
        .send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
    let local = catalog["integrations"].as_array().unwrap().iter().find(|entry| entry["id"] == "yeelight").unwrap();
    assert_eq!(local["name"], "Local lights");
    assert_eq!(local["state"], "added");
    hub.shutdown().await.unwrap();
}
