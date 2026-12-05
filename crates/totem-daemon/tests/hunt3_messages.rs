//! Messages and checks a person meets when something in the hub's own setup is wrong: each says
//! what is wrong, in plain words, where it is, and what to do.

use std::path::PathBuf;

use totem_daemon::config::DaemonConfig;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("totem-hunt3-{tag}-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("temporary directory");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(raw: &str) -> Result<DaemonConfig, String> {
    DaemonConfig::from_toml_str_with_env(raw, |name| {
        (name == "TOTEM_ROOT_TOKEN").then(|| "totem_hunt3_root_token_0123456789abcdef".to_string())
    })
    .map_err(|err| totem_daemon::config_report::explain(&err).problem)
}

/// A data folder that is a file, or that sits inside a file, is refused by `totemd check` and
/// by the hub's start, saying so, and the hub never starts on it.
#[tokio::test]
async fn a_data_folder_that_is_a_file_is_refused_by_check_and_start() {
    let dir = TempDir::new("data-file");
    let file = dir.0.join("notadir");
    std::fs::write(&file, "x").unwrap();
    for (what, data_dir) in [("the folder itself", file.clone()), ("a folder inside it", file.join("data"))] {
        let raw = format!(
            "[daemon]\nbus_id = \"x\"\nbind_addr = \"127.0.0.1:0\"\ndata_dir = \"{}\"\nroot_token = \"${{TOTEM_ROOT_TOKEN}}\"\n",
            data_dir.display()
        );
        let config = config(&raw).expect("the file itself reads");
        let err = config.check_folders_are_folders().expect_err(&format!("{what}: a data folder in a file passed the check"));
        let problem = totem_daemon::config_report::explain(&err).problem;
        assert!(problem.contains("data_dir"), "{what}: {problem}");
        assert!(problem.contains(&format!("{} is a file, not a folder", file.display())), "{what}: {problem}");
        let started = totem_daemon::runtime::DaemonRuntime::start(config).await;
        let refused = started.err().map(|err| err.to_string()).unwrap_or_default();
        assert!(refused.contains("is a file, not a folder"), "{what}: the hub started, or said: {refused}");
        assert!(!refused.contains("os error"), "{what}: {refused}");
    }
}

/// A value of the wrong kind names the line it is on and says, in plain words, what it must be.
#[test]
fn a_wrong_value_names_its_line_and_what_it_must_be() {
    let dir = TempDir::new("wrong-values");
    for (line, wanted) in [
        ("bind_addr = 18803", "an address with a port in quotes"),
        ("bind_addr = \"127.0.0.1\"", "an address with a port"),
        ("log_format = \"xml\"", "\"xml\" is not one of the choices: human or json"),
    ] {
        let path = dir.0.join("totem.toml");
        std::fs::write(
            &path,
            format!("# A comment\n\n[daemon]\nbus_id = \"x\"\ndata_dir = \"{}\"\n{line}\n", dir.0.display()),
        )
        .unwrap();
        let err = DaemonConfig::load_with_env(&path, |_| None).expect_err(line);
        let text = totem_daemon::config_report::render(&path, &err);
        assert!(text.contains("line 6"), "{line}: no line number: {text}");
        assert!(text.contains(wanted), "{line}: {text}");
        for jargon in ["invalid type", "unknown variant", "syntax", "`"] {
            assert!(!text.contains(jargon), "{line}: {jargon:?} in {text}");
        }
    }
}

/// What a backup says it contains names the scenes and the access tokens it keeps (and
/// restores), not only the routines.
#[test]
fn a_backup_says_it_keeps_the_scenes_and_access_tokens() {
    use totem_adapter_flow::SceneSpec;
    use totem_adapter_state::{PrincipalRole, StateStorage, StateStore};
    use totem_daemon::backup::{create_encrypted_backup, describe_contents, BackupCreateRequest, BackupKdfParams};

    let dir = TempDir::new("backup-contents");
    let db = dir.0.join("state.db");
    {
        let store = StateStore::open(&StateStorage::SqliteFile(db.clone())).unwrap();
        let scene: SceneSpec = serde_json::from_value(serde_json::json!({ "id": "evening", "name": "Evening" })).unwrap();
        store.upsert_scene(&scene).unwrap();
        store
            .mint_principal(totem_core::PrincipalId::new("/principals/alex").unwrap(), PrincipalRole::Family, "Alex")
            .unwrap();
    }
    let request = BackupCreateRequest {
        config_path: None,
        rooms_path: None,
        state_db_path: Some(db),
        active_flows: Vec::new(),
        vault_path: None,
        homekit_pairing_path: None,
        extra_key_files: Vec::new(),
        kdf_params: BackupKdfParams::new(4_096, 1, 1).unwrap(),
    };
    let manifest = create_encrypted_backup(&request, b"a long enough passphrase", &dir.0.join("home.totembackup")).unwrap();
    let said = describe_contents(&manifest);
    assert!(said.contains("1 scene"), "{said}");
    assert!(said.contains("1 access token"), "{said}");
}

/// A saved secret that cannot be opened (the vault key is not the one that sealed it, or the
/// record was changed) says so in plain words, naming the setting as the file does.
#[test]
fn a_saved_secret_that_cannot_be_opened_says_so_in_plain_words() {
    let err = totem_adapter_vault::VaultError::Crypto(
        "AEAD authentication failed (wrong passphrase or tampered record)".to_string(),
    );
    let said = totem_daemon::runtime::secret_problem("mqtt.password", &err);
    assert!(said.starts_with("[mqtt] password"), "{said}");
    assert!(said.contains("could not be opened"), "{said}");
    for jargon in ["AEAD", "cryptographic", "tampered", "passphrase", "mqtt.password"] {
        assert!(!said.contains(jargon), "{jargon:?} in {said}");
    }
}
