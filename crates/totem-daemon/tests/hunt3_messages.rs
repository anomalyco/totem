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
