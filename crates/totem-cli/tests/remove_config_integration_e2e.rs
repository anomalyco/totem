//! `totem integrations remove` for an integration set up in the hub's totem.toml says so at
//! once, instead of asking for `--yes` and then refusing the command it suggested.

use std::path::PathBuf;
use std::process::{Output, Stdio};

use tokio::process::Command;
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonOptions, DaemonRuntime};

const ROOT_TOKEN: &str = "totem_cli_remove_config_e2e_token_0123456789";

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn totem(url: &str, home: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_totem"))
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("TOTEM_URL", url)
        .env("TOTEM_TOKEN", ROOT_TOKEN)
        .current_dir(home)
        .stdin(Stdio::null())
        .output()
        .await
        .expect("totem runs")
}

#[tokio::test]
async fn removing_an_integration_set_up_in_totem_toml_says_where_to_change_it_without_asking_for_yes() {
    let scratch = Scratch(std::env::temp_dir().join(format!("totem-cli-remove-config-{}", uuid::Uuid::now_v7())));
    let home = scratch.0.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let dir = scratch.0.display();
    let text = format!(
        r#"
[daemon]
bus_id = "cli-remove-config-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

[sun]
latitude = 52.37
longitude = 4.89
"#
    );
    let config = DaemonConfig::from_toml_str_with_env(&text, |name| {
        (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .expect("fixture config");
    let daemon = DaemonRuntime::start_with_options(config, DaemonOptions::default())
        .await
        .expect("hub starts");
    let url = format!("http://{}", daemon.http_addr());

    for args in [
        &["integrations", "remove", "sun"][..],
        &["integrations", "remove", "sun", "--yes"][..],
    ] {
        let output = totem(&url, &home, args).await;
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.status.code(), Some(1), "{args:?}: {said}");
        assert!(said.contains("totem.toml"), "{args:?}: {said}");
        assert!(said.contains("[sun]"), "names the section to change: {said}");
        assert!(!said.contains("--yes"), "never suggests a command that will be refused: {said}");
    }
    drop(daemon);
}
