//! The exit codes `totem --help` documents (0 done, 1 failed, 2 usage, 3 can't reach the hub,
//! 4 not allowed, 5 not found), and the sentence each failure says, for the mistakes a
//! person or a script makes on the command line.

use std::path::{Path as FsPath, PathBuf};
use std::process::{Output, Stdio};

use serde_json::Value;
use tokio::process::Command;
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_cli_exit_codes_token_0123456789abcdef";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("totem-cli-exit-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(dir.join("home")).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let text = format!(
        r#"
[daemon]
bus_id = "cli-exit-codes"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"
"#
    );
    DaemonConfig::from_toml_str_with_env(&text, |name| (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string()))
        .expect("fixture config")
}

/// Runs `totem` with nothing but a scratch home: no address, no token.
async fn totem(scratch: &Scratch, args: &[&str]) -> Output {
    let home = scratch.0.join("home");
    Command::new(env!("CARGO_BIN_EXE_totem"))
        .args(args)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .current_dir(&home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await
        .expect("totem runs")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn error_of(out: &Output) -> Value {
    let value: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}{}", text(&out.stdout), text(&out.stderr)));
    value["error"].clone()
}

#[tokio::test]
async fn a_usage_mistake_says_what_is_missing_and_exits_2() {
    let scratch = Scratch::new();
    for (args, says) in [
        (vec!["--json", "approvals", "allow"], "<ID>"),
        (vec!["--json", "on"], "<DEVICE>"),
        (vec!["--json", "dev", "request"], "--path"),
    ] {
        let out = totem(&scratch, &args).await;
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", text(&out.stdout));
        let error = error_of(&out);
        let message = error["message"].as_str().unwrap();
        assert!(message.contains(says), "{args:?}: {message}");
        assert!(!message.contains(":."), "{args:?}: {message}");
    }
    // A command group with no command names the commands it has, never its description.
    for args in [vec!["--json", "dev"], vec!["dev"]] {
        let out = totem(&scratch, &args).await;
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}{}", text(&out.stdout), text(&out.stderr));
    }
    let error = error_of(&totem(&scratch, &["--json", "dev"]).await);
    let message = error["message"].as_str().unwrap();
    assert!(message.starts_with("Say which command to run"), "{message}");
    assert!(message.contains("totem dev --help"), "{message}");

    // `totem dev adapter` keeps its own codes, as `totem --help` says.
    let out = totem(&scratch, &["dev", "adapter", "verify", "--no-such-flag"]).await;
    assert_eq!(out.status.code(), Some(64));
    let help = text(&totem(&scratch, &["--help"]).await.stdout);
    assert!(help.contains("totem dev adapter"), "{help}");
}

#[tokio::test]
async fn a_config_file_that_is_not_there_is_said_plainly() {
    let scratch = Scratch::new();
    let out = totem(&scratch, &["--config", "/no/such/totem.toml", "status"]).await;
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    let said = text(&out.stderr);
    assert!(said.contains("/no/such/totem.toml"), "{said}");
    assert!(!said.contains("Can't reach the hub"), "{said}");
}

#[tokio::test]
async fn an_address_with_a_password_is_never_repeated() {
    let scratch = Scratch::new();
    let out = totem(&scratch, &["--url", "http://alice:hunter2@127.0.0.1:9/", "status"]).await;
    assert_eq!(out.status.code(), Some(2));
    let said = text(&out.stderr);
    assert!(!said.contains("hunter2"), "{said}");
    assert!(said.contains("A hub address has no user name or password in it"), "{said}");
    assert!(said.contains("\"http://127.0.0.1:9\""), "the address to give instead: {said}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn not_found_is_5_and_a_wrong_address_is_not_a_version_problem() {
    let scratch = Scratch::new();
    let daemon: RunningDaemon = DaemonRuntime::start(config(&scratch.0)).await.expect("hub starts");
    let url = format!("http://{}", daemon.http_addr());

    let out = totem(
        &scratch,
        &["--url", &url, "--token", ROOT_TOKEN, "--json", "dev", "request", "--path", "/nope", "--schema", "switch@1", "--payload", "{}"],
    )
    .await;
    assert_eq!(out.status.code(), Some(5), "{}", text(&out.stdout));
    assert_eq!(error_of(&out)["code"], "unknown_path");

    let with_path = format!("{url}/foo");
    let out = totem(&scratch, &["--url", &with_path, "--token", ROOT_TOKEN, "status"]).await;
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    let said = text(&out.stderr);
    assert!(said.contains("not a hub address"), "{said}");
    assert!(!said.contains("version"), "{said}");
    drop(daemon);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_of_the_hub_has_settings_to_read_never_not_found() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let scratch = Scratch::new();
    let daemon: RunningDaemon = DaemonRuntime::start(config(&scratch.0)).await.expect("hub starts");
    let mut stream = tokio::net::TcpStream::connect(daemon.http_addr()).await.unwrap();
    let request = format!(
        "GET /v1/integrations/discovery/settings HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {ROOT_TOKEN}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.unwrap();
    let answer = text(&answer);
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{answer}");
    let shown: Value = serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {answer}"));
    assert_eq!(shown["id"], "discovery", "{shown}");
    assert_eq!(shown["source"], "config_file", "{shown}");
    assert_eq!(shown["values"], serde_json::json!({}), "{shown}");
    drop(daemon);
}
