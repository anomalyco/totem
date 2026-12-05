//! A configuration file the person names (`--config` or `TOTEM_CONFIG`) is used, or the command
//! fails. It never falls back to the hub found through `$HOME`.
//!
//! Before, `totem --config <file with a mistake> off "Porch light"` printed the problem, then
//! turned the light off on the hub in `$HOME` and exited 0: a typo sent a command to another
//! home.

use std::path::Path;
use std::process::Output;

use tokio::process::Command;
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::DaemonRuntime;

async fn totem(home: &Path, env_config: Option<&Path>, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_totem"));
    command
        .args(args)
        .env("HOME", home)
        .env_remove("TOTEM_URL")
        .env_remove("TOTEM_TOKEN")
        .env_remove("TOTEM_CONFIG")
        .current_dir(home);
    if let Some(path) = env_config {
        command.env("TOTEM_CONFIG", path);
    }
    command.output().await.expect("run totem")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_named_configuration_never_falls_back_to_the_hub_in_home() {
    let home = std::env::temp_dir().join(format!("totem-named-config-{}", uuid::Uuid::now_v7()));
    let (home_config, home_data) = totem_daemon::locate::first_run_paths(&home);
    std::fs::create_dir_all(home_config.parent().expect("parent")).expect("config folder");
    std::fs::write(
        &home_config,
        format!(
            "[daemon]\nbus_id = \"home-hub\"\nbind_addr = \"127.0.0.1:0\"\ndata_dir = \"{}\"\nlog_level = \"warn\"\n",
            home_data.display()
        ),
    )
    .expect("write the home configuration");
    let daemon = DaemonRuntime::start(DaemonConfig::load(&home_config).expect("valid config"))
        .await
        .expect("the hub in $HOME starts");
    totem_daemon::locate::record_running_address(
        &home_data,
        &totem_daemon::banner::open_url(daemon.http_addr()),
    )
    .expect("record the address");
    // The home configuration names the address the hub got.
    let text = std::fs::read_to_string(&home_config).expect("read");
    std::fs::write(&home_config, text.replace("127.0.0.1:0", &daemon.http_addr().to_string()))
        .expect("write the address");

    // Another home's configuration, with a mistake in it.
    let other = home.join("other");
    std::fs::create_dir_all(&other).expect("other folder");
    let broken = other.join("totem.toml");
    std::fs::write(
        &broken,
        format!(
            "[daemon]\nbind_addr = \"127.0.0.1:oops\"\ndata_dir = \"{}\"\n",
            other.join("data").display()
        ),
    )
    .expect("write the broken configuration");
    let flag = broken.display().to_string();
    let folder = other.display().to_string();
    let missing = other.join("missing.toml").display().to_string();

    for (label, output, names) in [
        ("--config <broken>", totem(&home, None, &["--config", &flag, "status"]).await, flag.as_str()),
        ("TOTEM_CONFIG=<broken>", totem(&home, Some(&broken), &["status"]).await, flag.as_str()),
        ("--config <folder>", totem(&home, None, &["--config", &folder, "status"]).await, folder.as_str()),
        ("--config <missing>", totem(&home, None, &["--config", &missing, "status"]).await, missing.as_str()),
    ] {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(2), "{label}: it stops\n{stdout}\n{stderr}");
        assert!(stderr.contains(names), "{label}: it names the file: {stderr}");
        assert!(stderr.contains("Fix"), "{label}: it says what to do: {stderr}");
        assert!(!stdout.contains("Running"), "{label}: it never reports the hub in $HOME: {stdout}");
    }

    // Without a named file, the hub in $HOME is found as before.
    let plain = totem(&home, None, &["status"]).await;
    assert!(plain.status.success(), "{}", String::from_utf8_lossy(&plain.stderr));

    daemon.shutdown().await.expect("the hub stops");
    let _ = std::fs::remove_dir_all(&home);
}
