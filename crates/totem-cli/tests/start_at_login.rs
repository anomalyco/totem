//! `deploy/macos/start-at-login.sh` writes the launchd agent that starts the hub at login, and
//! removes it. These tests run the real script with a throwaway `HOME` and stand-ins for
//! `launchctl` and `pgrep` first on `PATH`, so nothing is loaded into the real launchd and no
//! running hub is touched. The stand-in `launchctl` remembers whether the agent is loaded, the
//! way launchd answers `launchctl print`.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const LABEL: &str = "com.github.anomalyco.totem";

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/macos/start-at-login.sh")
        .canonicalize()
        .expect("deploy/macos/start-at-login.sh exists")
}

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new(name: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root = std::env::temp_dir().join(format!("totem-login-{name}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(root.join("home")).expect("home");
        fs::create_dir_all(root.join("bin")).expect("bin");
        let calls = root.join("calls");
        let loaded = root.join("loaded");
        write_exec(
            &root.join("bin/launchctl"),
            &format!(
                "#!/bin/sh\necho \"$*\" >> '{calls}'\ncase $1 in\n  print) [ -e '{loaded}' ] ;;\n  bootstrap) touch '{loaded}' ;;\n  bootout) rm -f '{loaded}' ;;\nesac\n",
                calls = calls.display(),
                loaded = loaded.display()
            ),
        );
        write_exec(
            &root.join("bin/pgrep"),
            "#!/bin/sh\n[ -n \"$FAKE_RUNNING\" ] || exit 1\necho \"$FAKE_RUNNING\"\n",
        );
        write_exec(&root.join("bin/totemd"), "#!/bin/sh\nexit 0\n");
        Self { root }
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    fn plist(&self) -> PathBuf {
        self.home().join(format!("Library/LaunchAgents/{LABEL}.plist"))
    }

    fn calls(&self) -> String {
        fs::read_to_string(self.root.join("calls")).unwrap_or_default()
    }

    fn run(&self, args: &[&str], running: Option<&str>) -> Output {
        let mut command = Command::new("bash");
        command
            .arg(script())
            .args(args)
            .env_clear()
            .env("HOME", self.home())
            .env("PATH", format!("{}:/usr/bin:/bin", self.root.join("bin").display()))
            .current_dir(self.home());
        if let Some(pid) = running {
            command.env("FAKE_RUNNING", pid);
        }
        command.output().expect("bash runs")
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write_exec(path: &Path, body: &str) {
    fs::write(path, body).expect("write stand-in");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn uid() -> String {
    let out = Command::new("id").arg("-u").output().expect("id -u");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[test]
fn it_writes_an_agent_that_runs_totemd_at_login_and_loads_it() {
    let sandbox = Sandbox::new("install");
    let out = sandbox.run(&[], None);
    assert!(out.status.success(), "{}", text(&out));

    let plist = fs::read_to_string(sandbox.plist()).expect("the agent is written");
    let totemd = sandbox.root.join("bin/totemd");
    let log = sandbox.home().join("Library/Logs/totem/totemd.log");
    for expected in [
        format!("<string>{LABEL}</string>"),
        format!("<string>{}</string>", totemd.display()),
        "<key>RunAtLoad</key>\n    <true/>".to_owned(),
        "<key>SuccessfulExit</key>\n        <false/>".to_owned(),
        format!("<key>StandardOutPath</key>\n    <string>{}</string>", log.display()),
    ] {
        assert!(plist.contains(&expected), "the agent should hold {expected:?}:\n{plist}");
    }
    assert!(sandbox.home().join("Library/Logs/totem").is_dir());
    assert_eq!(
        sandbox.calls().lines().last(),
        Some(format!("bootstrap gui/{} {}", uid(), sandbox.plist().display()).as_str())
    );
    assert!(text(&out).contains("The hub starts now and at every login"));

    // On a Mac, the plist is one launchd accepts.
    if Path::new("/usr/bin/plutil").exists() {
        let lint = Command::new("/usr/bin/plutil").arg("-lint").arg(sandbox.plist()).output().expect("plutil");
        assert!(lint.status.success(), "{}", text(&lint));
    }
}

#[test]
fn running_it_again_reloads_the_agent_with_its_own_hub_stopped_first() {
    let sandbox = Sandbox::new("again");
    assert!(sandbox.run(&[], None).status.success());
    let out = sandbox.run(&[], None);
    assert!(out.status.success(), "{}", text(&out));
    let calls: Vec<String> = sandbox.calls().lines().map(str::to_owned).collect();
    let domain = format!("gui/{}", uid());
    let bootout = calls.iter().position(|c| *c == format!("bootout {domain}/{LABEL}"));
    let last_bootstrap = calls.iter().rposition(|c| c.starts_with("bootstrap "));
    assert!(bootout.is_some() && bootout < last_bootstrap, "{calls:?}");
    assert!(text(&out).contains("Stopped the hub started at login"));
}

#[test]
fn it_refuses_while_a_hub_started_by_hand_is_running() {
    let sandbox = Sandbox::new("busy");
    let out = sandbox.run(&[], Some("4242"));
    assert!(!out.status.success());
    let said = text(&out);
    assert!(said.contains("a hub is already running (process 4242)"), "{said}");
    assert!(said.contains("pkill -x totemd"), "{said}");
    assert!(!sandbox.plist().exists());
    assert!(!sandbox.calls().contains("bootstrap"));
}

#[test]
fn remove_stops_the_hub_and_deletes_the_agent_and_keeps_the_log() {
    let sandbox = Sandbox::new("remove");
    assert!(sandbox.run(&[], None).status.success());
    let log_dir = sandbox.home().join("Library/Logs/totem");
    let out = sandbox.run(&["--remove"], None);
    assert!(out.status.success(), "{}", text(&out));
    assert!(!sandbox.plist().exists());
    assert!(log_dir.is_dir());
    assert!(sandbox.calls().lines().any(|c| c == format!("bootout gui/{}/{LABEL}", uid())));
    assert!(text(&out).contains("the hub no longer starts at login"));

    // Removing when nothing is set up is not an error.
    assert!(sandbox.run(&["--remove"], None).status.success());
}

#[test]
fn it_says_how_to_install_totemd_when_it_is_missing() {
    let sandbox = Sandbox::new("missing");
    fs::remove_file(sandbox.root.join("bin/totemd")).expect("remove stand-in");
    let out = sandbox.run(&[], None);
    assert!(!out.status.success());
    assert!(text(&out).contains("cargo install --locked --path crates/totem-daemon"));
    assert!(!sandbox.plist().exists());
}

#[test]
fn an_unknown_option_is_a_usage_error() {
    let sandbox = Sandbox::new("usage");
    let out = sandbox.run(&["--uninstall"], None);
    assert_eq!(out.status.code(), Some(2));
    assert!(sandbox.calls().is_empty());
}
