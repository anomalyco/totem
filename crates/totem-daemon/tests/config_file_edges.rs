//! Odd configuration files each get a plain message naming the file and the fix, and odd but
//! valid ones (a byte-order mark, Windows line endings, an empty file) just work.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use totem_daemon::config::{DaemonConfig, MAX_CONFIG_BYTES};
use totem_daemon::config_report;

fn temp(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("totem-config-edges-{tag}-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

/// The message `totemd` shows for `path`, or `None` when it loads.
fn report(path: &Path) -> Option<String> {
    DaemonConfig::load_with_env(path, |_| None)
        .err()
        .map(|err| config_report::render(path, &err))
}

fn totemd(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_totemd"))
        .args(args)
        .env("HOME", home)
        .env_remove("TOTEM_CONFIG")
        .current_dir(cwd)
        .output()
        .expect("run totemd")
}

#[test]
fn a_folder_given_as_the_configuration_names_the_file_to_give_instead() {
    let dir = temp("folder");
    let text = report(&dir).expect("a folder is refused");
    assert!(text.contains(&dir.display().to_string()), "{text}");
    assert!(text.contains("is a folder"), "{text}");
    assert!(text.contains("Fix: give the path of the totem.toml file"), "{text}");
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn an_endless_file_is_refused_without_reading_it_all() {
    let text = report(Path::new("/dev/zero")).expect("refused");
    assert!(text.contains("larger than"), "{text}");
    assert!(text.contains("Fix:"), "{text}");
}

#[test]
fn a_file_over_the_limit_is_refused() {
    let dir = temp("large");
    let path = dir.join("totem.toml");
    let file = std::fs::File::create(&path).expect("create");
    file.set_len(MAX_CONFIG_BYTES + 1).expect("grow");
    let text = report(&path).expect("refused");
    assert!(text.contains("larger than") && text.contains(&path.display().to_string()), "{text}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn text_that_is_not_utf8_says_how_to_save_it() {
    let dir = temp("utf16");
    let path = dir.join("totem.toml");
    // "[daemon]" as UTF-16 with its byte-order mark.
    let mut bytes = vec![0xFF, 0xFE];
    for unit in "[daemon]\n".encode_utf16() {
        bytes.extend(unit.to_le_bytes());
    }
    std::fs::write(&path, bytes).expect("write");
    let text = report(&path).expect("refused");
    assert!(text.contains("not plain UTF-8") && text.contains("Fix: save the file as UTF-8"), "{text}");
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn an_unreadable_file_names_the_file_and_the_fix() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = temp("unreadable");
    let path = dir.join("totem.toml");
    std::fs::write(&path, "[daemon]\n").expect("write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    if std::fs::read(&path).is_ok() {
        // Running as root: every file is readable, so there is nothing to test.
        let _ = std::fs::remove_dir_all(dir);
        return;
    }
    let text = report(&path).expect("refused");
    assert!(text.contains(&path.display().to_string()) && text.contains("permission denied"), "{text}");
    assert!(text.contains("Fix: check that the hub's user can read the file"), "{text}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_byte_order_mark_and_windows_line_endings_are_fine() {
    let dir = temp("bom");
    let path = dir.join("totem.toml");
    std::fs::write(&path, "\u{feff}[daemon]\r\nbus_id = \"home\"\r\nlog_level = \"warn\"\r\n").expect("write");
    let config = DaemonConfig::load_with_env(&path, |_| None).expect("loads");
    assert_eq!(config.daemon.bus_id, "home");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn an_unknown_log_level_is_refused() {
    let dir = temp("level");
    let path = dir.join("totem.toml");
    std::fs::write(&path, "[daemon]\nlog_level = \"verbose\"\n").expect("write");
    let text = report(&path).expect("refused");
    assert!(text.contains("verbose") && text.contains("\"debug\""), "{text}");
    std::fs::write(&path, "[daemon]\nlog_level = \"info,totem_daemon=debug\"\n").expect("write");
    assert_eq!(report(&path), None, "a level per part is still fine");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn init_over_a_folder_does_not_suggest_force() {
    let dir = temp("init");
    let target = dir.join("init");
    std::fs::create_dir_all(&target).expect("folder");
    let out = totemd(&dir, &dir, &["init", "--output", &target.display().to_string()]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("is a folder") && !stderr.contains("--force"), "{stderr}");
    let forced = totemd(&dir, &dir, &["init", "--output", &target.display().to_string(), "--force"]);
    let stderr = String::from_utf8_lossy(&forced.stderr);
    assert_eq!(forced.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("is a folder") && !stderr.contains("os error"), "{stderr}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn check_says_which_of_two_configuration_files_it_used() {
    let home = temp("two");
    let (user_config, _) = totem_daemon::locate::first_run_paths(&home);
    std::fs::create_dir_all(user_config.parent().expect("parent")).expect("folder");
    let here = home.join("work");
    std::fs::create_dir_all(&here).expect("folder");
    let body = |name: &str| {
        format!(
            "[daemon]\nbus_id = \"{name}\"\ndata_dir = \"{}\"\n",
            home.join(name).display()
        )
    };
    std::fs::write(here.join("totem.toml"), body("here")).expect("write");
    std::fs::write(&user_config, body("user")).expect("write");
    let out = totemd(&home, &here, &["check"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("Configuration OK: totem.toml"), "{stdout}");
    assert!(
        stdout.contains(&format!("also found {}, which is not used", user_config.display())),
        "{stdout}"
    );
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn with_no_home_folder_and_no_file_the_message_says_what_to_do() {
    let dir = temp("nohome");
    let out = Command::new(env!("CARGO_BIN_EXE_totemd"))
        .arg("check")
        .env_remove("HOME")
        .env_remove("TOTEM_CONFIG")
        .current_dir(&dir)
        .output()
        .expect("run totemd");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("no configuration file found") && stderr.contains("Fix:"), "{stderr}");
    let _ = std::fs::remove_dir_all(dir);
}
