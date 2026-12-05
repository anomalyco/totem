//! Finding the configuration file, and writing one on first run.
//!
//! Lookup order: `--config <path>`, `$TOTEM_CONFIG`, `./totem.toml`,
//! `/etc/totem/totem.toml`, `~/.config/totem/totem.toml`. When none exists, plain
//! `totemd` writes a starter configuration to `~/.config/totem/totem.toml` with its data in
//! `~/.local/share/totem`.

use std::path::{Path, PathBuf};

use crate::config::DaemonConfig;

/// Environment variable naming the configuration file.
pub const CONFIG_ENV: &str = "TOTEM_CONFIG";

/// System-wide configuration file.
pub const SYSTEM_CONFIG: &str = "/etc/totem/totem.toml";

/// How a configuration file was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// `--config`.
    Flag,
    /// `$TOTEM_CONFIG`.
    Env,
    /// One of the default locations.
    Default,
}

/// Result of a lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Located {
    /// A configuration file exists here.
    Found(PathBuf, Origin),
    /// No file exists in any default location.
    Missing {
        /// Every place that was checked, in order.
        searched: Vec<PathBuf>,
    },
}

/// The places to look, given the inputs. Pure, so the order is unit tested.
pub fn candidates(home: Option<&Path>) -> Vec<PathBuf> {
    let mut list = vec![PathBuf::from("totem.toml"), PathBuf::from(SYSTEM_CONFIG)];
    if let Some(home) = home {
        list.push(home.join(".config").join("totem").join("totem.toml"));
    }
    list
}

/// Finds the configuration file.
///
/// An explicit `--config` or `$TOTEM_CONFIG` that does not exist is an error: the person
/// asked for that file, so silently using another would be surprising.
pub fn locate(
    flag: Option<&Path>,
    env: Option<&Path>,
    home: Option<&Path>,
    exists: impl Fn(&Path) -> bool,
) -> Result<Located, String> {
    if let Some(path) = flag {
        return if exists(path) {
            Ok(Located::Found(path.to_path_buf(), Origin::Flag))
        } else {
            Err(format!(
                "the configuration file {} does not exist. Fix: check the path given to \
                 --config, or run `totemd init --output {}` to create it",
                path.display(),
                path.display()
            ))
        };
    }
    if let Some(path) = env.filter(|path| !path.as_os_str().is_empty()) {
        return if exists(path) {
            Ok(Located::Found(path.to_path_buf(), Origin::Env))
        } else {
            Err(format!(
                "{CONFIG_ENV} points to {}, which does not exist. Fix: correct {CONFIG_ENV} \
                 or unset it",
                path.display()
            ))
        };
    }
    let searched = candidates(home);
    for path in &searched {
        if exists(path) {
            return Ok(Located::Found(path.clone(), Origin::Default));
        }
    }
    Ok(Located::Missing { searched })
}

/// Finds the configuration using the real environment and filesystem.
pub fn locate_from_env(flag: Option<&Path>) -> Result<Located, String> {
    let env = std::env::var_os(CONFIG_ENV).map(PathBuf::from);
    let home = home_dir();
    locate(flag, env.as_deref(), home.as_deref(), Path::exists)
}

/// The user's home folder, from `$HOME`.
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
}

/// Where a first run writes its configuration and data.
pub fn first_run_paths(home: &Path) -> (PathBuf, PathBuf) {
    (
        home.join(".config").join("totem").join("totem.toml"),
        home.join(".local").join("share").join("totem"),
    )
}

/// Writes a starter configuration at `config_path` pointing at `data_dir`.
///
/// Refuses to overwrite an existing file.
pub fn write_starter_config(config_path: &Path, data_dir: &Path) -> Result<(), String> {
    let template = DaemonConfig::default_template(&data_dir.to_string_lossy());
    crate::access::write_new_private_file(config_path, template.trim_end().as_bytes())
}

/// Error text when no configuration exists and none can be created.
pub fn missing_message(searched: &[PathBuf]) -> String {
    let list = searched
        .iter()
        .map(|path| format!("    {}", path.display()))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "no configuration file found. Looked in:\n{list}\n  Fix: run `totemd` once to create \
         one, run `totemd init`, or pass --config <path>"
    )
}

/// Writes the address a running hub answers on into its lock file in `data_dir`.
///
/// Tools on this machine read it back with [`running_hub_address`], so they can still find the
/// hub when its configuration file has since been changed or broken.
pub fn record_running_address(data_dir: &Path, url: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(data_dir.join(crate::runtime::HUB_LOCK_FILE))?;
    file.write_all(format!("{url}\n").as_bytes())
}

/// The address of the hub running with `data_dir`, when one is running and has said where.
pub fn running_hub_address(data_dir: &Path) -> Option<String> {
    if !crate::runtime::hub_is_running(data_dir) {
        return None;
    }
    let text = std::fs::read_to_string(data_dir.join(crate::runtime::HUB_LOCK_FILE)).ok()?;
    let url = text.lines().next()?.trim();
    (url.starts_with("http://") || url.starts_with("https://")).then(|| url.to_string())
}

/// Where a hub may keep its data and its token file, read as far as possible from a
/// configuration file that does not load, then the default data folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubPathsGuess {
    /// A data folder the hub may be using.
    pub data_dir: PathBuf,
    /// The access-token file that goes with it.
    pub token_file: PathBuf,
}

/// Best guesses at a hub's data folder for a configuration file that does not load, so a
/// running hub can still be found. Values that cannot be read plainly are skipped.
pub fn guess_hub_paths(config_path: &Path) -> Vec<HubPathsGuess> {
    let mut guesses = Vec::new();
    let daemon = std::fs::read_to_string(config_path)
        .ok()
        .and_then(|text| text.parse::<toml::Table>().ok())
        .and_then(|table| table.get("daemon").and_then(|d| d.as_table()).cloned());
    let plain_path = |key: &str| {
        daemon
            .as_ref()
            .and_then(|d| d.get(key))
            .and_then(|value| value.as_str())
            .filter(|value| !value.contains('$') && !value.trim().is_empty())
            .map(PathBuf::from)
    };
    let token_file = plain_path("root_token_file");
    if let Some(data_dir) = plain_path("data_dir") {
        guesses.push(HubPathsGuess {
            token_file: token_file
                .clone()
                .unwrap_or_else(|| data_dir.join(crate::access::ACCESS_TOKEN_FILE)),
            data_dir,
        });
    }
    if let Some(home) = home_dir() {
        let data_dir = first_run_paths(&home).1;
        if !guesses.iter().any(|guess| guess.data_dir == data_dir) {
            guesses.push(HubPathsGuess {
                token_file: token_file
                    .unwrap_or_else(|| data_dir.join(crate::access::ACCESS_TOKEN_FILE)),
                data_dir,
            });
        }
    }
    guesses
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_broken_configuration_still_names_its_data_folder() {
        let dir = std::env::temp_dir().join(format!("totem-locate-guess-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let config = dir.join("totem.toml");
        std::fs::write(
            &config,
            "[daemon]\nbind_addr = \"127.0.0.1:oops\"\ndata_dir = \"/srv/totem\"\n",
        )
        .expect("write");
        let guesses = guess_hub_paths(&config);
        assert_eq!(
            guesses.first(),
            Some(&HubPathsGuess {
                data_dir: PathBuf::from("/srv/totem"),
                token_file: PathBuf::from("/srv/totem/access-token"),
            })
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_running_hub_can_be_found_through_its_lock_file() {
        let dir = std::env::temp_dir().join(format!("totem-locate-lock-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        assert_eq!(running_hub_address(&dir), None);
        let lock = crate::runtime::acquire_hub_lock(&dir).expect("lock");
        record_running_address(&dir, "http://127.0.0.1:18803").expect("record");
        assert_eq!(running_hub_address(&dir).as_deref(), Some("http://127.0.0.1:18803"));
        drop(lock);
        assert_eq!(running_hub_address(&dir), None, "a stopped hub is not running");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn lookup_follows_the_documented_order() {
        let home = Path::new("/home/someone");
        let all = |_: &Path| true;
        assert_eq!(
            locate(Some(Path::new("a.toml")), Some(Path::new("b.toml")), Some(home), all),
            Ok(Located::Found(PathBuf::from("a.toml"), Origin::Flag))
        );
        assert_eq!(
            locate(None, Some(Path::new("b.toml")), Some(home), all),
            Ok(Located::Found(PathBuf::from("b.toml"), Origin::Env))
        );
        assert_eq!(
            locate(None, None, Some(home), all),
            Ok(Located::Found(PathBuf::from("totem.toml"), Origin::Default))
        );
        let only_system = |path: &Path| path == Path::new(SYSTEM_CONFIG);
        assert_eq!(
            locate(None, None, Some(home), only_system),
            Ok(Located::Found(PathBuf::from(SYSTEM_CONFIG), Origin::Default))
        );
        let only_user = |path: &Path| path.starts_with(home);
        assert_eq!(
            locate(None, None, Some(home), only_user),
            Ok(Located::Found(
                home.join(".config/totem/totem.toml"),
                Origin::Default
            ))
        );
    }

    #[test]
    fn nothing_found_lists_every_place_searched() {
        let none = |_: &Path| false;
        let located = locate(None, None, Some(Path::new("/home/someone")), none).expect("ok");
        let Located::Missing { searched } = located else {
            panic!("expected Missing");
        };
        assert_eq!(searched.len(), 3);
        let text = missing_message(&searched);
        assert!(text.contains("/etc/totem/totem.toml"));
        assert!(text.contains("Fix:"));
    }

    #[test]
    fn an_explicit_path_that_is_missing_is_an_error() {
        let none = |_: &Path| false;
        let err = locate(Some(Path::new("nope.toml")), None, None, none).expect_err("missing");
        assert!(err.contains("nope.toml") && err.contains("Fix:"), "{err}");
        let err = locate(None, Some(Path::new("env.toml")), None, none).expect_err("missing");
        assert!(err.contains(CONFIG_ENV), "{err}");
        // An empty $TOTEM_CONFIG is treated as unset.
        assert!(locate(None, Some(Path::new("")), None, none).is_ok());
    }

    #[test]
    fn first_run_writes_a_valid_config_that_needs_no_environment() {
        let dir = std::env::temp_dir().join(format!("totem-locate-{}", uuid::Uuid::now_v7()));
        let (config_path, data_dir) = first_run_paths(&dir);
        write_starter_config(&config_path, &data_dir).expect("written");
        let config = DaemonConfig::load_with_env(&config_path, |_| None).expect("valid");
        assert_eq!(config.daemon.data_dir, data_dir);
        assert!(write_starter_config(&config_path, &data_dir).is_err(), "never overwrites");
        let _ = std::fs::remove_dir_all(dir);
    }
}
