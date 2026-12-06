//! Integrations added from the app: where their settings live and how they join totem.toml.
//!
//! The hub never rewrites totem.toml: it is the owner's file, may be read-only and holds
//! their comments. Each integration added from the app is one file,
//! `<data_dir>/integrations/<id>.toml`, holding exactly the section a person would write
//! (`homekit_controller.toml` holds `[[homekit_controllers]]`). Files are `0600` in a
//! `0700` folder and are replaced by temp file, fsync and rename, so a crash leaves either
//! the old or the new file.
//!
//! Loading parses totem.toml first, then merges each saved file whose integration has no
//! section there. totem.toml wins: a shadowed file is ignored and logged once. A file that
//! does not parse, or that makes the merged configuration invalid, marks only its own
//! integration failed; totem.toml errors stay fatal as before.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::catalog::section_key;
use crate::config::{ConfigError, DaemonConfig};

/// Folder under the data directory that holds the saved files.
pub const MANAGED_DIR: &str = "integrations";

/// `<data_dir>/integrations`.
pub fn managed_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(MANAGED_DIR)
}

/// `<data_dir>/integrations/<id>.toml`.
pub fn managed_file(data_dir: &Path, id: &str) -> PathBuf {
    managed_dir(data_dir).join(format!("{id}.toml"))
}

macro_rules! single_sections {
    ($($id:literal => $field:ident),* $(,)?) => {
        /// Whether `config` has a section for `id`, turned on or not.
        pub fn has_section(config: &DaemonConfig, id: &str) -> bool {
            match id {
                $($id => config.$field.is_some(),)*
                "homekit_controller" => {
                    config.homekit_controller.is_some() || !config.homekit_controllers.is_empty()
                }
                _ => false,
            }
        }

        /// Whether `id`'s section in `config` is turned on.
        pub fn section_enabled(config: &DaemonConfig, id: &str) -> bool {
            match id {
                $($id => config.$field.as_ref().is_some_and(|section| section.enabled),)*
                "homekit_controller" => config
                    .all_homekit_controllers()
                    .iter()
                    .any(|section| section.enabled),
                _ => false,
            }
        }

        /// Replaces `id`'s section in `to` with the one in `from`.
        fn copy_section(to: &mut DaemonConfig, from: DaemonConfig, id: &str) {
            match from.typed_names.get(id) {
                Some(names) => to.typed_names.insert(id.to_string(), names.clone()),
                None => to.typed_names.remove(id),
            };
            match id {
                $($id => to.$field = from.$field,)*
                "homekit_controller" => {
                    to.homekit_controller = from.homekit_controller;
                    to.homekit_controllers = from.homekit_controllers;
                }
                _ => {}
            }
        }

        /// Removes `id`'s section from `config`.
        pub fn clear_section(config: &mut DaemonConfig, id: &str) {
            config.typed_names.remove(id);
            match id {
                $($id => config.$field = None,)*
                "homekit_controller" => {
                    config.homekit_controller = None;
                    config.homekit_controllers.clear();
                }
                _ => {}
            }
        }
    };
}

single_sections! {
    "weather" => weather,
    "sun" => sun,
    "zwave" => zwave,
    "zigbee" => zigbee,
    "lifx" => lifx,
    "govee" => govee,
    "wiz" => wiz,
    "ble" => ble,
    "insteon" => insteon,
    "ha_bridge" => ha_bridge,
    "esphome" => esphome,
    "mqtt" => mqtt,
    "matter" => matter,
    "hue" => hue,
    "lutron" => lutron,
    "homekit" => homekit,
    "shelly" => shelly,
    "tplink" => tplink,
    "wled" => wled,
    "sonos" => sonos,
    "meross" => meross,
    "sonoff" => sonoff,
    "tuya" => tuya,
    "bambu" => bambu,
    "camera" => camera,
    "ups" => ups,
    "appletv" => appletv,
    "cast" => cast,
    "tv" => tv,
    "frigate" => frigate,
    "solar" => solar,
    "ev" => ev,
    "irrigation" => irrigation,
    "vacuum" => vacuum,
    "hvac" => hvac,
    "unifi" => unifi,
    "media" => media,
    "calendar" => calendar,
    "helpers" => helpers,
}

/// What the hub knows about one saved file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedEntry {
    /// Whether the saved section is turned on.
    pub enabled: bool,
    /// Why the saved settings could not be used, in plain words.
    pub problem: Option<String>,
    /// The names its devices were given, as typed, by `<list>.<id>` ([`NAMES_KEY`]).
    pub names: BTreeMap<String, String>,
}

/// Table of a saved file, beside the integration's section, that keeps the names its devices
/// were given exactly as typed (`"devices.cafe-strip" = "Café Strip"`). The section only holds
/// the ids the hub keeps them by, which names must not change.
pub const NAMES_KEY: &str = "device_names";

/// Splits a saved file into the section alone (as TOML text) and the names kept beside it.
pub fn split_names(raw: &str) -> Result<(String, BTreeMap<String, String>), ConfigError> {
    let mut table: toml::Table = toml::from_str(raw)?;
    let Some(kept) = table.remove(NAMES_KEY) else {
        return Ok((raw.to_string(), BTreeMap::new()));
    };
    let toml::Value::Table(kept) = kept else {
        return Err(ConfigError::Validation(format!("[{NAMES_KEY}] is not a table")));
    };
    let mut names = BTreeMap::new();
    for (key, name) in kept {
        let toml::Value::String(name) = name else {
            return Err(ConfigError::Validation(format!("{NAMES_KEY}.{key} is not a name")));
        };
        names.insert(key, name);
    }
    let section = toml::to_string(&table)
        .map_err(|err| ConfigError::Validation(format!("the file could not be read again: {err}")))?;
    Ok((section, names))
}

/// The merged configuration and what happened to each saved file.
#[derive(Debug, Clone)]
pub struct MergeReport {
    /// totem.toml plus every usable saved file.
    pub config: DaemonConfig,
    /// Every saved file whose integration has no section in totem.toml.
    pub managed: BTreeMap<String, ManagedEntry>,
    /// Saved files ignored because totem.toml sets the same integration.
    pub shadowed: Vec<String>,
}

/// Parses one saved file for `id`.
///
/// The file may hold only that integration's section, so a saved file can never change
/// the hub's own settings or another integration.
pub fn parse_managed<F>(id: &str, raw: &str, lookup: F) -> Result<DaemonConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let (raw, names) = split_names(raw)?;
    let raw = raw.as_str();
    let table: toml::Table = toml::from_str(raw)?;
    let expected = section_key(id);
    if let Some(other) = table.keys().find(|key| key.as_str() != expected) {
        return Err(ConfigError::Validation(format!(
            "the file may only hold [{expected}], but it also has [{other}]"
        )));
    }
    if table.is_empty() {
        return Err(ConfigError::Validation(format!(
            "the file has no [{expected}] section"
        )));
    }
    let mut config = DaemonConfig::parse_unvalidated(raw, lookup)?;
    // `<list>.<id>` -> the name as typed, by the device's id.
    let typed: BTreeMap<String, String> = names
        .into_iter()
        .filter_map(|(key, name)| key.split_once('.').map(|(_, item)| (item.to_string(), name)))
        .collect();
    if !typed.is_empty() {
        config.typed_names.insert(id.to_string(), typed);
    }
    Ok(config)
}

/// `config` with `id`'s section replaced by the one in `fragment`, validated as a whole.
pub fn with_section(
    config: &DaemonConfig,
    id: &str,
    fragment: DaemonConfig,
) -> Result<DaemonConfig, ConfigError> {
    let mut merged = config.clone();
    copy_section(&mut merged, fragment, id);
    merged.validate()?;
    Ok(merged)
}

/// `config` without `id`'s section.
pub fn without_section(config: &DaemonConfig, id: &str) -> DaemonConfig {
    let mut merged = config.clone();
    clear_section(&mut merged, id);
    merged
}

/// Merges `files` (`(id, contents)`) into `base`. Pure: the caller reads the files.
pub fn merge_files<F>(base: &DaemonConfig, files: Vec<(String, String)>, lookup: F) -> MergeReport
where
    F: Fn(&str) -> Option<String> + Copy,
{
    let mut report = MergeReport {
        config: base.clone(),
        managed: BTreeMap::new(),
        shadowed: Vec::new(),
    };
    for (id, raw) in files {
        if has_section(base, &id) {
            report.shadowed.push(id);
            continue;
        }
        let merged = parse_managed(&id, &raw, lookup).and_then(|fragment| {
            let enabled = section_enabled(&fragment, &id);
            with_section(&report.config, &id, fragment).map(|config| (config, enabled))
        });
        let names = split_names(&raw).map(|(_, names)| names).unwrap_or_default();
        let entry = match merged {
            Ok((config, enabled)) => {
                report.config = config;
                ManagedEntry {
                    enabled,
                    problem: None,
                    names,
                }
            }
            Err(err) => ManagedEntry {
                enabled: false,
                problem: Some(problem_text(&err)),
                names,
            },
        };
        report.managed.insert(id, entry);
    }
    report
}

/// One plain sentence for a saved file that could not be used.
pub fn problem_text(err: &ConfigError) -> String {
    let explanation = crate::config_report::explain(err);
    format!(
        "The settings saved from the app or the totem command could not be used: {}",
        explanation.problem
    )
}

/// Reads every saved file in `<data_dir>/integrations/`, for integrations the app manages.
pub fn read_files(data_dir: &Path) -> Vec<(String, String)> {
    let Ok(entries) = std::fs::read_dir(managed_dir(data_dir)) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(id) = name.strip_suffix(".toml") else {
            continue;
        };
        if name.starts_with('.') || !crate::catalog::addable_ids().any(|known| known == id) {
            continue;
        }
        match std::fs::read_to_string(&path) {
            Ok(raw) => files.push((id.to_string(), raw)),
            Err(err) => {
                tracing::warn!(
                    "Could not read the settings saved from the app or the totem command for {}: {}",
                    crate::integrations::display_name(id),
                    crate::access::plain_io(&err)
                );
            }
        }
    }
    files.sort();
    files
}

/// Reads and merges the saved files for `base`, logging each shadowed file once.
pub fn merge_managed(base: &DaemonConfig) -> MergeReport {
    let report = merge_files(
        base,
        read_files(&base.daemon.data_dir),
        |name| std::env::var(name).ok(),
    );
    for id in &report.shadowed {
        tracing::info!(
            "{} is set in totem.toml, so the settings saved from the app or the totem command are not used.",
            crate::integrations::display_name(id)
        );
    }
    report
}

/// Writes `contents` as `id`'s saved file: temp file (0600), fsync, rename.
pub fn write_file(data_dir: &Path, id: &str, contents: &str) -> std::io::Result<()> {
    let dir = managed_dir(data_dir);
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let target = managed_file(data_dir, id);
    let temporary = dir.join(format!(".{id}.toml.tmp.{}", uuid::Uuid::now_v7()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let written = (|| {
        let mut file = options.open(&temporary)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, &target)?;
        if let Ok(folder) = std::fs::File::open(&dir) {
            let _ = folder.sync_all();
        }
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

/// Deletes `id`'s saved file, if there is one.
pub fn remove_file(data_dir: &Path, id: &str) -> std::io::Result<()> {
    match std::fs::remove_file(managed_file(data_dir, id)) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(extra: &str) -> DaemonConfig {
        DaemonConfig::from_toml_str_with_env(
            &format!("[daemon]\ndata_dir = \"/tmp/t\"\nstate_db = \"/tmp/t/state.db\"\n{extra}"),
            |_| None,
        )
        .expect("base config")
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn saved_files_join_and_totem_toml_wins() {
        let base = base("[sun]\nenabled = true\nlatitude = 1.0\nlongitude = 2.0\n");
        let files = vec![
            ("sun".to_string(), "[sun]\nenabled = true\nlatitude = 9.0\nlongitude = 9.0\n".to_string()),
            ("weather".to_string(), "[weather]\nenabled = true\nlatitude = 3.0\nlongitude = 4.0\n".to_string()),
            ("lifx".to_string(), "[lifx]\nenabled = false\n".to_string()),
        ];
        let report = merge_files(&base, files, no_env);
        assert_eq!(report.shadowed, vec!["sun".to_string()]);
        assert!((report.config.sun.as_ref().unwrap().latitude - 1.0).abs() < f64::EPSILON);
        assert!((report.config.weather.as_ref().unwrap().latitude - 3.0).abs() < f64::EPSILON);
        assert_eq!(report.managed["weather"], ManagedEntry { enabled: true, problem: None, names: BTreeMap::new() });
        assert_eq!(report.managed["lifx"], ManagedEntry { enabled: false, problem: None, names: BTreeMap::new() });
        assert!(has_section(&report.config, "lifx"));
        assert!(!section_enabled(&report.config, "lifx"));
    }

    #[test]
    fn a_bad_file_marks_only_its_integration() {
        let base = base("");
        let files = vec![
            ("weather".to_string(), "[weather]\nenabled = true\nlatitude = 3.0\nlongitude = 4.0\n".to_string()),
            ("mqtt".to_string(), "[mqtt]\nenabled = true\nhost = \"\"\n".to_string()),
            ("zwave".to_string(), "[zwave]\nenabled = true\n[daemon]\nbind_addr = \"0.0.0.0:1\"\n".to_string()),
            ("hue".to_string(), "[hue]\nenabled = true\nbase_url = \"https://192.168.1.10\"\napplication_key = \"plain-text-key\"\n".to_string()),
            ("esphome".to_string(), "not toml [".to_string()),
        ];
        let report = merge_files(&base, files, no_env);
        assert!(report.config.weather.is_some());
        for id in ["mqtt", "zwave", "hue", "esphome"] {
            let entry = &report.managed[id];
            assert!(!entry.enabled, "{id}");
            let problem = entry.problem.as_deref().unwrap_or_default();
            assert!(problem.starts_with("The settings saved from the app or the totem command could not be used"), "{id}: {problem}");
            assert!(!problem.contains("plain-text-key"));
        }
        assert!(report.config.mqtt.is_none());
        assert!(report.config.hue.is_none());
        assert_eq!(report.config.daemon.bind_addr, base.daemon.bind_addr);
    }

    #[test]
    fn files_are_private_and_replaced_whole() {
        let dir = std::env::temp_dir().join(format!("totem-managed-{}", uuid::Uuid::now_v7()));
        write_file(&dir, "weather", "[weather]\nenabled = true\n").unwrap();
        write_file(&dir, "weather", "[weather]\nenabled = false\n").unwrap();
        let path = managed_file(&dir, "weather");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "[weather]\nenabled = false\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let file_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            let dir_mode = std::fs::metadata(managed_dir(&dir)).unwrap().permissions().mode() & 0o777;
            assert_eq!((file_mode, dir_mode), (0o600, 0o700));
        }
        std::fs::write(managed_dir(&dir).join("notes.txt"), "x").unwrap();
        std::fs::write(managed_dir(&dir).join("discovery.toml"), "[discovery]\n").unwrap();
        let files = read_files(&dir);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, "weather");
        remove_file(&dir, "weather").unwrap();
        remove_file(&dir, "weather").unwrap();
        assert!(read_files(&dir).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}
