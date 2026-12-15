//! Integrations added from the app: where their settings live and how they join wrath.toml.
//!
//! The hub never rewrites wrath.toml: it is the owner's file, may be read-only and holds
//! their comments. Each integration added from the app is one file,
//! `<data_dir>/integrations/<id>.toml`, holding exactly the section a person would write
//! (`homekit_controller.toml` holds `[[homekit_controllers]]`). Files are `0600` in a
//! `0700` folder and are replaced by temp file, fsync and rename, so a crash leaves either
//! the old or the new file.
//!
//! Loading parses wrath.toml first, then merges each saved file whose integration has no
//! section there. wrath.toml wins: a shadowed file is ignored and logged once. A file that
//! does not parse, that makes the merged configuration invalid, or that cannot be read at all
//! (a folder, a file the hub may not read) marks only its own integration failed, with the
//! file named; wrath.toml errors stay fatal as before.
//!
//! A person may edit these files. The hub reads them when it starts; an edit made while it
//! runs is used at the next start, and `wrath status` says which files changed since the hub
//! read them. Before the hub writes or deletes a file whose bytes are not what it last read
//! or wrote, or that it could not read, it keeps the person's version beside it as
//! `<id>.toml.kept-<date>` ([`wrath_adapter_config::kept`]) and says so.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use wrath_adapter_config::kept;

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
            config.integrations.contains_key(id) || has_native_section(config, id)
        }

        pub(crate) fn has_native_section(config: &DaemonConfig, id: &str) -> bool {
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
            if let Some(section) = config.integrations.get(id) {
                return section.enabled;
            }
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
            if let Some(section) = from.integrations.get(id) {
                to.integrations.insert(id.to_owned(), section.clone());
                return;
            }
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
            config.integrations.remove(id);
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
    "alarm" => alarm,
    "energy" => energy,
    "notify" => notify,
    "presence" => presence,
    "weather" => weather,
    "sun" => sun,
    "adaptive_lighting" => adaptive_lighting,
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
    pub(crate) known: KnownFiles,
    /// wrath.toml plus every usable saved file.
    pub config: DaemonConfig,
    /// Every saved file whose integration has no section in wrath.toml.
    pub managed: BTreeMap<String, ManagedEntry>,
    /// Saved files ignored because wrath.toml sets the same integration.
    pub shadowed: Vec<String>,
    /// Saved files used beside wrath.toml's section for the same integration, with how many
    /// devices they added: the switches added from the app or the wrath command to a hub whose
    /// wrath.toml has a `[helpers]` section of its own ([`join_helper_switches`]).
    pub joined: Vec<(String, usize)>,
}

/// Parses one saved file for `id`.
///
/// The file may hold only that integration's section, so a saved file can never change
/// the hub's own settings or another integration.
pub fn parse_managed<F>(id: &str, raw: &str, lookup: F) -> Result<DaemonConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some((version, line)) = kept::newer_version(raw) {
        return Err(ConfigError::Validation(format!(
            "line {line}: {}",
            kept::newer_version_sentence(version)
        )));
    }
    let (raw, names) = split_names(raw)?;
    let raw = raw.as_str();
    let table: toml::Table = toml::from_str(raw)?;
    let mut config = if let Some(sections) = table.get("integrations") {
        let section = sections.as_table().filter(|t| table.len() == 1 && t.len() == 1)
            .and_then(|t| t.get(id)).ok_or_else(|| ConfigError::Validation(
                format!("the file may only hold [integrations.{id}]")
            ))?;
        // Form text is literal, including dollar signs and braces.
        let mut config = DaemonConfig::default();
        config.integrations.insert(id.to_owned(), section.clone().try_into()?);
        config
    } else {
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
        DaemonConfig::parse_unvalidated(raw, lookup)?
    };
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
        known: KnownFiles::default(),
        config: base.clone(),
        managed: BTreeMap::new(),
        shadowed: Vec::new(),
        joined: Vec::new(),
    };
    for (id, raw) in files {
        report.known.0.insert(managed_file(&base.daemon.data_dir, &id), raw.as_bytes().into());
        if has_section(base, &id) {
            match (id == "helpers").then(|| join_helper_switches(&report.config, &raw, lookup)).flatten() {
                Some((config, added)) if added > 0 => {
                    report.config = config;
                    report.joined.push((id, added));
                }
                _ => report.shadowed.push(id),
            }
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
                problem: Some(problem_text_in(&err, &raw)),
                names,
            },
        };
        report.managed.insert(id, entry);
    }
    report
}

/// `config` with the switches saved from the app or the wrath command (the saved helpers file
/// `raw`) beside the ones its `[helpers]` section in wrath.toml has, and how many joined.
///
/// The form makes only switches; numbers, choices, counters, timers and groups are written in
/// wrath.toml, so a person uses both. A switch wrath.toml has itself (the same path) is
/// wrath.toml's. `None` when the saved file cannot be used, either of the two is turned off
/// (a section that is off runs nothing, and switches turned off from the app stay off), or the
/// switches do not fit the section (another `owned_prefix`, a clash with another helper): the
/// file is then shadowed.
fn join_helper_switches<F>(config: &DaemonConfig, raw: &str, lookup: F) -> Option<(DaemonConfig, usize)>
where
    F: Fn(&str) -> Option<String>,
{
    let fragment = parse_managed("helpers", raw, lookup).ok()?;
    let saved = fragment.helpers?;
    let mut merged = config.clone();
    let section = merged.helpers.as_mut()?;
    if !section.enabled || !saved.enabled {
        return None;
    }
    let mut added = 0;
    for switch in saved.input_booleans {
        if section.input_booleans.iter().any(|own| own.path == switch.path) {
            continue;
        }
        section.input_booleans.push(switch);
        added += 1;
    }
    if let Some(typed) = fragment.typed_names.get("helpers") {
        let names = merged.typed_names.entry("helpers".to_string()).or_default();
        for (id, name) in typed {
            names.entry(id.clone()).or_insert_with(|| name.clone());
        }
    }
    merged.validate().ok()?;
    Some((merged, added))
}

/// One plain sentence for a saved file that could not be used.
pub fn problem_text(err: &ConfigError) -> String {
    problem_text_in(err, "")
}

/// [`problem_text`] for a file whose text is `raw`, naming the line where the file gives one.
pub fn problem_text_in(err: &ConfigError, raw: &str) -> String {
    let explanation = crate::config_report::explain_in(err, raw);
    format!(
        "The settings saved from the app or the wrath command could not be used: {}",
        explanation.problem
    )
}

/// The bytes this hub loaded or successfully replaced. Backups and checks cannot
/// change that baseline. Snapshots share the byte buffers with the writer.
#[derive(Clone, Default)]
pub(crate) struct KnownFiles(BTreeMap<PathBuf, Arc<[u8]>>);

impl std::fmt::Debug for KnownFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

impl KnownFiles {
    fn changed_by_hand(&self, path: &Path) -> bool {
        match std::fs::read(path) {
            Ok(bytes) => self.0.get(path).map(AsRef::as_ref) != Some(bytes.as_slice()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => path.symlink_metadata().is_ok(),
            Err(_) => true,
        }
    }

    pub(crate) fn changed_since_read(&self) -> impl Iterator<Item = &str> {
        self.0.keys().filter(|path| self.changed_by_hand(path))
            .filter_map(|path| path.file_stem()?.to_str())
    }

    /// Keeps `path` beside it when a person changed it since the hub last read or wrote it.
    /// Returns the kept copy; an error means the copy could not be made and nothing may be
    /// written.
    fn keep_if_changed(&self, path: &Path) -> std::io::Result<Option<PathBuf>> {
        if !self.changed_by_hand(path) {
            return Ok(None);
        }
        let copy = kept::keep_beside(path, &kept::stamp_now()).map_err(|err| {
            std::io::Error::other(format!(
                "{} was changed by hand and the hub could not keep a copy of it ({err}), so nothing was changed; move it away or fix it, then try again",
                path.display()
            ))
        })?;
        tracing::warn!(
            "{}",
            kept::kept_sentence(&path.display().to_string(), &copy.display().to_string())
        );
        Ok(Some(copy))
    }

    /// Writes `contents` as `id`'s saved file: temp file (0600), fsync, rename.
    ///
    /// When the file on disk was changed by hand since the hub last read or wrote it, or cannot
    /// be read, the person's version is kept beside it first and the kept copy is returned.
    pub(crate) fn write_file(&mut self, data_dir: &Path, id: &str, contents: &str) -> std::io::Result<Option<PathBuf>> {
        let dir = managed_dir(data_dir);
        std::fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let target = managed_file(data_dir, id);
        let kept = self.keep_if_changed(&target)?;
        write_private(&target, contents.as_bytes())?;
        self.0.insert(target, contents.as_bytes().into());
        Ok(kept)
    }

    /// Deletes `id`'s saved file, if there is one, keeping it first when a person changed it
    /// since the hub last read or wrote it. Returns the kept copy.
    pub(crate) fn remove_file(&mut self, data_dir: &Path, id: &str) -> std::io::Result<Option<PathBuf>> {
        let target = managed_file(data_dir, id);
        let kept = self.keep_if_changed(&target)?;
        match std::fs::remove_file(&target) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err),
            _ => {}
        }
        self.0.remove(&target);
        Ok(kept)
    }
}

/// Private, atomic replacement for the hub's settings and discovery cache.
pub(crate) fn write_private(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = target.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    std::fs::create_dir_all(dir)?;
    let temporary = dir.join(format!(".tmp.{}", uuid::Uuid::now_v7()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    let written = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, target)?;
        if let Ok(folder) = std::fs::File::open(dir) {
            let _ = folder.sync_all();
        }
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

/// Only plain file names are eligible, including when unpacking an archive.
pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|c|
        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_'))
}

pub(crate) fn legacy_files(data_dir: &Path) -> Vec<(String, PathBuf)> {
    let dir = data_dir.join(crate::plugins::SETTINGS_DIR);
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    entries.flatten().filter_map(|entry| {
        let name = entry.file_name();
        let id = name.to_str()?.strip_suffix(".json")?;
        (valid_id(id) && entry.file_type().ok()?.is_file()).then(|| (id.to_string(), entry.path()))
    }).collect()
}

pub(crate) fn saved_driver_ids(data_dir: &Path) -> Vec<String> {
    let mut ids: Vec<_> = legacy_files(data_dir).into_iter().map(|(id, _)| id).collect();
    ids.extend(read_files(data_dir).into_iter().filter_map(|(id, raw)| {
        let table: toml::Table = toml::from_str(&raw).ok()?;
        table.contains_key("integrations").then_some(id)
    }));
    ids.sort();
    ids.dedup();
    ids
}

fn legacy_contents(id: &str, path: &Path) -> std::io::Result<String> {
    let saved: crate::driver::ValidatedSettings = serde_json::from_slice(&std::fs::read(path)?)?;
    saved.section().render(id, &BTreeMap::new())
}

/// Called only after taking the hub lock. A managed file always wins. Never remove
/// the old file until the new one is durable, or overwrite a hand edit on retry.
pub(crate) fn migrate_settings(data_dir: &Path) {
    for (id, path) in legacy_files(data_dir) {
        let target = managed_file(data_dir, &id);
        let migrate = || -> std::io::Result<()> {
            let contents = legacy_contents(&id, &path)?;
            if target.try_exists()? {
                if std::fs::read_to_string(&target)? != contents {
                    return Ok(());
                }
            } else {
                KnownFiles::default().write_file(data_dir, &id, &contents)?;
            }
            std::fs::remove_file(&path)
        };
        if let Err(error) = migrate() {
            tracing::warn!(%id, %error, "Could not move the saved settings; the old file was kept");
        }
    }
}

/// Every saved file in `<data_dir>/integrations/`: those read, and those that are there but
/// could not be read, with why.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SavedFiles {
    /// `(id, contents)` of every file read, sorted.
    pub files: Vec<(String, String)>,
    /// `(id, why)` of every file that is there but could not be read, sorted.
    pub unreadable: Vec<(String, String)>,
}

/// Reads every saved file in `<data_dir>/integrations/`, for integrations the app manages.
pub fn read_files(data_dir: &Path) -> Vec<(String, String)> {
    read_saved(data_dir).files
}

/// Reads every saved file in `<data_dir>/integrations/`, keeping the ones that could not be
/// read (a folder, a file the hub may not read, text that is not UTF-8) so they are reported
/// rather than silently left out.
pub fn read_saved(data_dir: &Path) -> SavedFiles {
    let mut saved = SavedFiles::default();
    let Ok(entries) = std::fs::read_dir(managed_dir(data_dir)) else {
        return saved;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(id) = name.strip_suffix(".toml") else {
            continue;
        };
        if !valid_id(id) || (crate::integrations::static_id(id).is_some() && !crate::catalog::addable_ids().any(|known| known == id)) {
            continue;
        }
        let read = if path.is_dir() {
            Err("it is a folder, not a file".to_string())
        } else {
            std::fs::read(&path)
                .map_err(|err| crate::access::plain_io(&err))
                .and_then(|bytes| String::from_utf8(bytes).map_err(|_| "it is not plain UTF-8 text".to_string()))
        };
        match read {
            Ok(raw) => saved.files.push((id.to_string(), raw)),
            Err(why) => {
                tracing::warn!(
                    "Could not read the settings saved from the app or the wrath command for {} in {}: {why}",
                    crate::integrations::display_name(id),
                    path.display()
                );
                saved.unreadable.push((id.to_string(), why));
            }
        }
    }
    saved.files.sort();
    saved.unreadable.sort();
    saved
}

/// The copies kept of saved files changed by hand, until a person removes them.
pub fn kept_copies(data_dir: &Path) -> Vec<PathBuf> {
    kept::kept_copies(&managed_dir(data_dir))
}

/// Reads and merges the saved files for `base`, logging each shadowed file once.
pub fn merge_managed(base: &DaemonConfig) -> MergeReport {
    let mut saved = read_saved(&base.daemon.data_dir);
    // Checks and backups may run before the first start after an upgrade.
    for (id, path) in legacy_files(&base.daemon.data_dir) {
        if managed_file(&base.daemon.data_dir, &id).try_exists().unwrap_or(true) {
            continue;
        }
        match legacy_contents(&id, &path) {
            Ok(raw) => saved.files.push((id, raw)),
            Err(error) => saved.unreadable.push((id, error.to_string())),
        }
    }
    let mut report = merge_files(base, saved.files, |name| std::env::var(name).ok());
    for (id, why) in saved.unreadable {
        if has_section(base, &id) {
            continue;
        }
        report.managed.insert(
            id.clone(),
            ManagedEntry {
                enabled: false,
                problem: Some(format!(
                    "The settings saved from the app or the wrath command could not be read: {why}"
                )),
                names: BTreeMap::new(),
            },
        );
    }
    for id in &report.shadowed {
        tracing::info!(
            "{} is set in wrath.toml, so the settings saved from the app or the wrath command are not used.",
            crate::integrations::display_name(id)
        );
    }
    for (id, added) in &report.joined {
        tracing::info!("{}", joined_note(id, *added, &managed_file(&base.daemon.data_dir, id)));
    }
    report
}

/// What happens to the switches added from the app or the wrath command when wrath.toml has a
/// section of its own for `id` (see [`MergeReport::joined`]), and how to change or remove
/// them: the app and the wrath command no longer can, so the saved `file` is named.
pub fn joined_note(id: &str, added: usize, file: &Path) -> String {
    let (switches, it) = match added {
        1 => ("the switch added from the app or the wrath command is".to_string(), "it"),
        n => (format!("the {n} switches added from the app or the wrath command are"), "one"),
    };
    format!(
        "{} is set in wrath.toml; {switches} used beside it. To change {it}, write it in wrath.toml. To remove {it}, delete it from {} (or delete that file), then restart the hub.",
        crate::integrations::display_name(id),
        file.display()
    )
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
    fn saved_files_join_and_wrath_toml_wins() {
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

    /// A newcomer adds switches with `wrath integrations add helpers`, then writes numbers,
    /// timers and a group in wrath.toml as the docs say: the switches stay, beside them.
    #[test]
    fn switches_added_from_the_app_join_a_helpers_section_in_wrath_toml() {
        let base = base(
            "[helpers]\nenabled = true\n\n[[helpers.input_numbers]]\npath = \"/helpers/volume\"\nname = \"Volume\"\nmin = 0.0\nmax = 100.0\nstep = 1.0\ninitial = 42.0\n\n[[helpers.input_booleans]]\npath = \"/helpers/guest-mode\"\nname = \"Guest mode (file)\"\ninitial = false\n",
        );
        let saved = "[helpers]\nenabled = true\n\n[[helpers.input_booleans]]\npath = \"/helpers/porch-light\"\nname = \"Porch light\"\n\n[[helpers.input_booleans]]\npath = \"/helpers/guest-mode\"\nname = \"Guest mode\"\n";
        let report = merge_files(&base, vec![("helpers".to_string(), saved.to_string())], no_env);
        assert!(report.shadowed.is_empty(), "{:?}", report.shadowed);
        assert_eq!(report.joined, vec![("helpers".to_string(), 1)]);
        let helpers = report.config.helpers.as_ref().expect("helpers");
        let switches: Vec<(&str, &str)> =
            helpers.input_booleans.iter().map(|switch| (switch.path.as_str(), switch.name.as_str())).collect();
        // wrath.toml's own switch wins where both name the same one; the other joins it.
        assert_eq!(switches, [("/helpers/guest-mode", "Guest mode (file)"), ("/helpers/porch-light", "Porch light")]);
        assert_eq!(helpers.input_numbers.len(), 1);
        assert!(!report.managed.contains_key("helpers"), "the section is wrath.toml's");
        // How to remove one is said, with the file it is in: the app no longer can.
        let note = joined_note("helpers", 1, Path::new("/data/integrations/helpers.toml"));
        assert!(note.contains("the switch added from the app or the wrath command is used beside it"), "{note}");
        assert!(note.contains("To remove it, delete it from /data/integrations/helpers.toml"), "{note}");
        assert!(joined_note("helpers", 2, Path::new("/d/helpers.toml")).contains("the 2 switches"));
    }

    /// Switches are used beside a section only when both are on: a `[helpers]` section that is
    /// off (or empty) runs nothing, and switches turned off from the app stay off.
    #[test]
    fn switches_join_only_a_helpers_section_that_is_on_and_only_when_they_are_on() {
        let number = "\n[[helpers.input_numbers]]\npath = \"/helpers/volume\"\nname = \"Volume\"\nmin = 0.0\nmax = 100.0\nstep = 1.0\ninitial = 42.0\n";
        let saved = |enabled: bool| {
            format!("[helpers]\nenabled = {enabled}\n\n[[helpers.input_booleans]]\npath = \"/helpers/porch-light\"\nname = \"Porch light\"\n")
        };
        for (section, saved) in [
            ("[helpers]\n".to_string(), saved(true)),
            (format!("[helpers]\nenabled = false\n{number}"), saved(true)),
            (format!("[helpers]\nenabled = true\n{number}"), saved(false)),
        ] {
            let report = merge_files(&base(&section), vec![("helpers".to_string(), saved)], no_env);
            assert!(report.joined.is_empty(), "{section}: {:?}", report.joined);
            assert_eq!(report.shadowed, vec!["helpers".to_string()], "{section}");
            let helpers = report.config.helpers.as_ref().expect("helpers");
            assert!(helpers.input_booleans.is_empty(), "{section}");
        }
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
            assert!(problem.starts_with("The settings saved from the app or the wrath command could not be used"), "{id}: {problem}");
            assert!(!problem.contains("plain-text-key"));
        }
        assert!(report.config.mqtt.is_none());
        assert!(report.config.hue.is_none());
        assert_eq!(report.config.daemon.bind_addr, base.daemon.bind_addr);
    }

    fn kept_beside(dir: &Path, id: &str) -> Vec<Vec<u8>> {
        let prefix = format!("{id}.toml.kept-");
        let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(managed_dir(dir))
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
                    .map(|entry| {
                        (
                            entry.file_name().to_string_lossy().into_owned(),
                            std::fs::read(entry.path()).unwrap_or_default(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        found.sort();
        found.into_iter().map(|(_, bytes)| bytes).collect()
    }

    fn data_dir() -> PathBuf {
        std::env::temp_dir().join(format!("wrath-managed-{}", getrandom::u64().unwrap()))
    }

    #[test]
    fn a_hand_edit_is_kept_before_the_hub_writes_over_it() {
        let dir = data_dir();
        let mut known = KnownFiles::default();
        known.write_file(&dir, "helpers", "[helpers]\nenabled = true\n").expect("first");
        let hand = "[helpers]\nenabled = true\n\n[[helpers.input_booleans]]\nname = \"Hand switch\"\npath = \"/helpers/hand-switch\"\n";
        std::fs::write(managed_file(&dir, "helpers"), hand).expect("hand edit");

        // Reading the same files for a backup or another hub must not accept the edit.
        let mut config = base("");
        config.daemon.data_dir = dir.clone();
        let other = merge_managed(&config).known;
        assert_eq!(read_files(&dir).len(), 1);
        assert_eq!(known.changed_since_read().collect::<Vec<_>>(), ["helpers"]);
        assert!(other.changed_since_read().next().is_none());
        known.write_file(&dir, "helpers", "[helpers]\nenabled = false\n").expect("change");
        assert_eq!(other.changed_since_read().collect::<Vec<_>>(), ["helpers"]);
        assert!(known.changed_since_read().next().is_none());

        assert_eq!(
            std::fs::read_to_string(managed_file(&dir, "helpers")).expect("file"),
            "[helpers]\nenabled = false\n"
        );
        assert_eq!(kept_beside(&dir, "helpers"), vec![hand.as_bytes().to_vec()]);
        // A kept copy is never read as an integration's settings.
        assert_eq!(read_files(&dir).len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_file_the_hub_read_and_writes_again_keeps_nothing() {
        let dir = data_dir();
        std::fs::create_dir_all(managed_dir(&dir)).expect("dir");
        std::fs::write(managed_file(&dir, "weather"), "[weather]\nenabled = true\n").expect("file");
        let mut config = base("");
        config.daemon.data_dir = dir.clone();
        let mut known = merge_managed(&config).known;
        known.write_file(&dir, "weather", "[weather]\nenabled = false\n").expect("change");
        known.write_file(&dir, "weather", "[weather]\nenabled = true\n").expect("again");
        assert!(kept_beside(&dir, "weather").is_empty());
        assert!(kept_copies(&dir).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn removing_a_hand_edited_file_keeps_it() {
        let dir = data_dir();
        let mut known = KnownFiles::default();
        known.write_file(&dir, "sun", "[sun]\nenabled = true\nlatitude = 1.0\nlongitude = 2.0\n").expect("first");
        std::fs::write(managed_file(&dir, "sun"), "[sun]\nenabled = true\nlatitude = 52.0\nlongitude = 4.0\n").expect("hand");
        known.remove_file(&dir, "sun").expect("remove");
        assert!(!managed_file(&dir, "sun").exists());
        assert_eq!(kept_beside(&dir, "sun").len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_file_is_kept_before_it_is_written_over() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = data_dir();
        let mut known = KnownFiles::default();
        known.write_file(&dir, "helpers", "[helpers]\nenabled = true\n").expect("first");
        let path = managed_file(&dir, "helpers");
        std::fs::write(&path, "[helpers]\nenabled = true\n# SENTINEL SWITCH\n").expect("hand");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        if std::fs::read(&path).is_ok() {
            let _ = std::fs::remove_dir_all(dir);
            return;
        }
        known.write_file(&dir, "helpers", "[helpers]\nenabled = false\n").expect("change");
        let kept: Vec<PathBuf> = std::fs::read_dir(managed_dir(&dir))
            .expect("dir")
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.to_string_lossy().contains(".kept-"))
            .collect();
        assert_eq!(kept.len(), 1, "{kept:?}");
        std::fs::set_permissions(&kept[0], std::fs::Permissions::from_mode(0o600)).expect("chmod back");
        assert!(std::fs::read_to_string(&kept[0]).expect("kept").contains("SENTINEL SWITCH"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_folder_or_unreadable_file_marks_its_integration_and_names_why() {
        let dir = data_dir();
        std::fs::create_dir_all(managed_dir(&dir).join("helpers.toml")).expect("folder");
        let mut config = base("");
        config.daemon.data_dir = dir.clone();
        let report = merge_managed(&config);
        let entry = report.managed.get("helpers").expect("helpers is reported, not dropped");
        assert!(!entry.enabled);
        assert!(entry.problem.as_deref().unwrap_or_default().contains("folder"), "{entry:?}");
        assert!(managed_dir(&dir).join("helpers.toml").is_dir());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_problem_in_a_saved_file_names_its_line() {
        let files = vec![(
            "helpers".to_string(),
            "[helpers]\nenabld = true\n".to_string(),
        )];
        let report = merge_files(&base(""), files, no_env);
        let problem = report.managed["helpers"].problem.clone().unwrap_or_default();
        assert!(problem.contains("line 2"), "{problem}");
        assert!(problem.contains("enabld"), "{problem}");
    }

    #[test]
    fn a_saved_file_from_a_newer_hub_is_refused() {
        let files = vec![(
            "weather".to_string(),
            "version = 3\n[weather]\nenabled = true\nlatitude = 3.0\nlongitude = 4.0\n".to_string(),
        )];
        let report = merge_files(&base(""), files, no_env);
        let problem = report.managed["weather"].problem.clone().unwrap_or_default();
        assert!(problem.contains("newer"), "{problem}");
        assert!(report.config.weather.is_none());
    }

    #[test]
    fn files_are_private_and_replaced_whole() {
        let dir = data_dir();
        let mut known = KnownFiles::default();
        known.write_file(&dir, "weather", "[weather]\nenabled = true\n").unwrap();
        known.write_file(&dir, "weather", "[weather]\nenabled = false\n").unwrap();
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
        known.remove_file(&dir, "weather").unwrap();
        known.remove_file(&dir, "weather").unwrap();
        assert!(read_files(&dir).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}
