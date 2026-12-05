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
    record_running_hub(data_dir, url, None)
}

/// Like [`record_running_address`], also writing a fingerprint of the access token the hub
/// started with (never the token), so tools can tell whether the token file still matches it.
pub fn record_running_hub(data_dir: &Path, url: &str, token: Option<&str>) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(data_dir.join(crate::runtime::HUB_LOCK_FILE))?;
    let mut text = format!("{url}\n");
    if let Some(token) = token {
        text.push_str(&format!("{TOKEN_FINGERPRINT_PREFIX}{}\n", token_fingerprint(token)));
    }
    file.write_all(text.as_bytes())
}

const TOKEN_FINGERPRINT_PREFIX: &str = "token-sha256:";

/// The first 16 hex digits of the token's SHA-256: enough to tell two tokens apart, nothing
/// that helps to guess one.
fn token_fingerprint(token: &str) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(token.trim().as_bytes())
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Whether `token` is the access token the hub running with `data_dir` started with. `None`
/// when no hub is running there or it did not say.
pub fn running_hub_uses_token(data_dir: &Path, token: &str) -> Option<bool> {
    if !crate::runtime::hub_is_running(data_dir) {
        return None;
    }
    let text = std::fs::read_to_string(data_dir.join(crate::runtime::HUB_LOCK_FILE)).ok()?;
    let recorded = text
        .lines()
        .find_map(|line| line.strip_prefix(TOKEN_FINGERPRINT_PREFIX))?;
    Some(recorded.trim() == token_fingerprint(token))
}

/// Why the hub's own token file cannot be used with the hub running with `data_dir`, in plain
/// words with what to do, or `None` when it can.
pub fn token_file_problem(data_dir: &Path, file: &Path, token: Option<&str>) -> Option<String> {
    if !crate::runtime::hub_is_running(data_dir) {
        return None;
    }
    let restart = "Restart the hub: it then makes a new access token, and every app, phone and \
                   browser signs in again with the link from `totemd token`. To keep the old \
                   sign-ins instead, put the access-token file back from a backup";
    match token {
        None => Some(format!(
            "The hub's access token file {} is missing, but the running hub still uses the \
             token it started with, so a new file would not let anyone in. {restart}.",
            file.display()
        )),
        Some(token) if running_hub_uses_token(data_dir, token) == Some(false) => Some(format!(
            "The access token in {} is not the one the running hub uses: the file was replaced \
             after the hub started. {restart}.",
            file.display()
        )),
        Some(_) => None,
    }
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
///
/// The default data folder in `$HOME` is only a guess for a file found in a default place:
/// a file the person named belongs to its own hub, never to the one in `$HOME`.
pub fn guess_hub_paths(config_path: &Path, origin: &Origin) -> Vec<HubPathsGuess> {
    let daemon = crate::config::read_config_file(config_path)
        .ok()
        .and_then(|text| text.trim_start_matches('\u{feff}').parse::<toml::Table>().ok())
        .and_then(|table| table.get("daemon").and_then(|d| d.as_table()).cloned());
    let base = crate::config::config_folder(config_path);
    let plain_path = |key: &str| {
        daemon
            .as_ref()
            .and_then(|d| d.get(key))
            .and_then(|value| value.as_str())
            .filter(|value| !value.contains('$') && !value.trim().is_empty())
            .map(|value| base.join(value))
    };
    let token_file = plain_path("root_token_file");
    let mut guesses = Vec::new();
    if let Some(data_dir) = plain_path("data_dir") {
        guesses.push(HubPathsGuess {
            token_file: token_file
                .clone()
                .unwrap_or_else(|| data_dir.join(crate::access::ACCESS_TOKEN_FILE)),
            data_dir,
        });
    }
    if *origin != Origin::Default {
        return guesses;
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

/// A file or folder an older version of the hub kept outside the data folder.
///
/// Before this version, `state_db` and `[vault] path` defaulted to `totem-data/...` and every
/// relative path was read from the folder the hub was started in. Now they follow
/// `[daemon] data_dir` and relative paths are read from the configuration file's folder, so a
/// hub that has run before may find its data in the old place once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlierPlace {
    /// What it is, in words: "state database", "vault", "data folder" and so on.
    pub what: &'static str,
    /// Where an older hub kept it.
    pub from: PathBuf,
    /// Where this hub keeps it.
    pub to: PathBuf,
    /// `true` for a SQLite database, which may have `-wal` and `-shm` files beside it.
    database: bool,
}

impl EarlierPlace {
    /// `true` when something is already where this hub keeps it, so nothing is moved.
    pub fn both_exist(&self) -> bool {
        self.to.exists()
    }
}

/// What the hub keeps outside the data folder by an older version's rules, for the
/// configuration at `config_path` started in `started_in`. Only places that exist are listed.
pub fn earlier_data(config_path: &Path, config: &DaemonConfig, started_in: &Path) -> Vec<EarlierPlace> {
    let started_in = std::path::absolute(started_in).unwrap_or_else(|_| started_in.to_path_buf());
    let raw = crate::config::read_config_file(config_path)
        .ok()
        .and_then(|text| text.trim_start_matches('\u{feff}').parse::<toml::Table>().ok())
        .unwrap_or_default();
    let written = |section: &str, key: &str| -> Option<Option<PathBuf>> {
        let value = raw.get(section)?.as_table()?.get(key)?;
        // A value from the environment or empty is not compared: its old place is unknown.
        Some(
            value
                .as_str()
                .filter(|text| !text.contains('$') && !text.trim().is_empty())
                .map(PathBuf::from),
        )
    };
    // Where an older hub read a path the file names, or `default` when it names none.
    let old_place = |section: &str, key: &str, default: &str| -> Option<PathBuf> {
        match written(section, key) {
            None => Some(started_in.join(default)),
            Some(Some(path)) if path.is_relative() => Some(started_in.join(path)),
            Some(_) => None,
        }
    };
    // A folder that holds a hub's own token or lock is that hub's data folder: never take
    // files out of it for another hub.
    let another_hubs_folder = |path: &Path| {
        path.parent().is_some_and(|folder| {
            folder != config.daemon.data_dir
                && (folder.join(crate::runtime::HUB_LOCK_FILE).exists()
                    || folder.join(crate::access::ACCESS_TOKEN_FILE).exists())
        })
    };
    let other_config_here = started_in.join("totem.toml");
    let other_config_here = other_config_here.exists()
        && std::fs::canonicalize(&other_config_here).ok() != std::fs::canonicalize(config_path).ok();

    let mut found = Vec::new();
    let mut add = |what: &'static str, from: Option<PathBuf>, to: &Path, database: bool| {
        let Some(from) = from else { return };
        if from == to || !from.exists() || another_hubs_folder(&from) {
            return;
        }
        found.push(EarlierPlace {
            what,
            from,
            to: to.to_path_buf(),
            database,
        });
    };
    if !other_config_here {
        let folder = old_place("daemon", "data_dir", "totem-data");
        if folder.as_ref().is_some_and(|folder| folder.is_dir())
            && dir_is_empty_or_missing(&config.daemon.data_dir)
        {
            add("data folder", folder, &config.daemon.data_dir, false);
        }
    }
    add(
        "state database",
        old_place("daemon", "state_db", "totem-data/state.db"),
        &config.daemon.state_db,
        true,
    );
    if let Some(vault) = config.vault.as_ref().filter(|vault| vault.enabled) {
        add("vault", old_place("vault", "path", "totem-data/vault.db"), &vault.path, false);
    }
    if let Some(Some(path)) = written("daemon", "root_token_file") {
        if path.is_relative() {
            if let Some(to) = &config.daemon.root_token_file {
                add("access token", Some(started_in.join(path)), to, false);
            }
        }
    }
    if let Some(recorder) = config.recorder.as_ref().filter(|recorder| recorder.enabled) {
        if let (Some(Some(path)), Some(to)) = (written("recorder", "db_path"), &recorder.db_path) {
            if path.is_relative() {
                add("activity history", Some(started_in.join(path)), to, true);
            }
        }
    }
    if let Some(controller) = &config.homekit_controller {
        add(
            "HomeKit accessory pairings",
            old_place(
                "homekit_controller",
                "pairing_store_path",
                "totem-data/homekit-controller-pairings.json",
            ),
            &controller.pairing_store_path,
            false,
        );
    }
    if let Some(Some(path)) = written("homekit", "pairing_store_path") {
        if path.is_relative() {
            add("Apple Home pairings", Some(started_in.join(path)), &config.homekit_pairing_store(), false);
        }
    }
    found
}

fn dir_is_empty_or_missing(path: &Path) -> bool {
    match std::fs::read_dir(path) {
        Ok(mut entries) => entries.next().is_none(),
        Err(_) => !path.exists(),
    }
}

/// Moves what [`earlier_data`] found into the data folder. Nothing already in the data folder
/// is replaced. Returns what was moved.
///
/// A database with `-wal` or `-shm` files beside it may be open in another hub, so it is not
/// moved: the error says how to move it by hand once nothing uses it.
pub fn move_earlier_data(found: &[EarlierPlace]) -> Result<Vec<EarlierPlace>, String> {
    let mut moved = Vec::new();
    for place in found {
        let empty_folder = place.to.is_dir() && dir_is_empty_or_missing(&place.to);
        if !place.from.exists() || (place.to.exists() && !empty_folder) {
            continue;
        }
        let by_hand = |reason: String| {
            format!(
                "the hub's {what} is still where an older version kept it, {from}, and {reason}. \
                 Fix: stop anything using it, then move it yourself: mv \"{from}\" \"{to}\" \
                 (and any {name}-wal and {name}-shm files beside it), or set its path in the \
                 configuration to {from}",
                what = place.what,
                from = place.from.display(),
                to = place.to.display(),
                name = place.from.file_name().unwrap_or_default().to_string_lossy(),
            )
        };
        if place.database {
            // A hub that stopped without closing the database (a crash, a power cut) leaves
            // its write-ahead log beside it, holding changes it had saved. Fold them in: when
            // nothing else has the database open, closing it removes the log, and the
            // database alone then holds everything.
            fold_write_ahead_log(&place.from);
        }
        let sides: Vec<&str> = if place.database {
            ["-wal", "-shm", "-journal"]
                .into_iter()
                .filter(|suffix| with_suffix(&place.from, suffix).exists())
                .collect()
        } else {
            Vec::new()
        };
        if sides.iter().any(|suffix| *suffix != "-journal") {
            return Err(by_hand(
                "it may be open in another hub right now, so it was not moved".to_string(),
            ));
        }
        if place.from.is_dir() && crate::runtime::hub_is_running(&place.from) {
            return Err(by_hand("a hub is running with it, so it was not moved".to_string()));
        }
        if let Some(parent) = place.to.parent() {
            crate::access::create_private_dir(parent).map_err(by_hand)?;
        }
        if empty_folder {
            // An empty data folder made by a first try: replace it with the one that has data.
            let _ = std::fs::remove_dir(&place.to);
        }
        std::fs::rename(&place.from, &place.to).map_err(|err| {
            by_hand(format!("it could not be moved: {}", crate::access::plain_io(&err)))
        })?;
        for suffix in sides {
            std::fs::rename(with_suffix(&place.from, suffix), with_suffix(&place.to, suffix))
                .map_err(|err| {
                    by_hand(format!("its {suffix} file could not be moved: {}", crate::access::plain_io(&err)))
                })?;
        }
        moved.push(place.clone());
    }
    Ok(moved)
}

/// Writes a SQLite database's write-ahead log into the database and closes it. When no other
/// program has it open, SQLite then removes the `-wal` and `-shm` files; when one does, they
/// stay, and the caller still sees them. Anything that fails leaves the files as they were.
fn fold_write_ahead_log(database: &Path) {
    if !with_suffix(database, "-wal").exists() && !with_suffix(database, "-shm").exists() {
        return;
    }
    // Only a real SQLite database: anything else is left exactly as it is.
    let mut header = [0u8; 16];
    let is_sqlite = std::fs::File::open(database)
        .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut header))
        .is_ok()
        && &header == b"SQLite format 3\0";
    if !is_sqlite {
        return;
    }
    let Ok(conn) = rusqlite::Connection::open_with_flags(
        database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return;
    };
    let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    let _ = conn.close();
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut text = path.as_os_str().to_owned();
    text.push(suffix);
    PathBuf::from(text)
}

/// What the hub says after moving earlier data into the data folder.
pub fn moved_notice(moved: &[EarlierPlace]) -> String {
    let mut out = String::new();
    for place in moved {
        out.push_str(&format!(
            "Moved the hub's {} from {} to {}\n",
            place.what,
            place.from.display(),
            place.to.display()
        ));
    }
    if !moved.is_empty() {
        out.push_str(
            "  An older version kept it in the folder the hub was started from; the hub now keeps \
             everything in its data folder.\n",
        );
    }
    out
}

/// What the hub says when an older copy is left where an older version kept it.
pub fn left_behind_notice(found: &[EarlierPlace]) -> String {
    found
        .iter()
        .filter(|place| place.both_exist() && place.from.exists())
        .map(|place| {
            format!(
                "An older {} is still at {}; the hub uses {}. Delete the older one once you no \
                 longer need it.\n",
                place.what,
                place.from.display(),
                place.to.display()
            )
        })
        .collect()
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
        let guesses = guess_hub_paths(&config, &Origin::Default);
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
