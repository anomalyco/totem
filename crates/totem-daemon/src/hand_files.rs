//! The files a person may edit by hand besides totem.toml, as the hub sees them.
//!
//! `totemd check`, the start screen and `totem status` all ask this module, and it asks the
//! code the hub itself reads those files with ([`crate::managed::merge_managed`] for the saved
//! integration files, [`ConfigStore::check`] for `home.toml`, `rooms.toml` and the routine
//! files under `config/`), so check and start cannot disagree:
//!
//! - which files the hub cannot use, each with the file, the line where the format gives one,
//!   the problem in one sentence and what to do;
//! - the copies the hub kept of files changed by hand before it wrote over them;
//! - whether totem.toml has no settings at all, so the defaults are in use.

use std::path::{Path, PathBuf};

use totem_adapter_config::ConfigStore;

use crate::config::DaemonConfig;
use crate::integrations::display_name;
use crate::managed::ManagedEntry;
use std::collections::BTreeMap;

/// One file the hub cannot use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnusableFile {
    /// The file.
    pub path: PathBuf,
    /// What is wrong, naming the line where the format gives one.
    pub problem: String,
    /// What to do, and what the hub does until then.
    pub fix: String,
}

impl UnusableFile {
    /// The message a person reads, in the same shape as a problem in totem.toml.
    pub fn render(&self) -> String {
        format!(
            "Problem in {}\n  {}\n  Fix: {}",
            self.path.display(),
            self.problem,
            self.fix
        )
    }
}

/// The folder of the home's configuration tree (`home.toml`, `rooms.toml`, `flows/`).
pub fn config_root(config: &DaemonConfig) -> PathBuf {
    crate::runtime::configuration_root(config)
}

/// Every file the hub reads besides totem.toml that it cannot use: the saved integration
/// files `managed` (from [`crate::managed::merge_managed`]) found a problem in, and the files
/// under the configuration tree.
pub fn unusable_files(
    config: &DaemonConfig,
    managed: &BTreeMap<String, ManagedEntry>,
) -> Vec<UnusableFile> {
    let mut files = Vec::new();
    for (id, entry) in managed {
        let Some(problem) = &entry.problem else {
            continue;
        };
        let name = display_name(id);
        files.push(UnusableFile {
            path: crate::managed::managed_file(&config.daemon.data_dir, id),
            problem: format!("{name}: {problem}"),
            fix: format!(
                "fix the file, or change or remove {name} in the app or with `totem integrations`; until then {name} does not start and the other integrations run"
            ),
        });
    }
    let root = config_root(config);
    match ConfigStore::check(&root) {
        Ok(found) => {
            for problem in found.problems {
                files.push(UnusableFile {
                    path: root.join(&problem.file),
                    problem: match problem.line {
                        Some(line) => format!("line {line}: {}", problem.problem),
                        None => problem.problem,
                    },
                    fix: tree_fix(&problem.file),
                });
            }
        }
        Err(err) => files.push(UnusableFile {
            path: root,
            problem: format!("The hub could not read the folder of the home's settings: {err}."),
            fix: "make it a folder the hub's user can read, or set [config] root to one".to_string(),
        }),
    }
    files
}

/// What to do about a file in the configuration tree the hub cannot use, and what the hub
/// does until then.
fn tree_fix(file: &str) -> String {
    let until = match file {
        "rooms.toml" => "until then the hub runs without the rooms, every device shows in No room, and nothing is written over the file",
        "home.toml" => "until then the hub runs without the home's settings, and nothing is written over the file",
        _ => "until then this routine is not loaded, the others are, and nothing is written over the file",
    };
    format!("correct the file, or move it out of the folder; the hub reads it again when it next starts; {until}")
}

/// The copies the hub kept of files changed by hand before it wrote over them, until a
/// person removes them: in the configuration tree and among the saved integration files.
pub fn kept_copies(config: &DaemonConfig) -> Vec<PathBuf> {
    let mut kept = totem_adapter_config::kept::kept_copies(&config_root(config));
    kept.extend(crate::managed::kept_copies(&config.daemon.data_dir));
    kept
}

/// Whether `raw` holds no setting at all: empty, or only blank lines and comments.
pub fn has_no_settings(raw: &str) -> bool {
    raw.trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .all(|line| line.is_empty() || line.starts_with('#'))
}

/// When totem.toml at `path` has no settings: a note that the hub uses its defaults and
/// where its data lives, so a file emptied by accident is noticed.
pub fn defaults_notice(path: &Path, config: &DaemonConfig) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    has_no_settings(&raw).then(|| {
        format!(
            "{} has no settings, so the hub uses its defaults: its data is in {} and it answers at {}.\n\
             If the file was emptied by accident, put your settings back (a backup holds them) before starting the hub.",
            path.display(),
            config.daemon.data_dir.display(),
            crate::banner::open_url(config.daemon.bind_addr)
        )
    })
}

/// Lines for the start screen about the files under `config/` the hub left as they are
/// because it cannot use them, and the kept copies. Saved integration files are shown with
/// their integration already.
pub fn start_notes(config: &DaemonConfig) -> Vec<String> {
    let mut notes = Vec::new();
    let root = config_root(config);
    if let Ok(found) = ConfigStore::check(&root) {
        for problem in found.problems {
            let line = problem.line.map(|line| format!(" (line {line})")).unwrap_or_default();
            notes.push(format!(
                "{}{line} is not used: {} {}",
                root.join(&problem.file).display(),
                problem.problem,
                match problem.file.as_str() {
                    "rooms.toml" => "Rooms are not loaded and every device shows in No room.",
                    "home.toml" => "The home's settings are not loaded.",
                    _ => "That routine is not loaded.",
                }
            ));
        }
    }
    let kept = kept_copies(config).len();
    if kept > 0 {
        notes.push(format!(
            "{kept} kept {} of files changed by hand: `totemd check` lists {}",
            if kept == 1 { "copy" } else { "copies" },
            if kept == 1 { "it" } else { "them" }
        ));
    }
    notes
}

/// Short sentences for `totem status` about the hub's files: files it cannot use, saved
/// integration files changed since it read them (used at the next start), and kept copies.
/// No sentence quotes a file's contents.
pub(crate) fn status_notes(config: &DaemonConfig, store: Option<&ConfigStore>, known: &crate::managed::KnownFiles) -> Vec<String> {
    let mut notes = Vec::new();
    let root = config_root(config);
    let tree = match store {
        Some(store) => store.check_live(),
        None => ConfigStore::check(&root),
    };
    if let Ok(found) = &tree {
        for problem in &found.problems {
            let what = match problem.file.as_str() {
                "rooms.toml" => "so rooms are not loaded and every device shows in No room".to_string(),
                "home.toml" => "so the home's settings are not loaded".to_string(),
                _ => "so that routine is not loaded".to_string(),
            };
            notes.push(format!(
                "{} cannot be used, {what}: run `totemd check` on the hub to see why",
                problem.file
            ));
        }
    }
    for id in known.changed_since_read() {
        notes.push(format!(
            "The saved settings of {} were changed by hand since the hub read them; restart the hub to use them (`totemd check` first)",
            display_name(id)
        ));
    }
    let kept = kept_copies(config).len();
    if kept > 0 {
        notes.push(format!(
            "The hub kept {} of files changed by hand before writing over {}: run `totemd check` on the hub to see where",
            if kept == 1 { "1 copy".to_string() } else { format!("{kept} copies") },
            if kept == 1 { "it" } else { "them" }
        ));
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("totem-hand-files-{}", getrandom::u64().unwrap()));
            std::fs::create_dir_all(&dir).expect("dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn config_in(dir: &Path) -> DaemonConfig {
        DaemonConfig::from_toml_str_with_env(
            &format!("[daemon]\ndata_dir = \"{}\"\n", dir.display()),
            |_| None,
        )
        .expect("config")
    }

    #[test]
    fn the_start_screen_says_a_rooms_file_is_not_used_and_why() {
        let dir = TempDir::new();
        std::fs::create_dir_all(dir.path().join("config/rooms.toml")).expect("folder");
        let notes = start_notes(&config_in(dir.path()));
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("rooms.toml"), "{notes:?}");
        assert!(notes[0].contains("No room"), "{notes:?}");
        let status = status_notes(&config_in(dir.path()), None, &Default::default());
        assert!(status[0].contains("rooms are not loaded"), "{status:?}");
    }

    #[test]
    fn an_empty_totem_toml_says_where_the_data_is() {
        let dir = TempDir::new();
        let file = dir.path().join("totem.toml");
        std::fs::write(&file, "\n").expect("empty");
        let config = config_in(dir.path());
        let notice = defaults_notice(&file, &config).expect("notice");
        assert!(notice.contains(&dir.path().display().to_string()), "{notice}");
        assert!(notice.contains("defaults"), "{notice}");
        std::fs::write(&file, "[daemon]\n").expect("not empty");
        assert!(defaults_notice(&file, &config).is_none());
    }

    #[test]
    fn a_file_of_comments_has_no_settings() {
        assert!(has_no_settings(""));
        assert!(has_no_settings("\u{feff}\n  # only a comment\n\n"));
        assert!(!has_no_settings("[daemon]\n"));
    }
}
