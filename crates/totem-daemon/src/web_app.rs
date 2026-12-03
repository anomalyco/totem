//! Which folder the hub serves the web app from.
//!
//! Lookup order:
//!
//! 1. `[daemon] ui_dir` in the configuration, used as given;
//! 2. `<folder of the totemd binary>/../share/totem/ui`, the layout of an unpacked release;
//! 3. `/usr/share/totem/ui`, where a system package puts it;
//! 4. none: `/` then shows a short page saying the web app is not installed.
//!
//! The two installed locations only count when they hold an `index.html`. [`resolve`] is
//! pure: the caller passes the binary's path and a check for `index.html`.

use std::path::{Path, PathBuf};

use totem_server::UiAssets;

/// Where a system package installs the web app.
pub const SYSTEM_UI_DIR: &str = "/usr/share/totem/ui";

/// Why a folder was picked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebAppSource {
    /// `[daemon] ui_dir` in the configuration.
    Configured,
    /// Installed next to the `totemd` binary.
    BesideBinary,
    /// Installed by a system package.
    System,
}

/// The web app folder the hub will serve, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebApp {
    /// The folder, or `None` when no web app is installed.
    pub dir: Option<PathBuf>,
    /// How `dir` was chosen (`None` when there is no folder).
    pub source: Option<WebAppSource>,
    /// Whether `dir` holds an `index.html`.
    pub has_index: bool,
}

impl WebApp {
    /// The assets to hand to the HTTP router.
    pub fn assets(&self) -> UiAssets {
        match &self.dir {
            Some(dir) => UiAssets::Dir(dir.clone()),
            None => UiAssets::None,
        }
    }

    /// One line for `totemd check`.
    pub fn describe(&self) -> String {
        match (&self.dir, self.source) {
            (Some(dir), Some(WebAppSource::Configured)) if !self.has_index => format!(
                "{} (set in [daemon] ui_dir), but it has no index.html, so the page will not load",
                dir.display()
            ),
            (Some(dir), Some(WebAppSource::Configured)) => {
                format!("{} (set in [daemon] ui_dir)", dir.display())
            }
            (Some(dir), _) => format!("{} (installed with the hub)", dir.display()),
            (None, _) => {
                "not installed, so the hub shows a page explaining how to add it".to_string()
            }
        }
    }
}

/// The installed location next to the binary: `<bin dir>/../share/totem/ui`.
pub fn beside_binary(executable: &Path) -> Option<PathBuf> {
    let bin_dir = executable.parent()?;
    Some(bin_dir.join("..").join("share").join("totem").join("ui"))
}

/// Picks the web app folder. `has_index` reports whether a folder holds `index.html`.
pub fn resolve(
    configured: Option<&Path>,
    executable: Option<&Path>,
    has_index: impl Fn(&Path) -> bool,
) -> WebApp {
    if let Some(dir) = configured {
        return WebApp {
            dir: Some(dir.to_path_buf()),
            source: Some(WebAppSource::Configured),
            has_index: has_index(dir),
        };
    }
    let installed = executable
        .and_then(beside_binary)
        .map(|dir| (dir, WebAppSource::BesideBinary))
        .into_iter()
        .chain(std::iter::once((
            PathBuf::from(SYSTEM_UI_DIR),
            WebAppSource::System,
        )));
    for (dir, source) in installed {
        if has_index(&dir) {
            return WebApp {
                dir: Some(dir),
                source: Some(source),
                has_index: true,
            };
        }
    }
    WebApp {
        dir: None,
        source: None,
        has_index: false,
    }
}

/// Resolves against the real filesystem and the running binary's location.
pub fn locate(configured: Option<&Path>) -> WebApp {
    let executable = std::env::current_exe().ok();
    resolve(configured, executable.as_deref(), |dir| {
        dir.join("index.html").is_file()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exe() -> PathBuf {
        PathBuf::from("/opt/totem/bin/totemd")
    }

    fn beside() -> PathBuf {
        PathBuf::from("/opt/totem/bin/../share/totem/ui")
    }

    #[test]
    fn configured_folder_wins_even_without_index() {
        let web = resolve(Some(Path::new("/srv/ui")), Some(&exe()), |_| true);
        assert_eq!(web.dir, Some(PathBuf::from("/srv/ui")));
        assert_eq!(web.source, Some(WebAppSource::Configured));
        assert!(web.has_index);

        let empty = resolve(Some(Path::new("/srv/ui")), Some(&exe()), |_| false);
        assert_eq!(empty.dir, Some(PathBuf::from("/srv/ui")));
        assert!(!empty.has_index);
        assert!(empty.describe().contains("has no index.html"));
    }

    #[test]
    fn beside_binary_comes_before_the_system_folder() {
        let web = resolve(None, Some(&exe()), |_| true);
        assert_eq!(web.dir, Some(beside()));
        assert_eq!(web.source, Some(WebAppSource::BesideBinary));
    }

    #[test]
    fn system_folder_is_used_when_nothing_is_beside_the_binary() {
        let web = resolve(None, Some(&exe()), |dir| dir == Path::new(SYSTEM_UI_DIR));
        assert_eq!(web.dir, Some(PathBuf::from(SYSTEM_UI_DIR)));
        assert_eq!(web.source, Some(WebAppSource::System));
        let no_exe = resolve(None, None, |dir| dir == Path::new(SYSTEM_UI_DIR));
        assert_eq!(no_exe.source, Some(WebAppSource::System));
    }

    #[test]
    fn nothing_installed_serves_no_web_app() {
        let web = resolve(None, Some(&exe()), |_| false);
        assert_eq!(web.dir, None);
        assert_eq!(web.assets(), UiAssets::None);
        assert!(web.describe().starts_with("not installed"));
    }

    #[test]
    fn descriptions_use_plain_words() {
        let configured = resolve(Some(Path::new("/srv/ui")), None, |_| true);
        assert_eq!(configured.describe(), "/srv/ui (set in [daemon] ui_dir)");
        assert_eq!(configured.assets(), UiAssets::Dir(PathBuf::from("/srv/ui")));
        let installed = resolve(None, Some(&exe()), |_| true);
        assert!(installed.describe().ends_with("(installed with the hub)"));
    }
}
