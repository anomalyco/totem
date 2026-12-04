//! The hub on this computer: where it listens and its access token, found the way the `totem`
//! command finds them, so the desktop app on the hub's own machine signs in with no typing.
//!
//! The lookup mirrors `totem-daemon` (`locate`, `access::access_token_file`, `banner::open_url`)
//! and `totem-cli`'s `connect::discover` step for step. The app is its own Cargo workspace and
//! depending on the hub's crate would build the whole hub into the app, so the rules are
//! restated here and pinned by the tests below:
//!
//! 1. Configuration: `$TOTEM_CONFIG`, then `./totem.toml`, `/etc/totem/totem.toml`,
//!    `~/.config/totem/totem.toml`. A `$TOTEM_CONFIG` that does not exist is a problem, not a
//!    reason to look elsewhere.
//! 2. From its `[daemon]` table: `bind_addr` (default `127.0.0.1:8787`), `data_dir` (default
//!    `totem-data`), `root_token`, `root_token_file`, with `${VAR}` and `${VAR:-default}`
//!    placeholders expanded from the environment.
//! 3. Token: `root_token` when it is set (only an `${VAR}` placeholder is accepted there; a
//!    `secret://` handle lives in the hub's vault and cannot be read), otherwise the file
//!    `root_token_file`, or `<data_dir>/access-token`.
//! 4. Address: `bind_addr` as `http://host:port`, an unspecified address read as 127.0.0.1.
//!
//! The token is only ever offered for a hub on this machine (a loopback address). The web
//! build never looks.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

pub use crate::connection::is_loopback as is_this_machine;

/// Environment variable naming the hub's configuration file.
pub const CONFIG_ENV: &str = "TOTEM_CONFIG";
/// System-wide configuration file.
pub const SYSTEM_CONFIG: &str = "/etc/totem/totem.toml";
/// File name of the hub's access token inside its data folder.
pub const ACCESS_TOKEN_FILE: &str = "access-token";
/// Where the hub listens when its configuration does not say.
pub const DEFAULT_BIND: &str = "127.0.0.1:8787";
/// The data folder when the configuration does not name one.
pub const DEFAULT_DATA_DIR: &str = "totem-data";

/// What the app needs from the machine it runs on. The real one reads the process
/// environment and the disk; tests pass a fake.
pub trait Machine {
    fn env(&self, name: &str) -> Option<String>;
    fn home(&self) -> Option<PathBuf>;
    fn exists(&self, path: &Path) -> bool;
    fn read(&self, path: &Path) -> Result<String, ReadProblem>;
}

/// Why a file could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadProblem {
    Missing,
    NotAllowed,
    Other,
}

/// The hub on this machine, as far as its files tell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalHub {
    /// Where it listens, as a URL (`http://127.0.0.1:8787`).
    pub url: String,
    /// Its access token, or why it could not be read, as a sentence.
    pub token: Result<String, String>,
}

/// The places to look for the configuration, in order (`$TOTEM_CONFIG` aside).
pub fn candidates(home: Option<&Path>) -> Vec<PathBuf> {
    let mut list = vec![PathBuf::from("totem.toml"), PathBuf::from(SYSTEM_CONFIG)];
    if let Some(home) = home {
        list.push(home.join(".config").join("totem").join("totem.toml"));
    }
    list
}

/// Finds the configuration file, or says why there is none.
pub fn locate(machine: &dyn Machine) -> Result<PathBuf, String> {
    if let Some(path) = machine.env(CONFIG_ENV).filter(|p| !p.is_empty()).map(PathBuf::from) {
        return if machine.exists(&path) {
            Ok(path)
        } else {
            Err(format!("{CONFIG_ENV} names a hub configuration that does not exist."))
        };
    }
    let home = machine.home().filter(|h| h.is_absolute());
    candidates(home.as_deref())
        .into_iter()
        .find(|path| machine.exists(path))
        .ok_or_else(|| "No hub configuration was found on this computer.".to_owned())
}

/// The hub itself would refuse the configuration for one of the settings read here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAccepted;

/// The `[daemon]` settings the sign-in needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonSettings {
    pub bind_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub root_token: Option<String>,
    pub root_token_file: Option<PathBuf>,
}

/// Reads the `[daemon]` table, expanding placeholders. `Err` when the hub itself would refuse
/// the file for these settings.
pub fn daemon_settings(text: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<DaemonSettings, NotAccepted> {
    let doc: toml_edit::DocumentMut = text.parse().map_err(|_| NotAccepted)?;
    let daemon = doc.get("daemon").and_then(toml_edit::Item::as_table_like);
    let raw = |key: &str| -> Result<Option<String>, NotAccepted> {
        match daemon.and_then(|t| t.get(key)) {
            None => Ok(None),
            Some(item) => item.as_str().map(|s| Some(s.to_owned())).ok_or(NotAccepted),
        }
    };
    let expanded = |key: &str| -> Result<Option<String>, NotAccepted> {
        raw(key)?.map(|s| expand(&s, env)).transpose()
    };
    // The hub accepts `root_token` only as an `${VAR}` placeholder or a vault handle.
    let root_token = match raw("root_token")? {
        Some(t) if t.trim().is_empty() => None,
        Some(t) if t.trim().starts_with("secret://") => Some(t.trim().to_owned()),
        Some(t) if is_placeholder(t.trim()) => Some(expand(t.trim(), env)?),
        Some(_) => return Err(NotAccepted),
        None => None,
    };
    let bind_addr = expanded("bind_addr")?
        .unwrap_or_else(|| DEFAULT_BIND.to_owned())
        .parse()
        .map_err(|_| NotAccepted)?;
    let data_dir = expanded("data_dir")?.unwrap_or_else(|| DEFAULT_DATA_DIR.to_owned());
    if data_dir.is_empty() {
        return Err(NotAccepted);
    }
    Ok(DaemonSettings {
        bind_addr,
        data_dir: PathBuf::from(data_dir),
        root_token,
        root_token_file: expanded("root_token_file")?.map(PathBuf::from),
    })
}

/// `${NAME}` or `${NAME:-default}`, and nothing else.
fn is_placeholder(text: &str) -> bool {
    text.strip_prefix("${")
        .and_then(|rest| rest.strip_suffix('}'))
        .is_some_and(|inner| !inner.contains('}') && valid_name(inner.split(":-").next().unwrap_or("")))
}

fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Expands `${NAME}` and `${NAME:-default}` the way the hub does: `$$` is a `$`, a lone `$`
/// stays, an unset or empty variable takes its default and fails without one.
pub fn expand(input: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<String, NotAccepted> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        if let Some(after) = tail.strip_prefix("$$") {
            out.push('$');
            rest = after;
        } else if let Some(open) = tail.strip_prefix("${") {
            let close = open.find('}').ok_or(NotAccepted)?;
            let (name, default) = match open[..close].split_once(":-") {
                Some((name, default)) => (name, Some(default)),
                None => (&open[..close], None),
            };
            if !valid_name(name) {
                return Err(NotAccepted);
            }
            match (env(name).filter(|v| !v.is_empty()), default) {
                (Some(value), _) => out.push_str(&value),
                (None, Some(default)) => out.push_str(default),
                (None, None) => return Err(NotAccepted),
            }
            rest = &open[close + 1..];
        } else {
            out.push('$');
            rest = &tail[1..];
        }
    }
    out.push_str(rest);
    Ok(out)
}

/// The token file the hub uses, or `None` when the token is set in the configuration.
pub fn access_token_file(settings: &DaemonSettings) -> Option<PathBuf> {
    if settings.root_token.as_deref().is_some_and(|t| !t.trim().is_empty()) {
        return None;
    }
    Some(
        settings
            .root_token_file
            .clone()
            .unwrap_or_else(|| settings.data_dir.join(ACCESS_TOKEN_FILE)),
    )
}

/// The address to open for a bind address: an unspecified one is this machine.
pub fn open_url(addr: SocketAddr) -> String {
    let host = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        ip => ip,
    };
    match host {
        IpAddr::V4(ip) => format!("http://{ip}:{}", addr.port()),
        IpAddr::V6(ip) => format!("http://[{ip}]:{}", addr.port()),
    }
}

/// What to ask the person to do when the token can't be read here.
pub const PASTE_IT: &str = "Run totemd token on this computer and paste the token here.";

/// Finds the hub on this machine and its token. `Err` when there is no hub configuration to
/// go by (the hub may still be running from somewhere the app can't see); the sentence says
/// what is wrong, and the caller adds what to do. A token problem says both.
pub fn discover(machine: &dyn Machine) -> Result<LocalHub, String> {
    let path = locate(machine)?;
    let unreadable = || "The hub's configuration has a problem, so its access token can't be read.".to_owned();
    let text = machine.read(&path).map_err(|_| unreadable())?;
    let settings = daemon_settings(&text, &|name| machine.env(name)).map_err(|_| unreadable())?;
    let url = open_url(settings.bind_addr);
    let token = match access_token_file(&settings) {
        None => match settings.root_token.as_deref().map(str::trim) {
            Some(t) if t.starts_with("secret://") => Err(format!(
                "The hub keeps its access token in its vault, so it can't be read here. {PASTE_IT}"
            )),
            Some(t) => Ok(t.to_owned()),
            None => Err(format!("{} {PASTE_IT}", unreadable())),
        },
        Some(file) => match machine.read(&file) {
            Ok(text) if !text.trim().is_empty() => Ok(text.trim().to_owned()),
            Ok(_) => Err(format!("The hub's access token file is empty. {PASTE_IT}")),
            Err(ReadProblem::Missing) => Err(
                "The hub has not made its access token yet. Start it once, then try again.".to_owned(),
            ),
            Err(ReadProblem::NotAllowed) => Err(format!(
                "This account can't read the hub's access token. {PASTE_IT}"
            )),
            Err(ReadProblem::Other) => Err(format!("The hub's access token can't be read. {PASTE_IT}")),
        },
    };
    Ok(LocalHub { url, token })
}

/// The real machine: the process environment and the disk.
pub struct ThisMachine;

impl Machine for ThisMachine {
    fn env(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
    fn home(&self) -> Option<PathBuf> {
        std::env::var_os("HOME").map(PathBuf::from)
    }
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }
    fn read(&self, path: &Path) -> Result<String, ReadProblem> {
        std::fs::read_to_string(path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => ReadProblem::Missing,
            std::io::ErrorKind::PermissionDenied => ReadProblem::NotAllowed,
            _ => ReadProblem::Other,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct Fake {
        env: BTreeMap<String, String>,
        home: Option<PathBuf>,
        files: BTreeMap<PathBuf, Result<String, ReadProblem>>,
    }

    impl Machine for Fake {
        fn env(&self, name: &str) -> Option<String> {
            self.env.get(name).cloned()
        }
        fn home(&self) -> Option<PathBuf> {
            self.home.clone()
        }
        fn exists(&self, path: &Path) -> bool {
            self.files.contains_key(path)
        }
        fn read(&self, path: &Path) -> Result<String, ReadProblem> {
            self.files.get(path).cloned().unwrap_or(Err(ReadProblem::Missing))
        }
    }

    /// What `totemd` writes on its first run (`DaemonConfig::default_template`), trimmed to the
    /// parts the lookup reads, with a made-up home folder.
    fn first_run() -> Fake {
        let mut fake = Fake { home: Some(PathBuf::from("/srv/owner")), ..Fake::default() };
        fake.files.insert(
            PathBuf::from("/srv/owner/.config/totem/totem.toml"),
            Ok(r#"
# The hub keeps its access token in /srv/owner/.local/share/totem/access-token
[daemon]
bus_id = "home"
bind_addr = "127.0.0.1:8787"
data_dir = "/srv/owner/.local/share/totem"
state_db = "/srv/owner/.local/share/totem/state.db"
# root_token = "${TOTEM_ROOT_TOKEN}"

[vault]
path = "/srv/owner/.local/share/totem/vault.bin"
"#
            .to_owned()),
        );
        fake.files.insert(
            PathBuf::from("/srv/owner/.local/share/totem/access-token"),
            Ok("tok-0123456789abcdef0123456789abcdef\n".to_owned()),
        );
        fake
    }

    #[test]
    fn a_first_run_hub_is_found_with_its_token_file() {
        let hub = discover(&first_run()).unwrap();
        assert_eq!(hub.url, "http://127.0.0.1:8787");
        assert_eq!(hub.token.as_deref(), Ok("tok-0123456789abcdef0123456789abcdef"));
        assert!(is_this_machine(&hub.url));
    }

    #[test]
    fn the_lookup_follows_the_hubs_order() {
        let home = Path::new("/srv/owner");
        assert_eq!(
            candidates(Some(home)),
            [
                PathBuf::from("totem.toml"),
                PathBuf::from("/etc/totem/totem.toml"),
                PathBuf::from("/srv/owner/.config/totem/totem.toml")
            ]
        );
        let mut both = first_run();
        both.files.insert(PathBuf::from(SYSTEM_CONFIG), Ok("[daemon]\nbind_addr = \"0.0.0.0:9000\"\n".to_owned()));
        assert_eq!(locate(&both).unwrap(), PathBuf::from(SYSTEM_CONFIG), "/etc comes before the home folder");
        assert_eq!(discover(&both).unwrap().url, "http://127.0.0.1:9000", "an open bind is this machine");

        let mut named = first_run();
        named.env.insert(CONFIG_ENV.into(), "/srv/hub.toml".into());
        assert!(locate(&named).unwrap_err().contains("does not exist"), "a named file is never swapped for another");
        named.files.insert(PathBuf::from("/srv/hub.toml"), Ok("[daemon]\ndata_dir = \"/srv/totem\"\n".to_owned()));
        assert_eq!(locate(&named).unwrap(), PathBuf::from("/srv/hub.toml"));
        assert_eq!(
            discover(&named).unwrap().token.unwrap_err(),
            "The hub has not made its access token yet. Start it once, then try again."
        );

        let nothing = Fake { home: Some(PathBuf::from("/srv/owner")), ..Fake::default() };
        assert_eq!(discover(&nothing).unwrap_err(), "No hub configuration was found on this computer.");
        let relative_home = Fake { home: Some(PathBuf::from("owner")), ..Fake::default() };
        assert_eq!(candidates(None).len(), 2);
        assert!(locate(&relative_home).is_err());
    }

    #[test]
    fn the_token_comes_from_the_setting_the_hub_uses() {
        let env = |pairs: &[(&str, &str)]| {
            let map: BTreeMap<String, String> = pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
            move |name: &str| map.get(name).cloned()
        };
        let none = env(&[]);
        let defaults = daemon_settings("", &none).unwrap();
        assert_eq!(defaults.bind_addr, DEFAULT_BIND.parse().unwrap());
        assert_eq!(access_token_file(&defaults), Some(PathBuf::from("totem-data/access-token")));

        let file = daemon_settings("[daemon]\nroot_token_file = \"${TOKENS:-/run/totem}/root\"\n", &none).unwrap();
        assert_eq!(access_token_file(&file), Some(PathBuf::from("/run/totem/root")));

        let inline = "[daemon]\nroot_token = \"${TOTEM_ROOT_TOKEN}\"\n";
        assert!(daemon_settings(inline, &none).is_err(), "an unset variable fails as it does for the hub");
        let set = daemon_settings(inline, &env(&[("TOTEM_ROOT_TOKEN", "from-env")])).unwrap();
        assert_eq!(access_token_file(&set), None);
        assert_eq!(set.root_token.as_deref(), Some("from-env"));
        assert!(daemon_settings("[daemon]\nroot_token = \"plain\"\n", &none).is_err(), "a literal token is refused");
        let vault = daemon_settings("[daemon]\nroot_token = \"secret://root\"\n", &none).unwrap();
        assert_eq!(access_token_file(&vault), None);

        let mut fake = first_run();
        fake.files.insert(
            PathBuf::from("/srv/owner/.config/totem/totem.toml"),
            Ok("[daemon]\nroot_token = \"secret://root\"\n".to_owned()),
        );
        assert!(discover(&fake).unwrap().token.unwrap_err().starts_with("The hub keeps its access token in its vault"));
        fake.files.insert(PathBuf::from("/srv/owner/.config/totem/totem.toml"), Ok("[daemon\n".to_owned()));
        assert!(discover(&fake).unwrap_err().starts_with("The hub's configuration has a problem"));

        let mut locked = first_run();
        locked.files.insert(PathBuf::from("/srv/owner/.local/share/totem/access-token"), Err(ReadProblem::NotAllowed));
        assert!(discover(&locked).unwrap().token.unwrap_err().starts_with("This account can't read"));
        let mut empty = first_run();
        empty.files.insert(PathBuf::from("/srv/owner/.local/share/totem/access-token"), Ok(" \n".to_owned()));
        assert!(discover(&empty).unwrap().token.unwrap_err().starts_with("The hub's access token file is empty"));
    }

    #[test]
    fn placeholders_expand_the_way_the_hub_expands_them() {
        let env = |name: &str| match name {
            "A" => Some("x".to_owned()),
            "EMPTY" => Some(String::new()),
            _ => None,
        };
        assert_eq!(expand("a$$b/${A}/${B:-fallback}/${EMPTY:-d}", &env).unwrap(), "a$b/x/fallback/d");
        assert_eq!(expand("cost is $5 and $", &env).unwrap(), "cost is $5 and $");
        assert!(expand("${MISSING}", &env).is_err());
        assert!(expand("${EMPTY}", &env).is_err());
        assert!(expand("${A", &env).is_err());
        assert!(expand("${1A}", &env).is_err());
    }

    #[test]
    fn only_a_hub_on_this_machine_gets_its_token() {
        assert!(is_this_machine("http://127.0.0.1:8787"));
        assert!(is_this_machine("http://[::1]:8787"));
        assert!(is_this_machine("http://localhost:8787/"));
        assert!(!is_this_machine("http://192.0.2.10:8787"));
        assert_eq!(open_url("[::]:8787".parse().unwrap()), "http://127.0.0.1:8787");
        assert_eq!(open_url("192.0.2.10:8787".parse().unwrap()), "http://192.0.2.10:8787");
    }
}
