//! Where the hub is and how to sign in, with zero flags on the hub's own machine: the one
//! lookup `wrath` and `wrath-mcp` both use.
//!
//! Address: `--url`, `$WRATH_URL`, the address in the hub's configuration, then
//! `http://127.0.0.1:8787`. Access token: `--token`, `$WRATH_TOKEN`, then local credentials:
//! `$WRATH_ROOT_TOKEN`, `wrath.env` beside the configuration, then the hub's own
//! token, found the way `wrathd` finds its configuration and data folder
//! ([`crate::locate`]). A configuration file named with `--config` or `$WRATH_CONFIG` is used,
//! or the command stops: it never falls back to another hub.
//!
//! The hub's own token is only ever sent to a hub on this machine (a loopback address, or the
//! address its configuration names), never to an address someone typed for another hub.

use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::locate::{self, Located};
use crate::{access, banner, config_report, DaemonConfig};

/// The address used when nothing else names one.
pub const DEFAULT_URL: &str = "http://127.0.0.1:8787";

/// An access token is never part of a lookup or connection's diagnostic output.
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct Token(String);

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

impl std::ops::Deref for Token {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

/// Where the access token came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenSource {
    /// `--token` or `$WRATH_TOKEN`.
    Given,
    /// The local hub's `$WRATH_ROOT_TOKEN`.
    RootEnvironment,
    /// The hub's token file.
    HubFile(PathBuf),
    /// `root_token` in the hub's configuration file.
    HubConfig(PathBuf),
}

/// What was learned from the hub's own configuration on this machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HubLookup {
    /// The hub's configuration file, when one was found.
    pub config: Option<PathBuf>,
    /// The address the hub listens on, as a URL.
    pub url: Option<String>,
    /// The hub's own access token and where it was read.
    pub token: Option<(Token, TokenSource)>,
    /// Why the hub's own token could not be used, as a sentence.
    pub problem: Option<String>,
    /// The hub's configuration file did not load: the same report `wrathd check` shows.
    pub config_problem: Option<String>,
    /// A hub was found running through its data folder although its configuration did not
    /// load; `url` is where it answers.
    pub found_running: bool,
    /// The configuration file was named with `--config` or `$WRATH_CONFIG`: it is used, or
    /// the command stops. It never falls back to another hub.
    pub named: bool,
}

/// A configuration file that did not load, and whether the command can still go ahead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigProblem {
    /// What to show: the problem, where it is, and what happens now.
    pub message: String,
    /// `true` when no hub address is known, so the command stops here (exit 2) instead of
    /// trying an address that was only guessed.
    pub stop: bool,
}

/// The address and token a command uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    pub url: String,
    pub token: Option<Token>,
    pub source: Option<TokenSource>,
    /// Why no token is available, when that is known.
    pub problem: Option<String>,
    /// The hub's configuration file did not load.
    pub config_problem: Option<ConfigProblem>,
}

fn non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

/// The host part of an `http(s)://host[:port]/...` URL, lowercased, without brackets.
fn host_of(url: &str) -> String {
    let rest = url
        .split_once("://")
        .map_or(url, |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let rest = rest.rsplit_once('@').map_or(rest, |(_, host)| host);
    let host = if let Some(v6) = rest.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        rest.split(':').next().unwrap_or("")
    };
    host.to_ascii_lowercase()
}

fn trim_url(url: &str) -> String {
    url.trim().trim_end_matches('/').to_owned()
}

/// Whether `url` is a hub on this machine: a loopback address, or the address the hub's
/// configuration names.
pub fn is_this_machine(url: &str, configured: Option<&str>) -> bool {
    if configured.is_some_and(|c| trim_url(c) == trim_url(url)) {
        return true;
    }
    let host = host_of(url);
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Decides the address and token. Pure.
pub fn resolve(given_url: Option<&str>, given_token: Option<&str>, hub: &HubLookup) -> Connection {
    let named_url = non_empty(given_url);
    let url = named_url
        .clone()
        .or_else(|| hub.url.clone())
        .map(|u| trim_url(&u))
        .unwrap_or_else(|| DEFAULT_URL.to_owned());
    let config_problem = hub.config_problem.as_ref().map(|report| {
        let stop = !hub.found_running && (hub.named || named_url.is_none());
        // A report that already says how to fix it keeps that one fix.
        let has_fix = report.contains("Fix:");
        let next = if stop && hub.named && has_fix {
            "Nothing was sent to any hub: the file you named is used or nothing is.".to_owned()
        } else if stop && hub.named {
            "Nothing was sent to any hub: the file you named is used or nothing is. Fix the file \
             (run `wrathd check --config <file>` to check it), or name the right one."
                .to_owned()
        } else if stop {
            "No running hub could be found without it. Fix the file (run `wrathd check` to \
             check it), or pass --url."
                .to_owned()
        } else if named_url.is_none() {
            format!(
                "The hub running at {url} was found through its data folder and keeps the \
                 settings it started with. Fix the file before the hub restarts (run `wrathd \
                 check` to check it)."
            )
        } else {
            "Fix the file before the hub restarts (run `wrathd check` to check it).".to_owned()
        };
        let message = if stop {
            // Printed as one line by the error path, so join the report's lines plainly.
            format!("{} {next}", one_line(report))
        } else {
            format!("The hub's configuration file has a problem.\n{report}\n{next}")
        };
        ConfigProblem { message, stop }
    });
    if let Some(token) = non_empty(given_token) {
        return Connection {
            url,
            token: Some(Token(token)),
            source: Some(TokenSource::Given),
            problem: None,
            config_problem,
        };
    }
    match &hub.token {
        Some((token, source)) if is_this_machine(&url, hub.url.as_deref()) => Connection {
            url,
            token: Some(token.clone()),
            source: Some(source.clone()),
            problem: None,
            config_problem,
        },
        Some(_) => Connection {
            problem: Some(format!(
                "The hub on this machine has a token, but it is only sent to that hub, not to \
                 {url}."
            )),
            url,
            token: None,
            source: None,
            config_problem,
        },
        None => Connection {
            url,
            token: None,
            source: None,
            problem: hub.problem.clone(),
            config_problem,
        },
    }
}

/// Callers with credentials of their own need only the address.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    AddressOnly,
    AddressAndToken,
}

/// Reads the hub's configuration on this machine, the same way `wrathd` finds it.
pub fn discover(config_flag: Option<&Path>, wanted: Lookup) -> HubLookup {
    let mut lookup = HubLookup::default();
    if wanted == Lookup::AddressAndToken {
        if let Ok(root) = std::env::var("WRATH_ROOT_TOKEN") {
            let root = Zeroizing::new(root);
            lookup.token = non_empty(Some(&root)).map(|s| (Token(s), TokenSource::RootEnvironment));
        }
    }
    let (path, origin) = match locate::locate_from_env(config_flag) {
        Ok(Located::Found(path, origin)) => (path, origin),
        Ok(Located::Missing { .. }) => {
            lookup.problem = Some("No hub configuration was found on this machine.".to_owned());
            return lookup;
        }
        Err(message) => {
            // Only a named file (`--config`, `$WRATH_CONFIG`) can be missing here.
            lookup.named = true;
            lookup.config_problem = Some(capitalize(&message));
            lookup.problem = Some(format!("{}.", first_sentence(&message)));
            return lookup;
        }
    };
    lookup.named = origin != locate::Origin::Default;
    lookup.config = Some(path.clone());
    if wanted == Lookup::AddressAndToken && lookup.token.is_none() {
        let file = path.with_file_name("wrath.env");
        lookup.token = environment_token(&file).map(|token| (token, TokenSource::HubFile(file)));
    }
    let need_token = wanted == Lookup::AddressAndToken && lookup.token.is_none();
    let config = match DaemonConfig::load_with_env(&path, |key| {
        // The address lookup must still work with root_token = "${WRATH_ROOT_TOKEN}".
        // Keep credentials out of interpolation, including validation errors for other fields.
        if !need_token && matches!(key, "WRATH_TOKEN" | "WRATH_ROOT_TOKEN") {
            Some("[redacted]".to_owned())
        } else {
            std::env::var(key).ok()
        }
    }) {
        Ok(config) => config,
        Err(err) => {
            lookup.config_problem = Some(config_report::render(&path, &err));
            // A hub that started before the file broke still answers: find it through its
            // data folder, where it records its address while it runs.
            for guess in locate::guess_hub_paths(&path, &origin) {
                if let Some(url) = locate::running_hub_address(&guess.data_dir) {
                    lookup.url = Some(url);
                    lookup.found_running = true;
                    if need_token {
                        read_token_file(&mut lookup, &guess.data_dir, guess.token_file);
                    }
                    return lookup;
                }
            }
            lookup.problem = Some(format!(
                "The hub's configuration at {} has a problem, so its token could not be found \
                 (run `wrathd check` to see it).",
                path.display()
            ));
            return lookup;
        }
    };
    lookup.url = Some(banner::open_url(config.daemon.bind_addr));
    if !need_token {
        return lookup;
    }
    match access::access_token_file(&config) {
        None => {
            let token = config.daemon.root_token.as_deref().unwrap_or("").trim();
            if token.starts_with("secret://") {
                lookup.problem = Some(
                    "The hub keeps its access token in its vault, so it can't be read here."
                        .to_owned(),
                );
            } else if !token.is_empty() {
                lookup.token = Some((Token(token.to_owned()), TokenSource::HubConfig(path)));
            }
        }
        Some(file) => read_token_file(&mut lookup, &config.daemon.data_dir, file),
    }
    lookup
}

/// Read only simple token assignments. Never source the file or expand its contents.
fn environment_token(path: &Path) -> Option<Token> {
    const LIMIT: usize = 64 * 1024;
    if !path.is_file() {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(LIMIT + 1));
    if file.take((LIMIT + 1) as u64).read_to_end(&mut bytes).ok()? > LIMIT {
        return None;
    }
    let text = std::str::from_utf8(&bytes).ok()?;
    for key in ["WRATH_TOKEN", "WRATH_ROOT_TOKEN"] {
        let value = text.lines().rev().find_map(|line| {
            let (name, value) = line.split_once('=')?;
            let name = name.trim();
            let name = name
                .strip_prefix("export")
                .filter(|s| s.starts_with(char::is_whitespace))
                .map_or(name, str::trim_start);
            (name == key).then(|| value.trim())
        });
        let Some(value) = value else { continue };
        let (token, rest) = match value.chars().next() {
            Some(quote @ ('\'' | '"')) => {
                let Some(parts) = value[1..].split_once(quote) else { continue };
                parts
            }
            _ => value.split_once(char::is_whitespace).unwrap_or((value, "")),
        };
        let token = token.trim();
        if !token.is_empty() && (rest.trim().is_empty() || rest.trim_start().starts_with('#')) {
            return Some(Token(token.to_owned()));
        }
    }
    None
}

/// Reads the hub's token file into `lookup`, or says why it could not.
///
/// While a hub runs with `data_dir`, its token is the one it started with: a token file that
/// was deleted or replaced since is said plainly instead of being sent and refused.
fn read_token_file(lookup: &mut HubLookup, data_dir: &Path, file: PathBuf) {
    let text = std::fs::read_to_string(&file).map(Zeroizing::new);
    let current = text.as_ref().ok().map(|text| text.trim()).filter(|text| !text.is_empty());
    let missing = matches!(&text, Err(err) if err.kind() == ErrorKind::NotFound);
    if current.is_some() || missing {
        if let Some(problem) = locate::token_file_problem(data_dir, &file, current) {
            lookup.problem = Some(problem);
            return;
        }
    }
    match text {
        Ok(text) if !text.trim().is_empty() => {
            lookup.token = Some((Token(text.trim().to_owned()), TokenSource::HubFile(file)));
        }
        Ok(_) => {
            lookup.problem = Some(format!("The hub's token file {} is empty.", file.display()));
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            lookup.problem = Some(format!(
                "The hub has not created its access token yet ({}); start it once with \
                 `wrathd`.",
                file.display()
            ));
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            lookup.problem = Some(format!(
                "You don't have permission to read the hub's access token at {}; try \
                 `sudo wrathd token`.",
                file.display()
            ));
        }
        Err(_) => {
            lookup.problem = Some(format!(
                "The hub's access token at {} could not be read.",
                file.display()
            ));
        }
    }
}

/// `Problem in <file>` / `  <setting>: <problem>` / `  Fix: <fix>` as one sentence run.
fn one_line(report: &str) -> String {
    let lines = report.lines().filter(|l| !l.trim().is_empty()).count();
    let mut out = String::new();
    for (index, line) in report.lines().map(str::trim).filter(|l| !l.is_empty()).enumerate() {
        if index > 0 {
            out.push(' ');
        }
        out.push_str(line);
        let ends = out.ends_with(['.', ':', '!', '?']);
        // A heading ("Problem in <file>") leads into the lines after it; a line on its own
        // is a sentence.
        if index == 0 && !ends && lines > 1 {
            out.push(':');
        } else if !ends {
            out.push('.');
        }
    }
    out
}

fn capitalize(message: &str) -> String {
    let mut chars = message.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

fn first_sentence(message: &str) -> String {
    let text = message.split(". Fix:").next().unwrap_or(message).trim();
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hub_with_token(url: &str) -> HubLookup {
        HubLookup {
            config: Some(PathBuf::from("wrath.toml")),
            url: Some(url.to_owned()),
            token: Some((
                Token("wrath_root_example".to_owned()),
                TokenSource::HubFile(PathBuf::from("access-token")),
            )),
            ..HubLookup::default()
        }
    }

    #[test]
    fn sibling_environment_is_bounded_local_and_redacted() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("wrath.env");
        assert!(environment_token(&file).is_none());
        std::fs::write(
            &file,
            "\n export WRATH_TOKEN = \"test#only=\" # local\nWRATH_ROOT_TOKEN='other'\n# WRATH_TOKEN=ignored\n",
        ).unwrap();
        let lookup = HubLookup {
            token: environment_token(&file).map(|t| (t, TokenSource::HubFile(file.clone()))),
            ..HubLookup::default()
        };
        let local = resolve(None, None, &lookup);
        assert!(local.token.as_deref() == Some("test#only="));
        assert!(!format!("{lookup:?} {local:?}").contains("test#only="));
        let remote = resolve(Some("http://192.0.2.10:8787"), None, &lookup);
        assert!(remote.token.is_none());
        std::fs::write(&file, "WRATH_TOKEN='unfinished\nWRATH_ROOT_TOKEN=plain\n").unwrap();
        assert!(environment_token(&file).as_deref() == Some("plain"));
        std::fs::write(&file, format!("WRATH_TOKEN=ignored\n{}", "x".repeat(65_536))).unwrap();
        assert!(environment_token(&file).is_none());
    }

    #[test]
    fn zero_flags_use_the_hubs_own_address_and_token() {
        let hub = hub_with_token("http://127.0.0.1:8787");
        let conn = resolve(None, None, &hub);
        assert_eq!(conn.url, "http://127.0.0.1:8787");
        assert_eq!(conn.token.as_deref(), Some("wrath_root_example"));
        assert!(matches!(conn.source, Some(TokenSource::HubFile(_))));

        let nothing = resolve(None, None, &HubLookup::default());
        assert_eq!(nothing.url, DEFAULT_URL);
        assert_eq!(nothing.token, None);
    }

    #[test]
    fn flags_win_and_a_given_token_is_used_anywhere() {
        let hub = hub_with_token("http://127.0.0.1:8787");
        let conn = resolve(Some("http://192.0.2.10:8787/"), Some(" t0ken "), &hub);
        assert_eq!(conn.url, "http://192.0.2.10:8787");
        assert_eq!(conn.token.as_deref(), Some("t0ken"));
        assert_eq!(conn.source, Some(TokenSource::Given));
    }

    #[test]
    fn the_hubs_token_never_goes_to_another_machine() {
        let hub = hub_with_token("http://127.0.0.1:8787");
        let conn = resolve(Some("http://192.0.2.10:8787"), None, &hub);
        assert_eq!(conn.token, None);
        assert!(conn.problem.unwrap().contains("only sent to that hub"));

        // A hub configured on a LAN address is still this machine when addressed that way.
        let lan = hub_with_token("http://192.0.2.10:8787");
        assert!(resolve(None, None, &lan).token.is_some());
        assert!(resolve(Some("http://localhost:8787"), None, &lan).token.is_some());
        assert!(resolve(Some("http://[::1]:8787"), None, &lan).token.is_some());
        assert!(resolve(Some("http://127.0.0.1.example:8787"), None, &lan).token.is_none());
    }

    #[test]
    fn a_broken_configuration_stops_only_when_no_hub_is_known() {
        let report = "Problem in /etc/wrath/wrath.toml\n  [daemon] bind_addr: invalid socket address syntax\n  Fix: correct the value";
        let broken = HubLookup {
            config: Some(PathBuf::from("/etc/wrath/wrath.toml")),
            config_problem: Some(report.to_owned()),
            ..HubLookup::default()
        };
        let stop = resolve(None, None, &broken).config_problem.expect("said");
        assert!(stop.stop);
        assert_eq!(
            stop.message,
            "Problem in /etc/wrath/wrath.toml: [daemon] bind_addr: invalid socket address syntax. \
             Fix: correct the value. No running hub could be found without it. Fix the file (run \
             `wrathd check` to check it), or pass --url."
        );
        // A hub found running through its data folder is used, with the problem said.
        let found = HubLookup {
            url: Some("http://127.0.0.1:18803".to_owned()),
            found_running: true,
            ..broken.clone()
        };
        let conn = resolve(None, None, &found);
        assert_eq!(conn.url, "http://127.0.0.1:18803");
        let warn = conn.config_problem.expect("said");
        assert!(!warn.stop);
        assert!(warn.message.contains("bind_addr"), "{}", warn.message);
        // An address given on the command line is used too.
        assert!(!resolve(Some("http://127.0.0.1:9000"), None, &broken).config_problem.expect("said").stop);
    }

    #[test]
    fn a_named_configuration_that_does_not_load_always_stops() {
        let report = "Problem in /srv/other/wrath.toml\n  [daemon] bind_addr: invalid socket address syntax\n  Fix: correct the value";
        let named = HubLookup {
            config: Some(PathBuf::from("/srv/other/wrath.toml")),
            config_problem: Some(report.to_owned()),
            named: true,
            ..HubLookup::default()
        };
        let stop = resolve(None, None, &named).config_problem.expect("said");
        assert!(stop.stop);
        assert!(stop.message.contains("Nothing was sent to any hub"), "{}", stop.message);
        // Even with an address given, a named file that does not load stops the command.
        assert!(resolve(Some("http://127.0.0.1:9000"), None, &named).config_problem.expect("said").stop);
        // Its own hub, found through the data folder the file names, is still that file's hub.
        let own = HubLookup { url: Some("http://127.0.0.1:18803".to_owned()), found_running: true, ..named };
        assert!(!resolve(None, None, &own).config_problem.expect("said").stop);
    }

    /// A named file that is missing is said in one sentence with its one fix, then that
    /// nothing was sent: never glued with a colon to advice to fix a file that does not exist.
    #[test]
    fn a_missing_named_file_reads_as_one_problem_and_one_fix() {
        let report = "The configuration file /no/such does not exist. Fix: check the path given to --config, or run `wrathd init --output /no/such` to create it";
        let named = HubLookup { config_problem: Some(report.to_owned()), named: true, ..HubLookup::default() };
        let stop = resolve(None, None, &named).config_problem.expect("said");
        assert_eq!(
            stop.message,
            "The configuration file /no/such does not exist. Fix: check the path given to --config, or run `wrathd init --output /no/such` to create it. Nothing was sent to any hub: the file you named is used or nothing is."
        );
        // A file that is there but wrong still gets the way to check it.
        let parse = "Problem in /srv/wrath.toml\n  TOML parse error at line 1\n  Fix: correct the TOML syntax at the line shown";
        let broken = HubLookup { config_problem: Some(parse.to_owned()), named: true, ..HubLookup::default() };
        let stop = resolve(None, None, &broken).config_problem.expect("said");
        assert_eq!(
            stop.message,
            "Problem in /srv/wrath.toml: TOML parse error at line 1. Fix: correct the TOML syntax at the line shown. Nothing was sent to any hub: the file you named is used or nothing is."
        );
    }

    #[test]
    fn hosts_are_read_from_any_url_shape() {
        assert_eq!(host_of("http://127.0.0.1:8787/x"), "127.0.0.1");
        assert_eq!(host_of("https://[::1]:8787"), "::1");
        assert_eq!(host_of("http://user@LocalHost"), "localhost");
        assert_eq!(host_of("hub.example"), "hub.example");
    }
}
