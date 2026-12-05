//! Where the hub is and how to sign in, with zero flags on the hub's own machine: the one
//! lookup `totem` and `totem-mcp` both use.
//!
//! Address: `--url`, `$TOTEM_URL`, the address in the hub's configuration, then
//! `http://127.0.0.1:8787`. Access token: `--token`, `$TOTEM_TOKEN`, then the hub's own
//! token, found exactly the way `totemd` finds its configuration and data folder
//! ([`crate::locate`]). A configuration file named with `--config` or `$TOTEM_CONFIG` is used,
//! or the command stops: it never falls back to another hub.
//!
//! The hub's own token is only ever sent to a hub on this machine (a loopback address, or the
//! address its configuration names), never to an address someone typed for another hub.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::locate::{self, Located};
use crate::{access, banner, config_report, DaemonConfig};

/// The address used when nothing else names one.
pub const DEFAULT_URL: &str = "http://127.0.0.1:8787";

/// Where the access token came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenSource {
    /// `--token` or `$TOTEM_TOKEN`.
    Given,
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
    pub token: Option<(String, TokenSource)>,
    /// Why the hub's own token could not be used, as a sentence.
    pub problem: Option<String>,
    /// The hub's configuration file did not load: the same report `totemd check` shows.
    pub config_problem: Option<String>,
    /// A hub was found running through its data folder although its configuration did not
    /// load; `url` is where it answers.
    pub found_running: bool,
    /// The configuration file was named with `--config` or `$TOTEM_CONFIG`: it is used, or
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
    pub token: Option<String>,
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
             (run `totemd check --config <file>` to check it), or name the right one."
                .to_owned()
        } else if stop {
            "No running hub could be found without it. Fix the file (run `totemd check` to \
             check it), or pass --url."
                .to_owned()
        } else if named_url.is_none() {
            format!(
                "The hub running at {url} was found through its data folder and keeps the \
                 settings it started with. Fix the file before the hub restarts (run `totemd \
                 check` to check it)."
            )
        } else {
            "Fix the file before the hub restarts (run `totemd check` to check it).".to_owned()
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
            token: Some(token),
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

/// Reads the hub's configuration on this machine, the same way `totemd` finds it.
pub fn discover(config_flag: Option<&Path>) -> HubLookup {
    let mut lookup = HubLookup::default();
    let (path, origin) = match locate::locate_from_env(config_flag) {
        Ok(Located::Found(path, origin)) => (path, origin),
        Ok(Located::Missing { .. }) => {
            lookup.problem = Some("No hub configuration was found on this machine.".to_owned());
            return lookup;
        }
        Err(message) => {
            // Only a named file (`--config`, `$TOTEM_CONFIG`) can be missing here.
            lookup.named = true;
            lookup.config_problem = Some(capitalize(&message));
            lookup.problem = Some(format!("{}.", first_sentence(&message)));
            return lookup;
        }
    };
    lookup.named = origin != locate::Origin::Default;
    lookup.config = Some(path.clone());
    let config = match DaemonConfig::load(&path) {
        Ok(config) => config,
        Err(err) => {
            lookup.config_problem = Some(config_report::render(&path, &err));
            // A hub that started before the file broke still answers: find it through its
            // data folder, where it records its address while it runs.
            for guess in locate::guess_hub_paths(&path, &origin) {
                if let Some(url) = locate::running_hub_address(&guess.data_dir) {
                    lookup.url = Some(url);
                    lookup.found_running = true;
                    read_token_file(&mut lookup, &guess.data_dir, guess.token_file);
                    return lookup;
                }
            }
            lookup.problem = Some(format!(
                "The hub's configuration at {} has a problem, so its token could not be found \
                 (run `totemd check` to see it).",
                path.display()
            ));
            return lookup;
        }
    };
    lookup.url = Some(banner::open_url(config.daemon.bind_addr));
    match access::access_token_file(&config) {
        None => {
            let token = config.daemon.root_token.as_deref().unwrap_or("").trim();
            if token.starts_with("secret://") {
                lookup.problem = Some(
                    "The hub keeps its access token in its vault, so it can't be read here."
                        .to_owned(),
                );
            } else if !token.is_empty() {
                lookup.token = Some((token.to_owned(), TokenSource::HubConfig(path)));
            }
        }
        Some(file) => read_token_file(&mut lookup, &config.daemon.data_dir, file),
    }
    lookup
}

/// Reads the hub's token file into `lookup`, or says why it could not.
///
/// While a hub runs with `data_dir`, its token is the one it started with: a token file that
/// was deleted or replaced since is said plainly instead of being sent and refused.
fn read_token_file(lookup: &mut HubLookup, data_dir: &Path, file: PathBuf) {
    let text = std::fs::read_to_string(&file);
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
            lookup.token = Some((text.trim().to_owned(), TokenSource::HubFile(file)));
        }
        Ok(_) => {
            lookup.problem = Some(format!("The hub's token file {} is empty.", file.display()));
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            lookup.problem = Some(format!(
                "The hub has not created its access token yet ({}); start it once with \
                 `totemd`.",
                file.display()
            ));
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            lookup.problem = Some(format!(
                "You don't have permission to read the hub's access token at {}; try \
                 `sudo totemd token`.",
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
            config: Some(PathBuf::from("totem.toml")),
            url: Some(url.to_owned()),
            token: Some((
                "totem_root_example".to_owned(),
                TokenSource::HubFile(PathBuf::from("access-token")),
            )),
            ..HubLookup::default()
        }
    }

    #[test]
    fn zero_flags_use_the_hubs_own_address_and_token() {
        let hub = hub_with_token("http://127.0.0.1:8787");
        let conn = resolve(None, None, &hub);
        assert_eq!(conn.url, "http://127.0.0.1:8787");
        assert_eq!(conn.token.as_deref(), Some("totem_root_example"));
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
        let report = "Problem in /etc/totem/totem.toml\n  [daemon] bind_addr: invalid socket address syntax\n  Fix: correct the value";
        let broken = HubLookup {
            config: Some(PathBuf::from("/etc/totem/totem.toml")),
            config_problem: Some(report.to_owned()),
            ..HubLookup::default()
        };
        let stop = resolve(None, None, &broken).config_problem.expect("said");
        assert!(stop.stop);
        assert_eq!(
            stop.message,
            "Problem in /etc/totem/totem.toml: [daemon] bind_addr: invalid socket address syntax. \
             Fix: correct the value. No running hub could be found without it. Fix the file (run \
             `totemd check` to check it), or pass --url."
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
        let report = "Problem in /srv/other/totem.toml\n  [daemon] bind_addr: invalid socket address syntax\n  Fix: correct the value";
        let named = HubLookup {
            config: Some(PathBuf::from("/srv/other/totem.toml")),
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
        let report = "The configuration file /no/such does not exist. Fix: check the path given to --config, or run `totemd init --output /no/such` to create it";
        let named = HubLookup { config_problem: Some(report.to_owned()), named: true, ..HubLookup::default() };
        let stop = resolve(None, None, &named).config_problem.expect("said");
        assert_eq!(
            stop.message,
            "The configuration file /no/such does not exist. Fix: check the path given to --config, or run `totemd init --output /no/such` to create it. Nothing was sent to any hub: the file you named is used or nothing is."
        );
        // A file that is there but wrong still gets the way to check it.
        let parse = "Problem in /srv/totem.toml\n  TOML parse error at line 1\n  Fix: correct the TOML syntax at the line shown";
        let broken = HubLookup { config_problem: Some(parse.to_owned()), named: true, ..HubLookup::default() };
        let stop = resolve(None, None, &broken).config_problem.expect("said");
        assert_eq!(
            stop.message,
            "Problem in /srv/totem.toml: TOML parse error at line 1. Fix: correct the TOML syntax at the line shown. Nothing was sent to any hub: the file you named is used or nothing is."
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
