//! `totem plugins`: test, install, list and remove plugins. Offline: it needs no hub.
//!
//! A plugin is two files, `plugin.toml` and `codec.js`, and usually `tests/replies.toml`.
//! Every command reads a plugin through the hub's own loader, so `test` and `install` accept
//! exactly what the hub loads and refuse what it refuses, with the same sentence.
//!
//! - `totem plugins test [DIR]` derives the manifest and prints what it grants, lints the codec
//!   against its `[profiles]`, and replays `tests/replies.toml` with a test clock and a fixed
//!   seed, so the same files always give the same bytes.
//! - `totem plugins install DIR` checks the plugin the same way, shows what it may reach that
//!   the installed copy may not (asking for `--yes`), and puts it in place in one step.
//! - `totem plugins list` and `totem plugins remove ID` read and change the hub's plugins folder.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde_json::{json, Value};
use totem_daemon::plugins::host::manifest::{Derived, FieldKind, TcpFraming, Transport};
use totem_daemon::plugins::host::package::{
    load_plugin, plain_dir, read_optional_plain_file, LoadedPlugin, CODEC_FILE, MANIFEST_FILE,
    MAX_REPLIES_BYTES, REPLIES_FILE,
};
use totem_daemon::plugins::host::replies::{lint, replay, Replies};
use totem_daemon::plugins::host::traits::StandardProfile;
use totem_daemon::plugins::{PLUGINS_DIR, SETTINGS_DIR};

use totem_core::{EgressRule, SandboxCapability};

use crate::problem::{Exit, Problem};

/// Arguments for `totem plugins`.
#[derive(Debug, Args)]
pub struct PluginsArgs {
    #[command(subcommand)]
    pub command: PluginsCommand,
}

/// `totem plugins` subcommands.
#[derive(Debug, Subcommand)]
pub enum PluginsCommand {
    /// Check a plugin: what it may reach, its codec against its profiles, its recorded replies
    Test {
        /// The plugin's folder [default: this folder]
        #[arg(value_name = "DIR")]
        dir: Option<PathBuf>,
    },
    /// Check a plugin and put it in the hub's plugins folder
    Install {
        /// The plugin's folder
        #[arg(value_name = "DIR")]
        dir: PathBuf,
        /// The hub's data folder [default: the one in the hub's totem.toml]
        #[arg(long, value_name = "PATH")]
        data_dir: Option<PathBuf>,
        /// Install even when it may reach more than the copy installed now
        #[arg(long)]
        yes: bool,
    },
    /// List the plugins in the hub's plugins folder
    List {
        /// The hub's data folder [default: the one in the hub's totem.toml]
        #[arg(long, value_name = "PATH")]
        data_dir: Option<PathBuf>,
    },
    /// Take a plugin out of the hub's plugins folder
    Remove {
        /// The plugin's id
        id: String,
        /// The hub's data folder [default: the one in the hub's totem.toml]
        #[arg(long, value_name = "PATH")]
        data_dir: Option<PathBuf>,
    },
}

fn io_problem(err: std::io::Error) -> Problem {
    Problem::failed(
        "output_failed",
        format!("Couldn't write the output: {err}."),
    )
}

/// Writes `text` line by line, each line made safe for a terminal (a plugin's own words are
/// shown here).
fn write_lines<W: Write>(out: &mut W, text: &str) -> Result<(), Problem> {
    for line in text.lines() {
        writeln!(out, "{}", crate::format::sanitize_terminal(line)).map_err(io_problem)?;
    }
    Ok(())
}

fn sentence(text: &str) -> String {
    let text = text.trim();
    // A sentence that starts with a file's name keeps the name as it is spelled.
    let first = text.split_whitespace().next().unwrap_or_default();
    let mut out = if first.contains('.') || first.contains('/') {
        text.to_string()
    } else {
        crate::home::text::capitalize(text)
    };
    if !out.ends_with(['.', '?', '!']) {
        out.push('.');
    }
    out
}

/// The hub's data folder: `--data-dir`, or the one the hub's configuration names.
fn data_dir(flag: Option<&Path>, config: Option<&Path>) -> Result<PathBuf, Problem> {
    if let Some(dir) = flag {
        return Ok(dir.to_path_buf());
    }
    use totem_daemon::locate::{locate_from_env, Located};
    match locate_from_env(config) {
        Ok(Located::Found(path, _)) => totem_daemon::DaemonConfig::load(&path)
            .map(|config| config.daemon.data_dir)
            .map_err(|err| Problem::usage("config_problem", format!("The hub's configuration at {} does not load: {err}", path.display()))),
        Ok(Located::Missing { .. }) => Err(Problem::usage(
            "no_data_dir",
            "No hub configuration was found on this machine. Give the hub's data folder with --data-dir.",
        )),
        Err(message) => Err(Problem::usage("config_problem", sentence(&message))),
    }
}

/// One line per capability, in the wire shape the hub enforces.
fn capability_lines(derived: &Derived) -> Vec<String> {
    derived
        .capabilities
        .iter()
        .map(|c| serde_json::to_string(c).unwrap_or_default())
        .collect()
}

fn transport_words(derived: &Derived) -> String {
    if let Some(tcp) = &derived.tcp {
        let framing = match tcp.framing {
            TcpFraming::Newline => "newline",
            TcpFraming::LengthU32Be => "length-prefixed",
        };
        return format!(
            "TCP port {} on your own network ({framing} framing)",
            tcp.port
        );
    }
    match &derived.transport {
        Transport::Udp { port } => format!("UDP port {port} on your own network"),
        Transport::LanHttp { port } => format!("HTTP port {port} on your own network"),
        Transport::CloudHttp { host, .. } => format!("HTTPS to {host}"),
    }
}

/// Runs `totem plugins`.
pub fn run<W: Write, E: Write>(
    args: &PluginsArgs,
    config: Option<&Path>,
    json: bool,
    out: &mut W,
    err: &mut E,
) -> Result<(), Problem> {
    let _ = err;
    match &args.command {
        PluginsCommand::Test { dir } => test(dir.as_deref().unwrap_or(Path::new(".")), json, out),
        PluginsCommand::Install {
            dir,
            data_dir: flag,
            yes,
        } => {
            let data = data_dir(flag.as_deref(), config)?;
            install(dir, &data, *yes, json, out)
        }
        PluginsCommand::List { data_dir: flag } => {
            let data = data_dir(flag.as_deref(), config)?;
            list(&data, json, out)
        }
        PluginsCommand::Remove { id, data_dir: flag } => {
            let data = data_dir(flag.as_deref(), config)?;
            remove(id, &data, json, out)
        }
    }
}

fn load(dir: &Path) -> Result<LoadedPlugin, Problem> {
    load_plugin(dir, None).map_err(|e| Problem::failed("plugin_refused", sentence(&e.to_string())))
}

/// `totem plugins test`.
pub fn test<W: Write>(dir: &Path, json: bool, out: &mut W) -> Result<(), Problem> {
    let loaded = load(dir)?;
    let derived = &loaded.derived;
    if let Some(problem) = totem_daemon::plugins::id_problem(&derived.id, false) {
        return Err(Problem::failed("plugin_refused", sentence(&problem)));
    }
    let replies = match read_optional_plain_file(dir, REPLIES_FILE, MAX_REPLIES_BYTES)
        .map_err(|e| Problem::failed("plugin_refused", sentence(&e.to_string())))?
    {
        Some(text) => Some(
            Replies::parse(&text).map_err(|e| Problem::failed("replies_refused", sentence(&e)))?,
        ),
        None => None,
    };
    let empty = Replies {
        now_ms: totem_daemon::plugins::host::replies::DEFAULT_NOW_MS,
        seed: totem_daemon::plugins::host::replies::DEFAULT_SEED,
        ..Replies::default()
    };
    let fixtures = replies.as_ref().unwrap_or(&empty);
    let problems = lint(derived, &loaded.codec, fixtures);
    let report = replay(derived, &loaded.codec, fixtures);
    let periods: Vec<(usize, u64)> = [1, derived.polls_per_tick, 32]
        .into_iter()
        .map(|n| (n, derived.read_period_secs(n)))
        .collect();
    let exports = loaded.codec.exports();
    if json {
        let document = json!({
            "id": derived.id,
            "name": derived.name,
            "connection": derived.connection(),
            "reaches": transport_words(derived),
            "capabilities": derived.capabilities,
            "polls_per_tick": derived.polls_per_tick,
            "read_periods": periods.iter().map(|(n, s)| json!({ "devices": n, "every_secs": s })).collect::<Vec<_>>(),
            "profiles": derived.profiles.iter().map(|(name, p)| (name.clone(), json!(p.traits.iter().map(|t| t.as_str().to_string()).collect::<Vec<_>>()))).collect::<serde_json::Map<String, Value>>(),
            "lint": problems,
            "replay": { "file": replies.is_some(), "now_ms": fixtures.now_ms, "seed": fixtures.seed, "passed": report.passed, "failures": report.failures },
        });
        crate::format::write_json(out, &document).map_err(io_problem)?;
    } else {
        let mut text = String::new();
        text.push_str(&format!(
            "{} ({}): {}
",
            derived.name, derived.id, derived.summary
        ));
        text.push_str(&format!(
            "Reaches {}, and reads up to {} devices a tick.
",
            transport_words(derived),
            derived.polls_per_tick
        ));
        text.push_str(
            "Capabilities, derived from plugin.toml:
",
        );
        for line in capability_lines(derived) {
            text.push_str(&format!(
                "  {line}
"
            ));
        }
        let table: Vec<String> = periods
            .iter()
            .map(|(n, s)| format!("{s} s with {n}"))
            .collect();
        text.push_str(&format!(
            "Each device is read every {}.
",
            table.join(", ")
        ));
        for (name, profile) in &derived.profiles {
            let traits: Vec<String> = profile
                .traits
                .iter()
                .map(|t| t.as_str().to_string())
                .collect();
            let takes: Vec<String> = profile
                .accepts()
                .iter()
                .map(|s| s.as_str().to_string())
                .collect();
            text.push_str(&format!(
                "Profile {name}: {} (takes {}).
",
                traits.join(", "),
                if takes.is_empty() {
                    "nothing".to_string()
                } else {
                    takes.join(", ")
                }
            ));
        }
        let secrets: Vec<&str> = derived
            .fields
            .iter()
            .filter(|f| f.kind == FieldKind::Secret)
            .map(|f| f.key.as_str())
            .collect();
        if !secrets.is_empty() {
            text.push_str(&format!(
                "Secrets, sealed in the hub's vault: {}.
",
                secrets.join(", ")
            ));
        }
        let mut functions = vec!["identify", "decodeState"];
        if exports.poll {
            functions.push("poll");
        }
        if exports.encode_command {
            functions.push("encodeCommand");
        }
        if exports.probe {
            functions.push("probe");
        }
        text.push_str(&format!(
            "{CODEC_FILE} defines {}.
",
            functions.join(", ")
        ));
        if problems.is_empty() {
            text.push_str(
                "Lint: the codec fits its profiles.
",
            );
        } else {
            for p in &problems {
                text.push_str(&format!(
                    "Lint: {p}
"
                ));
            }
        }
        match &replies {
            None => text.push_str(&format!(
                "No {REPLIES_FILE}: nothing to replay.
"
            )),
            Some(r) => {
                text.push_str(&format!(
                    "Replayed {REPLIES_FILE} with a test clock at {} and seed {}: {} held",
                    r.now_ms, r.seed, report.passed
                ));
                if report.failures.is_empty() {
                    text.push_str(
                        ".
",
                    );
                } else {
                    text.push_str(&format!(
                        ", {} did not:
",
                        report.failures.len()
                    ));
                    for f in &report.failures {
                        text.push_str(&format!(
                            "  {f}
"
                        ));
                    }
                }
            }
        }
        write_lines(out, &text)?;
    }
    if !problems.is_empty() {
        return Err(Problem::failed(
            "lint_failed",
            format!("The codec does not fit {MANIFEST_FILE}: {}", problems[0]),
        ));
    }
    if !report.ok() {
        return Err(Problem::failed(
            "replay_failed",
            format!(
                "{} of the recorded replies did not hold. The first: {}",
                report.failures.len(),
                report.failures[0]
            ),
        ));
    }
    Ok(())
}

/// Whether the range `inner` lies inside one of `outer`.
fn cidr_inside(inner: &str, outer: &[String]) -> bool {
    let Some((net, prefix)) = totem_core::parse_ipv4_cidr(inner) else {
        return false;
    };
    outer
        .iter()
        .filter_map(|o| totem_core::parse_ipv4_cidr(o))
        .any(|(o_net, o_prefix)| {
            let mask = if o_prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(o_prefix))
            };
            prefix >= o_prefix && (net & mask) == (o_net & mask)
        })
}

/// Whether `old` already allows everything `cap` does: a narrower range, fewer ports, a
/// slower timer or a smaller store is no escalation.
fn covered(cap: &SandboxCapability, old: &[SandboxCapability]) -> bool {
    old.iter().any(|o| match (cap, o) {
        (
            SandboxCapability::UdpLan {
                cidrs,
                ports,
                broadcast,
            },
            SandboxCapability::UdpLan {
                cidrs: oc,
                ports: op,
                broadcast: ob,
            },
        ) => {
            cidrs.iter().all(|c| cidr_inside(c, oc))
                && ports.iter().all(|p| op.contains(p))
                && (!broadcast || *ob)
        }
        (
            SandboxCapability::Egress(EgressRule::LocalOnly { cidrs }),
            SandboxCapability::Egress(EgressRule::LocalOnly { cidrs: oc }),
        ) => cidrs.iter().all(|c| cidr_inside(c, oc)),
        (
            SandboxCapability::Egress(EgressRule::HostPattern { hosts }),
            SandboxCapability::Egress(EgressRule::HostPattern { hosts: oh }),
        ) => hosts.iter().all(|h| oh.contains(h)),
        (
            SandboxCapability::Timer { min_interval_ms },
            SandboxCapability::Timer {
                min_interval_ms: om,
            },
        ) => min_interval_ms >= om,
        (SandboxCapability::Kv { max_bytes }, SandboxCapability::Kv { max_bytes: ob }) => {
            max_bytes <= ob
        }
        _ => cap == o,
    })
}

/// What `new` may reach that `old` may not (an escalation), and what changed otherwise.
fn capability_diff(old: &Derived, new: &Derived) -> (Vec<String>, Vec<String>) {
    let line = |c: &SandboxCapability| serde_json::to_string(c).unwrap_or_default();
    let mut added: Vec<String> = new
        .capabilities
        .iter()
        .filter(|c| !covered(c, &old.capabilities))
        .map(line)
        .collect();
    let removed: Vec<String> = old
        .capabilities
        .iter()
        .filter(|c| !new.capabilities.contains(c))
        .map(line)
        .collect();
    if new.http.cleartext && !old.http.cleartext {
        added.push("a secret crosses your network unencrypted (cleartext = true)".to_string());
    }
    (added, removed)
}

fn copy_plain(from: &Path, to: &Path) -> Result<(), Problem> {
    let not_copied = |e: std::io::Error| {
        Problem::failed(
            "not_installed",
            format!(
                "Couldn't copy {} into the hub's plugins folder: {e}.",
                from.display()
            ),
        )
    };
    std::fs::copy(from, to).map(|_| ()).map_err(not_copied)
}

/// `totem plugins install`.
pub fn install<W: Write>(
    dir: &Path,
    data: &Path,
    yes: bool,
    json: bool,
    out: &mut W,
) -> Result<(), Problem> {
    let loaded = load(dir)?;
    let derived = &loaded.derived;
    if let Some(problem) = totem_daemon::plugins::id_problem(&derived.id, false) {
        return Err(Problem::failed("plugin_refused", sentence(&problem)));
    }
    let replies_text = read_optional_plain_file(dir, REPLIES_FILE, MAX_REPLIES_BYTES)
        .map_err(|e| Problem::failed("plugin_refused", sentence(&e.to_string())))?;
    let folder = data.join(PLUGINS_DIR);
    if std::fs::symlink_metadata(&folder).is_ok() {
        plain_dir(&folder).map_err(|e| {
            Problem::failed(
                "not_installed",
                sentence(&format!("{e}; remove it by hand first")),
            )
        })?;
    }
    let target = folder.join(&derived.id);
    let installed = match std::fs::symlink_metadata(&target) {
        Ok(_) => {
            plain_dir(&target).map_err(|e| {
                Problem::failed(
                    "not_installed",
                    sentence(&format!("{e}; remove it by hand first")),
                )
            })?;
            load_plugin(&target, None).ok()
        }
        Err(_) => None,
    };
    let (added, removed) = match &installed {
        Some(old) => capability_diff(&old.derived, derived),
        None => (capability_lines(derived), Vec::new()),
    };
    let updating = std::fs::symlink_metadata(&target).is_ok();
    if updating && !added.is_empty() && !yes {
        let mut text = format!(
            "{} may reach more than the copy installed now:
",
            derived.name
        );
        for line in &added {
            text.push_str(&format!(
                "  + {line}
"
            ));
        }
        if !json {
            out.write_all(text.as_bytes()).map_err(io_problem)?;
        }
        let mut problem = Problem::failed("needs_yes", format!("{} may reach more than the copy installed now. Run it again with --yes to allow that.", derived.name));
        problem.raw_exit = Some(2);
        return Err(problem);
    }
    std::fs::create_dir_all(&folder).map_err(|e| {
        Problem::failed(
            "not_installed",
            format!(
                "Couldn't make the hub's plugins folder {}: {e}.",
                folder.display()
            ),
        )
    })?;
    // Built beside the target in a hidden folder the hub never loads, then renamed into place.
    let stamp = std::process::id();
    let staging = folder.join(format!(".installing-{}-{stamp}", derived.id));
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging).map_err(|e| {
        Problem::failed(
            "not_installed",
            format!("Couldn't write into {}: {e}.", folder.display()),
        )
    })?;
    let result = (|| {
        copy_plain(&dir.join(MANIFEST_FILE), &staging.join(MANIFEST_FILE))?;
        copy_plain(&dir.join(CODEC_FILE), &staging.join(CODEC_FILE))?;
        if let Some(text) = &replies_text {
            std::fs::create_dir_all(staging.join("tests"))
                .map_err(|e| Problem::failed("not_installed", e.to_string()))?;
            std::fs::write(staging.join(REPLIES_FILE), text.as_bytes()).map_err(|e| {
                Problem::failed(
                    "not_installed",
                    format!(
                        "Couldn't copy {} into the hub's plugins folder: {e}.",
                        dir.join(REPLIES_FILE).display()
                    ),
                )
            })?;
        }
        // What was copied must load exactly as the source did.
        load_plugin(&staging, None)
            .map_err(|e| Problem::failed("not_installed", sentence(&e.to_string())))?;
        let old = folder.join(format!(".replaced-{}-{stamp}", derived.id));
        if updating {
            std::fs::rename(&target, &old).map_err(|e| {
                Problem::failed(
                    "not_installed",
                    format!("Couldn't move the installed copy aside: {e}."),
                )
            })?;
        }
        if let Err(e) = std::fs::rename(&staging, &target) {
            if updating {
                let _ = std::fs::rename(&old, &target);
            }
            return Err(Problem::failed(
                "not_installed",
                format!("Couldn't put the plugin in place: {e}."),
            ));
        }
        let _ = std::fs::remove_dir_all(&old);
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    result?;
    if json {
        let document = json!({ "id": derived.id, "name": derived.name, "installed": target, "updated": updating, "added": added, "removed": removed });
        crate::format::write_json(out, &document).map_err(io_problem)?;
    } else {
        let mut text = format!(
            "{} {} ({}) in {}.
",
            if updating { "Updated" } else { "Installed" },
            derived.name,
            derived.id,
            target.display()
        );
        for line in &added {
            text.push_str(&format!(
                "  + {line}
"
            ));
        }
        for line in &removed {
            text.push_str(&format!(
                "  - {line}
"
            ));
        }
        text.push_str(&format!(
            "Add it from the app, or with: totem integrations add {}. A hub that is running uses a changed plugin once it restarts.
",
            derived.id
        ));
        write_lines(out, &text)?;
    }
    Ok(())
}

/// `totem plugins list`.
pub fn list<W: Write>(data: &Path, json: bool, out: &mut W) -> Result<(), Problem> {
    let folder = data.join(PLUGINS_DIR);
    let installed_names: BTreeSet<String> = std::fs::read_dir(&folder)
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| !n.starts_with('.'))
                .collect()
        })
        .unwrap_or_default();
    let saved_names: BTreeSet<String> = totem_daemon::plugins::Plugins::new(data, None)
        .saved_ids()
        .into_iter()
        .collect();
    let all_names: BTreeSet<String> = installed_names.union(&saved_names).cloned().collect();
    let mut rows = Vec::new();
    for name in &all_names {
        let added = saved_names.contains(name);
        if !installed_names.contains(name) {
            rows.push(json!({
                "id": name,
                "added": true,
                "problem": format!("added, but its plugin folder is missing: install {name} again"),
            }));
            continue;
        }
        match load_plugin(&folder.join(name), None) {
            Ok(loaded) if loaded.derived.id == *name => {
                if let Some(problem) = totem_daemon::plugins::id_problem(&loaded.derived.id, false) {
                    rows.push(json!({ "id": name, "added": added, "problem": problem }));
                } else {
                    rows.push(json!({
                        "id": name, "name": loaded.derived.name, "category": loaded.derived.category,
                        "connection": loaded.derived.connection(), "added": added, "problem": null,
                    }));
                }
            }
            Ok(loaded) => rows.push(json!({ "id": name, "added": added, "problem": format!("the folder '{name}' holds the plugin '{}'", loaded.derived.id) })),
            Err(e) => rows.push(json!({ "id": name, "added": added, "problem": e.to_string() })),
        }
    }
    if json {
        return crate::format::write_json(out, &json!({ "plugins": rows })).map_err(io_problem);
    }
    if rows.is_empty() {
        let text = format!(
            "No plugins in {}. Install one with: totem plugins install DIR
",
            folder.display()
        );
        return out.write_all(text.as_bytes()).map_err(io_problem);
    }
    let mut text = String::new();
    for row in &rows {
        let id = row["id"].as_str().unwrap_or_default();
        match row["problem"].as_str() {
            Some(problem) => text.push_str(&format!(
                "{id}  not loaded: {}
",
                sentence(problem)
            )),
            None => text.push_str(&format!(
                "{id}  {}  {}  {}{}
",
                row["name"].as_str().unwrap_or_default(),
                row["category"].as_str().unwrap_or_default(),
                row["connection"].as_str().unwrap_or_default(),
                if row["added"] == json!(true) {
                    "  added"
                } else {
                    ""
                }
            )),
        }
    }
    write_lines(out, &text)
}

/// `totem plugins remove`.
pub fn remove<W: Write>(id: &str, data: &Path, json: bool, out: &mut W) -> Result<(), Problem> {
    let plain_id = !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with('-');
    if !plain_id {
        return Err(Problem::usage(
            "invalid_argument",
            format!("'{id}' is not a plugin id."),
        ));
    }
    let target = data.join(PLUGINS_DIR).join(id);
    if std::fs::symlink_metadata(&target).is_err() {
        return Err(Problem::not_found(
            "unknown_plugin",
            format!(
                "No plugin called {id} is installed in {}.",
                data.join(PLUGINS_DIR).display()
            ),
        ));
    }
    if data.join(SETTINGS_DIR).join(format!("{id}.json")).exists() {
        return Err(Problem::new(
            Exit::Failed,
            "still_added",
            format!("{id} is still added on the hub. Remove it first with: totem integrations remove {id}. That also forgets its devices and secrets."),
        ));
    }
    let meta = std::fs::symlink_metadata(&target)
        .map_err(|e| Problem::failed("not_removed", e.to_string()))?;
    let removed = if meta.file_type().is_symlink() || !meta.is_dir() {
        std::fs::remove_file(&target)
    } else {
        std::fs::remove_dir_all(&target)
    };
    removed.map_err(|e| {
        Problem::failed(
            "not_removed",
            format!("Couldn't remove {}: {e}.", target.display()),
        )
    })?;
    if json {
        crate::format::write_json(out, &json!({ "id": id, "removed": true })).map_err(io_problem)
    } else {
        out.write_all(
            format!(
                "Removed the plugin {id} from {}.
",
                data.join(PLUGINS_DIR).display()
            )
            .as_bytes(),
        )
        .map_err(io_problem)
    }
}

#[cfg(test)]
mod tests {
    use super::{sentence, transport_words};

    #[test]
    fn transport_words_describes_tcp_port_not_http() {
        let manifest = r#"
id = "tcp-strip"
name = "TCP Strip"
category = "lights"
summary = "Newline JSON-over-TCP strip"

[tcp]
port = 18919
framing = "newline"

[discovery]
probe = '{"id":0,"method":"identify"}'
targets = "strips"

[profiles]
bulb = ["switch"]
"#;
        let derived = totem_daemon::plugins::host::PluginManifest::parse(manifest)
            .unwrap()
            .derive()
            .unwrap();
        let words = transport_words(&derived);
        assert!(words.contains("TCP port 18919 on your own network"), "{words}");
        assert!(!words.contains("HTTP port"), "{words}");
    }

    #[test]
    fn sentence_keeps_question_and_exclamation_marks() {
        assert_eq!(
            sentence("plugin.toml: 'colour' is not a standard trait; did you mean 'color'?"),
            "plugin.toml: 'colour' is not a standard trait; did you mean 'color'?"
        );
        assert_eq!(sentence("watch out!"), "Watch out!");
        assert_eq!(sentence("already ended."), "Already ended.");
        assert_eq!(sentence("plain message"), "Plain message.");
    }
}
