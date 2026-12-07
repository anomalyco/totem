//! `totem dev adapter new`: scaffolds a PsychoScript plugin (`plugin.toml`, `codec.js` and
//! `tests/replies.toml`).
//!
//! The scaffold is deterministic: no wall-clock timestamps, no random identifiers, no secrets
//! and no machine paths. Every file is rendered in memory and validated through the hub's own
//! plugin loader (`PluginManifest::parse` + `derive`, `PsychoScriptCodec::compile`,
//! `Replies::parse`, `lint` and `replay`) before anything touches the filesystem, so a scaffold
//! can never ship a broken plugin.
//!
//! Safety rules this command enforces itself:
//!
//! 1. The plugin id is validated against the hub's plugin id rules before it is ever joined onto
//!    a path, so a hostile name can never escape the output directory.
//! 2. Everything is rendered and validated in memory before the target directory is touched,
//!    so a failure never leaves a half-written plugin behind and `--force` never deletes a
//!    directory this command cannot rebuild.
//! 3. An existing target directory is replaced only with `--force`, only when it carries the
//!    marker file a previous run of this command wrote, only when it contains no symlinks and
//!    only when every top-level entry and every entry inside `tests/` is one this command
//!    generates. A `.git` entry is refused outright: that is a real project, not a scaffold.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use totem_daemon::plugins::host::manifest::PluginManifest;
use totem_daemon::plugins::host::psychoscript::PsychoScriptCodec;
use totem_daemon::plugins::host::replies::{lint, replay, Replies};

use crate::adapter::{write_json, write_line, AdapterError, AdapterOutcome};
use crate::cli::{AdapterKind, AdapterNewArgs};

/// Marker file written into every scaffold; the only proof that a directory was created here.
const MARKER_FILE: &str = ".totem-adapter-scaffold";

/// Longest accepted plugin id (matches `totem-plugin-host`).
const MAX_NAME_LEN: usize = 32;

/// Names refused because they repeat an entry of the generated layout or are reserved on Windows.
const RESERVED_NAMES: [&str; 24] = [
    "tests", "target", "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6",
    "com7", "com8", "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Deepest directory level inspected when checking a target directory for symlinks.
const MAX_SCAN_DEPTH: usize = 32;

/// Scaffolds a new PsychoScript plugin project.
pub fn run<W: Write>(
    args: &AdapterNewArgs,
    json: bool,
    out: &mut W,
) -> Result<AdapterOutcome, AdapterError> {
    let name = validate_name(&args.name)?;
    let kind = args.kind;

    let cwd = std::env::current_dir().map_err(|err| {
        AdapterError::Failed(format!(
            "could not determine the current directory: {err}; pass --out <DIR>"
        ))
    })?;
    let parent = match args.out.clone() {
        Some(dir) => dir,
        None => cwd.clone(),
    };
    let project_dir = parent.join(name);
    let project_abs = absolutize(&project_dir, &cwd);

    // Everything is rendered and validated in memory first: a failure here leaves an existing
    // project untouched, and `--force` never deletes what it cannot rebuild.
    let files = build_files(name, kind)?;

    prepare_target(&project_dir, args.force, &files)?;
    write_generated(&project_dir, &files)?;

    let next_steps = next_steps(name);
    if json {
        let report = NewReport {
            name,
            kind: kind.as_str(),
            path: project_abs.display().to_string(),
            files: files.iter().map(|(relative, _)| relative.clone()).collect(),
            next_steps,
        };
        write_json(out, &report)?;
    } else {
        for (relative, _) in &files {
            write_line(out, &format!("created {relative}"))?;
        }
        write_line(out, &format!("project: {}", project_abs.display()))?;
        for step in &next_steps {
            write_line(out, step)?;
        }
    }
    out.flush()?;

    Ok(AdapterOutcome::Success)
}

/// Machine-readable `--json` report.
#[derive(Debug, Serialize)]
struct NewReport<'a> {
    name: &'a str,
    kind: &'a str,
    path: String,
    files: Vec<String>,
    next_steps: Vec<String>,
}

/// Validates the plugin id before it is used as a directory name or written into `plugin.toml`.
///
/// Accepts the exact id shape `totem-plugin-host` and `totem plugins install` accept: a first
/// character that is an ASCII lowercase letter, followed by ASCII lowercase letters, digits or
/// `-` (not ending with `-`), at most [`MAX_NAME_LEN`] bytes long, and not a reserved hub or OS
/// name.
fn validate_name(raw: &str) -> Result<&str, AdapterError> {
    if raw.is_empty() {
        return Err(AdapterError::InvalidArg(format!(
            "plugin name {raw:?} must not be empty"
        )));
    }
    if raw.len() > MAX_NAME_LEN {
        return Err(AdapterError::InvalidArg(format!(
            "plugin name {raw:?} must be at most {MAX_NAME_LEN} bytes (got {} bytes)",
            raw.len()
        )));
    }
    if !raw.starts_with(|c: char| c.is_ascii_lowercase()) {
        return Err(AdapterError::InvalidArg(format!(
            "plugin name {raw:?} must start with a lowercase ASCII letter"
        )));
    }
    if raw.ends_with('-') {
        return Err(AdapterError::InvalidArg(format!(
            "plugin name {raw:?} must not end with '-'"
        )));
    }
    if let Some(bad) = raw
        .chars()
        .find(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-'))
    {
        return Err(AdapterError::InvalidArg(format!(
            "plugin name {raw:?} contains the unsupported character {bad:?}; use a-z, 0-9 and '-' only"
        )));
    }
    if RESERVED_NAMES.contains(&raw) {
        return Err(AdapterError::InvalidArg(format!(
            "plugin name {raw:?} is reserved; pick another name"
        )));
    }
    if let Some(problem) = totem_daemon::plugins::id_problem(raw, false) {
        return Err(AdapterError::InvalidArg(problem));
    }
    Ok(raw)
}

/// Converts `name` (e.g. `my-lamp`) into a human display name (`My Lamp`).
fn display_name(name: &str) -> String {
    name.split('-')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Joins `path` onto `base` if relative and normalizes `.` and `..` lexically.
fn absolutize(path: &Path, base: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };
    let mut normalized = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push(component.as_os_str());
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

/// Refuses, or with `--force` safely replaces, an existing target directory.
fn prepare_target(
    project_dir: &Path,
    force: bool,
    generated: &[(String, String)],
) -> Result<(), AdapterError> {
    let meta = match fs::symlink_metadata(project_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(AdapterError::Read {
                path: project_dir.display().to_string(),
                source,
            })
        }
    };

    if meta.file_type().is_symlink() {
        return Err(AdapterError::InvalidArg(format!(
            "refusing to replace '{}': it is a symlink",
            project_dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(AdapterError::InvalidArg(format!(
            "'{}' already exists and is not a directory; refusing to replace it",
            project_dir.display()
        )));
    }
    if !force {
        return Err(AdapterError::InvalidArg(format!(
            "'{}' already exists; pass --force to replace a project this command created",
            project_dir.display()
        )));
    }

    let marker = project_dir.join(MARKER_FILE);
    if !fs::metadata(&marker).is_ok_and(|meta| meta.is_file()) {
        return Err(AdapterError::InvalidArg(format!(
            "refusing to replace '{}': it was not created by `totem dev adapter new` (no '{MARKER_FILE}' marker)",
            project_dir.display()
        )));
    }
    if contains_symlink(project_dir, 0)? {
        return Err(AdapterError::InvalidArg(format!(
            "refusing to replace '{}': it contains a symlink",
            project_dir.display()
        )));
    }
    check_top_level_entries(project_dir, generated)?;
    check_generated_directories(project_dir, generated)?;

    fs::remove_dir_all(project_dir).map_err(|source| AdapterError::Write {
        path: project_dir.display().to_string(),
        source,
    })
}

/// Refuses a marked directory that holds anything this command did not generate.
fn check_top_level_entries(
    project_dir: &Path,
    generated: &[(String, String)],
) -> Result<(), AdapterError> {
    let allowed: BTreeSet<String> = generated
        .iter()
        .filter_map(|(relative, _)| relative.split('/').next().map(str::to_string))
        .collect();

    let entries = fs::read_dir(project_dir).map_err(|source| AdapterError::Read {
        path: project_dir.display().to_string(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| AdapterError::Read {
            path: project_dir.display().to_string(),
            source,
        })?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(AdapterError::InvalidArg(format!(
                "refusing to replace '{}': unexpected entry '{}' is not valid UTF-8",
                project_dir.display(),
                name.to_string_lossy()
            )));
        };
        if name == ".git" {
            return Err(AdapterError::InvalidArg(format!(
                "refusing to replace '{}': it contains '.git', so it is a real project with history",
                project_dir.display()
            )));
        }
        if !allowed.contains(name) {
            return Err(AdapterError::InvalidArg(format!(
                "refusing to replace '{}': unexpected entry '{name}' was not created by `totem dev adapter new`",
                project_dir.display()
            )));
        }
    }
    Ok(())
}

/// Refuses a marked directory whose generated subdirectories hold anything but generated files.
fn check_generated_directories(
    project_dir: &Path,
    generated: &[(String, String)],
) -> Result<(), AdapterError> {
    let generated_paths: BTreeSet<&str> = generated
        .iter()
        .map(|(relative, _)| relative.as_str())
        .collect();
    let directories: BTreeSet<&str> = generated
        .iter()
        .filter_map(|(relative, _)| relative.split_once('/').map(|(directory, _)| directory))
        .collect();

    for directory in directories {
        let path = project_dir.join(directory);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(AdapterError::Read {
                    path: path.display().to_string(),
                    source,
                })
            }
        };
        if !meta.is_dir() {
            return Err(AdapterError::InvalidArg(format!(
                "refusing to replace '{}': unexpected entry '{directory}' is not a directory",
                project_dir.display()
            )));
        }

        let entries = fs::read_dir(&path).map_err(|source| AdapterError::Read {
            path: path.display().to_string(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| AdapterError::Read {
                path: path.display().to_string(),
                source,
            })?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return Err(AdapterError::InvalidArg(format!(
                    "refusing to replace '{}': unexpected entry '{directory}/{}' is not valid UTF-8",
                    project_dir.display(),
                    name.to_string_lossy()
                )));
            };
            let relative = format!("{directory}/{name}");
            if !generated_paths.contains(relative.as_str()) {
                return Err(AdapterError::InvalidArg(format!(
                    "refusing to replace '{}': unexpected entry '{relative}' was not created by `totem dev adapter new`",
                    project_dir.display()
                )));
            }
        }
    }
    Ok(())
}

/// Returns `true` if `dir` or anything below it is a symlink.
fn contains_symlink(dir: &Path, depth: usize) -> Result<bool, AdapterError> {
    if depth >= MAX_SCAN_DEPTH {
        return Err(AdapterError::InvalidArg(format!(
            "refusing to replace '{}': directory tree is deeper than {MAX_SCAN_DEPTH} levels",
            dir.display()
        )));
    }
    let entries = fs::read_dir(dir).map_err(|source| AdapterError::Read {
        path: dir.display().to_string(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| AdapterError::Read {
            path: dir.display().to_string(),
            source,
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|source| AdapterError::Read {
            path: path.display().to_string(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Ok(true);
        }
        if meta.is_dir() && contains_symlink(&path, depth + 1)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Creates a directory that must not exist yet.
fn create_fresh_dir(path: &Path) -> Result<(), AdapterError> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(AdapterError::InvalidArg(format!(
                "refusing to write '{}': it already exists",
                path.display()
            )))
        }
        Err(source) => Err(AdapterError::Write {
            path: path.display().to_string(),
            source,
        }),
    }
}

/// Writes every rendered file into a freshly created `project_dir`.
fn write_generated(project_dir: &Path, files: &[(String, String)]) -> Result<(), AdapterError> {
    if let Some(parent) = project_dir.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| AdapterError::Write {
                path: parent.display().to_string(),
                source,
            })?;
        }
    }
    create_fresh_dir(project_dir)?;

    let mut created_dirs = BTreeSet::new();
    for (relative, content) in files {
        let target = project_dir.join(relative);
        if let Some(parent) = target.parent() {
            if parent != project_dir && created_dirs.insert(parent.to_path_buf()) {
                fs::create_dir_all(parent).map_err(|source| AdapterError::Write {
                    path: parent.display().to_string(),
                    source,
                })?;
            }
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map_err(|source| AdapterError::Write {
                path: target.display().to_string(),
                source,
            })?;
        file.write_all(content.as_bytes())
            .map_err(|source| AdapterError::Write {
                path: target.display().to_string(),
                source,
            })?;
    }
    Ok(())
}

/// Renders and validates every generated file in memory before touching disk.
fn build_files(name: &str, kind: AdapterKind) -> Result<Vec<(String, String)>, AdapterError> {
    let title = display_name(name);
    let plugin_toml = render(manifest_template(kind), name, &title, kind);
    let codec_js = render(codec_template(kind), name, &title, kind);
    let replies_toml = render(replies_template(kind), name, &title, kind);
    let readme = render(README_TEMPLATE, name, &title, kind);

    // Validate through the hub's real loader, linter and reply replayer before touching disk.
    let manifest = PluginManifest::parse(&plugin_toml)
        .map_err(|e| AdapterError::Failed(format!("generated plugin.toml failed to parse: {e}")))?;
    let derived = manifest
        .derive()
        .map_err(|e| AdapterError::Failed(format!("generated plugin.toml failed to derive: {e}")))?;
    let codec = PsychoScriptCodec::compile(&codec_js, &derived)
        .map_err(|e| AdapterError::Failed(format!("generated codec.js failed to compile: {e}")))?;
    let replies = Replies::parse(&replies_toml).map_err(|e| {
        AdapterError::Failed(format!("generated tests/replies.toml failed to parse: {e}"))
    })?;
    let lint_problems = lint(&derived, &codec, &replies);
    if !lint_problems.is_empty() {
        return Err(AdapterError::Failed(format!(
            "generated plugin failed lint: {}",
            lint_problems.join("; ")
        )));
    }
    let replay_report = replay(&derived, &codec, &replies);
    if !replay_report.ok() || replay_report.passed == 0 {
        return Err(AdapterError::Failed(format!(
            "generated plugin failed replay: {}",
            replay_report.failures.join("; ")
        )));
    }

    Ok(vec![
        (
            MARKER_FILE.to_string(),
            format!("totem adapter new v2 {}\n", kind.as_str()),
        ),
        ("README.md".to_string(), readme),
        ("codec.js".to_string(), codec_js),
        ("plugin.toml".to_string(), plugin_toml),
        ("tests/replies.toml".to_string(), replies_toml),
    ])
}

fn render(template: &str, name: &str, title: &str, kind: AdapterKind) -> String {
    template
        .replace("__NAME__", name)
        .replace("__TITLE__", title)
        .replace("__KIND__", kind.as_str())
}

fn next_steps(name: &str) -> Vec<String> {
    vec![
        format!("next: totem plugins test {name}"),
        format!("next: totem plugins install {name}"),
    ]
}

fn manifest_template(kind: AdapterKind) -> &'static str {
    match kind {
        AdapterKind::LanHttp => MANIFEST_LAN_HTTP,
        AdapterKind::Udp => MANIFEST_UDP,
        AdapterKind::CloudHttp => MANIFEST_CLOUD_HTTP,
    }
}

fn codec_template(kind: AdapterKind) -> &'static str {
    match kind {
        AdapterKind::LanHttp => CODEC_LAN_HTTP,
        AdapterKind::Udp => CODEC_UDP,
        AdapterKind::CloudHttp => CODEC_CLOUD_HTTP,
    }
}

fn replies_template(kind: AdapterKind) -> &'static str {
    match kind {
        AdapterKind::LanHttp => REPLIES_LAN_HTTP,
        AdapterKind::Udp => REPLIES_UDP,
        AdapterKind::CloudHttp => REPLIES_CLOUD_HTTP,
    }
}

const README_TEMPLATE: &str = r##"# __TITLE__ (`__NAME__`)

A Totem `__KIND__` plugin scaffold generated by `totem dev adapter new`.

## Files

- `plugin.toml` declares what this plugin may reach, its polling cadence, and its device profiles.
- `codec.js` turns device replies into Totem facts and Totem commands into device requests.
- `tests/replies.toml` holds recorded replies replayed offline by `totem plugins test`.

## Test and install

```sh
totem plugins test .
totem plugins install .
```
"##;

const MANIFEST_LAN_HTTP: &str = r##"id = "__NAME__"
name = "__TITLE__"
category = "other"
summary = "Devices on your own network over HTTP."

[http]

[discovery]
probe = "/status"
targets = "devices"
every_secs = 600

[poll]
every_secs = 15

[profiles]
relay = ["switch"]
"##;

const CODEC_LAN_HTTP: &str = r##"// __TITLE__ local HTTP codec.
// The hub owns sockets, polling, retries and read-back after writes.

function identify(reply) {
  const v = reply.json();
  if (!v || !v.id) return [];
  return [{ id: String(v.id), profile: "relay", name: v.name }];
}

function poll(dev) {
  return `/status?id=${encodeURIComponent(dev.id)}`;
}

function decodeState(dev, reply) {
  const v = reply.json();
  if (!v || v.on === undefined) return null;
  return { switch: { on: Boolean(v.on) } };
}

function encodeCommand(dev, cmd) {
  if (cmd.trait !== "switch") return null;
  return {
    method: "POST",
    path: "/switch",
    body: { id: dev.id, on: Boolean(cmd.payload.on) },
  };
}
"##;

const REPLIES_LAN_HTTP: &str = r##"# Recorded replies for __TITLE__. `totem plugins test` replays these offline.

[[identify]]
reply = '{"id":"dev-1","name":"Bench Relay","on":true}'
found = [{ id = "dev-1", profile = "relay", name = "Bench Relay" }]

[[state]]
profile = "relay"
reply = '{"id":"dev-1","on":true}'
facts = { switch = { on = true } }

[[poll]]
profile = "relay"
sends = { path = "/status?id=dev-1" }

[[command]]
profile = "relay"
request = { schema = "switch@1", payload = { on = false } }
sends = { method = "POST", path = "/switch", body = { id = "dev-1", on = false } }
"##;

const MANIFEST_UDP: &str = r##"id = "__NAME__"
name = "__TITLE__"
category = "other"
summary = "Devices on your own network over UDP."

[udp]
port = 40001

[discovery]
probe = '{"method":"identify"}'
broadcast = true
targets = "devices"
every_secs = 300

[poll]
request = '{"method":"status"}'
every_secs = 10

[profiles]
relay = ["switch"]
"##;

const CODEC_UDP: &str = r##"// __TITLE__ local UDP codec.
// The hub owns sockets, broadcast discovery, polling and read-back after writes.

function identify(reply) {
  const v = reply.json();
  if (!v || !v.id) return [];
  return [{ id: String(v.id), profile: "relay", name: v.name }];
}

function decodeState(dev, reply) {
  const v = reply.json();
  if (!v || v.method !== "status" || v.on === undefined) return null;
  return { switch: { on: Boolean(v.on) } };
}

function encodeCommand(dev, cmd) {
  if (cmd.trait !== "switch") return null;
  return { method: "set", on: Boolean(cmd.payload.on) };
}
"##;

const REPLIES_UDP: &str = r##"# Recorded datagrams for __TITLE__. `totem plugins test` replays these offline.

[[identify]]
reply = '{"id":"node-1","name":"Workshop Plug"}'
found = [{ id = "node-1", profile = "relay", name = "Workshop Plug" }]

[[state]]
profile = "relay"
reply = '{"method":"status","on":true}'
facts = { switch = { on = true } }

[[state]]
profile = "relay"
reply = '{"method":"set","ok":true}'
none = true

[[command]]
profile = "relay"
request = { schema = "switch@1", payload = { on = false } }
sends = '{"method":"set","on":false}'
"##;

const MANIFEST_CLOUD_HTTP: &str = r##"id = "__NAME__"
name = "__TITLE__"
category = "other"
summary = "Devices through a cloud API with your own API key."

[http]
base_url = "https://api.example.com"
auth = { scheme = "bearer", secret = "api_key" }

[discovery]
probe = "/v1/devices"
every_secs = 3600

[poll]
every_secs = 60
confirm = false

[profiles]
relay = ["switch"]

[[fields]]
key = "api_key"
label = "API key"
kind = "secret"
required = true
help = "Paste the API key from your device maker's account."
"##;

const CODEC_CLOUD_HTTP: &str = r##"// __TITLE__ cloud HTTP codec.
// The hub injects the bearer token from the vault on every call; this file never sees it.

function identify(reply) {
  const list = (reply.json() || {}).devices || [];
  return list
    .filter((d) => d && d.id)
    .map((d) => ({ id: String(d.id), profile: "relay", name: d.name }));
}

function poll(dev) {
  return { method: "GET", path: `/v1/devices/${encodeURIComponent(dev.id)}` };
}

function decodeState(dev, reply) {
  const v = reply.json();
  if (!v || v.on === undefined) return null;
  return { switch: { on: Boolean(v.on) } };
}

function encodeCommand(dev, cmd) {
  if (cmd.trait !== "switch") return null;
  return {
    method: "POST",
    path: `/v1/devices/${encodeURIComponent(dev.id)}/switch`,
    body: { on: Boolean(cmd.payload.on) },
  };
}
"##;

const REPLIES_CLOUD_HTTP: &str = r##"# Recorded cloud replies for __TITLE__. `totem plugins test` replays these offline.

[[identify]]
reply = '{"devices":[{"id":"cloud-1","name":"Porch Switch"}]}'
found = [{ id = "cloud-1", profile = "relay", name = "Porch Switch" }]

[[state]]
profile = "relay"
reply = '{"id":"cloud-1","on":true}'
facts = { switch = { on = true } }

[[poll]]
profile = "relay"
sends = { method = "GET", path = "/v1/devices/cloud-1" }

[[command]]
profile = "relay"
request = { schema = "switch@1", payload = { on = false } }
sends = { method = "POST", path = "/v1/devices/cloud-1/switch", body = { on = false } }
"##;